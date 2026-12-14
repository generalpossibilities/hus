//! What the HUS app reads from a registry, kept next to the proof code so the
//! phone and the operators' node decode the chain the same way.
//!
//! The app fetches an account from the Block Manager (`GET /v2/account`,
//! its `boc` field base64-decoded), turns it into the contract's state with
//! [`account_data`], and then:
//!
//! - [`status`]: is this person enrolled in the registry, and has their
//!   nullifier for the registry's scope already signed up (and to which
//!   signal);
//! - [`signup`]: the `registry.signup` body for a signal. The app that asked
//!   for the sign-up sends it from its own wallet; the proof is bound to the
//!   signal, so that app can't move it to another account;
//! - [`landed`]: whether a sign-up's (nullifier, signal) is in the log.
use alloc::string::String;
use alloc::vec::Vec;

use crate::membership::{self, Digest};

/// A Block Manager account payload (`02000000` ‖ fixed-width little-endian
/// fields, the data last; avm-sdk docs/network.md) → the contract's data.
/// Errors name what is wrong; an inactive account is an error.
pub fn account_data(payload: &[u8]) -> Result<Vec<u8>, String> {
    let mut at = 0usize;
    let mut take = |n: usize| -> Result<&[u8], String> {
        let s = payload
            .get(at..at.checked_add(n).ok_or("account: length overflow")?)
            .ok_or_else(|| String::from("account: truncated"))?;
        at += n;
        Ok(s)
    };
    let u32le = |b: &[u8]| u32::from_le_bytes(b.try_into().unwrap());
    let u64le = |b: &[u8]| u64::from_le_bytes(b.try_into().unwrap());
    if take(4)? != [2, 0, 0, 0] {
        return Err("account: not an AVM account".into());
    }
    take(32 + 32 + 4 + 4)?; // account hash, id, storage used, last paid
    if take(1)?[0] == 1 {
        take(16)?; // storage due
    }
    take(8)?; // last transaction lt
    let n = usize::try_from(u64le(take(8)?)).map_err(|_| "account: balance count")?;
    take(n.checked_mul(20).ok_or("account: balance count")?)?; // balances
    if take(1)?[0] == 1 {
        take(32)?; // init code hash
    }
    let state = u32le(take(4)?);
    if state == 2 {
        take(32)?;
    }
    if state != 1 {
        return Err(alloc::format!("account: not active (state {state})"));
    }
    if take(1)?[0] == 1 {
        take(32)?; // code hash
    }
    if take(1)?[0] == 1 {
        take(32)?; // data hash
    }
    if take(1)?[0] != 1 {
        return Err("account: no data".into());
    }
    let len = usize::try_from(u64le(take(8)?)).map_err(|_| "account: data length")?;
    Ok(take(len)?.to_vec())
}

/// A person's standing in one registry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Status {
    /// The registry's nullifier scope.
    pub scope: [u8; 32],
    /// The person's identity commitment is among the current leaves.
    pub enrolled: bool,
    /// The person's nullifier for this scope.
    pub nullifier: [u8; 32],
    /// The signal the nullifier signed up with, if it has.
    pub signed_up: Option<[u8; 32]>,
}

fn registry_error(e: hus_registry_core::Error) -> String {
    alloc::format!("registry state: {e:?}")
}

/// Where the person behind `secret` stands in the registry with `state`.
pub fn status(secret: &Digest, state: &[u8]) -> Result<Status, String> {
    let scope = hus_registry_core::scope(state).map_err(registry_error)?;
    let mine = membership::commitment(secret);
    let enrolled = hus_registry_core::leaves(state)
        .map_err(registry_error)?
        .contains(&mine);
    let nullifier = membership::nullifier(secret, &scope);
    let signed_up = hus_registry_core::signups(state)
        .map_err(registry_error)?
        .into_iter()
        .find(|(n, _)| *n == nullifier)
        .map(|(_, signal)| signal);
    Ok(Status {
        scope,
        enrolled,
        nullifier,
        signed_up,
    })
}

/// Why [`signup`] made no body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignupRefused {
    /// The person's identity isn't among the registry's leaves.
    NotEnrolled,
    /// The person's nullifier already signed up, with this signal.
    AlreadySignedUp([u8; 32]),
    /// The state can't be read, or a leaf isn't a digest.
    Error(String),
}

/// The `registry.signup` body binding this person's sign-up to `signal`.
pub fn signup(
    secret: &Digest,
    state: &[u8],
    signal: &[u8; 32],
    rng: &mut impl rand::RngCore,
) -> Result<Vec<u8>, SignupRefused> {
    let st = status(secret, state).map_err(SignupRefused::Error)?;
    if let Some(s) = st.signed_up {
        return Err(SignupRefused::AlreadySignedUp(s));
    }
    if !st.enrolled {
        return Err(SignupRefused::NotEnrolled);
    }
    let leaves =
        hus_registry_core::leaves(state).map_err(|e| SignupRefused::Error(registry_error(e)))?;
    membership::signup_body(secret, &leaves, &st.scope, signal, rng).map_err(|e| match e {
        membership::SignupError::NotEnrolled => SignupRefused::NotEnrolled,
        other => SignupRefused::Error(alloc::format!("{other:?}")),
    })
}

/// Whether the log of the registry with `state` holds this sign-up.
pub fn landed(state: &[u8], nullifier: &[u8; 32], signal: &[u8; 32]) -> Result<bool, String> {
    Ok(hus_registry_core::signups(state)
        .map_err(registry_error)?
        .contains(&(*nullifier, *signal)))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A payload as the Block Manager encodes one active account.
    fn payload(data: &[u8]) -> Vec<u8> {
        let mut p = vec![2, 0, 0, 0];
        p.extend([0u8; 72]); // hash, id, storage used, last paid
        p.push(0); // no storage due
        p.extend([0u8; 8]); // last lt
        p.extend(1u64.to_le_bytes()); // one balance
        p.extend([0u8; 20]);
        p.push(1); // init code hash
        p.extend([7u8; 32]);
        p.extend(1u32.to_le_bytes()); // active
        p.push(1);
        p.extend([8u8; 32]); // code hash
        p.push(0); // no data hash
        p.push(1);
        p.extend((data.len() as u64).to_le_bytes());
        p.extend(data);
        p
    }

    /// Committee signatures always pass (the registry's own tests cover
    /// them); the membership proof is checked for real.
    struct Host;
    impl hus_registry_core::Env for Host {
        fn ed25519_verify(&self, _: &[u8; 32], _: &[u8; 64], _: &[u8]) -> bool {
            true
        }
        fn pq_verify(&self, _: &[u8; 32], _: &[u8], _: &[u8]) -> bool {
            true
        }
        fn verify_membership(&self, public: &[u8; 128], proof: &[u8]) -> bool {
            hus_registry_core::verify_proof(public, proof)
        }
    }

    /// A registry (scope 77, 2 of 3) with these identities enrolled.
    fn registry(identities: &[[u8; 32]]) -> (Vec<u8>, [u8; 64]) {
        let me = [0x21u8; 64];
        let mut init = [0u8; 32].to_vec();
        init[0] = 77;
        init.extend([2u8, 3]);
        for i in 1..=3u8 {
            init.extend([i; 64]);
        }
        let mut st = hus_registry_core::init(&[0; 32], &init).unwrap();
        for id in identities {
            let mut body = id.to_vec();
            body.extend([0xAB; 32]); // record commitment
            body.push(2);
            for i in 0..2u8 {
                body.push(i);
                body.extend(core::iter::repeat_n(0u8, hus_hybrid_sig::SIG));
            }
            st = hus_registry_core::enroll(&st, &me, &body, &Host)
                .unwrap()
                .apply(&st);
        }
        (st, me)
    }

    #[test]
    fn a_person_signs_up_once_and_the_sign_up_is_found() {
        let me = membership::secret_from_seed(&[1; 32]);
        let other = membership::secret_from_seed(&[2; 32]);
        let stranger = membership::secret_from_seed(&[3; 32]);
        let (st, _) = registry(&[membership::commitment(&other), membership::commitment(&me)]);
        let signal = [0x5A; 32];

        let s = status(&me, &st).unwrap();
        assert!(s.enrolled);
        assert_eq!(s.signed_up, None);
        assert_eq!(s.nullifier, membership::nullifier(&me, &s.scope));
        assert!(!landed(&st, &s.nullifier, &signal).unwrap());
        assert_eq!(
            signup(&stranger, &st, &signal, &mut rand::rngs::OsRng),
            Err(SignupRefused::NotEnrolled)
        );

        // The body the app hands back is what the registry accepts.
        let body = signup(&me, &st, &signal, &mut rand::rngs::OsRng).unwrap();
        let st = hus_registry_core::signup(&st, &body, &Host)
            .unwrap()
            .apply(&st);
        assert!(landed(&st, &s.nullifier, &signal).unwrap());
        assert!(!landed(&st, &s.nullifier, &[0x5B; 32]).unwrap());
        assert_eq!(status(&me, &st).unwrap().signed_up, Some(signal));
        assert_eq!(status(&other, &st).unwrap().signed_up, None);
        assert_eq!(
            signup(&me, &st, &[0x5B; 32], &mut rand::rngs::OsRng),
            Err(SignupRefused::AlreadySignedUp(signal))
        );
    }

    #[test]
    fn account_data_reads_the_data_and_refuses_bad_payloads() {
        assert_eq!(account_data(&payload(b"state")).unwrap(), b"state");
        let mut wrong = payload(b"x");
        wrong[0] = 3;
        assert!(account_data(&wrong).is_err());
        let full = payload(b"state");
        assert!(account_data(&full[..full.len() - 1]).is_err());
        let mut frozen = payload(b"x");
        // the state word follows the init code hash
        let at = 4 + 72 + 1 + 8 + 8 + 20 + 1 + 32;
        frozen[at..at + 4].copy_from_slice(&0u32.to_le_bytes());
        assert!(account_data(&frozen).is_err());
    }
}
