//! What the HUS app reads from a registry, kept next to the proof code so the
//! phone and the operators' node decode the chain the same way.
//!
//! The app fetches an account from the Block Manager (`GET /v2/account`,
//! its `boc` field base64-decoded), turns it into the contract's state with
//! [`account_data`], and then:
//!
//! - [`caller_allowed`]: is the app asking for this sign-up the one the
//!   registry is bound to. Checked first: an app that isn't learns nothing
//!   about the person, not even whether they are enrolled;
//! - [`status`]: is this person enrolled in the registry, and has their
//!   nullifier for the registry's scope already signed up (and to which
//!   signal);
//! - [`signup`]: the `registry.signup` body for a signal, for the bound app
//!   only. That app sends it from its own wallet; the proof is bound to the
//!   signal and to the registry's address (its scope), so it can't be moved
//!   to another account or another registry;
//! - [`landed`]: whether a sign-up's (nullifier, signal) is in the log.
//!
//! A person's secret is derived from their seed **and the registry's
//! address** (`membership::secret_for`), here and not by the caller, so it
//! can't be used with another registry by mistake. Whoever deployed the
//! registry, the only thing it can learn about a phone is whether the
//! person enrolled in that very registry.
use alloc::string::String;
use alloc::vec::Vec;

use crate::membership;
pub use hus_registry_core::Address;

/// The app asking for a sign-up, as the phone's OS reports it: the package
/// name, and the SHA-256 of each certificate in its signing lineage.
#[derive(Clone, Copy, Debug)]
pub struct Caller<'a> {
    pub package: &'a str,
    pub certs: &'a [[u8; 32]],
}

/// Whether `caller` is the app the registry with `state` is bound to.
pub fn caller_allowed(state: &[u8], caller: &Caller) -> Result<bool, String> {
    let bound = hus_registry_core::app(state).map_err(registry_error)?;
    let name = caller.package.as_bytes();
    Ok(name.len() <= 255
        && caller.certs.iter().any(|c| {
            hus_registry_core::app_id(hus_registry_core::PLATFORM_ANDROID, name, c) == bound
        }))
}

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

/// Where the person with `seed` stands in the registry at `me` with `state`.
pub fn status(seed: &[u8; 32], state: &[u8], me: &Address) -> Result<Status, String> {
    let secret = &membership::secret_for(seed, me);
    let scope = hus_registry_core::scope_of(me);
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
    /// The asking app isn't the one the registry is bound to.
    WrongApp,
    /// The person's identity isn't among the registry's leaves.
    NotEnrolled,
    /// The person's nullifier already signed up, with this signal.
    AlreadySignedUp([u8; 32]),
    /// The state can't be read, or a leaf isn't a digest.
    Error(String),
}

/// The `registry.signup` body binding this person's sign-up to `signal`, for
/// the registry at `me` with `state`, if `caller` is its app.
pub fn signup(
    seed: &[u8; 32],
    state: &[u8],
    me: &Address,
    caller: &Caller,
    signal: &[u8; 32],
    rng: &mut impl rand::RngCore,
) -> Result<Vec<u8>, SignupRefused> {
    if !caller_allowed(state, caller).map_err(SignupRefused::Error)? {
        return Err(SignupRefused::WrongApp);
    }
    let st = status(seed, state, me).map_err(SignupRefused::Error)?;
    if let Some(s) = st.signed_up {
        return Err(SignupRefused::AlreadySignedUp(s));
    }
    if !st.enrolled {
        return Err(SignupRefused::NotEnrolled);
    }
    let leaves =
        hus_registry_core::leaves(state).map_err(|e| SignupRefused::Error(registry_error(e)))?;
    let secret = membership::secret_for(seed, me);
    membership::signup_body(&secret, &leaves, &st.scope, signal, rng).map_err(|e| match e {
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

    const ME: Address = [0x21; 64];
    const PACKAGE: &str = "org.example.app";
    const CERT: [u8; 32] = [0xC5; 32];
    const APP: Caller = Caller {
        package: PACKAGE,
        certs: &[CERT],
    };

    /// The commitment the person with `seed` enrols in the registry at `me`.
    fn enrols(seed: &[u8; 32], me: &Address) -> [u8; 32] {
        membership::commitment(&membership::secret_for(seed, me))
    }

    /// A registry at `ME` bound to `APP` (2 of 3), with these identities
    /// enrolled.
    fn registry(identities: &[[u8; 32]]) -> Vec<u8> {
        let me = ME;
        let mut init = vec![hus_registry_core::PLATFORM_ANDROID, PACKAGE.len() as u8];
        init.extend_from_slice(PACKAGE.as_bytes());
        init.extend_from_slice(&CERT);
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
        st
    }

    #[test]
    fn a_person_signs_up_once_and_the_sign_up_is_found() {
        let me = [1; 32];
        let other = [2; 32];
        let stranger = [3; 32];
        let st = registry(&[enrols(&other, &ME), enrols(&me, &ME)]);
        let signal = [0x5A; 32];

        let s = status(&me, &st, &ME).unwrap();
        assert_eq!(s.scope, hus_registry_core::scope_of(&ME));
        assert!(s.enrolled);
        assert_eq!(s.signed_up, None);
        assert_eq!(
            s.nullifier,
            membership::nullifier(&membership::secret_for(&me, &ME), &s.scope)
        );
        assert!(!landed(&st, &s.nullifier, &signal).unwrap());
        assert_eq!(
            signup(&stranger, &st, &ME, &APP, &signal, &mut rand::rngs::OsRng),
            Err(SignupRefused::NotEnrolled)
        );

        // The body the app hands back is what the registry accepts.
        let body = signup(&me, &st, &ME, &APP, &signal, &mut rand::rngs::OsRng).unwrap();
        let st = hus_registry_core::signup(&st, &ME, &body, &Host)
            .unwrap()
            .apply(&st);
        assert!(landed(&st, &s.nullifier, &signal).unwrap());
        assert!(!landed(&st, &s.nullifier, &[0x5B; 32]).unwrap());
        assert_eq!(status(&me, &st, &ME).unwrap().signed_up, Some(signal));
        assert_eq!(status(&other, &st, &ME).unwrap().signed_up, None);
        assert_eq!(
            signup(&me, &st, &ME, &APP, &[0x5B; 32], &mut rand::rngs::OsRng),
            Err(SignupRefused::AlreadySignedUp(signal))
        );
    }

    #[test]
    fn only_the_bound_app_gets_a_sign_up() {
        let me = [1; 32];
        let nobody = [3; 32];
        let st = registry(&[enrols(&me, &ME)]);
        let signal = [0x5A; 32];
        let rng = &mut rand::rngs::OsRng;
        // The certificate may be any one in the app's lineage.
        let rotated = Caller {
            package: PACKAGE,
            certs: &[[1; 32], CERT],
        };
        assert!(caller_allowed(&st, &APP).unwrap());
        assert!(caller_allowed(&st, &rotated).unwrap());
        for wrong in [
            Caller {
                package: "org.example.thief",
                certs: &[CERT],
            },
            Caller {
                package: PACKAGE,
                certs: &[[1; 32]],
            },
            Caller {
                package: PACKAGE,
                certs: &[],
            },
        ] {
            assert!(!caller_allowed(&st, &wrong).unwrap());
            // One answer whatever the person's standing: a wrong app learns
            // nothing about them.
            assert_eq!(
                signup(&me, &st, &ME, &wrong, &signal, rng),
                Err(SignupRefused::WrongApp)
            );
            assert_eq!(
                signup(&nobody, &st, &ME, &wrong, &signal, rng),
                Err(SignupRefused::WrongApp)
            );
        }
        assert!(signup(&me, &st, &ME, &rotated, &signal, rng).is_ok());
    }

    #[test]
    fn a_registry_deployed_to_probe_a_phone_learns_nothing() {
        // An app deploys a genuine registry bound to itself, with its own
        // committee, and enrols every commitment it can see in other
        // registries. It then asks the phone for a sign-up, to learn whether
        // this phone's commitment is among them.
        let victim = [1; 32];
        let stranger = [3; 32];
        let probe: Address = [0x66; 64];
        let seen = [enrols(&victim, &ME), enrols(&[2; 32], &ME)];
        let st = registry(&seen);
        let rng = &mut rand::rngs::OsRng;
        assert!(caller_allowed(&st, &APP).unwrap());
        // The same answer for the enrolled victim as for a stranger.
        for seed in [victim, stranger] {
            let s = status(&seed, &st, &probe).unwrap();
            assert!(!s.enrolled);
            assert_eq!(s.signed_up, None);
            assert_eq!(
                signup(&seed, &st, &probe, &APP, &[0x5A; 32], rng),
                Err(SignupRefused::NotEnrolled)
            );
        }
        // What made the probe work before: the phone showed the same
        // commitment everywhere.
        assert_ne!(enrols(&victim, &ME), enrols(&victim, &probe));
        // In the registry the victim did enrol in, nothing changes.
        assert!(status(&victim, &st, &ME).unwrap().enrolled);
    }

    #[test]
    fn a_proof_for_a_copied_registry_fails_at_the_original() {
        // Someone deploys a copy (same enrolments, so the same root) bound to
        // their own app, at another address. The phone has another secret
        // there, so it isn't enrolled and makes no proof.
        let me = [1; 32];
        let st = registry(&[enrols(&me, &ME)]);
        let copy: Address = [0x22; 64];
        let rng = &mut rand::rngs::OsRng;
        let signal = [0x5A; 32];
        assert_eq!(
            signup(&me, &st, &copy, &APP, &signal, rng),
            Err(SignupRefused::NotEnrolled)
        );
        // Even a proof made with the original's secret for the copy's scope
        // (a modified client) passes only at the copy.
        let body = membership::signup_body(
            &membership::secret_for(&me, &ME),
            &hus_registry_core::leaves(&st).unwrap(),
            &hus_registry_core::scope_of(&copy),
            &signal,
            rng,
        )
        .unwrap();
        assert_eq!(
            hus_registry_core::signup(&st, &ME, &body, &Host).err(),
            Some(hus_registry_core::Error::WrongScope)
        );
        assert!(hus_registry_core::signup(&st, &copy, &body, &Host).is_ok());
    }

    /// The Dart tests' registry (`app/test/fixtures/registry_v3.state`): at
    /// `ME`, bound to `APP`, with `njd-node`'s demo identities "stored"
    /// (signed up with signal 0x5A…) and "newcomer" (not signed up)
    /// enrolled. Regenerate with `HUS_UPDATE_FIXTURES=1`.
    #[test]
    fn the_app_fixture_is_current() {
        use sha2::{Digest as _, Sha256};
        let demo =
            |name: &str| <[u8; 32]>::from(Sha256::digest(alloc::format!("demo identity {name}")));
        let (stored, newcomer) = (demo("stored"), demo("newcomer"));
        let st = registry(&[enrols(&stored, &ME), enrols(&newcomer, &ME)]);
        let mut rng = <rand::rngs::StdRng as rand::SeedableRng>::seed_from_u64(7);
        let body = signup(&stored, &st, &ME, &APP, &[0x5A; 32], &mut rng).unwrap();
        let st = hus_registry_core::signup(&st, &ME, &body, &Host)
            .unwrap()
            .apply(&st);
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../app/test/fixtures/registry_v3.state"
        );
        if std::env::var_os("HUS_UPDATE_FIXTURES").is_some() {
            std::fs::write(path, &st).unwrap();
        }
        assert!(
            std::fs::read(path).ok().as_deref() == Some(&st[..]),
            "{path} is stale: rerun with HUS_UPDATE_FIXTURES=1"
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
