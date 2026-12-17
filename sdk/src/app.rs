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
//! A registry may be bound to a **contract** instead of an app ([`info`]): a
//! coin used through many apps, say. Any app may then ask, so HUS tells the
//! asking app nothing until the person has approved the account it named:
//!
//! - [`link_status`]: where the person stands, and which account they are on;
//! - [`link`]: the `registry.signup` body that puts the person on an account,
//!   renews it, or moves them to another one.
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

/// Whom a registry serves, and what is due to change about it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Info {
    /// None: bound to one app. Some: to this contract, for any app.
    pub consumer: Option<Address>,
    /// An approved change of the registry's code: the earliest block time it
    /// can happen.
    pub upgrade_at: Option<u32>,
}

/// Whom the registry with `state` serves. A contract-bound registry that has
/// no contract yet is an error: nobody can sign up to it.
pub fn info(state: &[u8]) -> Result<Info, String> {
    use hus_registry_core as reg;
    let consumer = match reg::kind(state).map_err(registry_error)? {
        reg::KIND_CONTRACT => Some(
            reg::consumer(state)
                .map_err(registry_error)?
                .ok_or("the registry has no contract yet")?,
        ),
        _ => None,
    };
    let upgrade_at = reg::pending_upgrade(state)
        .map_err(registry_error)?
        .map(|p| p.ready_at);
    Ok(Info {
        consumer,
        upgrade_at,
    })
}

/// Whether `caller` is the app the registry with `state` is bound to. Never
/// for a contract-bound registry: see [`info`].
pub fn caller_allowed(state: &[u8], caller: &Caller) -> Result<bool, String> {
    if hus_registry_core::kind(state).map_err(registry_error)? != hus_registry_core::KIND_ANDROID {
        return Ok(false);
    }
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

/// A person's standing in a contract-bound registry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkStatus {
    pub enrolled: bool,
    /// The person's anonymous id for the registry's contract.
    pub nullifier: [u8; 32],
    /// Their link, if they have one.
    pub link: Option<hus_registry_core::Link>,
}

/// Where the person with `seed` stands in the contract-bound registry at
/// `me` with `state`. For the person's eyes: the asking app gets none of it.
pub fn link_status(seed: &[u8; 32], state: &[u8], me: &Address) -> Result<LinkStatus, String> {
    let st = status(seed, state, me)?;
    Ok(LinkStatus {
        enrolled: st.enrolled,
        nullifier: st.nullifier,
        link: hus_registry_core::link(state, &st.nullifier).map_err(registry_error)?,
    })
}

/// The `registry.signup` body that puts the person on `account` in the
/// contract-bound registry at `me` with `state`: their first link, a renewal
/// of it, or a move from another account. The proof names the account and
/// the link's number, so it works once and for that account only. Make it
/// only after the person approved the account. Never `AlreadySignedUp`.
pub fn link(
    seed: &[u8; 32],
    state: &[u8],
    me: &Address,
    account: &Address,
    rng: &mut impl rand::RngCore,
) -> Result<Vec<u8>, SignupRefused> {
    if info(state)
        .map_err(SignupRefused::Error)?
        .consumer
        .is_none()
    {
        return Err(SignupRefused::WrongApp);
    }
    if *account == [0; 64] {
        return Err(SignupRefused::Error("no account to link".into()));
    }
    let st = link_status(seed, state, me).map_err(SignupRefused::Error)?;
    if !st.enrolled {
        return Err(SignupRefused::NotEnrolled);
    }
    let seq = st
        .link
        .map_or(0, |l| l.seq)
        .checked_add(1)
        .ok_or_else(|| SignupRefused::Error("no link numbers left".into()))?;
    let leaves =
        hus_registry_core::leaves(state).map_err(|e| SignupRefused::Error(registry_error(e)))?;
    let secret = membership::secret_for(seed, me);
    let signal = hus_registry_core::link_signal(account, seq);
    let scope = hus_registry_core::scope_of(me);
    let body =
        membership::signup_body(&secret, &leaves, &scope, &signal, rng).map_err(|e| match e {
            membership::SignupError::NotEnrolled => SignupRefused::NotEnrolled,
            other => SignupRefused::Error(alloc::format!("{other:?}")),
        })?;
    // root ‖ scope ‖ nullifier ‖ signal ‖ account ‖ number ‖ proof
    let mut out = Vec::with_capacity(body.len() + 68);
    out.extend_from_slice(&body[..128]);
    out.extend_from_slice(account);
    out.extend_from_slice(&seq.to_le_bytes());
    out.extend_from_slice(&body[128..]);
    Ok(out)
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

    /// Block time.
    const NOW: u32 = 1_800_000_000;
    const ME: Address = [0x21; 64];
    const COIN: Address = [0xC0; 64];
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
        let mut binding = vec![hus_registry_core::PLATFORM_ANDROID, PACKAGE.len() as u8];
        binding.extend_from_slice(PACKAGE.as_bytes());
        binding.extend_from_slice(&CERT);
        registry_with(&binding, identities)
    }

    fn signatures(who: u8) -> Vec<u8> {
        let mut b = vec![who];
        for i in 0..who {
            b.push(i);
            b.extend(core::iter::repeat_n(0u8, hus_hybrid_sig::SIG));
        }
        b
    }

    /// A registry at `ME` bound to the contract `COIN`.
    fn coin_registry(identities: &[[u8; 32]]) -> Vec<u8> {
        let st = registry_with(&[hus_registry_core::KIND_CONTRACT], identities);
        let mut b = COIN.to_vec();
        b.extend(signatures(2));
        hus_registry_core::bind_consumer(&st, &ME, &b, &Host)
            .unwrap()
            .apply(&st)
    }

    fn registry_with(binding: &[u8], identities: &[[u8; 32]]) -> Vec<u8> {
        let me = ME;
        let mut init = binding.to_vec();
        init.extend([2u8, 3]);
        for i in 1..=3u8 {
            init.extend([i; 64]);
        }
        let mut st = hus_registry_core::init(&[0; 32], &init).unwrap();
        for id in identities {
            let mut body = id.to_vec();
            body.extend([0xAB; 32]); // record commitment
            body.extend(signatures(2));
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
        let st = hus_registry_core::signup(&st, &ME, &body, NOW, &Host)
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
            hus_registry_core::signup(&st, &ME, &body, NOW, &Host).err(),
            Some(hus_registry_core::Error::WrongScope)
        );
        assert!(hus_registry_core::signup(&st, &copy, &body, NOW, &Host).is_ok());
    }

    #[test]
    fn a_person_links_one_account_to_a_contract_and_can_move_it() {
        let me = [1; 32];
        let st = coin_registry(&[enrols(&[2; 32], &ME), enrols(&me, &ME)]);
        let rng = &mut rand::rngs::OsRng;
        let (a, b): (Address, Address) = ([0xA1; 64], [0xA2; 64]);
        assert_eq!(info(&st).unwrap().consumer, Some(COIN));
        let s = link_status(&me, &st, &ME).unwrap();
        assert!(s.enrolled && s.link.is_none());
        let put = |st: &[u8], to: &Address, rng: &mut rand::rngs::OsRng| {
            let body = link(&me, st, &ME, to, rng).unwrap();
            hus_registry_core::signup(st, &ME, &body, NOW, &Host).unwrap()
        };
        let u = put(&st, &a, rng);
        let (to, notice) = u.notify.unwrap();
        assert_eq!((to, notice.account, notice.seq), (COIN, a, 1));
        assert_eq!(notice.nullifier, s.nullifier);
        let st = u.apply(&st);
        assert!(link_status(&me, &st, &ME).unwrap().link.unwrap().is_to(&a));
        let u = put(&st, &b, rng);
        let (_, moved) = u.notify.unwrap();
        // The contract sees the same person, on the new account.
        assert_eq!(
            (moved.nullifier, moved.account, moved.seq),
            (s.nullifier, b, 2)
        );
        let st = u.apply(&st);
        assert!(link_status(&me, &st, &ME).unwrap().link.unwrap().is_to(&b));
        assert_eq!(
            link(&[3; 32], &st, &ME, &a, rng),
            Err(SignupRefused::NotEnrolled)
        );
    }

    #[test]
    fn the_two_kinds_of_registry_do_not_mix() {
        let me = [1; 32];
        let rng = &mut rand::rngs::OsRng;
        let app = registry(&[enrols(&me, &ME)]);
        let coin = coin_registry(&[enrols(&me, &ME)]);
        assert_eq!(
            info(&app).unwrap(),
            Info {
                consumer: None,
                upgrade_at: None
            }
        );
        // An app-bound registry never gives a link, whoever asks.
        assert_eq!(
            link(&me, &app, &ME, &[0xA1; 64], rng),
            Err(SignupRefused::WrongApp)
        );
        // A contract-bound one never gives an app a plain sign-up, which
        // would skip naming the account to the person.
        assert!(!caller_allowed(&coin, &APP).unwrap());
        assert_eq!(
            signup(&me, &coin, &ME, &APP, &[0x5A; 32], rng),
            Err(SignupRefused::WrongApp)
        );
        // Not bound yet: nobody can use it.
        let unbound = registry_with(&[hus_registry_core::KIND_CONTRACT], &[enrols(&me, &ME)]);
        assert!(info(&unbound).is_err());
        assert!(link(&me, &unbound, &ME, &[0xA1; 64], rng).is_err());
    }

    #[test]
    fn an_approved_upgrade_shows_its_date() {
        let st = registry(&[]);
        let mut b = vec![0x3C; 64];
        b.extend(signatures(2));
        let st = hus_registry_core::propose_upgrade(&st, &ME, &b, NOW, &Host)
            .unwrap()
            .apply(&st);
        assert_eq!(
            info(&st).unwrap().upgrade_at,
            Some(NOW + hus_registry_core::UPGRADE_DELAY)
        );
    }

    /// The Dart tests' registry (`app/test/fixtures/registry_v4.state`): at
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
        let st = hus_registry_core::signup(&st, &ME, &body, NOW, &Host)
            .unwrap()
            .apply(&st);
        // The same people in a registry bound to `COIN`; "stored" is linked
        // to the account 0xA1….
        let coin = coin_registry(&[enrols(&stored, &ME), enrols(&newcomer, &ME)]);
        let body = link(&stored, &coin, &ME, &[0xA1; 64], &mut rng).unwrap();
        let coin = hus_registry_core::signup(&coin, &ME, &body, NOW, &Host)
            .unwrap()
            .apply(&coin);
        for (name, st) in [("registry_v4", &st), ("registry_v4_contract", &coin)] {
            let path = alloc::format!(
                "{}/../app/test/fixtures/{name}.state",
                env!("CARGO_MANIFEST_DIR")
            );
            if std::env::var_os("HUS_UPDATE_FIXTURES").is_some() {
                std::fs::write(&path, st).unwrap();
            }
            assert!(
                std::fs::read(&path).ok().as_deref() == Some(&st[..]),
                "{path} is stale: rerun with HUS_UPDATE_FIXTURES=1"
            );
        }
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
