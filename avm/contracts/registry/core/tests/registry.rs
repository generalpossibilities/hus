use ed25519_dalek::Signer;
use sha2::{Digest as _, Sha256};

/// A committee member for the state-machine tests: a real Ed25519 key and a
/// stand-in for the SLH-DSA half (real SLH-DSA signing takes about a second;
/// `real_hybrid_signatures` uses it). The stand-in "signature" is
/// SHA-256(pq key ‖ message) repeated to SLH-DSA's length, checked by
/// `TestEnv::pq_verify`.
#[derive(Clone)]
struct SigningKey {
    ed: ed25519_dalek::SigningKey,
    pq: [u8; 32],
}

fn stand_in(pq: &[u8; 32], msg: &[u8]) -> Vec<u8> {
    let d: [u8; 32] = Sha256::new()
        .chain_update(pq)
        .chain_update(msg)
        .finalize()
        .into();
    d.iter()
        .copied()
        .cycle()
        .take(hus_hybrid_sig::PQ_SIG)
        .collect()
}

impl SigningKey {
    fn from_bytes(seed: &[u8; 32]) -> Self {
        SigningKey {
            ed: ed25519_dalek::SigningKey::from_bytes(seed),
            pq: Sha256::digest(seed).into(),
        }
    }
    fn public(&self) -> [u8; KEY] {
        let mut k = [0u8; KEY];
        k[..32].copy_from_slice(self.ed.verifying_key().as_bytes());
        k[32..].copy_from_slice(&self.pq);
        k
    }
    fn sign(&self, msg: &[u8]) -> Vec<u8> {
        let mut s = self.ed.sign(msg).to_bytes().to_vec();
        s.extend(stand_in(&self.pq, msg));
        s
    }
}
use hus_registry_core::membership::{self, digest_from_bytes, Digest};
use hus_registry_core::tree::DEPTH;
use hus_registry_core::*;
use rand::{Rng, SeedableRng};

struct TestEnv {
    proof_ok: bool,
}

/// Checks real proofs.
struct RealEnv;

impl Env for RealEnv {
    fn ed25519_verify(&self, key: &[u8; 32], sig: &[u8; 64], msg: &[u8]) -> bool {
        TestEnv { proof_ok: false }.ed25519_verify(key, sig, msg)
    }
    fn verify_membership(&self, public: &[u8; 128], proof: &[u8]) -> bool {
        verify_proof(public, proof)
    }
}

/// 32 bytes holding `x` (< 2³¹) in the first element: a canonical digest.
fn b32(x: u64) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[..4].copy_from_slice(&(x as u32).to_le_bytes());
    b
}

fn secret(x: u64) -> Digest {
    let mut b = b32(x);
    b[4] = 0x5e;
    digest_from_bytes(&b).unwrap()
}

impl Env for TestEnv {
    fn ed25519_verify(&self, key: &[u8; 32], sig: &[u8; 64], msg: &[u8]) -> bool {
        let Ok(k) = ed25519_dalek::VerifyingKey::from_bytes(key) else {
            return false;
        };
        k.verify_strict(msg, &ed25519_dalek::Signature::from_bytes(sig))
            .is_ok()
    }
    fn pq_verify(&self, key: &[u8; 32], sig: &[u8], msg: &[u8]) -> bool {
        sig == stand_in(key, msg)
    }
    fn verify_membership(&self, _: &[u8; 128], proof: &[u8]) -> bool {
        self.proof_ok && proof == b"proof"
    }
}

const ME: Address = [7u8; 64];
const OTHER: Address = [8u8; 64];
const OWNER: [u8; 32] = [1u8; 32];
/// Block time.
const T: u32 = 1_800_000_000;

fn committee(n: u8) -> Vec<SigningKey> {
    (0..n)
        .map(|i| SigningKey::from_bytes(&[i + 10; 32]))
        .collect()
}

fn scope() -> [u8; 32] {
    scope_of(&ME)
}

const APP_NAME: &[u8] = b"org.example.app";
const APP_CERT: [u8; 32] = [0xC5; 32];

/// The app binding in init data: Android, package name, certificate digest.
fn app_binding() -> Vec<u8> {
    let mut d = vec![PLATFORM_ANDROID, APP_NAME.len() as u8];
    d.extend_from_slice(APP_NAME);
    d.extend_from_slice(&APP_CERT);
    d
}

fn init_data(t: u8, keys: &[SigningKey]) -> Vec<u8> {
    let mut d = app_binding();
    d.push(t);
    d.push(keys.len() as u8);
    for k in keys {
        d.extend_from_slice(&k.public());
    }
    d
}

fn sign(keys: &[SigningKey], who: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut s = vec![who.len() as u8];
    for &i in who {
        s.push(i);
        s.extend(keys[i as usize].sign(msg));
    }
    s
}

fn id(secret: u64) -> [u8; 32] {
    identity_commitment(&self::secret(secret))
}

fn enroll_body(
    keys: &[SigningKey],
    who: &[u8],
    me: &Address,
    index: u32,
    identity: [u8; 32],
    record: [u8; 32],
) -> Vec<u8> {
    let mut b = identity.to_vec();
    b.extend_from_slice(&record);
    b.extend(sign(
        keys,
        who,
        &enroll_message(me, index, &identity, &record),
    ));
    b
}

fn env() -> TestEnv {
    TestEnv { proof_ok: true }
}

/// The registry from `secrets`, enrolled in order by members 0 and 1 of 3.
fn registry(keys: &[SigningKey], secrets: impl IntoIterator<Item = u64>) -> Vec<u8> {
    let mut s = init(&OWNER, &init_data(2, keys)).unwrap();
    for (i, sec) in secrets.into_iter().enumerate() {
        let b = enroll_body(keys, &[0, 1], &ME, i as u32, id(sec), [sec as u8; 32]);
        s = enroll(&s, &ME, &b, &env()).unwrap().apply(&s);
    }
    s
}

#[test]
fn a_real_membership_proof_signs_up_once() {
    // The member at index 3 proves against the registry's own root.
    let keys = committee(3);
    let s = registry(&keys, 1000..1009);
    assert_eq!(root(&s).unwrap(), root_of(&leaves(&s).unwrap()));
    assert_eq!(
        root_of(&[]),
        membership::digest_to_bytes(&membership::zero(DEPTH))
    );
    let sib = path(&leaves(&s).unwrap(), 3).map(|b| digest_from_bytes(&b).unwrap());
    let (p, proof) = membership::prove(&secret(1003), 3, &sib, &scope(), &[42; 32], [9; 32]);
    assert_eq!(p.root, root(&s).unwrap());
    let mut body = [p.root, p.scope, p.nullifier, p.signal].concat();
    body.extend_from_slice(&proof);
    let s2 = signup(&s, &ME, &body, T, &RealEnv).unwrap().apply(&s);
    assert_eq!(signups(&s2).unwrap(), vec![(p.nullifier, [42; 32])]);
    // The same person again, with another signal: the same nullifier.
    let (p2, proof2) = membership::prove(&secret(1003), 3, &sib, &scope(), &[43; 32], [10; 32]);
    let mut body2 = [p2.root, p2.scope, p2.nullifier, p2.signal].concat();
    body2.extend_from_slice(&proof2);
    assert_eq!(
        signup(&s2, &ME, &body2, T, &RealEnv).err(),
        Some(Error::NullifierUsed)
    );
    // Another signal on the first proof is refused.
    let mut moved = body.clone();
    moved[96] ^= 1;
    assert_eq!(
        signup(&s, &ME, &moved, T, &RealEnv).err(),
        Some(Error::InvalidProof)
    );
    // Someone not enrolled reaches another root, which the registry never had.
    let (p3, _) = membership::prove(&secret(7), 3, &sib, &scope(), &[42; 32], [11; 32]);
    assert_ne!(p3.root, root(&s).unwrap());
}

#[test]
fn appends_and_revocations_keep_the_root_exact() {
    let keys = committee(3);
    let mut rng = rand::rngs::StdRng::seed_from_u64(3);
    let mut s = init(&OWNER, &init_data(2, &keys)).unwrap();
    let mut count = 0u32;
    for step in 0..60u64 {
        let ls = leaves(&s).unwrap();
        let live: Vec<usize> = (0..ls.len()).filter(|&i| ls[i] != [0; 32]).collect();
        if !live.is_empty() && rng.gen_bool(0.3) {
            let index = live[rng.gen_range(0..live.len())];
            let mut b = (index as u32).to_le_bytes().to_vec();
            for sib in path(&ls, index) {
                b.extend_from_slice(&sib);
            }
            let nonce = s[72..80].try_into().map(u64::from_le_bytes).unwrap();
            b.extend(sign(
                &keys,
                &[2, 0],
                &revoke_message(&ME, nonce, index as u32),
            ));
            s = revoke(&s, &ME, &b, &env()).unwrap().apply(&s);
        } else {
            let b = enroll_body(&keys, &[1, 2], &ME, count, id(5000 + step), [0; 32]);
            s = enroll(&s, &ME, &b, &env()).unwrap().apply(&s);
            count += 1;
        }
        assert_eq!(
            root(&s).unwrap(),
            root_of(&leaves(&s).unwrap()),
            "step {step}"
        );
    }
}

#[test]
fn enrolment_needs_t_distinct_valid_signatures_for_this_registry_and_index() {
    let keys = committee(3);
    let s = registry(&keys, [1, 2]);
    let ok = |b: &[u8]| enroll(&s, &ME, b, &env());
    let (identity, record) = (id(3), [3u8; 32]);
    assert!(ok(&enroll_body(&keys, &[2, 0], &ME, 2, identity, record)).is_ok());
    assert_eq!(
        ok(&enroll_body(&keys, &[1], &ME, 2, identity, record)).err(),
        Some(Error::BadSignatures),
        "one of two"
    );
    assert_eq!(
        ok(&enroll_body(&keys, &[1, 1], &ME, 2, identity, record)).err(),
        Some(Error::BadSignatures),
        "same signer twice"
    );
    assert_eq!(
        ok(&enroll_body(&keys, &[0, 1], &OTHER, 2, identity, record)).err(),
        Some(Error::BadSignatures),
        "signed for another registry"
    );
    assert_eq!(
        ok(&enroll_body(&keys, &[0, 1], &ME, 1, identity, record)).err(),
        Some(Error::BadSignatures),
        "old index (replay)"
    );
    let outsider = SigningKey::from_bytes(&[99; 32]);
    let mut forged = enroll_body(&keys, &[0], &ME, 2, identity, record);
    forged[64] = 2;
    forged.push(2);
    forged.extend(outsider.sign(&enroll_message(&ME, 2, &identity, &record)));
    assert_eq!(
        ok(&forged).err(),
        Some(Error::BadSignatures),
        "an outsider's signature"
    );
    assert_eq!(
        ok(&enroll_body(&keys, &[0, 1], &ME, 2, id(1), record)).err(),
        Some(Error::Duplicate)
    );
    let mut big = b32(5);
    big[28..].copy_from_slice(&0x7f00_0001u32.to_le_bytes()); // the modulus itself
    assert_eq!(
        ok(&enroll_body(&keys, &[0, 1], &ME, 2, big, record)).err(),
        Some(Error::NotCanonical)
    );
    assert_eq!(
        ok(&enroll_body(&keys, &[0, 1], &ME, 2, [0; 32], record)).err(),
        Some(Error::NotCanonical)
    );
}

fn signup_body(root: [u8; 32], scope: [u8; 32], nullifier: u64, signal: u64) -> Vec<u8> {
    let mut b = root.to_vec();
    b.extend_from_slice(&scope);
    b.extend_from_slice(&b32(nullifier));
    b.extend_from_slice(&b32(signal));
    b.extend_from_slice(b"proof");
    b
}

#[test]
fn signup_checks_scope_root_nullifier_and_proof() {
    let keys = committee(3);
    let s = registry(&keys, [1, 2, 3]);
    let r = root(&s).unwrap();
    let s2 = signup(&s, &ME, &signup_body(r, scope(), 11, 1), T, &env())
        .unwrap()
        .apply(&s);
    assert_eq!(signups(&s2).unwrap(), vec![(b32(11), b32(1))]);
    assert_eq!(
        signup(&s2, &ME, &signup_body(r, scope(), 11, 2), T, &env()).err(),
        Some(Error::NullifierUsed)
    );
    assert_eq!(
        signup(&s, &ME, &signup_body(r, [78; 32], 11, 1), T, &env()).err(),
        Some(Error::WrongScope)
    );
    assert_eq!(
        signup(&s, &ME, &signup_body([5; 32], scope(), 11, 1), T, &env()).err(),
        Some(Error::UnknownRoot)
    );
    assert_eq!(
        signup(
            &s,
            &ME,
            &signup_body(r, scope(), 11, 1),
            T,
            &TestEnv { proof_ok: false }
        )
        .err(),
        Some(Error::InvalidProof)
    );
    // A recent root is still accepted after more enrolments.
    let b = enroll_body(&keys, &[0, 1], &ME, 3, id(4), [0; 32]);
    let s3 = enroll(&s2, &ME, &b, &env()).unwrap().apply(&s2);
    assert!(signup(&s3, &ME, &signup_body(r, scope(), 12, 1), T, &env()).is_ok());
}

#[test]
fn revocation_needs_the_right_path_and_forgets_older_roots() {
    let keys = committee(3);
    let s = registry(&keys, [1, 2, 3, 4, 5]);
    let before = root(&s).unwrap();
    let ls = leaves(&s).unwrap();
    let body = |index: u32, sibs: [[u8; 32]; DEPTH], nonce: u64| {
        let mut b = index.to_le_bytes().to_vec();
        for x in sibs {
            b.extend_from_slice(&x);
        }
        b.extend(sign(&keys, &[0, 2], &revoke_message(&ME, nonce, index)));
        b
    };
    let mut wrong = path(&ls, 2);
    wrong[3] = b32(1);
    assert_eq!(
        revoke(&s, &ME, &body(2, wrong, 0), &env()).err(),
        Some(Error::BadPath)
    );
    assert_eq!(
        revoke(&s, &ME, &body(9, path(&ls, 2), 0), &env()).err(),
        Some(Error::NoSuchLeaf)
    );
    let s2 = revoke(&s, &ME, &body(2, path(&ls, 2), 0), &env())
        .unwrap()
        .apply(&s);
    assert_eq!(leaves(&s2).unwrap()[2], [0; 32]);
    // The same signatures can't be replayed (the counter moved), and a leaf can't go twice.
    assert_eq!(
        revoke(
            &s2,
            &ME,
            &body(2, path(&leaves(&s2).unwrap(), 2), 0),
            &env()
        )
        .err(),
        Some(Error::AlreadyRevoked)
    );
    assert_eq!(
        revoke(
            &s2,
            &ME,
            &body(3, path(&leaves(&s2).unwrap(), 3), 0),
            &env()
        )
        .err(),
        Some(Error::BadSignatures)
    );
    // A proof against the root that still held the revoked person is refused.
    assert_eq!(
        signup(&s2, &ME, &signup_body(before, scope(), 11, 1), T, &env()).err(),
        Some(Error::UnknownRoot)
    );
    assert!(signup(
        &s2,
        &ME,
        &signup_body(root(&s2).unwrap(), scope(), 11, 1),
        T,
        &env()
    )
    .is_ok());
    // Appending after a revocation keeps the root exact (the frontier was patched).
    let b = enroll_body(&keys, &[0, 1], &ME, 5, id(6), [0; 32]);
    let s3 = enroll(&s2, &ME, &b, &env()).unwrap().apply(&s2);
    assert_eq!(root(&s3).unwrap(), root_of(&leaves(&s3).unwrap()));
}

#[test]
fn a_committee_cannot_list_one_key_twice() {
    // With key 0 listed at indices 0 and 1, one private key would meet a
    // threshold of two.
    let keys = committee(3);
    let dup = vec![keys[0].clone(), keys[0].clone(), keys[2].clone()];
    assert_eq!(
        init(&OWNER, &init_data(2, &dup)).err(),
        Some(Error::InvalidInput),
        "init"
    );
    let mut zero = init_data(2, &keys);
    let at = 32 + 2;
    zero[at..at + 32].fill(0);
    assert_eq!(
        init(&OWNER, &zero).err(),
        Some(Error::InvalidInput),
        "an all-zero key"
    );
    // Rotation to a committee with a repeated key is refused too.
    let s = registry(&keys, [1]);
    let new_keys: Vec<[u8; KEY]> = dup.iter().map(|k| k.public()).collect();
    let mut b = vec![2u8, 3];
    new_keys.iter().for_each(|k| b.extend_from_slice(k));
    b.extend(sign(&keys, &[0, 1], &rotate_message(&ME, 0, 2, &new_keys)));
    assert_eq!(
        rotate(&s, &ME, &b, &env()).err(),
        Some(Error::InvalidInput),
        "rotate"
    );
}

#[test]
fn rotation_replaces_the_committee() {
    let keys = committee(3);
    let s = registry(&keys, [1]);
    let new = committee(5)[2..].to_vec(); // members 12, 13, 14
    let mut b = vec![3u8, 3];
    for k in &new {
        b.extend_from_slice(&k.public());
    }
    let new_keys: Vec<[u8; KEY]> = new.iter().map(|k| k.public()).collect();
    b.extend(sign(&keys, &[0, 1], &rotate_message(&ME, 0, 3, &new_keys)));
    let s2 = rotate(&s, &ME, &b, &env()).unwrap().apply(&s);
    // A new committee never changes which app the registry is bound to.
    assert_eq!(app(&s2).unwrap(), app(&s).unwrap());
    // Old members can no longer enrol; the new ones (all 3 of 3) can.
    assert_eq!(
        enroll(
            &s2,
            &ME,
            &enroll_body(&keys, &[0, 1], &ME, 1, id(2), [0; 32]),
            &env()
        )
        .err(),
        Some(Error::BadSignatures)
    );
    assert!(enroll(
        &s2,
        &ME,
        &enroll_body(&new, &[0, 1, 2], &ME, 1, id(2), [0; 32]),
        &env()
    )
    .is_ok());
    assert_eq!(
        enroll(
            &s2,
            &ME,
            &enroll_body(&new, &[0, 1], &ME, 1, id(2), [0; 32]),
            &env()
        )
        .err(),
        Some(Error::BadSignatures)
    );
}

#[test]
fn init_validates_its_data_and_state_is_checked() {
    let keys = committee(3);
    assert!(init(&OWNER, &init_data(0, &keys)).is_err());
    assert!(init(&OWNER, &init_data(4, &keys)).is_err());
    let mut d = init_data(2, &keys);
    d.push(0);
    assert_eq!(init(&OWNER, &d).err(), Some(Error::InvalidInput));
    let s = init(&OWNER, &init_data(2, &keys)).unwrap();
    assert_eq!(s.len(), HEADER_LEN);
    assert_eq!(&s[..32], &OWNER);
    assert_eq!(
        root(&s).unwrap(),
        membership::digest_to_bytes(&membership::zero(DEPTH))
    );
    assert_eq!(root(&s[..100]).err(), Some(Error::BadState));
    let mut bad = s.clone();
    bad.push(1);
    assert_eq!(root(&bad).err(), Some(Error::BadState));
}

#[test]
fn members_may_share_neither_half_of_a_key() {
    let keys = committee(3);
    // Member 1 lists member 0's Ed25519 key beside its own SLH-DSA key, and
    // the other way round: either would let one private key count twice.
    for half in [0usize, 1] {
        let mut d = init_data(2, &keys);
        let k0 = app_binding().len() + 2;
        let k1 = k0 + KEY;
        let src: Vec<u8> = d[k0 + 32 * half..k0 + 32 * half + 32].to_vec();
        d[k1 + 32 * half..k1 + 32 * half + 32].copy_from_slice(&src);
        assert_eq!(
            init(&OWNER, &d).err(),
            Some(Error::InvalidInput),
            "half {half}"
        );
    }
    // An all-zero SLH-DSA half is refused too.
    let mut d = init_data(2, &keys);
    let k0 = app_binding().len() + 2;
    d[k0 + 32..k0 + KEY].fill(0);
    assert_eq!(init(&OWNER, &d).err(), Some(Error::InvalidInput));
}

#[test]
fn a_signature_needs_both_halves() {
    let keys = committee(3);
    let s = registry(&keys, [1, 2]);
    let (identity, record) = (id(3), [3u8; 32]);
    let good = enroll_body(&keys, &[0, 1], &ME, 2, identity, record);
    assert!(enroll(&s, &ME, &good, &env()).is_ok());
    // Signer 1's SLH-DSA half replaced by one over another message.
    let sig1 = 64 + 1 + (1 + SIG) + 1;
    let mut bad = good.clone();
    bad[sig1 + 64..sig1 + SIG].copy_from_slice(&stand_in(&keys[1].pq, b"other"));
    assert_eq!(
        enroll(&s, &ME, &bad, &env()).err(),
        Some(Error::BadSignatures),
        "SLH-DSA half"
    );
    // Signer 1's Ed25519 half from another key.
    let mut bad = good.clone();
    bad[sig1..sig1 + 64].copy_from_slice(
        &keys[2]
            .ed
            .sign(&enroll_message(&ME, 2, &identity, &record))
            .to_bytes(),
    );
    assert_eq!(
        enroll(&s, &ME, &bad, &env()).err(),
        Some(Error::BadSignatures),
        "Ed25519 half"
    );
    // A signature one byte short.
    let mut short = good.clone();
    short.pop();
    assert_eq!(
        enroll(&s, &ME, &short, &env()).err(),
        Some(Error::InvalidInput)
    );
}

/// The registry's own `pq_verify` (real SLH-DSA) with real hybrid signers.
struct RealSigs;

impl Env for RealSigs {
    fn ed25519_verify(&self, key: &[u8; 32], sig: &[u8; 64], msg: &[u8]) -> bool {
        TestEnv { proof_ok: false }.ed25519_verify(key, sig, msg)
    }
    fn verify_membership(&self, _: &[u8; 128], _: &[u8]) -> bool {
        false
    }
}

#[test]
fn real_hybrid_signatures() {
    let members: Vec<hus_hybrid_sig::Signer> = (0..3u8)
        .map(|i| hus_hybrid_sig::Signer::from_secret(&[i + 40; 32]))
        .collect();
    let mut d = app_binding();
    d.extend([2u8, 3]);
    members
        .iter()
        .for_each(|m| d.extend_from_slice(&m.public()));
    let s = init(&OWNER, &d).unwrap();
    let (identity, record) = (id(1), [1u8; 32]);
    let msg = enroll_message(&ME, 0, &identity, &record);
    let mut body = identity.to_vec();
    body.extend_from_slice(&record);
    body.push(2);
    for i in [0u8, 2] {
        body.push(i);
        body.extend(members[i as usize].sign(&msg));
    }
    let s2 = enroll(&s, &ME, &body, &RealSigs).unwrap().apply(&s);
    assert_eq!(leaves(&s2).unwrap(), vec![identity]);
    // A test member's stand-in can't pass the real check.
    let fake = SigningKey {
        ed: members[2].ed25519().clone(),
        pq: members[2].public()[32..].try_into().unwrap(),
    };
    let mut forged = identity.to_vec();
    forged.extend_from_slice(&record);
    forged.push(2);
    forged.push(0);
    forged.extend(members[0].sign(&msg));
    forged.push(2);
    forged.extend(fake.sign(&msg));
    assert_eq!(
        enroll(&s, &ME, &forged, &RealSigs).err(),
        Some(Error::BadSignatures)
    );
}

#[test]
fn a_copy_of_a_registry_cannot_take_its_sign_ups() {
    // Same enrolments, same root, at another address: a proof made for the
    // copy names the copy's scope, which the original refuses (and the
    // other way round).
    let keys = committee(3);
    let s = registry(&keys, [1, 2, 3]);
    let r = root(&s).unwrap();
    assert_ne!(scope_of(&ME), scope_of(&OTHER));
    assert_eq!(
        signup(&s, &ME, &signup_body(r, scope_of(&OTHER), 11, 1), T, &env()).err(),
        Some(Error::WrongScope)
    );
    assert_eq!(
        signup(&s, &OTHER, &signup_body(r, scope_of(&ME), 11, 1), T, &env()).err(),
        Some(Error::WrongScope)
    );
}

#[test]
fn the_app_binding_is_stored_and_checked_at_init() {
    let keys = committee(3);
    let s = init(&OWNER, &init_data(2, &keys)).unwrap();
    assert_eq!(
        app(&s).unwrap(),
        app_id(PLATFORM_ANDROID, APP_NAME, &APP_CERT)
    );
    assert_ne!(
        app(&s).unwrap(),
        app_id(PLATFORM_ANDROID, b"org.example.other", &APP_CERT)
    );
    assert_ne!(
        app(&s).unwrap(),
        app_id(PLATFORM_ANDROID, APP_NAME, &[0xC6; 32])
    );

    let committee_part = init_data(2, &keys)[app_binding().len()..].to_vec();
    let with = |platform: u8, name: &[u8], cert: [u8; 32]| {
        let mut d = vec![platform, name.len() as u8];
        d.extend_from_slice(name);
        d.extend_from_slice(&cert);
        d.extend_from_slice(&committee_part);
        init(&OWNER, &d).err()
    };
    assert_eq!(with(PLATFORM_ANDROID, b"com.notjustdex.app", [1; 32]), None);
    assert_eq!(with(PLATFORM_ANDROID, b"a.b_1.C2", [1; 32]), None);
    for (platform, name, cert) in [
        (3u8, &b"org.example.app"[..], [1u8; 32]), // no such platform
        (PLATFORM_ANDROID, b"example", [1; 32]),   // one segment
        (PLATFORM_ANDROID, b"org.1example", [1; 32]),
        (PLATFORM_ANDROID, b"org..example", [1; 32]),
        (PLATFORM_ANDROID, b"org.example.", [1; 32]),
        (PLATFORM_ANDROID, b"org.exa-mple", [1; 32]),
        (PLATFORM_ANDROID, b"", [1; 32]),
        (PLATFORM_ANDROID, b"org.example.app", [0; 32]), // no certificate
    ] {
        assert_eq!(
            with(platform, name, cert),
            Some(Error::InvalidInput),
            "{name:?}"
        );
    }
    // Truncated: the name's length runs past the data.
    assert_eq!(
        init(&OWNER, &[PLATFORM_ANDROID, 200, b'a']).err(),
        Some(Error::InvalidInput)
    );
}

// Contract-bound registries.

const COIN: Address = [0xC0; 64];
const WALLET: Address = [0xA1; 64];
const WALLET_2: Address = [0xA2; 64];

/// A contract-bound registry, not yet bound, with `secrets` enrolled.
fn open_registry(keys: &[SigningKey], secrets: impl IntoIterator<Item = u64>) -> Vec<u8> {
    let mut d = vec![KIND_CONTRACT];
    d.extend_from_slice(&init_data(2, keys)[app_binding().len()..]);
    let mut s = init(&OWNER, &d).unwrap();
    for (i, sec) in secrets.into_iter().enumerate() {
        let b = enroll_body(keys, &[0, 1], &ME, i as u32, id(sec), [0; 32]);
        s = enroll(&s, &ME, &b, &env()).unwrap().apply(&s);
    }
    s
}

fn signed(keys: &[SigningKey], who: &[u8], what: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut b = what.to_vec();
    b.extend(sign(keys, who, msg));
    b
}

fn bound_registry(keys: &[SigningKey], secrets: impl IntoIterator<Item = u64>) -> Vec<u8> {
    let s = open_registry(keys, secrets);
    let n = nonce(&s).unwrap();
    let b = signed(keys, &[0, 1], &COIN, &bind_consumer_message(&ME, n, &COIN));
    bind_consumer(&s, &ME, &b, &env()).unwrap().apply(&s)
}

/// A link with a stand-in proof.
fn link_body(s: &[u8], nullifier: u64, account: &Address, seq: u32) -> Vec<u8> {
    let mut b = root(s).unwrap().to_vec();
    b.extend_from_slice(&scope());
    b.extend_from_slice(&b32(nullifier));
    b.extend_from_slice(&link_signal(account, seq));
    b.extend_from_slice(account);
    b.extend_from_slice(&seq.to_le_bytes());
    b.extend_from_slice(b"proof");
    b
}

#[test]
fn the_committee_names_the_consumer_once() {
    let keys = committee(3);
    let s = open_registry(&keys, [1]);
    assert_eq!(kind(&s).unwrap(), KIND_CONTRACT);
    assert_eq!((consumer(&s).unwrap(), app(&s).unwrap()), (None, [0; 32]));
    // Nobody signs up before it is bound.
    assert_eq!(
        signup(&s, &ME, &link_body(&s, 11, &WALLET, 1), T, &env()).err(),
        Some(Error::NotBound)
    );
    let msg = bind_consumer_message(&ME, 0, &COIN);
    let bind = |b: &[u8]| bind_consumer(&s, &ME, b, &env());
    assert_eq!(
        bind(&signed(&keys, &[0], &COIN, &msg)).err(),
        Some(Error::BadSignatures)
    );
    // Signed for one contract, sent with another.
    assert_eq!(
        bind(&signed(&keys, &[0, 1], &WALLET, &msg)).err(),
        Some(Error::BadSignatures)
    );
    let s2 = bind(&signed(&keys, &[0, 1], &COIN, &msg))
        .unwrap()
        .apply(&s);
    assert_eq!(consumer(&s2).unwrap(), Some(COIN));
    let again = signed(
        &keys,
        &[0, 1],
        &WALLET,
        &bind_consumer_message(&ME, 1, &WALLET),
    );
    assert_eq!(
        bind_consumer(&s2, &ME, &again, &env()).err(),
        Some(Error::AlreadyBound)
    );
    // An app-bound registry has no consumer.
    let app_bound = registry(&keys, [1]);
    assert_eq!(kind(&app_bound).unwrap(), KIND_ANDROID);
    assert_eq!(
        bind_consumer(&app_bound, &ME, &again, &env()).err(),
        Some(Error::WrongKind)
    );
    assert_eq!(
        announce(&app_bound, &[0; 100]).err(),
        Some(Error::WrongKind)
    );
}

#[test]
fn a_link_tells_the_consumer_and_can_move_but_never_double() {
    let keys = committee(3);
    let s = bound_registry(&keys, [1, 2, 3]);
    let up = |s: &[u8], b: &[u8], t: u32| signup(s, &ME, b, t, &env());
    let first = link_body(&s, 11, &WALLET, 1);
    let u = up(&s, &first, T).unwrap();
    let notice = Notice {
        nullifier: b32(11),
        account: WALLET,
        seq: 1,
        time: T,
    };
    assert_eq!(u.notify, Some((COIN, notice)));
    assert_eq!(Notice::from_bytes(&notice.to_bytes()), Some(notice));
    let s1 = u.apply(&s);
    let l = link(&s1, &b32(11)).unwrap().unwrap();
    assert!(l.is_to(&WALLET) && !l.is_to(&WALLET_2));
    assert_eq!((l.seq, l.time), (1, T));

    // The account in the body must be the one the proof is bound to.
    let mut stolen = first.clone();
    stolen[128..192].copy_from_slice(&WALLET_2);
    assert_eq!(up(&s, &stolen, T).err(), Some(Error::InvalidInput));
    // A proof can't be used twice, or ahead of its turn.
    assert_eq!(up(&s1, &first, T).err(), Some(Error::BadSequence));
    assert_eq!(
        up(&s1, &link_body(&s, 11, &WALLET_2, 3), T).err(),
        Some(Error::BadSequence)
    );
    // The person moves to another account: same id, same single entry.
    let u = up(&s1, &link_body(&s, 11, &WALLET_2, 2), T + 5).unwrap();
    assert!(u.append.is_empty());
    let s2 = u.apply(&s1);
    assert_eq!(s2.len(), s1.len());
    let l = link(&s2, &b32(11)).unwrap().unwrap();
    assert!(l.is_to(&WALLET_2) && !l.is_to(&WALLET));
    // The first account's old proof can't take it back.
    assert_eq!(up(&s2, &first, T + 6).err(), Some(Error::BadSequence));
    // Other people and the tree are untouched by the rewrite.
    let s3 = up(&s2, &link_body(&s, 12, &WALLET, 1), T)
        .unwrap()
        .apply(&s2);
    let s3 = up(&s3, &link_body(&s, 11, &WALLET_2, 3), T + 9)
        .unwrap()
        .apply(&s3);
    assert!(link(&s3, &b32(12)).unwrap().unwrap().is_to(&WALLET));
    assert_eq!(leaves(&s3).unwrap(), leaves(&s).unwrap());
    assert_eq!(root(&s3).unwrap(), root(&s).unwrap());
    // A bad proof changes nothing.
    assert_eq!(
        signup(&s, &ME, &first, T, &TestEnv { proof_ok: false }).err(),
        Some(Error::InvalidProof)
    );

    // Anyone may repeat the notice, with the proof's time and not a new one.
    let say = |nullifier: u64, account: &Address, seq: u32| {
        let mut b = b32(nullifier).to_vec();
        b.extend_from_slice(account);
        b.extend_from_slice(&seq.to_le_bytes());
        announce(&s3, &b)
    };
    let u = say(11, &WALLET_2, 3).unwrap();
    assert_eq!(u.notify.unwrap().1.time, T + 9);
    assert_eq!(u.apply(&s3), s3);
    for (n, a, q) in [(11, &WALLET, 3), (11, &WALLET_2, 2), (13, &WALLET, 1)] {
        assert_eq!(say(n, a, q).err(), Some(Error::NoSuchLink));
    }
}

#[test]
fn a_revoked_person_cannot_renew_their_link() {
    let keys = committee(3);
    let s = bound_registry(&keys, [1, 2]);
    let s = signup(&s, &ME, &link_body(&s, 11, &WALLET, 1), T, &env())
        .unwrap()
        .apply(&s);
    let renewal = link_body(&s, 11, &WALLET, 2); // against today's root
    let mut b = 0u32.to_le_bytes().to_vec();
    b.extend(path(&leaves(&s).unwrap(), 0).concat());
    b.extend(sign(
        &keys,
        &[0, 1],
        &revoke_message(&ME, nonce(&s).unwrap(), 0),
    ));
    let s = revoke(&s, &ME, &b, &env()).unwrap().apply(&s);
    assert_eq!(
        signup(&s, &ME, &renewal, T + 1, &env()).err(),
        Some(Error::UnknownRoot)
    );
}

// Upgrades.

const CODE: [u8; 64] = [0x3C; 64];

fn proposed(keys: &[SigningKey], s: &[u8], code: &[u8; 64], now: u32) -> Vec<u8> {
    let msg = propose_upgrade_message(&ME, nonce(s).unwrap(), code);
    let b = signed(keys, &[0, 1], code, &msg);
    propose_upgrade(s, &ME, &b, now, &env()).unwrap().apply(s)
}

#[test]
fn an_upgrade_needs_the_committee_and_the_full_wait() {
    let keys = committee(3);
    let s = registry(&keys, [1, 2]);
    assert_eq!(upgrade(&s, &CODE, T).err(), Some(Error::NoSuchUpgrade));
    let msg = propose_upgrade_message(&ME, 0, &CODE);
    let propose = |b: &[u8]| propose_upgrade(&s, &ME, b, T, &env()).err();
    assert_eq!(
        propose(&signed(&keys, &[2], &CODE, &msg)),
        Some(Error::BadSignatures)
    );
    let mut other = CODE;
    other[63] ^= 1;
    assert_eq!(
        propose(&signed(&keys, &[0, 1], &other, &msg)),
        Some(Error::BadSignatures)
    );
    let s1 = proposed(&keys, &s, &CODE, T);
    let p = pending_upgrade(&s1).unwrap().unwrap();
    assert_eq!(p.ready_at, T + UPGRADE_DELAY);
    // The same signatures can't propose again later (the counter moved).
    assert_eq!(
        propose_upgrade(
            &s1,
            &ME,
            &signed(&keys, &[0, 1], &CODE, &msg),
            T + 1,
            &env()
        )
        .err(),
        Some(Error::BadSignatures)
    );
    assert_eq!(
        upgrade(&s1, &CODE, T + UPGRADE_DELAY - 1).err(),
        Some(Error::TooEarly)
    );
    assert_eq!(
        upgrade(&s1, &other, T + UPGRADE_DELAY).err(),
        Some(Error::NoSuchUpgrade)
    );
    let (u, code) = upgrade(&s1, &CODE, T + UPGRADE_DELAY).unwrap();
    assert_eq!([code.code_id, code.code_hash].concat(), CODE);
    let s2 = u.apply(&s1);
    assert_eq!(pending_upgrade(&s2).unwrap(), None);
    // Everyone enrolled stays enrolled, and the root stands.
    assert_eq!(leaves(&s2).unwrap(), leaves(&s).unwrap());
    assert_eq!(root(&s2).unwrap(), root(&s).unwrap());
    // It ran once: nothing is left to run again.
    assert_eq!(
        upgrade(&s2, &CODE, T + 2 * UPGRADE_DELAY).err(),
        Some(Error::NoSuchUpgrade)
    );
}

#[test]
fn a_new_proposal_waits_from_the_start() {
    let keys = committee(3);
    let s = proposed(&keys, &registry(&keys, [1]), &CODE, T);
    let late = T + UPGRADE_DELAY - 1;
    let swapped = [0x4D; 64];
    let s = proposed(&keys, &s, &swapped, late);
    assert_eq!(
        upgrade(&s, &CODE, late + 1).err(),
        Some(Error::NoSuchUpgrade)
    );
    assert_eq!(upgrade(&s, &swapped, late + 1).err(), Some(Error::TooEarly));
    assert!(upgrade(&s, &swapped, late + UPGRADE_DELAY).is_ok());
}

#[test]
fn a_proposal_survives_a_rotation_and_the_new_committee_can_cancel_it() {
    let keys = committee(3);
    let s = proposed(&keys, &registry(&keys, [1]), &CODE, T);
    let new = committee(6)[3..].to_vec();
    let new_keys: Vec<[u8; KEY]> = new.iter().map(|k| k.public()).collect();
    let mut b = vec![2u8, 3];
    new_keys.iter().for_each(|k| b.extend_from_slice(k));
    b.extend(sign(&keys, &[0, 1], &rotate_message(&ME, 1, 2, &new_keys)));
    let s = rotate(&s, &ME, &b, &env()).unwrap().apply(&s);
    assert!(upgrade(&s, &CODE, T + UPGRADE_DELAY).is_ok());
    let msg = cancel_upgrade_message(&ME, 2);
    assert_eq!(
        cancel_upgrade(&s, &ME, &sign(&keys, &[0, 1], &msg), &env()).err(),
        Some(Error::BadSignatures),
        "the old committee"
    );
    let s = cancel_upgrade(&s, &ME, &sign(&new, &[0, 1], &msg), &env())
        .unwrap()
        .apply(&s);
    assert_eq!(
        upgrade(&s, &CODE, T + UPGRADE_DELAY).err(),
        Some(Error::NoSuchUpgrade)
    );
    assert_eq!(
        cancel_upgrade(&s, &ME, &sign(&new, &[0, 1], &msg), &env()).err(),
        Some(Error::NoSuchUpgrade)
    );
}

#[test]
fn locking_ends_upgrades_for_good_and_nothing_else() {
    let keys = committee(3);
    let s = proposed(&keys, &registry(&keys, [1]), &CODE, T);
    let msg = lock_message(&ME, 1);
    assert_eq!(
        lock(&s, &ME, &sign(&keys, &[0], &msg), &env()).err(),
        Some(Error::BadSignatures)
    );
    let s = lock(&s, &ME, &sign(&keys, &[0, 1], &msg), &env())
        .unwrap()
        .apply(&s);
    assert!(locked(&s).unwrap());
    // Even the proposal whose wait had started is gone.
    assert_eq!(
        upgrade(&s, &CODE, T + UPGRADE_DELAY).err(),
        Some(Error::Locked)
    );
    let b = signed(
        &keys,
        &[0, 1],
        &CODE,
        &propose_upgrade_message(&ME, 2, &CODE),
    );
    assert_eq!(
        propose_upgrade(&s, &ME, &b, T, &env()).err(),
        Some(Error::Locked)
    );
    assert_eq!(
        lock(
            &s,
            &ME,
            &sign(&keys, &[0, 1], &lock_message(&ME, 2)),
            &env()
        )
        .err(),
        Some(Error::Locked)
    );
    // Enrolment goes on.
    let b = enroll_body(&keys, &[0, 1], &ME, 1, id(2), [0; 32]);
    assert!(enroll(&s, &ME, &b, &env()).is_ok());
}

#[test]
fn a_threshold_that_cannot_fit_in_a_message_is_refused() {
    let keys = committee(16);
    assert!(init(&OWNER, &init_data(8, &keys)).is_ok());
    assert_eq!(
        init(&OWNER, &init_data(9, &keys)).err(),
        Some(Error::InvalidInput)
    );
}
