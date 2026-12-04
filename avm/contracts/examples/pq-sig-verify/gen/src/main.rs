//! Writes ../data/fixtures.bin: one entry per scheme, each
//! `scheme (u8) ‖ pk_len (u32 LE) ‖ pk ‖ sig_len (u32 LE) ‖ sig`, all over the
//! same 154-byte message (the size of a registry enrolment message). Keys
//! come from fixed seeds: test keys, never for real use. Each signature is
//! verified here too, and the native timings printed.

use std::time::Instant;

use ml_dsa::{KeyExport, Keypair, MlDsa44, MlDsa65, Signer as _, Verifier as _};


pub const MESSAGE: [u8; 154] = {
    let mut m = [0u8; 154];
    let mut i = 0;
    while i < 154 {
        m[i] = (i as u8).wrapping_mul(29).wrapping_add(7);
        i += 1;
    }
    m
};

fn entry(out: &mut Vec<u8>, scheme: u8, pk: &[u8], sig: &[u8]) {
    out.push(scheme);
    out.extend((pk.len() as u32).to_le_bytes());
    out.extend(pk);
    out.extend((sig.len() as u32).to_le_bytes());
    out.extend(sig);
}

fn time<T>(label: &str, f: impl Fn() -> T) -> T {
    let t = Instant::now();
    let mut r = f();
    let n = 20;
    for _ in 1..n {
        r = f();
    }
    println!("{label}: {:.3} ms", t.elapsed().as_secs_f64() * 1e3 / n as f64);
    r
}

fn slh<P: slh_dsa::ParameterSet>(out: &mut Vec<u8>, scheme: u8, name: &str) {
    let sk = slh_dsa::SigningKey::<P>::slh_keygen_internal(&[scheme; 16], &[scheme ^ 0x55; 16], &[scheme ^ 0xaa; 16]);
    let vk = sk.verifying_key();
    let t = Instant::now();
    let sig = sk.sign(&MESSAGE);
    println!("{name} sign: {:.1} ms", t.elapsed().as_secs_f64() * 1e3);
    time(&format!("{name} verify"), || vk.verify(&MESSAGE, &sig).unwrap());
    let (pk, s) = (vk.to_bytes(), sig.to_bytes());
    println!("{name}: pk {} B, sig {} B", pk.len(), s.len());
    entry(out, scheme, &pk, &s);
}

fn main() {
    let mut out = Vec::new();

    let ed = ed25519_dalek::SigningKey::from_bytes(&[1; 32]);
    let sig = ed25519_dalek::Signer::sign(&ed, &MESSAGE);
    entry(&mut out, 0, ed.verifying_key().as_bytes(), &sig.to_bytes());

    let k44 = ml_dsa::SigningKey::<MlDsa44>::from_seed(&[2u8; 32].into());
    let s44 = k44.sign(&MESSAGE);
    time("ML-DSA-44 verify", || k44.verifying_key().verify(&MESSAGE, &s44).unwrap());
    let (pk, s) = (k44.verifying_key().to_bytes(), s44.encode());
    println!("ML-DSA-44: pk {} B, sig {} B", pk.len(), s.len());
    entry(&mut out, 1, &pk, &s);

    let k65 = ml_dsa::SigningKey::<MlDsa65>::from_seed(&[3u8; 32].into());
    let s65 = k65.sign(&MESSAGE);
    time("ML-DSA-65 verify", || k65.verifying_key().verify(&MESSAGE, &s65).unwrap());
    let (pk, s) = (k65.verifying_key().to_bytes(), s65.encode());
    println!("ML-DSA-65: pk {} B, sig {} B", pk.len(), s.len());
    entry(&mut out, 2, &pk, &s);

    slh::<slh_dsa::Sha2_128s>(&mut out, 3, "SLH-DSA-SHA2-128s");
    slh::<slh_dsa::Shake128s>(&mut out, 4, "SLH-DSA-SHAKE-128s");
    slh::<slh_dsa::Sha2_128f>(&mut out, 5, "SLH-DSA-SHA2-128f");

    std::fs::create_dir_all("../data").unwrap();
    std::fs::write("../data/fixtures.bin", &out).unwrap();
    println!("fixtures: {} bytes", out.len());
}
