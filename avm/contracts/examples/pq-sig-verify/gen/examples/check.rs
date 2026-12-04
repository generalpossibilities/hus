use ml_dsa::{EncodedVerifyingKey, MlDsa44, MlDsa65, MlDsaParams};
use slh_dsa::signature::Verifier;
const FIXTURES: &[u8] = include_bytes!("../../data/fixtures.bin");

const MESSAGE: [u8; 154] = {
    let mut m = [0u8; 154];
    let mut i = 0;
    while i < 154 {
        m[i] = (i as u8).wrapping_mul(29).wrapping_add(7);
        i += 1;
    }
    m
};

/// (pk, sig) of entry `scheme`.
fn entry(scheme: u8) -> Option<(&'static [u8], &'static [u8])> {
    let mut b = FIXTURES;
    while !b.is_empty() {
        let s = b[0];
        let pl = u32::from_le_bytes(b.get(1..5)?.try_into().ok()?) as usize;
        let pk = b.get(5..5 + pl)?;
        let sl = u32::from_le_bytes(b.get(5 + pl..9 + pl)?.try_into().ok()?) as usize;
        let sig = b.get(9 + pl..9 + pl + sl)?;
        if s == scheme {
            return Some((pk, sig));
        }
        b = &b[9 + pl + sl..];
    }
    None
}

fn ml_dsa<P: MlDsaParams>(pk: &[u8], sig: &[u8]) -> bool {
    let Ok(enc) = EncodedVerifyingKey::<P>::try_from(pk) else { return false };
    let vk = ml_dsa::VerifyingKey::<P>::decode(&enc);
    let Ok(sig) = ml_dsa::Signature::<P>::try_from(sig) else { return false };
    vk.verify(&MESSAGE, &sig).is_ok()
}

fn slh_dsa<P: slh_dsa::ParameterSet>(pk: &[u8], sig: &[u8]) -> bool {
    let Ok(vk) = slh_dsa::VerifyingKey::<P>::try_from(pk) else { return false };
    let Ok(sig) = slh_dsa::Signature::<P>::try_from(sig) else { return false };
    vk.verify(&MESSAGE, &sig).is_ok()
}

fn verify(scheme: u8, offset: usize, mask: u8) -> Option<bool> {
    let (pk, sig) = entry(scheme)?;
    let mut sig = sig.to_vec();
    if let Some(b) = sig.get_mut(offset) {
        *b ^= mask;
    }
    Some(match scheme {
        0 => { let k = ed25519_dalek::VerifyingKey::from_bytes(pk.try_into().ok()?).ok()?; k.verify_strict(&MESSAGE, &ed25519_dalek::Signature::from_bytes(sig.as_slice().try_into().ok()?)).is_ok() }
        1 => ml_dsa::<MlDsa44>(pk, &sig),
        2 => ml_dsa::<MlDsa65>(pk, &sig),
        3 => slh_dsa::<slh_dsa::Sha2_128s>(pk, &sig),
        4 => slh_dsa::<slh_dsa::Shake128s>(pk, &sig),
        5 => slh_dsa::<slh_dsa::Sha2_128f>(pk, &sig),
        _ => return None,
    })
}


fn main() {
    for s in 0..6u8 {
        println!("{s}: valid {:?}, tampered {:?}", verify(s, 0, 0), verify(s, 10, 1));
    }
}
