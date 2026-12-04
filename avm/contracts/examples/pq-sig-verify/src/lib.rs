//! Post-quantum signature verification inside an AVM contract: what a
//! committee signature would cost if HUS's contracts moved off Ed25519.
//!
//! The keys and signatures are embedded (`data/fixtures.bin`, made by
//! `gen/`), all over one 154-byte message. `pq.verify(scheme u8 ‖ offset u32 ‖
//! mask u8)` verifies entry `scheme` with byte `offset` of its signature
//! XORed with `mask` (0 for the valid signature):
//!
//! | scheme | |
//! |---|---|
//! | 0 | Ed25519, through the runtime's precompile |
//! | 1 | ML-DSA-44 |
//! | 2 | ML-DSA-65 |
//! | 3 | SLH-DSA-SHA2-128s |
//! | 4 | SLH-DSA-SHAKE-128s |
//! | 5 | SLH-DSA-SHA2-128f |
//! | 6 | SLH-DSA-SHA2-128s (entry 3), `hus-hybrid-sig`'s verifier over the SHA-256 precompile |
//! | 7 | the same verifier over SHA-256 in WASM |
//!
//! `pq.sha256(n u32)` and `pq.sha256_wasm(n u32)` hash 64 bytes n times,
//! chained, with the runtime's precompile and in plain WASM: what an
//! SLH-DSA built on the precompile might save.

use avm_contract_sdk::{crypto, Contract, MessageInput, MessageOutput, StateUpdate};
use ml_dsa::{EncodedVerifyingKey, MlDsa44, MlDsa65, MlDsaParams};
use sha2::{Digest, Sha256};
use slh_dsa::signature::Verifier;

mod generated {
    include!(env!("AVM_CONTRACT_BINDINGS"));
}

const FIXTURES: &[u8] = include_bytes!("../data/fixtures.bin");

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

/// `Err` carries the status code saying where it failed.
fn verify(scheme: u8, offset: usize, mask: u8) -> Result<bool, u32> {
    use generated::errors as g;
    let (pk, sig) = entry(if scheme >= 6 { 3 } else { scheme }).ok_or(g::NO_SUCH_ENTRY)?;
    let mut sig = sig.to_vec();
    if let Some(b) = sig.get_mut(offset) {
        *b ^= mask;
    }
    Ok(match scheme {
        0 => {
            let (Ok(k), Ok(s)) = (<&[u8; 32]>::try_from(pk), <&[u8; 64]>::try_from(sig.as_slice())) else { return Err(g::BAD_LENGTH) };
            crypto::ed25519_verify(k, s, &MESSAGE)
        }
        1 => ml_dsa::<MlDsa44>(pk, &sig),
        2 => ml_dsa::<MlDsa65>(pk, &sig),
        3 => slh_dsa::<slh_dsa::Sha2_128s>(pk, &sig),
        4 => slh_dsa::<slh_dsa::Shake128s>(pk, &sig),
        5 => slh_dsa::<slh_dsa::Sha2_128f>(pk, &sig),
        6 | 7 => {
            let Ok(k) = <&[u8; 32]>::try_from(pk) else { return Err(g::BAD_LENGTH) };
            if scheme == 6 {
                hus_hybrid_sig::verify_pq_with(k, &sig, &MESSAGE, crypto::sha256)
            } else {
                hus_hybrid_sig::verify_pq_with(k, &sig, &MESSAGE, |d| Sha256::digest(d).into())
            }
        }
        _ => return Err(g::NO_SUCH_ENTRY),
    })
}

struct PqSigVerify;

impl Contract for PqSigVerify {
    fn init(input: MessageInput<'_>) -> MessageOutput {
        let Ok(deploy) = input.deploy() else {
            return MessageOutput::failure(generated::errors::INVALID_INPUT);
        };
        MessageOutput::success(StateUpdate::FullReplace(deploy.owner_id().to_vec()))
    }

    fn process_message(input: MessageInput<'_>) -> MessageOutput {
        let method = input.message.method_id();
        let Some(args) = bytes_argument(input.message.body()) else {
            return MessageOutput::failure(generated::errors::INVALID_INPUT);
        };
        let n = || args.get(..4).map(|a| u32::from_le_bytes(a.try_into().unwrap()));
        let ok = if method == generated::methods::PQ_VERIFY {
            let Some(a) = args.get(..6) else {
                return MessageOutput::failure(generated::errors::SHORT_ARGUMENTS);
            };
            match verify(a[0], u32::from_le_bytes(a[1..5].try_into().unwrap()) as usize, a[5]) {
                Ok(r) => r,
                Err(code) => return MessageOutput::failure(code),
            }
        } else if method == generated::methods::PQ_SHA256 || method == generated::methods::PQ_SHA256_WASM {
            let Some(n) = n() else {
                return MessageOutput::failure(generated::errors::INVALID_INPUT);
            };
            let mut block = [7u8; 64];
            for _ in 0..n {
                let d: [u8; 32] = if method == generated::methods::PQ_SHA256 { crypto::sha256(&block) } else { Sha256::digest(block).into() };
                block[..32].copy_from_slice(&d);
            }
            block[0] != 0xff || block[1] != 0xff
        } else if method == generated::methods::PQ_NOOP {
            true
        } else {
            return MessageOutput::failure(generated::errors::UNKNOWN_METHOD);
        };
        if !ok {
            return MessageOutput::failure(generated::errors::INVALID_SIGNATURE);
        }
        MessageOutput::success(StateUpdate::FullReplace(input.state.to_vec()))
    }
}

fn bytes_argument(body: &[u8]) -> Option<&[u8]> {
    let length = u32::from_le_bytes(body.get(..4)?.try_into().ok()?) as usize;
    body.get(4..).filter(|bytes| bytes.len() == length)
}

avm_contract_sdk::export_message_contract!(PqSigVerify);
