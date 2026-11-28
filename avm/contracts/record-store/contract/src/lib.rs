//! HUS record store as an AVM contract. The logic is `hus-record-store-core`;
//! this crate supplies SHA-256 and Ed25519 through the runtime's precompiles
//! and writes state as patches when the runtime requires them.

use avm_contract_sdk::{crypto, Contract, MessageInput, MessageOutput, StateOutputMode, StatePatch, StateUpdate};
use hus_record_store_core as core;

mod generated {
    include!(env!("AVM_CONTRACT_BINDINGS"));
}

struct Host;

impl core::Env for Host {
    fn ed25519_verify(&self, key: &[u8; 32], sig: &[u8; 64], msg: &[u8]) -> bool {
        crypto::ed25519_verify(key, sig, msg)
    }

    fn sha256(&self, data: &[u8]) -> [u8; 32] {
        crypto::sha256(data)
    }
}

fn status(e: core::Error) -> u32 {
    use core::Error::*;
    use generated::errors as g;
    match e {
        InvalidInput => g::INVALID_INPUT,
        BadState => g::BAD_STATE,
        WrongLength => g::WRONG_LENGTH,
        Full => g::FULL,
        BadSignatures => g::BAD_SIGNATURES,
        NoSuchSlot => g::NO_SUCH_SLOT,
        AlreadyRevoked => g::ALREADY_REVOKED,
    }
}

fn write(input: &MessageInput<'_>, u: core::Update) -> MessageOutput {
    match input.required_state_output_mode {
        StateOutputMode::FullReplace => MessageOutput::success(StateUpdate::FullReplace(u.apply(input.state))),
        StateOutputMode::DataPatchList => {
            let mut patches = vec![StatePatch { offset: 0, old_len: core::HEADER_LEN as u32, new_bytes: u.header }];
            for (offset, bytes) in u.writes {
                patches.push(StatePatch { offset: offset as u32, old_len: bytes.len() as u32, new_bytes: bytes });
            }
            if !u.append.is_empty() {
                patches.push(StatePatch { offset: input.state.len() as u32, old_len: 0, new_bytes: u.append });
            }
            MessageOutput::success(StateUpdate::DataPatchList(patches))
        }
    }
}

struct Store;

impl Contract for Store {
    fn init(input: MessageInput<'_>) -> MessageOutput {
        let Ok(deploy) = input.deploy() else {
            return MessageOutput::failure(generated::errors::INVALID_INPUT);
        };
        let Some(data) = bytes_argument(deploy.init_data()) else {
            return MessageOutput::failure(generated::errors::INVALID_INPUT);
        };
        match core::init(&deploy.owner_id(), data) {
            Ok(state) => MessageOutput::success(StateUpdate::FullReplace(state)),
            Err(e) => MessageOutput::failure(status(e)),
        }
    }

    fn process_message(input: MessageInput<'_>) -> MessageOutput {
        let Some(body) = bytes_argument(input.message.body()) else {
            return MessageOutput::failure(generated::errors::INVALID_INPUT);
        };
        let mut me = [0u8; 64];
        me[..32].copy_from_slice(&input.destination.dapp_id);
        me[32..].copy_from_slice(&input.destination.account_id);
        let m = input.message.method_id();
        let result = if m == generated::methods::STORE_APPEND {
            core::append(input.state, body, &Host)
        } else if m == generated::methods::STORE_REVOKE {
            core::revoke(input.state, &me, body, &Host)
        } else if m == generated::methods::STORE_ROTATE {
            core::rotate(input.state, &me, body, &Host)
        } else {
            return MessageOutput::failure(generated::errors::UNKNOWN_METHOD);
        };
        match result {
            Ok(u) => write(&input, u),
            Err(e) => MessageOutput::failure(status(e)),
        }
    }
}

fn bytes_argument(body: &[u8]) -> Option<&[u8]> {
    let length = u32::from_le_bytes(body.get(..4)?.try_into().ok()?) as usize;
    body.get(4..).filter(|bytes| bytes.len() == length)
}

avm_contract_sdk::export_message_contract!(Store);
