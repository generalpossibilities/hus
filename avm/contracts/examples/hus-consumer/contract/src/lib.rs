//! Example consumer of a contract-bound HUS registry. The rules are
//! `hus-consumer-core`; this crate supplies the sender and the block time.

use avm_contract_sdk::{Caller, Contract, MessageInput, MessageOutput, StateUpdate};
use hus_consumer_core as core;

mod generated {
    include!(env!("AVM_CONTRACT_BINDINGS"));
}

fn status(e: core::Error) -> u32 {
    use core::Error::*;
    use generated::errors as g;
    match e {
        InvalidInput => g::INVALID_INPUT,
        BadState => g::BAD_STATE,
        NotHus => g::NOT_HUS,
        OldNotice => g::OLD_NOTICE,
        AccountTaken => g::ACCOUNT_TAKEN,
        NotVerified => g::NOT_VERIFIED,
        Expired => g::EXPIRED,
        AlreadyClaimed => g::ALREADY_CLAIMED,
    }
}

fn done(r: Result<Vec<u8>, core::Error>) -> MessageOutput {
    match r {
        Ok(s) => MessageOutput::success(StateUpdate::FullReplace(s)),
        Err(e) => MessageOutput::failure(status(e)),
    }
}

struct Coin;

impl Contract for Coin {
    fn init(input: MessageInput<'_>) -> MessageOutput {
        let Ok(deploy) = input.deploy() else {
            return MessageOutput::failure(generated::errors::INVALID_INPUT);
        };
        match bytes_argument(deploy.init_data()) {
            Some(registry) => done(core::init(registry)),
            None => MessageOutput::failure(generated::errors::INVALID_INPUT),
        }
    }

    fn process_message(input: MessageInput<'_>) -> MessageOutput {
        // The network sets the sender; a message can't lie about it.
        let from: Option<core::Address> = match input.caller {
            Caller::Internal(a) => {
                let mut b = [0u8; 64];
                b[..32].copy_from_slice(&a.dapp_id);
                b[32..].copy_from_slice(&a.account_id);
                Some(b)
            }
            Caller::External(_) => None,
        };
        let m = input.message.method_id();
        if m == generated::methods::HUS_VERIFIED {
            match bytes_argument(input.message.body()) {
                Some(n) => done(core::verified(input.state, from.as_ref(), n)),
                None => MessageOutput::failure(generated::errors::INVALID_INPUT),
            }
        } else if m == generated::methods::COIN_CLAIM {
            done(core::claim(input.state, from.as_ref(), input.context.block_time))
        } else if m == generated::methods::WALLET_RECEIVE {
            MessageOutput::success(StateUpdate::FullReplace(input.state.to_vec()))
        } else {
            MessageOutput::failure(generated::errors::UNKNOWN_METHOD)
        }
    }
}

fn bytes_argument(body: &[u8]) -> Option<&[u8]> {
    let length = u32::from_le_bytes(body.get(..4)?.try_into().ok()?) as usize;
    body.get(4..).filter(|bytes| bytes.len() == length)
}

avm_contract_sdk::export_message_contract!(Coin);
