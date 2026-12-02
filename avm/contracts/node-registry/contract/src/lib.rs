//! NotJustDex node registry as an AVM contract. The logic is
//! `njd-node-registry-core`; this crate supplies the precompiles, the
//! caller, the received value, the block time and randomness, writes state
//! as patches when the runtime requires them, and sends withdrawals as
//! internal messages carrying value.

use avm_contract_sdk::{
    crypto, Caller, Contract, CurrencyAmount, MessageInput, MessageOutput, OutboundIntent, StateOutputMode, StatePatch,
    StateUpdate,
};
use njd_node_registry_core as core;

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

/// SHELL reserve for the FUEL of a withdrawal's internal message.
const WITHDRAW_FUEL_SHELLS: u128 = 10;

fn status(e: core::Error) -> u32 {
    use core::Error::*;
    use generated::errors as g;
    match e {
        InvalidInput => g::INVALID_INPUT,
        BadState => g::BAD_STATE,
        NotInternal => g::NOT_INTERNAL,
        StakeTooLow => g::STAKE_TOO_LOW,
        AlreadyJoined => g::ALREADY_JOINED,
        KeyInUse => g::KEY_IN_USE,
        NotANode => g::NOT_A_NODE,
        NotActive => g::NOT_ACTIVE,
        WrongPhase => g::WRONG_PHASE,
        BadReveal => g::BAD_REVEAL,
        TooEarly => g::TOO_EARLY,
        NothingToWithdraw => g::NOTHING_TO_WITHDRAW,
        BadEvidence => g::BAD_EVIDENCE,
    }
}

fn address(a: &avm_contract_sdk::AccountAddress) -> core::Address {
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&a.dapp_id);
    out[32..].copy_from_slice(&a.account_id);
    out
}

fn write(input: &MessageInput<'_>, u: core::Update) -> MessageOutput {
    let mut out = match input.required_state_output_mode {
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
    };
    if let Some(t) = u.transfer {
        let mut destination = input.destination;
        destination.dapp_id.copy_from_slice(&t.to[..32]);
        destination.account_id.copy_from_slice(&t.to[32..]);
        out.outbound_intents.push(OutboundIntent {
            input_index: 0,
            destination,
            fuel_fee_shells: WITHDRAW_FUEL_SHELLS,
            extra: vec![CurrencyAmount { currency_id: t.currency, amount: t.amount }],
            method_id: t.method_id,
            body: Vec::new(),
        });
    }
    out
}

struct Registry;

impl Contract for Registry {
    fn init(input: MessageInput<'_>) -> MessageOutput {
        let Ok(deploy) = input.deploy() else {
            return MessageOutput::failure(generated::errors::INVALID_INPUT);
        };
        let Some(data) = bytes_argument(deploy.init_data()) else {
            return MessageOutput::failure(generated::errors::INVALID_INPUT);
        };
        // No owner, ever: a zero key slot, so the network refuses every
        // external call and nodes act through their own wallets (`advance`
        // and `slash` are open to any wallet).
        match core::init(&[0; 32], data, input.context.block_time) {
            Ok(state) => MessageOutput::success(StateUpdate::FullReplace(state)),
            Err(e) => MessageOutput::failure(status(e)),
        }
    }

    fn process_message(input: MessageInput<'_>) -> MessageOutput {
        let Some(body) = bytes_argument(input.message.body()) else {
            return MessageOutput::failure(generated::errors::INVALID_INPUT);
        };
        let currency = match core::currency(input.state) {
            Ok(c) => c,
            Err(e) => return MessageOutput::failure(status(e)),
        };
        let call = core::Call {
            caller: match input.caller {
                Caller::Internal(a) => Some(address(&a)),
                Caller::External(_) => None,
            },
            // The value this message carries (`input.extra` is the account's
            // balance after it arrives, not the message's value).
            value: input.message.extra().iter().filter(|c| c.currency_id == currency).map(|c| c.amount).sum(),
            block_time: input.context.block_time,
            block_rand: input.context.block_rand,
        };
        let me = address(&input.destination);
        let m = input.message.method_id();
        use generated::methods as g;
        let s = input.state;
        let result = if m == g::NODE_JOIN {
            core::join(s, body, &call)
        } else if m == g::NODE_TOP_UP {
            core::top_up(s, &call)
        } else if m == g::NODE_LEAVE {
            core::leave(s, &call)
        } else if m == g::NODE_WITHDRAW {
            core::withdraw(s, body, &call)
        } else if m == g::NODE_COMMIT {
            core::commit(s, body, &call)
        } else if m == g::NODE_REVEAL {
            core::reveal(s, &me, body, &call, &Host)
        } else if m == g::NODE_PAY_FEE {
            core::pay_fee(s, &call)
        } else if m == g::NODE_ADVANCE {
            core::advance(s, &call, &Host)
        } else if m == g::NODE_SLASH {
            core::slash(s, body, &Host)
        } else {
            return MessageOutput::failure(generated::errors::UNKNOWN_METHOD);
        };
        match result {
            Ok(u) => write(&input, u),
            Err(e) => MessageOutput::failure(status(e)),
        }
    }
}

/// The ABI `bytes` argument, or an empty one for an internal message with
/// no body (value-only calls such as `node.top_up`).
fn bytes_argument(body: &[u8]) -> Option<&[u8]> {
    if body.is_empty() {
        return Some(&[]);
    }
    let length = u32::from_le_bytes(body.get(..4)?.try_into().ok()?) as usize;
    body.get(4..).filter(|bytes| bytes.len() == length)
}

avm_contract_sdk::export_message_contract!(Registry);
