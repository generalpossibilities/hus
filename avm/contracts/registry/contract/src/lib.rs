//! HUS registry as an AVM contract. The logic is `hus-registry-core`; this
//! crate supplies the host side: Ed25519 through the runtime's precompile,
//! membership proofs through the zero-knowledge STARK verifier
//! (`hus-membership`: Plonky3, hashes only, no trusted setup), and state
//! written as patches (header + appended log) when the runtime requires them.

use avm_contract_sdk::{
    crypto, AccountAddress, CodeUpgradeIntent, Contract, MessageInput, MessageOutput, OutboundIntent, StateOutputMode,
    StatePatch, StateUpdate, CODE_UPGRADE_METHOD_ID,
};
use hus_registry_core as core;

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

    fn verify_membership(&self, public: &[u8; 128], proof: &[u8]) -> bool {
        core::verify_proof(public, proof)
    }
}

fn status(e: core::Error) -> u32 {
    use core::Error::*;
    use generated::errors as g;
    match e {
        InvalidInput => g::INVALID_INPUT,
        BadState => g::BAD_STATE,
        NotCanonical => g::NOT_CANONICAL,
        BadSignatures => g::BAD_SIGNATURES,
        Duplicate => g::DUPLICATE,
        TreeFull => g::TREE_FULL,
        NoSuchLeaf => g::NO_SUCH_LEAF,
        AlreadyRevoked => g::ALREADY_REVOKED,
        BadPath => g::BAD_PATH,
        WrongScope => g::WRONG_SCOPE,
        UnknownRoot => g::UNKNOWN_ROOT,
        NullifierUsed => g::NULLIFIER_USED,
        InvalidProof => g::INVALID_PROOF,
        WrongKind => g::WRONG_KIND,
        NotBound => g::NOT_BOUND,
        AlreadyBound => g::ALREADY_BOUND,
        BadSequence => g::BAD_SEQUENCE,
        NoSuchLink => g::NO_SUCH_LINK,
        Locked => g::LOCKED,
        NoSuchUpgrade => g::NO_SUCH_UPGRADE,
        TooEarly => g::TOO_EARLY,
    }
}

/// SHELL, the currency the network charges fees in.
const SHELL: u32 = 2;
/// What the registry keeps of the SHELL that comes with a call that tells the
/// consumer, for the message's fixed fees; the rest is the consumer's FUEL.
const NOTIFY_FEES: u128 = 5;
/// The least SHELL such a call must bring.
const NOTIFY_MIN: u128 = NOTIFY_FEES + 5;

/// The new state, and the message to the consumer if there is one. The
/// caller pays for that message: the registry's own balance is its rent, and
/// anyone can cause a message.
fn write(input: &MessageInput<'_>, u: core::Update) -> MessageOutput {
    let brought: u128 = input.message.extra().iter().filter(|c| c.currency_id == SHELL).map(|c| c.amount).sum();
    if u.notify.is_some() && brought < NOTIFY_MIN {
        return MessageOutput::failure(generated::errors::NOTICE_UNPAID);
    }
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
    if let Some((to, notice)) = u.notify {
        let notice = notice.to_bytes();
        let mut body = (notice.len() as u32).to_le_bytes().to_vec();
        body.extend_from_slice(&notice);
        out.outbound_intents.push(OutboundIntent {
            input_index: 0,
            destination: AccountAddress {
                dapp_id: to[..32].try_into().unwrap(),
                account_id: to[32..].try_into().unwrap(),
            },
            fuel_fee_shells: brought - NOTIFY_FEES,
            extra: Vec::new(),
            method_id: core::VERIFIED_METHOD,
            body,
        });
    }
    out
}

/// The owner key slot's value: all zero, no owner.
const NO_OWNER: [u8; 32] = [0; 32];

fn unchanged(input: &MessageInput<'_>) -> MessageOutput {
    match input.required_state_output_mode {
        StateOutputMode::FullReplace => MessageOutput::success(StateUpdate::FullReplace(input.state.to_vec())),
        StateOutputMode::DataPatchList => MessageOutput::success(StateUpdate::DataPatchList(Vec::new())),
    }
}

/// The stand test builds this contract a second time with
/// `HUS_TEST_NEXT_VERSION` set, as the version to upgrade to: the same code
/// but for this status, which shows which of the two is running.
const UNKNOWN: u32 = match option_env!("HUS_TEST_NEXT_VERSION") {
    Some(_) => 3199,
    None => generated::errors::UNKNOWN_METHOD,
};

struct Registry;

impl Contract for Registry {
    fn init(input: MessageInput<'_>) -> MessageOutput {
        let Ok(deploy) = input.deploy() else {
            return MessageOutput::failure(generated::errors::INVALID_INPUT);
        };
        let Some(data) = bytes_argument(deploy.init_data()) else {
            return MessageOutput::failure(generated::errors::INVALID_INPUT);
        };
        // No owner, ever: the key slot is zero, so the network refuses every
        // external call (`AccountKeyNotAllowed`) and the registry is reached
        // only by internal messages, from operators' and users' own
        // wallets. Every change is authorised inside: committee signatures
        // (enroll, revoke, rotate, upgrades) or a membership proof (signup).
        // Nothing writes the slot afterwards.
        match core::init(&NO_OWNER, data) {
            Ok(state) => MessageOutput::success(StateUpdate::FullReplace(state)),
            Err(e) => MessageOutput::failure(status(e)),
        }
    }

    fn process_message(input: MessageInput<'_>) -> MessageOutput {
        // Funds for the registry's rent, from anyone (a wallet's or the
        // faucet's `wallet.receive`): accepted, nothing else changes.
        if input.message.method_id() == generated::methods::WALLET_RECEIVE {
            return unchanged(&input);
        }
        let Some(body) = bytes_argument(input.message.body()) else {
            return MessageOutput::failure(generated::errors::INVALID_INPUT);
        };
        let mut me = [0u8; 64];
        me[..32].copy_from_slice(&input.destination.dapp_id);
        me[32..].copy_from_slice(&input.destination.account_id);
        let m = input.message.method_id();
        let now = input.context.block_time;
        if m == CODE_UPGRADE_METHOD_ID {
            return match core::upgrade(input.state, body, now) {
                Ok((u, p)) => {
                    let mut out = write(&input, u);
                    // The network refuses code whose hash isn't this one, or
                    // that isn't a version of this contract's package.
                    out.code_upgrade_intent = Some(CodeUpgradeIntent {
                        target_selected_code_id: p.code_id,
                        expected_code_hash: p.code_hash,
                    });
                    out
                }
                Err(e) => MessageOutput::failure(status(e)),
            };
        }
        let result = if m == generated::methods::REGISTRY_ENROLL {
            core::enroll(input.state, &me, body, &Host)
        } else if m == generated::methods::REGISTRY_REVOKE {
            core::revoke(input.state, &me, body, &Host)
        } else if m == generated::methods::REGISTRY_ROTATE {
            core::rotate(input.state, &me, body, &Host)
        } else if m == generated::methods::REGISTRY_SIGNUP {
            core::signup(input.state, &me, body, now, &Host)
        } else if m == generated::methods::REGISTRY_ANNOUNCE {
            core::announce(input.state, body)
        } else if m == generated::methods::REGISTRY_BIND_CONSUMER {
            core::bind_consumer(input.state, &me, body, &Host)
        } else if m == generated::methods::REGISTRY_PROPOSE_UPGRADE {
            core::propose_upgrade(input.state, &me, body, now, &Host)
        } else if m == generated::methods::REGISTRY_CANCEL_UPGRADE {
            core::cancel_upgrade(input.state, &me, body, &Host)
        } else if m == generated::methods::REGISTRY_LOCK {
            core::lock(input.state, &me, body, &Host)
        } else {
            return MessageOutput::failure(UNKNOWN);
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

avm_contract_sdk::export_message_contract!(Registry);
