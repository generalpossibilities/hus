#![forbid(unsafe_code)]

//! `bench.nodes(n)`: hash `n` Poseidon Merkle nodes (each two permutations,
//! exactly as HUS's circuits hash them) and store the result, so the local
//! stand shows how many fit in one message's FUEL. `n = 0` checks the test
//! vector instead.

mod consts;
mod field;
mod poseidon;

use avm_contract_sdk::{Contract, MessageInput, MessageOutput, StateUpdate};
use field::Fr;

mod generated {
    include!(env!("AVM_CONTRACT_BINDINGS"));
}

struct PoseidonBench;

impl Contract for PoseidonBench {
    fn init(input: MessageInput<'_>) -> MessageOutput {
        let Ok(deploy) = input.deploy() else {
            return MessageOutput::failure(generated::errors::INVALID_INPUT);
        };
        let mut state = deploy.owner_id().to_vec();
        state.extend_from_slice(&[0; 32]);
        MessageOutput::success(StateUpdate::FullReplace(state))
    }

    fn process_message(input: MessageInput<'_>) -> MessageOutput {
        if input.message.method_id() != generated::methods::BENCH_NODES {
            return MessageOutput::failure(generated::errors::UNKNOWN_METHOD);
        }
        let Some(&[n]) = bytes_argument(input.message.body()) else {
            return MessageOutput::failure(generated::errors::INVALID_INPUT);
        };
        let sp = poseidon::Spec::new();
        let out = if n == 0 {
            let v = poseidon::node(&sp, &Fr::from_u64(1), &Fr::from_u64(2)).to_le();
            if v != consts::VECTOR_NODE_1_2 {
                return MessageOutput::failure(generated::errors::WRONG_VECTOR);
            }
            v
        } else {
            let mut cur = Fr::from_u64(7);
            for i in 0..n as u64 {
                let sib = Fr::from_u64(1000 + i);
                cur = if i % 2 == 0 { poseidon::node(&sp, &cur, &sib) } else { poseidon::node(&sp, &sib, &cur) };
            }
            cur.to_le()
        };
        let mut state = input.state.get(..32).unwrap_or(&[0; 32]).to_vec();
        state.extend_from_slice(&out);
        MessageOutput::success(StateUpdate::FullReplace(state))
    }
}

fn bytes_argument(body: &[u8]) -> Option<&[u8]> {
    let length = u32::from_le_bytes(body.get(..4)?.try_into().ok()?) as usize;
    body.get(4..).filter(|bytes| bytes.len() == length)
}

avm_contract_sdk::export_message_contract!(PoseidonBench);
