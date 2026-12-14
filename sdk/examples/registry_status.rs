//! Where a person stands in a live registry, as the HUS app sees it.
//!
//!   curl -s "$READER/v2/account?account_id=$ACC&dapp_id=$DAPP" | jq -r .boc | base64 -d > reg.boc
//!   cargo run -p hus-sdk --example registry_status -- reg.boc <seed hex | "demo:<label>">
//!
//! `demo:<label>` derives the seed as `njd-node`'s demo identities do
//! (SHA-256 of the label), e.g. `demo:demo identity stored`.
use sha2::{Digest, Sha256};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let usage = "registry_status <account boc file> <seed hex | demo:<label>>";
    let payload = std::fs::read(args.get(1).expect(usage)).expect("read the account file");
    let who = args.get(2).expect(usage);
    let seed: [u8; 32] = match who.strip_prefix("demo:") {
        Some(label) => Sha256::digest(label.as_bytes()).into(),
        None => hex::decode(who)
            .expect("seed hex")
            .try_into()
            .expect("32-byte seed"),
    };
    let state = hus_sdk::app::account_data(&payload).expect("account data");
    let secret = hus_sdk::membership::secret_from_seed(&seed);
    let s = hus_sdk::app::status(&secret, &state).expect("registry state");
    println!("state bytes   {}", state.len());
    println!("scope         {}", hex::encode(s.scope));
    println!("enrolled      {}", s.enrolled);
    println!("nullifier     {}", hex::encode(s.nullifier));
    match s.signed_up {
        Some(signal) => println!("signed up     yes, signal {}", hex::encode(signal)),
        None => println!("signed up     no"),
    }
}
