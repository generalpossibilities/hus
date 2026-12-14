//! Where a person stands in a live registry, as the HUS app sees it.
//!
//!   curl -s "$READER/v2/account?account_id=$ACC&dapp_id=$DAPP" | jq -r .boc | base64 -d > reg.boc
//!   cargo run -p hus-sdk --example registry_status -- reg.boc $DAPP:$ACC <seed hex | "demo:<label>">
//!
//! `demo:<label>` derives the seed as `njd-node`'s demo identities do
//! (SHA-256 of the label), e.g. `demo:demo identity stored`.
use sha2::{Digest, Sha256};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let usage = "registry_status <account boc file> <dapp:account> <seed hex | demo:<label>>";
    let payload = std::fs::read(args.get(1).expect(usage)).expect("read the account file");
    let me: [u8; 64] = hex::decode(args.get(2).expect(usage).replace(':', ""))
        .expect("address hex")
        .try_into()
        .expect("dapp id and account id, 32 bytes each");
    let who = args.get(3).expect(usage);
    let seed: [u8; 32] = match who.strip_prefix("demo:") {
        Some(label) => Sha256::digest(label.as_bytes()).into(),
        None => hex::decode(who)
            .expect("seed hex")
            .try_into()
            .expect("32-byte seed"),
    };
    let state = hus_sdk::app::account_data(&payload).expect("account data");
    let secret = hus_sdk::membership::secret_from_seed(&seed);
    let s = hus_sdk::app::status(&secret, &state, &me).expect("registry state");
    println!("state bytes   {}", state.len());
    println!(
        "app binding   {}",
        hex::encode(hus_registry_core::app(&state).expect("a v3 registry"))
    );
    println!("scope         {}", hex::encode(s.scope));
    println!("enrolled      {}", s.enrolled);
    println!("nullifier     {}", hex::encode(s.nullifier));
    match s.signed_up {
        Some(signal) => println!("signed up     yes, signal {}", hex::encode(signal)),
        None => println!("signed up     no"),
    }
}
