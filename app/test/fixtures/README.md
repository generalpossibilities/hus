- `registry_v4.state`: a registry's contract data (version 4), written by
  the SDK test `app::tests::the_app_fixture_is_current`
  (`HUS_UPDATE_FIXTURES=1` to regenerate). It sits at address
  `0x21…:0x21…` and is bound to `org.example.app` with certificate digest
  `0xC5…`. It holds `njd-node`'s demo identities (seed = SHA-256 of
  `demo identity <name>`, commitments for that address): `stored` has signed up with signal `0x5A…`;
  `newcomer` is enrolled and has not signed up.
- `registry_v4_contract.state`: the same people in a registry at the same
  address bound to the contract `0xC0…:0xC0…`; `stored` is linked to the
  account `0xA1…:0xA1…`, `newcomer` has no link.
- `shellnet_registry.boc`: the version-2 HUS registry on Shellnet
  (`9c1fb6d6…79ecc3`) as the Block Manager served it on 2026-12-14
  (`GET /v2/account`, `boc` base64-decoded). It is public chain data. HUS
  refuses it, because version 2 has no app binding; it stays here to test
  the account decoder.
