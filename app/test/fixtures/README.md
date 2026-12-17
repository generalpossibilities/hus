- `registry_v3.state`: a registry's contract data (version 3), written by
  the SDK test `app::tests::the_app_fixture_is_current`
  (`HUS_UPDATE_FIXTURES=1` to regenerate). It sits at address
  `0x21…:0x21…` and is bound to `org.example.app` with certificate digest
  `0xC5…`. It holds `njd-node`'s demo identities (seed = SHA-256 of
  `demo identity <name>`, commitments for that address): `stored` has signed up with signal `0x5A…`;
  `newcomer` is enrolled and has not signed up.
- `shellnet_registry.boc`: the version-2 HUS registry on Shellnet
  (`9c1fb6d6…79ecc3`) as the Block Manager served it on 2026-12-14
  (`GET /v2/account`, `boc` base64-decoded). It is public chain data. HUS
  refuses it, because version 2 has no app binding; it stays here to test
  the account decoder.
