"""The on-chain side of the enrolment demo, on a local AVM stand.

  setup:  python3 enrol_demo.py setup --sdk <0.6.6> --registry <registry artifacts> --store <store artifacts> \
              --committee committee.json --record-len N --out <dir>       → <dir>/chain.json
  append: python3 enrol_demo.py append --chain <dir>/chain.json --file <record.store>

`setup` makes a fresh stand and deploys a HUS registry (scope 77) and a
record store, both with the committee's Ed25519 keys at threshold 2 of 3.
`append` posts a record as a phone would (on the stand through the store's
owner identity; on a network through the phone's account or a forwarder).
"""
from pathlib import Path
import argparse, json, subprocess, time

p = argparse.ArgumentParser()
p.add_argument('cmd', choices=['setup', 'append'])
p.add_argument('--sdk', type=Path)
p.add_argument('--registry', type=Path)
p.add_argument('--store', type=Path)
p.add_argument('--committee', type=Path)
p.add_argument('--record-len', type=int)
p.add_argument('--out', type=Path)
p.add_argument('--chain', type=Path)
p.add_argument('--file', type=Path)
a = p.parse_args()

def stand(c, cmd, *args):
    r = subprocess.run([c['stand_bin'], cmd, '--state', c['state'], '--wasmtime-profile', c['profile'], *map(str, args)],
                       capture_output=True, text=True)
    try:
        return r.returncode, json.loads(r.stdout)
    except json.JSONDecodeError:
        return r.returncode, {'raw': r.stdout[-400:], 'stderr': r.stderr[-400:]}

now = lambda: int(time.time())

if a.cmd == 'setup':
    sdk = a.sdk.resolve()
    out = a.out.resolve(); out.mkdir(parents=True, exist_ok=False)
    c = {'stand_bin': str(sdk / 'bin/avm-local-stand'), 'state': str(out / 'stand.state'),
         'profile': str(sdk / 'profiles/wasmtime-release-profile.v1')}
    _, init = stand(c, 'init', '--dapp-id', '14' * 32)
    owner = init['identities']['package_owner']
    keys = ''.join(m['key'] for m in json.loads(a.committee.read_text())['members'])
    committee = '02' + '03' + keys

    def deploy(art, salt, init_hex):
        t = now()
        d = ['--wasm', art / 'contract.wasm', '--acab', art / 'contract.acab', '--descriptor', art / 'contract.descriptor',
             '--salt-hex', salt, '--init-json', json.dumps('0x' + init_hex), '--owner-id', owner,
             '--block-time', t, '--created-at', t, '--expire-at', t + 3600, '--fuel-fee-shells', 1100]
        _, q = stand(c, 'deploy', *d, '--quote-address')
        stand(c, 'fund-user', '--address', q['address'], '--shells', 10**15)
        code, r = stand(c, 'deploy', *d)
        assert code == 0, r
        return q['address']

    scope = (77).to_bytes(32, 'little').hex()
    registry = deploy(a.registry, '687573', scope + committee)
    reg_bytes = registry.replace(':', '')
    store_init = reg_bytes + (0).to_bytes(4, 'little').hex() + a.record_len.to_bytes(4, 'little').hex() \
        + (160).to_bytes(4, 'little').hex() + committee
    store = deploy(a.store, '68757373', store_init)
    c.update({'registry': registry, 'store': store})
    (out / 'chain.json').write_text(json.dumps(c, indent=1))
    print(json.dumps({'registry': registry, 'store': store}))
else:
    c = json.loads(a.chain.read_text())
    t = now()
    code, r = stand(c, 'call', '--address', c['store'], '--method', 'store.append',
                    '--args-json', json.dumps('0x' + a.file.read_bytes().hex()), '--identity', 'package-owner',
                    '--extra-currencies', '', '--block-time', t, '--created-at', t - 1, '--expire-at', t + 3600,
                    '--fuel-fee-shells', 1100)
    print(json.dumps({'appended': a.file.name, 'ok': code == 0, 'status': r.get('status_code', r.get('status'))}))
