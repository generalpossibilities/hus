"""The on-chain side of the enrolment demo, on a local AVM stand.

  setup:  python3 enrol_demo.py setup --sdk <0.6.8> --registry <registry artifacts> \
              --wallet <wallet artifacts> --committee committee.json --out <dir>   → <dir>/chain.json

`setup` makes a fresh stand and deploys a HUS registry (bound to a test app) with the
committee's hybrid (Ed25519 + SLH-DSA) keys at threshold 2 of 3, and the operators' wallet.
That is all the chain holds: the records themselves live in the nodes'
stores, and the registry's entries carry their commitments.

The registry has no owner (its key slot is zero), so the network refuses
every external call to it; the operators submit through their wallet. On
one stand the `user` identity signs for every wallet, so the demo's three
operators share one.
"""
from pathlib import Path
import argparse, json, subprocess, time

p = argparse.ArgumentParser()
p.add_argument('cmd', choices=['setup'])
p.add_argument('--sdk', type=Path)
p.add_argument('--registry', type=Path)
p.add_argument('--committee', type=Path)
p.add_argument('--wallet', type=Path)
p.add_argument('--out', type=Path)
a = p.parse_args()

def stand(c, cmd, *args):
    r = subprocess.run([c['stand_bin'], cmd, '--state', c['state'], '--wasmtime-profile', c['profile'], *map(str, args)],
                       capture_output=True, text=True)
    try:
        return r.returncode, json.loads(r.stdout)
    except json.JSONDecodeError:
        return r.returncode, {'raw': r.stdout[-400:], 'stderr': r.stderr[-400:]}

now = lambda: int(time.time())

sdk = a.sdk.resolve()
out = a.out.resolve(); out.mkdir(parents=True, exist_ok=False)
c = {'stand_bin': str(sdk / 'bin/avm-local-stand'), 'state': str(out / 'stand.state'),
     'profile': str(sdk / 'profiles/wasmtime-release-profile.v1')}
_, init = stand(c, 'init', '--dapp-id', '14' * 32)
owner = init['identities']['package_owner']
keys = ''.join(m['key'] for m in json.loads(a.committee.read_text())['members'])
committee = '02' + '03' + keys

def deploy(art, salt, init_hex, owner=owner, extra=None):
    t = now()
    d = ['--wasm', art / 'contract.wasm', '--acab', art / 'contract.acab', '--descriptor', art / 'contract.descriptor',
         '--salt-hex', salt, '--init-json', json.dumps('0x' + init_hex if init_hex is not None else None), '--owner-id', owner,
         '--block-time', t, '--created-at', t, '--expire-at', t + 3600, '--fuel-fee-shells', 10000]
    _, q = stand(c, 'deploy', *d, '--quote-address')
    stand(c, 'fund-user', '--address', q['address'], '--shells', 10**15, *(['--extra-currencies', extra] if extra else []))
    code, r = stand(c, 'deploy', *d)
    assert code == 0, r
    return q['address']

# Bound to a test app (registry v3).
app = b'org.example.app'
binding = '01' + bytes([len(app)]).hex() + app.hex() + 'c5' * 32
registry = deploy(a.registry, '687573', binding + committee)
c['registry'] = registry
wallet = deploy(a.wallet, '01', None, owner=init['identities']['user'], extra='0:10000')
c['wallet'] = {'address': wallet}

# No owner: the key slot is zero, and an owner-signed call is refused.
_, st = stand(c, 'inspect', '--account', registry)
zero = bytes.fromhex(st['raw_state'])[:32] == bytes(32)
t = now()
code, r = stand(c, 'call', '--address', registry, '--method', 'registry.enroll', '--args-json', json.dumps('0x00'),
               '--identity', 'package-owner', '--extra-currencies', '', '--block-time', t, '--created-at', t - 1,
               '--expire-at', t + 3600, '--fuel-fee-shells', 1100)
refused = code != 0 and 'AccountKeyNotAllowed' in json.dumps(r)
# Anyone may fund its rent: a wallet's `wallet.receive` with value is accepted.
le = lambda v, k: v.to_bytes(k, 'little').hex()
args = registry.replace(':', '') + le(0x545c8dab459b5349, 8) + le(1000, 16) + '01' + le(1, 1) + le(0, 4) + le(500, 16)
code, r = stand(c, 'call', '--address', wallet, '--method', 'wallet.send', '--args-json', json.dumps('0x' + args),
               '--identity', 'user', '--extra-currencies', '', '--block-time', t, '--created-at', t - 1,
               '--expire-at', t + 3600, '--fuel-fee-shells', 100000)
ev = json.dumps(r.get('events', ''))
funded = code == 0 and '7374617475735f636f6465' in ev
(out / 'chain.json').write_text(json.dumps(c, indent=1))
print(json.dumps({'registry': registry, 'wallet': wallet, 'owner_slot_zero': zero, 'external_call_refused': refused,
                  'funding_accepted': funded}))
