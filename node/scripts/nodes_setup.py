"""The committee from the node registry, on a fresh local stand.

  nodes:      python3 nodes_setup.py nodes --sdk <0.6.6> --node-registry <artifacts> --wallet <artifacts> \\
                  --keys key0.json key1.json key2.json --out <dir>        → <dir>/chain.json (node_registry)
  hus:        python3 nodes_setup.py hus --registry <artifacts> --committee committee.json --chain <dir>/chain.json
  next-epoch: python3 nodes_setup.py next-epoch --chain <dir>/chain.json [--join key3.json] [--leave 2]

`nodes` deploys the node registry (committee of 3, threshold 2, 4-second
epochs for the demo), gives each operator an SDK example wallet, joins each
with its hybrid (Ed25519 + SLH-DSA) signing key and a stake through an internal message (as on
the network), and advances one epoch so the registry draws the committee.
`njd-node committee-from` then writes committee.json in the drawn order,
and `hus` deploys the HUS registry with those keys in that order (operator
index = signature index). `next-epoch` lets a node join or leave (by key
file / by wallet number) and draws the next committee.
"""
from pathlib import Path
import argparse, hashlib, json, os, subprocess, time

p = argparse.ArgumentParser()
p.add_argument('cmd', choices=['nodes', 'hus', 'next-epoch'])
p.add_argument('--sdk', type=Path)
p.add_argument('--node-registry', type=Path)
p.add_argument('--wallet', type=Path)
p.add_argument('--registry', type=Path)
p.add_argument('--keys', nargs='+')
p.add_argument('--committee', type=Path)
p.add_argument('--chain', type=Path)
p.add_argument('--out', type=Path)
p.add_argument('--join')
p.add_argument('--leave', type=int)
a = p.parse_args()

le = lambda v, k: v.to_bytes(k, 'little').hex()
EPOCH_SECONDS = 4

def stand(c, cmd, *args):
    r = subprocess.run([c['stand_bin'], cmd, '--state', c['state'], '--wasmtime-profile', c['profile'], *map(str, args)],
                       capture_output=True, text=True)
    try:
        return r.returncode, json.loads(r.stdout)
    except json.JSONDecodeError:
        return r.returncode, {'raw': r.stdout[-400:], 'stderr': r.stderr[-400:]}

def times():
    t = int(time.time())
    return ['--block-time', t, '--created-at', t - 1, '--expire-at', t + 3600]

def deploy(c, art, salt, init_hex, owner, fuel=1100, extra=None, code=None):
    art = Path(art)
    code_args = code or ['--wasm', art / 'contract.wasm', '--acab', art / 'contract.acab', '--descriptor', art / 'contract.descriptor']
    d = [*code_args,
         '--salt-hex', salt, '--init-json', json.dumps('0x' + init_hex if init_hex is not None else None), '--owner-id', owner,
         *times(), '--fuel-fee-shells', fuel]
    _, q = stand(c, 'deploy', *d, '--quote-address')
    stand(c, 'fund-user', '--address', q['address'], '--shells', 10**12, *(['--extra-currencies', extra] if extra else []))
    code, r = stand(c, 'deploy', *d)
    assert code == 0, r
    return q['address']

def methods(c):
    abi = json.loads(subprocess.check_output([c['build_bin'], 'abi', '--acab', str(Path(c['node_registry_art']) / 'contract.acab'), '--json'], text=True))
    return {m['name']: int(m['method_id'], 16) for m in abi['methods']}

def send(c, k, name, payload_hex, value):
    """Wallet k sends `name` to the node registry with a bytes payload and `value` of currency 0."""
    payload = (le(len(payload_hex) // 2, 4) + payload_hex) if payload_hex else ''
    extra = (le(1, 1) + le(0, 4) + le(value, 16)) if value else le(0, 1)
    args = c['node_registry'].replace(':', '') + le(methods(c)[name], 8) + le(1000, 16) + '01' + extra + payload
    return stand(c, 'call', '--address', c['wallets'][k], '--method', 'wallet.send', '--args-json', json.dumps('0x' + args),
                 '--identity', 'user', '--extra-currencies', '', *times(), '--fuel-fee-shells', 100000)

def packages(c):
    _, s = stand(c, 'inspect')
    return {e['key'][2:] for e in s.get('registry_entries', []) if e['key'].startswith('01')}

def new_wallet(c):
    """An example wallet. The stand publishes a contract's code once: later
    wallets reuse the first one's package and selected code."""
    salt = f'{len(c["wallets"]) + 1:02x}'
    if 'wallet_code' in c:
        w = deploy(c, c['wallet_art'], salt, None, c['user'], fuel=10000, extra='0:10000', code=c['wallet_code'])
    else:
        before = packages(c)
        w = deploy(c, c['wallet_art'], salt, None, c['user'], fuel=10000, extra='0:10000')
        (package,) = packages(c) - before
        _, info = stand(c, 'inspect', '--account', w)
        c['wallet_code'] = ['--package-id', package, '--selected-code-id', info['selected_code_id']]
    c['wallets'].append(w)

def join(c, key_path):
    new_wallet(c)
    sign = bytes.fromhex(json.load(open(key_path))['public'])
    transport = hashlib.sha256(b'demo transport key' + sign).digest()  # unused by the demo links
    code, _ = send(c, len(c['wallets']) - 1, 'node.join', (sign + transport).hex(), 1000)
    return code == 0

def advance(c):
    time.sleep(max(0, c['epoch_started'] + EPOCH_SECONDS + 1 - time.time()))
    # No owner: anyone advances, here through the first wallet.
    code, r = send(c, 0, 'node.advance', '', 0)
    assert code == 0, r
    c['epoch_started'] = time.time()

if a.cmd == 'nodes':
    sdk = a.sdk.resolve()
    out = a.out.resolve(); out.mkdir(parents=True, exist_ok=False)
    c = {'stand_bin': str(sdk / 'bin/avm-local-stand'), 'build_bin': str(sdk / 'bin/avm-contract-build'),
         'state': str(out / 'stand.state'), 'profile': str(sdk / 'profiles/wasmtime-release-profile.v1'),
         'node_registry_art': str(a.node_registry.resolve()), 'wallet_art': str(a.wallet.resolve()), 'wallets': []}
    _, init = stand(c, 'init', '--dapp-id', '15' * 32)
    c['package_owner'], c['user'] = init['identities']['package_owner'], init['identities']['user']
    # Params: currency 0, min stake 1000, penalty 100, epoch 4 s (commit 1, reveal 1),
    # committee 3, threshold 2, unbonding 1 epoch, a fresh genesis seed.
    params = le(0, 4) + le(1000, 16) + le(100, 16) + le(EPOCH_SECONDS, 4) + le(1, 4) + le(1, 4) + '030201' + os.urandom(32).hex()
    c['node_registry'] = deploy(c, c['node_registry_art'], '6e6f6465', params, c['package_owner'])
    c['epoch_started'] = time.time()
    joined = [join(c, k) for k in a.keys]
    advance(c)
    (out / 'chain.json').write_text(json.dumps(c, indent=1))
    print(json.dumps({'node_registry': c['node_registry'], 'joined': joined}))
elif a.cmd == 'hus':
    c = json.loads(a.chain.read_text())
    members = json.loads(a.committee.read_text())['members']
    committee = '02' + le(len(members), 1) + ''.join(m['key'] for m in members)
    # Bound to a test app (registry v3).
    app = b'org.example.app'
    binding = '01' + bytes([len(app)]).hex() + app.hex() + 'c5' * 32
    c['registry'] = deploy(c, a.registry, '687573', binding + committee, c['package_owner'])
    # The operators submit through a wallet (no one owns the registry).
    c['wallet'] = {'address': c['wallets'][0]}
    a.chain.write_text(json.dumps(c, indent=1))
    print(json.dumps({'registry': c['registry']}))
else:
    c = json.loads(a.chain.read_text())
    res = {}
    if a.join:
        res['joined'] = join(c, a.join)
    if a.leave is not None:
        code, _ = send(c, a.leave, 'node.leave', '', 0)
        res['left'] = code == 0
    advance(c)
    a.chain.write_text(json.dumps(c, indent=1))
    print(json.dumps(res))
