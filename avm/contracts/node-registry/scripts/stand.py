"""End-to-end test of the NotJustDex node registry on a fresh local stand.

Five node accounts and one app account are SDK example wallets: they stake,
commit, reveal, pay fees and withdraw through internal messages that carry
value, as on the network.

  python3 scripts/stand.py --sdk <SDK 0.6.6 dir> --out run1
"""
from pathlib import Path
import argparse, json, os, shutil, subprocess

p = argparse.ArgumentParser()
p.add_argument('--sdk', required=True, type=Path)
p.add_argument('--out', required=True, type=Path)
a = p.parse_args()
sdk = a.sdk.expanduser().resolve()
here = Path(__file__).resolve().parents[1]
contract, core = here / 'contract', here / 'core'
root = a.out.resolve(); root.mkdir(parents=True, exist_ok=False)
env = os.environ.copy(); env['RUSTUP_TOOLCHAIN'] = '1.99.1'
for name, prog in [('CARGO', 'cargo'), ('RUSTC', 'rustc')]:
    env[name] = subprocess.check_output(['rustup', 'which', '--toolchain', '1.99.1', prog], text=True).strip()
wallet_src = root / 'wallet'
shutil.copytree(sdk / 'examples/wallet', wallet_src, ignore=shutil.ignore_patterns('target'))
# The example finds the SDK crate by a path relative to the SDK's own tree:
# point the copy at the SDK being tested.
wt = wallet_src / 'Cargo.toml'
wt.write_text(wt.read_text().replace('"../../crates/', '"' + str(sdk / 'crates') + '/'))
build = str(sdk / 'bin/avm-contract-build')
with (root / 'build.log').open('w') as log:
    for manifest in [contract / 'Cargo.toml', wallet_src / 'Cargo.toml']:
        subprocess.run([build, 'build', '--manifest-path', str(manifest)], env=env, stdout=log, stderr=subprocess.STDOUT, check=True)
    subprocess.run(['cargo', 'build', '--release', '--example', 'fixtures', '--manifest-path', str(core / 'Cargo.toml')],
                   env=env, stdout=log, stderr=subprocess.STDOUT, check=True)
fixtures = str(core / 'target/release/examples/fixtures')
abi = json.loads(subprocess.check_output([build, 'abi', '--acab', str(contract / 'target/avm/contract.acab'), '--json'], text=True))
METHOD = {m['name']: int(m['method_id'], 16) for m in abi['methods']}
RECEIVE = 0x545c8dab459b5349

state = root / 'stand.state'
common = ['--state', str(state), '--wasmtime-profile', str(sdk / 'profiles/wasmtime-release-profile.v1')]
n = 0
def run(cmd, *args):
    global n
    r = subprocess.run([str(sdk / 'bin/avm-local-stand'), cmd, *common, *map(str, args)], capture_output=True, text=True)
    n += 1
    try:
        out = json.loads(r.stdout)
    except json.JSONDecodeError:
        out = {'raw': r.stdout[-600:], 'stderr': r.stderr[-600:]}
    (root / f'{n:03d}-{cmd}.json').write_text(json.dumps({k: v for k, v in out.items() if k != 'raw_state'}, indent=1))
    return r.returncode, out

T0 = 1800000000
t = T0
_, init = run('init', '--dapp-id', '13' * 32)
ids = init['identities']
times = lambda: ['--block-time', t, '--created-at', t, '--expire-at', t + 3600]

# The node registry. Its init writes a zero owner key whatever the deploy
# names, so no one owns it.
art = contract / 'target/avm'
init_hex = subprocess.check_output([fixtures, 'init'], text=True).strip()
dep = ['--wasm', art / 'contract.wasm', '--acab', art / 'contract.acab', '--descriptor', art / 'contract.descriptor',
       '--salt-hex', '6e6f6465', '--init-json', json.dumps('0x' + init_hex), '--owner-id', ids['package_owner'],
       *times(), '--fuel-fee-shells', 1100]
_, q = run('deploy', *dep, '--quote-address'); reg = q['address']
run('fund-user', '--address', reg, '--shells', 10**12)
code, out = run('deploy', *dep); assert code == 0, out
bodies = json.loads(subprocess.check_output([fixtures, 'bodies', reg], text=True))

# Wallets: nodes 0..4, then the app. Each holds SHELL and 10,000 of currency 0.
wart = wallet_src / 'target/avm'
wallets = []
def packages():
    _, s = run('inspect')
    return {e['key'][2:] for e in s.get('registry_entries', []) if e['key'].startswith('01')}
before = packages()
code_args = ['--wasm', wart / 'contract.wasm', '--acab', wart / 'contract.acab', '--descriptor', wart / 'contract.descriptor']
for k in range(6):
    wd = [*code_args, '--salt-hex', f'{k + 1:02x}', '--init-json', 'null', '--owner-id', ids['user'], *times(),
          '--fuel-fee-shells', 10000]
    _, q = run('deploy', *wd, '--quote-address')
    run('fund-user', '--address', q['address'], '--shells', 10**10, '--extra-currencies', '0:10000')
    code, out = run('deploy', *wd); assert code == 0, out
    wallets.append(q['address'])
    if k == 0:
        # Later wallets reuse the published code: its package and selection.
        (package,) = packages() - before
        _, w0 = run('inspect', '--account', q['address'])
        code_args = ['--package-id', package, '--selected-code-id', w0['selected_code_id']]
print(json.dumps({'registry': reg, 'wasm_bytes': (art / 'contract.wasm').stat().st_size, 'wallets': len(wallets)}), flush=True)

le = lambda v, k: v.to_bytes(k, 'little').hex()
def send(k, method, payload_hex='', value=0, fuel=1000):
    """Wallet k sends `method` with an ABI bytes payload and `value` of currency 0."""
    global t
    t += 1
    payload = (le(len(payload_hex) // 2, 4) + payload_hex) if payload_hex else ''
    extra = (le(1, 1) + le(0, 4) + le(value, 16)) if value else le(0, 1)
    args = reg.replace(':', '') + le(METHOD[method], 8) + le(fuel, 16) + '01' + extra + payload
    return run('call', '--address', wallets[k], '--method', 'wallet.send', '--args-json', json.dumps('0x' + args),
               '--identity', 'user', '--extra-currencies', '', *times(), '--fuel-fee-shells', 100000)

def status_of(out):
    """The registry's status code, from the wallet.callback event."""
    ev = (out.get('events') or [''])[0]
    tag = '7374617475735f636f6465'
    if tag not in ev:
        return None
    v = ev.split(tag, 1)[1][26:42] + '0' * 16
    return int.from_bytes(bytes.fromhex(v[:16]), 'little')

def external(method, body_hex, fee=1100):
    global t
    t += 1
    return run('call', '--address', reg, '--method', method, '--args-json', json.dumps('0x' + body_hex),
               '--identity', 'package-owner', '--extra-currencies', '', *times(), '--fuel-fee-shells', fee)

def check(label, ok, **extra):
    print(json.dumps({'check': label, 'pass': bool(ok), **extra}), flush=True)

def expect(label, out, want):
    got = status_of(out)
    check(label, got == want, expected=want, got=got)

H, NL = bodies['header_len'], bodies['node_len']
def reg_state():
    _, s = run('inspect', '--account', reg)
    return bytes.fromhex(s.get('raw_state', ''))
def u(b, o, k):
    return int.from_bytes(b[o:o + k], 'little')
def node(s, i):
    at = H + i * NL
    return {'stake': u(s, at + 128, 16), 'rewards': u(s, at + 144, 16), 'status': s[at + 160]}
def committee(s):
    return u(s, 88, 8), [u(s, 172 + 4 * k, 4) for k in range(u(s, 104, 4))]

# Joining.
_, out = send(0, 'node.join', bodies['joins'][0], value=500)
expect('join with too little stake', out, 3303)
for i, stake in enumerate([4000, 1000, 1000, 1000, 1000]):
    _, out = send(i, 'node.join', bodies['joins'][i], value=stake)
    expect(f'node {i} joins with {stake}', out, 0)
_, out = send(0, 'node.join', bodies['joins'][0], value=1000)
expect('the same account joins twice', out, 3304)
code, out = external('node.join', bodies['joins'][0])
check('no owner: the network refuses any external call', code != 0 and 'AccountKeyNotAllowed' in json.dumps(out), got=str(out)[:160])
check('the owner key slot is zero', reg_state()[:32] == bytes(32))
s = reg_state()
check('stakes recorded', [node(s, i)['stake'] for i in range(5)] == [4000, 1000, 1000, 1000, 1000])

# Epoch 0: everyone commits; node 4 withholds its reveal.
t = T0 + 10
for i in range(5):
    _, out = send(i, 'node.commit', bodies['commits'][0][i])
    expect(f'node {i} commits', out, 0)
_, out = send(0, 'node.reveal', bodies['reveals'][0][0])
expect('a reveal during the commit window', out, 3308)
t = T0 + 50
_, out = send(1, 'node.reveal', bodies['reveals'][0][2])
expect('a reveal that does not match', out, 3309)
for i in range(4):
    _, out = send(i, 'node.reveal', bodies['reveals'][0][i])
    expect(f'node {i} reveals', out, 0)
# `advance` and `slash` are open to anyone: here the app's wallet.
_, out = send(5, 'node.advance')
expect('advance before the epoch ends', out, 3310)
t = T0 + 101
_, out = send(5, 'node.advance')
expect('advance (epoch 0 -> 1), from a wallet', out, 0)
s = reg_state()
epoch, members = committee(s)
check('committee of 3 distinct nodes', epoch == 1 and len(set(members)) == 3, members=members)
check('withheld reveal cost 100', node(s, 4)['stake'] == 900, stake=node(s, 4)['stake'])

# The app pays fees; epoch 1 runs; the committee shares them.
_, out = send(5, 'node.pay_fee', '', value=3000)
expect('app pays 3,000 in fees', out, 0)
start = t
t = start + 5
for i in range(5):
    send(i, 'node.commit', bodies['commits'][1][i])
t = start + 45
for i in range(5):
    send(i, 'node.reveal', bodies['reveals'][1][i])
t = start + 101
_, out = send(5, 'node.advance')
expect('advance (epoch 1 -> 2)', out, 0)
s = reg_state()
rewards = [node(s, i)['rewards'] for i in range(5)]
paid = sorted(r for r in rewards if r)
# 3,000 in fees plus epoch 0's 100 penalty: 1,033 each, 1 left in the pool.
check('the epoch-1 committee shares fees and the deferred penalty', len(paid) == 3 and set(paid) == {1033}
      and sorted(i for i, r in enumerate(rewards) if r) == sorted(members), rewards=rewards, committee_of_epoch_1=members)

# Withdraw rewards to the member's wallet.receive.
w = next(i for i, r in enumerate(rewards) if r)
_, out = send(w, 'node.withdraw', le(RECEIVE, 8))
expect(f'node {w} withdraws its rewards', out, 0)
s = reg_state()
check('rewards now zero', node(s, w)['rewards'] == 0)
_, out = send(w, 'node.withdraw', le(RECEIVE, 8))
expect('withdrawing again', out, 3311)

# Slashing.
_, out = send(5, 'node.slash', bodies['slash_wrong_node'])
expect('evidence blamed on the wrong node is refused', out, 3312)
_, out = send(5, 'node.slash', bodies['slash_node_1'])
expect('double-signing node 1 is slashed', out, 0)
s = reg_state()
check('node 1: status slashed, stake 0', node(s, 1)['status'] == 3 and node(s, 1)['stake'] == 0)
check('node 1 is out of the committee', 1 not in committee(s)[1], committee=committee(s)[1])
_, out = send(1, 'node.top_up', '', value=1000)
expect('a slashed node cannot top up', out, 3307)
print(json.dumps({'state_bytes': len(s), 'pool': u(s, 108, 16), 'burned': u(s, 124, 16)}), flush=True)
