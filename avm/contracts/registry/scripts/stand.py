"""End-to-end test of the HUS registry contract on a fresh local stand,
through a wallet, and FUEL per operation.

The registry has no owner: its init writes an all-zero owner key, so the
network refuses every external call to it, and calls arrive as internal
messages from an operator's wallet (the SDK's example wallet here). Each
positive call is checked by its status in the wallet's callback and by the
registry's state afterwards. FUEL is the smallest fuel reserve the wallet
must forward for the call to succeed (1 SHELL = 1M FUEL), found on a
snapshot of the stand state so the measured call isn't consumed.

  python3 scripts/stand.py --sdk ~/.local/share/avm-sdk/current --out run1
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
halo2_data = here.parent / 'examples/halo2-verify/data'
root = a.out.resolve(); root.mkdir(parents=True, exist_ok=False)
env = os.environ.copy(); env['RUSTUP_TOOLCHAIN'] = '1.99.1'
for name, prog in [('CARGO', 'cargo'), ('RUSTC', 'rustc')]:
    env[name] = subprocess.check_output(['rustup', 'which', '--toolchain', '1.99.1', prog], text=True).strip()
wallet_src = root / 'wallet'
shutil.copytree(sdk / 'examples/wallet', wallet_src, ignore=shutil.ignore_patterns('target'))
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

t = 1800000000
times = lambda: ['--block-time', t, '--created-at', t, '--expire-at', t + 3600]
_, init = run('init', '--dapp-id', '11' * 32)
ids = init['identities']

# The registry (deployed by the package owner, who gets no key over it).
init_hex = subprocess.check_output([fixtures, 'init'], text=True).strip()
art = contract / 'target/avm'
dep = ['--wasm', art / 'contract.wasm', '--acab', art / 'contract.acab', '--descriptor', art / 'contract.descriptor',
       '--salt-hex', '687573', '--init-json', json.dumps('0x' + init_hex), '--owner-id', ids['package_owner'],
       *times(), '--fuel-fee-shells', 1100]
_, q = run('deploy', *dep, '--quote-address'); address = q['address']
run('fund-user', '--address', address, '--shells', 10**12)
code, out = run('deploy', *dep); assert code == 0, out
bodies = json.loads(subprocess.check_output([fixtures, 'bodies', address, str(halo2_data)], text=True))

# An operator's wallet.
wart = wallet_src / 'target/avm'
wd = ['--wasm', wart / 'contract.wasm', '--acab', wart / 'contract.acab', '--descriptor', wart / 'contract.descriptor',
      '--salt-hex', '01', '--init-json', 'null', '--owner-id', ids['user'], *times(), '--fuel-fee-shells', 10000]
_, q = run('deploy', *wd, '--quote-address'); wallet = q['address']
run('fund-user', '--address', wallet, '--shells', 10**10)
code, out = run('deploy', *wd); assert code == 0, out
print(json.dumps({'wasm_bytes': (art / 'contract.wasm').stat().st_size, 'address': address, 'wallet': wallet}), flush=True)

le = lambda v, k: v.to_bytes(k, 'little').hex()
def send(method, body_hex, fuel=2000):
    """The wallet sends `method` with an ABI bytes body, forwarding `fuel` (M FUEL)."""
    global t
    t += 3
    payload = le(len(body_hex) // 2, 4) + body_hex
    args = address.replace(':', '') + le(METHOD[method], 8) + le(fuel, 16) + '01' + le(0, 1) + payload
    return run('call', '--address', wallet, '--method', 'wallet.send', '--args-json', json.dumps('0x' + args),
               '--identity', 'user', '--extra-currencies', '', *times(), '--fuel-fee-shells', 100000)

def status_of(out):
    """The registry's status code, from the wallet.callback event (0 = ok)."""
    ev = (out.get('events') or [''])[0]
    tag = '7374617475735f636f6465'
    if tag not in ev:
        return None
    v = ev.split(tag, 1)[1][26:42] + '0' * 16
    return int.from_bytes(bytes.fromhex(v[:16]), 'little')

def check(label, ok, **extra):
    print(json.dumps({'check': label, 'pass': bool(ok), **extra}), flush=True)

def reg_state():
    _, s = run('inspect', '--account', address)
    return bytes.fromhex(s.get('raw_state', ''))

def snapshot():
    keep = root / 'snapshot'
    if keep.exists():
        shutil.rmtree(keep) if keep.is_dir() else keep.unlink()
    (shutil.copytree if state.is_dir() else shutil.copy2)(state, keep)
    return keep

def restore(keep):
    shutil.rmtree(state) if state.is_dir() else state.unlink()
    (shutil.copytree if keep.is_dir() else shutil.copy2)(keep, state)

def measure(label, method, body_hex, changed):
    """FUEL bracket for a call that must succeed, then the call itself, and
    its postcondition `changed(before, after)` on the registry's state."""
    keep = snapshot()
    lo, hi = 0, 2000
    while hi - lo > 1:
        mid = (lo + hi) // 2
        _, out = send(method, body_hex, mid)
        if status_of(out) == 0:
            hi = mid
        else:
            lo = mid
        restore(keep)
    before = reg_state()
    _, out = send(method, body_hex)
    after = reg_state()
    ok = status_of(out) == 0 and changed(before, after)
    print(json.dumps({'op': label, 'fuel_M': f'{hi - 1}-{hi}', 'ok': ok}), flush=True)
    assert ok, out

def expect(label, method, body_hex, want, changed=None):
    before = reg_state()
    _, out = send(method, body_hex)
    after = reg_state()
    got = status_of(out)
    ok = got == want and (changed(before, after) if changed else (want == 0 or before == after))
    check(label, ok, expected=want, got=got)

# Enrolments, sign-ups and revocations append to the registry's log.
grew = lambda b, a: len(a) > len(b)

check('owner key slot is all zero', reg_state()[:32] == bytes(32))
code, out = run('call', '--address', address, '--method', 'registry.enroll', '--args-json', json.dumps('0x' + bodies['enroll'][0]),
                '--identity', 'package-owner', '--extra-currencies', '', *times(), '--fuel-fee-shells', 1100)
check('an external call is refused, even from the deployer', code != 0 and 'AccountKeyNotAllowed' in json.dumps(out), got=out.get('status_code', out.get('error')))

measure('enroll (first), from the wallet', 'registry.enroll', bodies['enroll'][0], grew)
for i in range(1, 8):
    expect(f'enroll {i}', 'registry.enroll', bodies['enroll'][i], 0, grew)
measure('enroll (9th)', 'registry.enroll', bodies['enroll'][8], grew)
def root_is(hexroot):
    return bytes.fromhex(hexroot) in reg_state()
check('root after 9 = proof tree root', root_is(bodies['root_after_9']))
expect('enroll with one signature (t = 2)', 'registry.enroll', bodies['enroll_one_signature'], 3103)
expect('enroll replaying an old index', 'registry.enroll', bodies['enroll_replayed_index'], 3103)
expect('enroll a duplicate commitment', 'registry.enroll', bodies['enroll_duplicate'], 3104)
expect('signup with a changed signal', 'registry.signup', bodies['signup_forged_signal'], 3112)
measure('signup (Halo2 proof verified on chain)', 'registry.signup', bodies['signup'], grew)
expect('signup again (same nullifier)', 'registry.signup', bodies['signup'], 3111)
measure('revoke leaf 3', 'registry.revoke', bodies['revoke_3'], grew)
expect('enroll after revoke', 'registry.enroll', bodies['enroll_after_revoke'], 0, grew)
check('root after revoke + enroll', root_is(bodies['root_after_revoke']))
expect('rotate to a committee listing a key twice', 'registry.rotate', bodies['rotate_duplicate_keys'], 3100)
new_keys = bytes.fromhex(bodies['rotate'])[2:2 + 96]
measure('rotate to a new committee', 'registry.rotate', bodies['rotate'], lambda b, a: new_keys in a and new_keys not in b)
expect('enroll by the old committee after rotation', 'registry.enroll', bodies['enroll_by_old_committee'], 3103)
expect('enroll by the new committee', 'registry.enroll', bodies['enroll_by_new_committee'], 0, grew)
