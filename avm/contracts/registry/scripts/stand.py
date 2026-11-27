"""End-to-end test of the HUS registry contract on a fresh local stand, and
FUEL per operation (smallest fuel_fee_shells that succeeds, 1 SHELL = 1M FUEL,
found on a snapshot of the stand state so the measured call isn't consumed).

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
with (root / 'build.log').open('w') as log:
    subprocess.run([str(sdk / 'bin/avm-contract-build'), 'build', '--manifest-path', str(contract / 'Cargo.toml')],
                   env=env, stdout=log, stderr=subprocess.STDOUT, check=True)
    subprocess.run(['cargo', 'build', '--release', '--example', 'fixtures', '--manifest-path', str(core / 'Cargo.toml')],
                   env=env, stdout=log, stderr=subprocess.STDOUT, check=True)
fixtures = str(core / 'target/release/examples/fixtures')
state = root / 'stand.state'
common = ['--state', str(state), '--wasmtime-profile', str(sdk / 'profiles/wasmtime-release-profile.v1')]
n = 0
def run(cmd, *args):
    global n
    r = subprocess.run([str(sdk / 'bin/avm-local-stand'), cmd, *common, *map(str, args)], capture_output=True, text=True)
    (root / f'{n:03d}-{cmd}.json').write_text(r.stdout); (root / f'{n:03d}-{cmd}.stderr').write_text(r.stderr); n += 1
    try:
        return r.returncode, json.loads(r.stdout)
    except json.JSONDecodeError:
        return r.returncode, {'raw': r.stdout[-600:], 'stderr': r.stderr[-600:]}

code, init = run('init', '--dapp-id', '11' * 32)
owner = init['identities']['package_owner']
init_hex = subprocess.check_output([fixtures, 'init'], text=True).strip()
art = contract / 'target/avm'
deploy = ['--wasm', art / 'contract.wasm', '--acab', art / 'contract.acab', '--descriptor', art / 'contract.descriptor',
          '--salt-hex', '687573', '--init-json', json.dumps('0x' + init_hex), '--owner-id', owner,
          '--block-time', 1800000000, '--created-at', 1800000000, '--expire-at', 1800003600, '--fuel-fee-shells', 1100]
code, quote = run('deploy', *deploy, '--quote-address'); address = quote.get('address')
assert address, quote
run('fund-user', '--address', address, '--shells', 1000000000)
code, dep = run('deploy', *deploy)
assert code == 0, dep
bodies = json.loads(subprocess.check_output([fixtures, 'bodies', address, str(halo2_data)], text=True))
print(json.dumps({'wasm_bytes': (art / 'contract.wasm').stat().st_size, 'address': address}), flush=True)

t = 1800000010
def call(method, body_hex, fee=1100):
    global t
    t += 3
    return run('call', '--address', address, '--method', method, '--args-json', json.dumps('0x' + body_hex),
               '--identity', 'package-owner', '--extra-currencies', '', '--block-time', t, '--created-at', t - 1,
               '--expire-at', t + 3600, '--fuel-fee-shells', fee)

def snapshot():
    keep = root / 'snapshot'
    if keep.exists():
        shutil.rmtree(keep) if keep.is_dir() else keep.unlink()
    (shutil.copytree if state.is_dir() else shutil.copy2)(state, keep)
    return keep

def restore(keep):
    shutil.rmtree(state) if state.is_dir() else state.unlink()
    (shutil.copytree if keep.is_dir() else shutil.copy2)(keep, state)

def measure(label, method, body_hex):
    """FUEL bracket for a call that must succeed, then the call itself."""
    keep = snapshot()
    lo, hi = 0, 1100
    while hi - lo > 1:
        mid = (lo + hi) // 2
        code, _ = call(method, body_hex, mid)
        if code == 0:
            hi = mid
            restore(keep)
        else:
            lo = mid
    code, out = call(method, body_hex)
    print(json.dumps({'op': label, 'fuel_M': f'{hi - 1}-{hi}', 'ok': code == 0}), flush=True)
    assert code == 0, out

def expect(label, method, body_hex, status):
    code, out = call(method, body_hex)
    got = out.get('status_code') if code != 0 else 'ok'
    print(json.dumps({'check': label, 'expected': status, 'got': got, 'pass': got == status}), flush=True)

def state_root():
    _, s = run('inspect', '--account', address)
    raw = s.get('raw_state', '')
    return raw[88 * 2:120 * 2]

measure('enroll (first)', 'registry.enroll', bodies['enroll'][0])
for i in range(1, 8):
    expect(f'enroll {i}', 'registry.enroll', bodies['enroll'][i], 'ok')
measure('enroll (9th)', 'registry.enroll', bodies['enroll'][8])
print(json.dumps({'check': 'root after 9 = proof tree root', 'pass': state_root() == bodies['root_after_9']}), flush=True)
expect('enroll with one signature (t = 2)', 'registry.enroll', bodies['enroll_one_signature'], 3103)
expect('enroll replaying an old index', 'registry.enroll', bodies['enroll_replayed_index'], 3103)
expect('enroll a duplicate commitment', 'registry.enroll', bodies['enroll_duplicate'], 3104)
expect('signup with a changed signal', 'registry.signup', bodies['signup_forged_signal'], 3112)
measure('signup (Halo2 proof verified on chain)', 'registry.signup', bodies['signup'])
expect('signup again (same nullifier)', 'registry.signup', bodies['signup'], 3111)
measure('revoke leaf 3', 'registry.revoke', bodies['revoke_3'])
expect('enroll after revoke', 'registry.enroll', bodies['enroll_after_revoke'], 'ok')
print(json.dumps({'check': 'root after revoke + enroll', 'pass': state_root() == bodies['root_after_revoke']}), flush=True)
