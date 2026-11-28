"""End-to-end test of the HUS record store on a fresh local stand: fill one
shard with full-size records, test every refusal, revoke and rotate, check
the stored records and commitments, and measure FUEL per operation (smallest
fuel_fee_shells that succeeds, 1 SHELL = 1M FUEL).

  python3 scripts/stand.py --sdk ~/.local/share/avm-sdk/current --out run1 [--capacity 41] [--len 24685]
"""
from pathlib import Path
import argparse, json, os, shutil, subprocess

p = argparse.ArgumentParser()
p.add_argument('--sdk', required=True, type=Path)
p.add_argument('--out', required=True, type=Path)
p.add_argument('--capacity', type=int, default=41)
p.add_argument('--len', type=int, default=24685)
a = p.parse_args()
sdk = a.sdk.expanduser().resolve()
here = Path(__file__).resolve().parents[1]
contract, core = here / 'contract', here / 'core'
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
def run(cmd, *args, keep=True):
    global n
    r = subprocess.run([str(sdk / 'bin/avm-local-stand'), cmd, *common, *map(str, args)], capture_output=True, text=True)
    n += 1
    try:
        out = json.loads(r.stdout)
    except json.JSONDecodeError:
        out = {'raw': r.stdout[-600:], 'stderr': r.stderr[-600:]}
    if keep:
        slim = {k: v for k, v in out.items() if k not in ('raw_executor_output', 'raw_state')}
        (root / f'{n:03d}-{cmd}.json').write_text(json.dumps(slim, indent=1)); (root / f'{n:03d}-{cmd}.stderr').write_text(r.stderr[-4000:])
    return r.returncode, out

code, init = run('init', '--dapp-id', '12' * 32)
owner = init['identities']['package_owner']
init_hex = subprocess.check_output([fixtures, 'init', str(a.capacity), str(a.len)], text=True).strip()
art = contract / 'target/avm'
deploy = ['--wasm', art / 'contract.wasm', '--acab', art / 'contract.acab', '--descriptor', art / 'contract.descriptor',
          '--salt-hex', '68757373', '--init-json', json.dumps('0x' + init_hex), '--owner-id', owner,
          '--block-time', 1800000000, '--created-at', 1800000000, '--expire-at', 1800003600, '--fuel-fee-shells', 1100]
code, quote = run('deploy', *deploy, '--quote-address'); address = quote.get('address')
assert address, quote
code, funded = run('fund-user', '--address', address, '--shells', 10**15)
assert code == 0, funded
code, dep = run('deploy', *deploy)
assert code == 0, dep
bodies = json.loads(subprocess.check_output([fixtures, 'bodies', address, str(a.capacity), str(a.len)], text=True))
print(json.dumps({'wasm_bytes': (art / 'contract.wasm').stat().st_size, 'address': address,
                  'capacity': a.capacity, 'record_len': a.len}), flush=True)

# Rent on the stand is per byte-second; one second per call keeps it small.
t = 1800000010
def call(method, body_hex, fee=1100):
    global t
    t += 1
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
    receipt = {k: v for k, v in out.get('receipt', {}).items() if isinstance(v, (int, str)) and len(str(v)) < 80}
    print(json.dumps({'op': label, 'fuel_M': f'{hi - 1}-{hi}', 'ok': code == 0, 'receipt': receipt}), flush=True)
    assert code == 0, out

def expect(label, method, body_hex, status, quiet=False):
    code, out = call(method, body_hex)
    got = out.get('status_code') if code != 0 else 'ok'
    if not quiet or got != status:
        print(json.dumps({'check': label, 'expected': status, 'got': got, 'pass': got == status}), flush=True)
    return got == status

def raw_state():
    _, s = run('inspect', '--account', address, keep=False)
    return bytes.fromhex(s.get('raw_state', '')), s

H, S = bodies['header_len'], bodies['slot_head']
def slot(raw, i):
    at = H + i * (S + a.len)
    return raw[at], raw[at + 1:at + 33].hex(), raw[at + 33:at + 33 + a.len].hex()

recs = bodies['records']
measure('append (first, empty shard)', 'store.append', recs[0])
ok = all(expect(f'append {i}', 'store.append', recs[i], 'ok', quiet=True) for i in range(1, a.capacity - 1))
print(json.dumps({'check': f'appends 1..{a.capacity - 2}', 'pass': ok}), flush=True)
measure(f'append (slot {a.capacity - 1}, shard full after it)', 'store.append', recs[a.capacity - 1])
expect('append to a full shard', 'store.append', recs[a.capacity], 3203)
expect('append a record one byte short', 'store.append', bodies['short_record'], 3202)

raw, info = raw_state()
count = int.from_bytes(raw[116:120], 'little')
good = all(slot(raw, i) == (0, bodies['commitments'][i], recs[i]) for i in range(a.capacity))
print(json.dumps({'check': 'count and every stored record and commitment', 'count': count, 'state_bytes': len(raw),
                  'pass': count == a.capacity and good}), flush=True)

expect('revoke with one signature (t = 2)', 'store.revoke', bodies['revoke_3_one_signature'], 3204)
measure('revoke slot 3 (full shard)', 'store.revoke', bodies['revoke_3'])
expect('revoke slot 3 again', 'store.revoke', bodies['revoke_3'], 3206)
measure('rotate to the next committee (full shard)', 'store.rotate', bodies['rotate'])
expect('revoke by the old committee after rotation', 'store.revoke', bodies['revoke_5_old_committee'], 3204)
expect('revoke by the new committee', 'store.revoke', bodies['revoke_5_new_committee'], 'ok')
raw, info = raw_state()
flags = [slot(raw, i)[0] for i in range(a.capacity)]
print(json.dumps({'check': 'exactly slots 3 and 5 revoked, records intact',
                  'pass': [i for i, f in enumerate(flags) if f] == [3, 5]
                  and all(slot(raw, i)[2] == recs[i] for i in range(a.capacity))}), flush=True)
acct = {k: v for k, v in info.items() if k.startswith('storage') or k in ('balance', 'balances', 'data_len')}
print(json.dumps({'account': acct}), flush=True)
