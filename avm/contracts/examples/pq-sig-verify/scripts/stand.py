"""Build pq-sig-verify, deploy it on a fresh local stand, and for each
embedded signature: verify it (must succeed), verify it with one byte
changed (must fail), and find the smallest fuel_fee_shells (1 SHELL =
1,000,000 FUEL) at which the valid call succeeds. Then the SHA-256
precompile against SHA-256 in plain WASM.

  python3 scripts/stand.py --sdk ~/.local/share/avm-sdk/current --out run1
"""
from pathlib import Path
import argparse, json, os, subprocess

p = argparse.ArgumentParser()
p.add_argument('--sdk', required=True, type=Path)
p.add_argument('--out', required=True, type=Path)
p.add_argument('--quick', action='store_true', help='validity checks only, no FUEL brackets')
p.add_argument('--schemes', type=int, nargs='*', help='only these schemes')
a = p.parse_args()
sdk = a.sdk.expanduser().resolve()
project = Path(__file__).resolve().parents[1]
root = a.out.resolve(); root.mkdir(parents=True, exist_ok=False)
env = os.environ.copy(); env['RUSTUP_TOOLCHAIN'] = '1.99.1'
for name, prog in [('CARGO', 'cargo'), ('RUSTC', 'rustc')]:
    env[name] = subprocess.check_output(['rustup', 'which', '--toolchain', '1.99.1', prog], text=True).strip()
with (root / 'build.log').open('w') as log:
    subprocess.run([str(sdk / 'bin/avm-contract-build'), 'build', '--manifest-path', str(project / 'Cargo.toml')],
                   env=env, stdout=log, stderr=subprocess.STDOUT, check=True)
common = ['--state', str(root / 'stand.state'), '--wasmtime-profile', str(sdk / 'profiles/wasmtime-release-profile.v1')]
n = 0
def run(cmd, *args):
    global n
    r = subprocess.run([str(sdk / 'bin/avm-local-stand'), cmd, *common, *map(str, args)], capture_output=True, text=True)
    (root / f'{n:03d}-{cmd}.json').write_text(r.stdout); (root / f'{n:03d}-{cmd}.stderr').write_text(r.stderr); n += 1
    try:
        return r.returncode, json.loads(r.stdout)
    except json.JSONDecodeError:
        return r.returncode, {'raw': r.stdout[-800:], 'stderr': r.stderr[-800:]}
code, init = run('init', '--dapp-id', '11' * 32)
owner = init['identities']['package_owner']
art = project / 'target/avm'
deploy = ['--wasm', art / 'contract.wasm', '--acab', art / 'contract.acab', '--descriptor', art / 'contract.descriptor',
          '--salt-hex', '7071736967', '--init-json', json.dumps('0x'), '--owner-id', owner,
          '--block-time', 1800000000, '--created-at', 1800000000, '--expire-at', 1800003600, '--fuel-fee-shells', 1100]
code, quote = run('deploy', *deploy, '--quote-address'); address = quote.get('address')
assert address, quote
run('fund-user', '--address', address, '--shells', 100000000)
code, dep = run('deploy', *deploy, '--check-memory')
print(json.dumps({'deploy_memory_check': dep.get('memory_check'), 'detail': dep.get('detail')})[:3000], flush=True)
assert code == 0, dep
print(json.dumps({'wasm_bytes': (art / 'contract.wasm').stat().st_size}), flush=True)
t = 1800000010
def call(method, payload, fee):
    global t
    t += 3
    # The CLI encodes a `bytes` argument with its own length prefix.
    return run('call', '--address', address, '--method', method, '--args-json', json.dumps('0x' + payload.hex()),
               '--identity', 'package-owner', '--extra-currencies', '', '--block-time', t, '--created-at', t - 1,
               '--expire-at', t + 3600, '--fuel-fee-shells', fee)
def bracket(method, payload, hi=1100):
    lo = 0
    while hi - lo > 1:
        mid = (lo + hi) // 2
        code, out = call(method, payload, mid)
        if code == 0:
            hi = mid
        else:
            lo = mid
    return f'{hi - 1}-{hi}'
names = ['Ed25519 (precompile)', 'ML-DSA-44', 'ML-DSA-65', 'SLH-DSA-SHA2-128s', 'SLH-DSA-SHAKE-128s', 'SLH-DSA-SHA2-128f',
         'SLH-DSA-SHA2-128s, hus verifier, SHA-256 precompile', 'SLH-DSA-SHA2-128s, hus verifier, SHA-256 in WASM']
sig_len = [64, 2420, 3309, 7856, 7856, 17088, 7856, 7856]
arg = lambda s, at, mask: bytes([s]) + at.to_bytes(4, 'little') + bytes([mask])
for s, name in enumerate(names):
    if a.schemes and s not in a.schemes:
        continue
    code, ok = call('pq.verify', arg(s, 0, 0), 1100)
    # The hus verifier: R, a FORS secret, a FORS path, the first and last
    # hypertree layers, and the middle.
    spots = (0, 16, 40, 2928, 3500, sig_len[s] // 2, sig_len[s] - 1) if s >= 6 else (0, sig_len[s] // 2, sig_len[s] - 1)
    bad = [call('pq.verify', arg(s, at, 1), 1100) for at in spots]
    if a.quick:
        print(json.dumps({'scheme': name, 'valid': code == 0, 'status_code': ok.get('status_code'), 'charged': ok.get('receipt', {}).get('charged_shells')}), flush=True)
        continue
    print(json.dumps({'scheme': name, 'valid': code == 0, 'tampered_rejected': [c != 0 and o.get('status_code') == 2001 for c, o in bad],
                      'fuel_M': bracket('pq.verify', arg(s, 0, 0)) if code == 0 else None}), flush=True)
if a.quick or a.schemes:
    raise SystemExit
for n in (0, 1000, 4000):
    print(json.dumps({'sha256_calls': n, 'precompile_M': bracket('pq.sha256', n.to_bytes(4, 'little')),
                      'wasm_M': bracket('pq.sha256_wasm', n.to_bytes(4, 'little'))}), flush=True)
print(json.dumps({'noop_M': bracket('pq.noop', b''), 'noop_with_17KB_message_M': bracket('pq.noop', bytes(17088))}), flush=True)
