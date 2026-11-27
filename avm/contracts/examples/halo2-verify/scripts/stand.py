"""Build halo2-verify, deploy it on a fresh local stand, call zk.verify with
the embedded test proof (must succeed) and with a changed signal (must fail
with 2001), then find the smallest fuel_fee_shells (1 SHELL = 1,000,000
FUEL) at which the valid call succeeds.

  python3 scripts/stand.py --sdk ~/.local/share/avm-sdk/current --out run1
"""
from pathlib import Path
import argparse, json, os, subprocess

p = argparse.ArgumentParser()
p.add_argument('--sdk', required=True, type=Path)
p.add_argument('--out', required=True, type=Path)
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
    (root / f'{n:02d}-{cmd}.json').write_text(r.stdout); (root / f'{n:02d}-{cmd}.stderr').write_text(r.stderr); n += 1
    try:
        return r.returncode, json.loads(r.stdout)
    except json.JSONDecodeError:
        return r.returncode, {'raw': r.stdout[-800:], 'stderr': r.stderr[-800:]}
code, init = run('init', '--dapp-id', '11' * 32)
owner = init['identities']['package_owner']
art = project / 'target/avm'
deploy = ['--wasm', art / 'contract.wasm', '--acab', art / 'contract.acab', '--descriptor', art / 'contract.descriptor',
          '--salt-hex', '68616c6f32', '--init-json', json.dumps('0x'), '--owner-id', owner,
          '--block-time', 1800000000, '--created-at', 1800000000, '--expire-at', 1800003600, '--fuel-fee-shells', 1100]
code, quote = run('deploy', *deploy, '--quote-address'); address = quote.get('address')
assert address, quote
run('fund-user', '--address', address, '--shells', 100000000)
code, dep = run('deploy', *deploy, '--check-memory')
print(json.dumps({'deploy_memory_check': dep.get('memory_check'), 'detail': dep.get('detail')})[:3000], flush=True)
assert code == 0, dep
public = (project / 'data/public.bin').read_bytes(); proof = (project / 'data/proof.bin').read_bytes()
print(json.dumps({'wasm_bytes': (art / 'contract.wasm').stat().st_size}), flush=True)
t = 1800000010
def call(payload, fee):
    global t
    t += 3
    return run('call', '--address', address, '--method', 'zk.verify', '--args-json', json.dumps('0x' + payload.hex()),
               '--identity', 'package-owner', '--extra-currencies', '', '--block-time', t, '--created-at', t - 1,
               '--expire-at', t + 3600, '--fuel-fee-shells', fee)
code, ok = call(public + proof, 1100)
print(json.dumps({'valid_proof': {'exit': code, 'status': ok.get('status'), 'error': ok.get('error'), 'status_code': ok.get('status_code'),
                                  'stored_nullifier': ok.get('raw_state', '')[64:] == public[64:96].hex()}}), flush=True)
bad = bytearray(public); bad[3 * 32] ^= 1
code, ko = call(bytes(bad) + proof, 1100)
print(json.dumps({'changed_signal': {'exit': code, 'error': ko.get('error'), 'status_code': ko.get('status_code')}}), flush=True)
lo, hi = 0, 1100
while hi - lo > 1:
    mid = (lo + hi) // 2
    code, out = call(public + proof, mid)
    if code == 0:
        hi = mid
    else:
        lo = mid
print(json.dumps({'valid_verification_fuel_plus_memory_M': f'{hi - 1}-{hi}', 'message_cap_M': 1031.9}), flush=True)
