"""Deploy poseidon-bench on a fresh local stand and call bench.nodes with
n = 0 (test vector), 1, 2, 3, 4, 6. Prints, per call, success or the
status code and the FUEL the receipt reports.

  python3 scripts/stand.py --sdk ~/.local/share/avm-sdk/current --out run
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
          '--salt-hex', '706f736569646f6e', '--init-json', json.dumps('0x'), '--owner-id', owner,
          '--block-time', 1800000000, '--created-at', 1800000000, '--expire-at', 1800003600, '--fuel-fee-shells', 1000]
code, quote = run('deploy', *deploy, '--quote-address'); address = quote['address']
run('fund-user', '--address', address, '--shells', 10000000)
code, dep = run('deploy', *deploy)
assert code == 0, dep
print(json.dumps({'wasm_bytes': (art / 'contract.wasm').stat().st_size}))
for i, nodes in enumerate([0, 1, 2, 3, 4, 6]):
    t = 1800000010 + 4 * i
    code, out = run('call', '--address', address, '--method', 'bench.nodes', '--args-json', json.dumps('0x' + f'{nodes:02x}'),
                    '--identity', 'package-owner', '--extra-currencies', '', '--block-time', t, '--created-at', t - 1,
                    '--expire-at', t + 3600, '--fuel-fee-shells', 100000)
    receipt = out.get('receipt', {}) if isinstance(out, dict) else {}
    fuel = {k: v for k, v in (receipt.items() if isinstance(receipt, dict) else []) if 'fuel' in k.lower()}
    print(json.dumps({'nodes': nodes, 'exit': code, 'error': out.get('error'), 'status': out.get('status_code'),
                      'fuel': fuel or None}))
