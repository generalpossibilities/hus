"""After stand.py has built and deployed, find for each n the smallest
fuel_fee_shells (1 SHELL = 1,000,000 FUEL) with which bench.nodes(n)
succeeds: that brackets fuel_used + memory payment to within 1M FUEL.

  python3 scripts/measure.py --sdk ~/.local/share/avm-sdk/current --run run1
"""
from pathlib import Path
import argparse, json, subprocess

p = argparse.ArgumentParser()
p.add_argument('--sdk', required=True, type=Path)
p.add_argument('--run', required=True, type=Path)
a = p.parse_args()
sdk = a.sdk.expanduser().resolve(); run_dir = a.run.resolve()
common = ['--state', str(run_dir / 'stand.state'), '--wasmtime-profile', str(sdk / 'profiles/wasmtime-release-profile.v1')]
address = json.loads((run_dir / '01-deploy.json').read_text())['address']
t = 1800001000

def call(nodes, fee):
    global t
    t += 3
    r = subprocess.run([str(sdk / 'bin/avm-local-stand'), 'call', *common, '--address', address, '--method', 'bench.nodes',
                        '--args-json', json.dumps('0x' + f'{nodes:02x}'), '--identity', 'package-owner', '--extra-currencies', '',
                        '--block-time', str(t), '--created-at', str(t - 1), '--expire-at', str(t + 3600),
                        '--fuel-fee-shells', str(fee)], capture_output=True, text=True)
    try:
        out = json.loads(r.stdout)
    except json.JSONDecodeError:
        out = {'raw': r.stdout[-300:], 'stderr': r.stderr[-300:]}
    return r.returncode == 0, out

for nodes in [0, 1, 2, 4, 8, 20]:
    lo, hi = 0, 1100  # fee lo fails (or is 0), fee hi succeeds
    ok, out = call(nodes, hi)
    if not ok:
        print(json.dumps({'nodes': nodes, 'fails_even_at_cap': out.get('status_code'), 'detail': {k: out.get(k) for k in ('error', 'fuel_used', 'fuel_budget', 'message')}}))
        continue
    last_fail = None
    while hi - lo > 1:
        mid = (lo + hi) // 2
        ok, out = call(nodes, mid)
        if ok:
            hi = mid
        else:
            lo = mid
            last_fail = out
    detail = {k: last_fail.get(k) for k in ('status_code', 'error', 'fuel_used', 'fuel_budget')} if last_fail else None
    print(json.dumps({'nodes': nodes, 'min_fee_shells': hi, 'fuel_used_plus_memory_M': f'{hi - 1}-{hi}', 'last_failure': detail}))
