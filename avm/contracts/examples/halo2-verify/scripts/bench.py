"""After stand.py: price verification stages with zk.bench (set:stage cases, set
0 = k 13, 1 = k 15) by finding the smallest fuel_fee_shells (1 SHELL = 1M FUEL)
at which each succeeds.

  python3 scripts/bench.py --sdk ~/.local/share/avm-sdk/current --run run1
"""
from pathlib import Path
import argparse, json, subprocess

p = argparse.ArgumentParser()
p.add_argument('--sdk', required=True, type=Path)
p.add_argument('--run', required=True, type=Path)
p.add_argument('--cases', default='0:0,0:1,0:2,0:3,0:4,1:1,1:3')
a = p.parse_args()
sdk = a.sdk.expanduser().resolve(); run_dir = a.run.resolve()
project = Path(__file__).resolve().parents[1]
common = ['--state', str(run_dir / 'stand.state'), '--wasmtime-profile', str(sdk / 'profiles/wasmtime-release-profile.v1')]
address = json.loads((run_dir / '01-deploy.json').read_text())['address']
payloads = [(project / d / 'public.bin').read_bytes() + (project / d / 'proof.bin').read_bytes() for d in ('data', 'data15')]
t = 1800005000
def call(case, fee):
    global t
    t += 3
    s, stage = case
    body = bytes([s, stage]) + payloads[s]
    r = subprocess.run([str(sdk / 'bin/avm-local-stand'), 'call', *common, '--address', address, '--method', 'zk.bench',
                        '--args-json', json.dumps('0x' + body.hex()), '--identity', 'package-owner', '--extra-currencies', '',
                        '--block-time', str(t), '--created-at', str(t - 1), '--expire-at', str(t + 3600),
                        '--fuel-fee-shells', str(fee)], capture_output=True, text=True)
    return r.returncode == 0, r.stdout[-400:]
names = {0: 'nothing', 1: 'read key (stored repr)', 2: 'read key (computed repr)', 3: 'verify (stored repr)', 4: 'verify (computed repr)',
         5: 'pairing check (2 pairs)', 6: 'MSM, 50 points', 7: '50 point decompressions', 8: '1000 Fq muls', 9: '1000 Fr muls'}
for case in [tuple(map(int, c.split(':'))) for c in a.cases.split(',')]:
    label = f"k={13 if case[0] == 0 else 15} {names[case[1]]}"
    ok, out = call(case, 1100)
    if not ok:
        print(json.dumps({'case': label, 'fails_at_cap': out})); continue
    lo, hi = 0, 1100
    while hi - lo > 1:
        mid = (lo + hi) // 2
        ok, _ = call(case, mid)
        lo, hi = (lo, mid) if ok else (mid, hi)
    print(json.dumps({'case': label, 'fuel_M': f'{hi - 1}-{hi}'}), flush=True)
