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
coin_src = here.parent / 'examples/hus-consumer/contract'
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
    def make(manifest, **extra):
        subprocess.run([build, 'build', '--manifest-path', str(manifest)], env={**env, **extra}, stdout=log, stderr=subprocess.STDOUT, check=True)
    # The version to upgrade to: the same code, another answer to an unknown method.
    make(contract / 'Cargo.toml', HUS_TEST_NEXT_VERSION='1')
    shutil.copytree(contract / 'target/avm', root / 'next')
    for manifest in [contract / 'Cargo.toml', wallet_src / 'Cargo.toml', coin_src / 'Cargo.toml']:
        make(manifest)
    subprocess.run(['cargo', 'build', '--release', '--example', 'fixtures', '--manifest-path', str(core / 'Cargo.toml')],
                   env=env, stdout=log, stderr=subprocess.STDOUT, check=True)
fixtures = str(core / 'target/release/examples/fixtures')
def methods(acab):
    abi = json.loads(subprocess.check_output([build, 'abi', '--acab', str(acab), '--json'], text=True))
    return {m['name']: int(m['method_id'], 16) for m in abi['methods']}
METHOD = methods(contract / 'target/avm/contract.acab')
COIN = methods(coin_src / 'target/avm/contract.acab')
METHOD.update({k: v for k, v in COIN.items() if k not in METHOD})
METHOD['code upgrade'] = 0xc2c6c51bc610249d  # the SDK's CODE_UPGRADE_METHOD_ID
METHOD['no such method'] = 12345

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
bodies = json.loads(subprocess.check_output([fixtures, 'bodies', address], text=True))

# An operator's wallet.
wart = wallet_src / 'target/avm'
wd = ['--wasm', wart / 'contract.wasm', '--acab', wart / 'contract.acab', '--descriptor', wart / 'contract.descriptor',
      '--salt-hex', '01', '--init-json', 'null', '--owner-id', ids['user'], *times(), '--fuel-fee-shells', 10000]
_, q = run('deploy', *wd, '--quote-address'); wallet = q['address']
run('fund-user', '--address', wallet, '--shells', 10**10)
code, out = run('deploy', *wd); assert code == 0, out
print(json.dumps({'wasm_bytes': (art / 'contract.wasm').stat().st_size, 'address': address, 'wallet': wallet}), flush=True)

le = lambda v, k: v.to_bytes(k, 'little').hex()
def send(method, body_hex, fuel=2000, to=None, by=None, shells=0):
    """A wallet sends `method` with an ABI bytes body to the registry (or
    `to`), forwarding `fuel` (M FUEL) and bringing `shells`."""
    global t
    t += 3
    payload = le(len(body_hex) // 2, 4) + body_hex
    value = le(1, 1) + le(2, 4) + le(shells, 16) if shells else le(0, 1)
    args = (to or address).replace(':', '') + le(METHOD[method], 8) + le(fuel, 16) + '01' + value + payload
    return run('call', '--address', by or wallet, '--method', 'wallet.send', '--args-json', json.dumps('0x' + args),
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

def reg_state(of=None):
    _, s = run('inspect', '--account', of or address)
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

def expect(label, method, body_hex, want, changed=None, **how):
    before = reg_state(how.get('to'))
    _, out = send(method, body_hex, **how)
    after = reg_state(how.get('to'))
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
check('root after 9 = the tree the proof is for', root_is(bodies['root_after_9']))
expect('enroll with one signature (t = 2)', 'registry.enroll', bodies['enroll_one_signature'], 3103)
expect('enroll replaying an old index', 'registry.enroll', bodies['enroll_replayed_index'], 3103)
expect('enroll a duplicate commitment', 'registry.enroll', bodies['enroll_duplicate'], 3104)
expect('signup with a changed signal', 'registry.signup', bodies['signup_forged_signal'], 3112)
measure('signup (STARK proof, about 59 KB, verified on chain)', 'registry.signup', bodies['signup'], grew)
expect('signup again (same nullifier)', 'registry.signup', bodies['signup'], 3111)
measure('revoke leaf 3', 'registry.revoke', bodies['revoke_3'], grew)
expect('enroll after revoke', 'registry.enroll', bodies['enroll_after_revoke'], 0, grew)
check('root after revoke + enroll', root_is(bodies['root_after_revoke']))
expect('rotate to a committee listing a key twice', 'registry.rotate', bodies['rotate_duplicate_keys'], 3100)
new_keys = bytes.fromhex(bodies['rotate'])[2:2 + 3 * 64]
measure('rotate to a new committee', 'registry.rotate', bodies['rotate'], lambda b, a: new_keys in a and new_keys not in b)
expect('enroll by the old committee after rotation', 'registry.enroll', bodies['enroll_by_old_committee'], 3103)
expect('enroll by the new committee', 'registry.enroll', bodies['enroll_by_new_committee'], 0, grew)

# ---------------------------------------------------------------------------
# Upgrades: proposed by the committee, public for 30 days, then run by anyone.
# ---------------------------------------------------------------------------
def entries(prefix):
    _, i = run('inspect')
    return [e for e in i['registry_entries'] if e['key'].startswith(prefix)]

def package_of(addr):
    """(selected code id, package id) of an account's code."""
    _, s = run('inspect', '--account', addr)
    sel = s['selected_code_id']
    return sel, next(e['value'][64:128] for e in entries('02') if e['value'].startswith(sel))

def deployed(*args):
    """Deploys, funding the address first; returns it."""
    _, q = run('deploy', *args, '--quote-address')
    run('fund-user', '--address', q['address'], '--shells', 10**12)
    code, out = run('deploy', *args)
    assert code == 0, out
    return q['address']

code_v1, package = package_of(address)
known = {e['key'] for e in entries('02')}
publish = ['publish-version', '--wasm', root / 'next/contract.wasm', '--acab', root / 'next/contract.acab', '--descriptor',
           root / 'next/contract.descriptor', '--package-id', package, '--salt-hex', '6e657874', '--init-json',
           json.dumps('0x' + init_hex), *times(), '--fuel-fee-shells', 1100]
code, out = run(*publish)
if out.get('error') == 'funding_required':
    run('fund-user', '--address', out['address'], '--shells', 10**12)
    code, out = run(*publish)
assert code == 0, out
new = next(e['value'] for e in entries('02') if e['key'] not in known)
target = new[:64] + new[128:192]  # selected code id, code hash
up = lambda nonce, code=target: json.loads(subprocess.check_output([fixtures, 'upgrade', address, str(nonce), code], text=True))
running = lambda: run('inspect', '--account', address)[1]['selected_code_id']
DAY = 86400

b = up(2)  # the counter after the revocation and the rotation
log_before = reg_state()[-65 * 4:]
expect('unknown method, version 1', 'no such method', '', 3113)
expect('upgrade nobody proposed', 'code upgrade', target, 3120)
expect('propose with one signature (t = 2)', 'registry.propose_upgrade', b['propose_one_signature'], 3103)
measure('propose an upgrade', 'registry.propose_upgrade', b['propose'], lambda x, y: bytes.fromhex(target) in y)
t += 29 * DAY
expect('upgrade after 29 days', 'code upgrade', target, 3121)
expect('cancel the proposal', 'registry.cancel_upgrade', up(3)['cancel'], 0, lambda x, y: bytes.fromhex(target) not in y)
t += 2 * DAY
expect('upgrade after it was cancelled', 'code upgrade', target, 3120)
wrong = target[:64] + '77' * 32
expect('propose a code hash that is not the published one', 'registry.propose_upgrade', up(4, wrong)['propose'], 0, lambda x, y: True)
t += 30 * DAY
expect('... the network refuses it after the wait', 'code upgrade', wrong, 61)
check('still on version 1', running() == code_v1)
expect('propose again', 'registry.propose_upgrade', up(5)['propose'], 0, lambda x, y: True)
t += 30 * DAY
before = reg_state()
expect('upgrade after 30 days, sent by any wallet', 'code upgrade', target, 0, lambda x, y: x[:2874] == y[:2874] and x[2942:] == y[2942:])
check('the new code runs at the same address', running() == target[:64])
check('every enrolment and sign-up is still there', reg_state()[-65 * 4:] == log_before and len(reg_state()) == len(before))
expect('unknown method, the new version', 'no such method', '', 3199)
expect('a proof against a forgotten root is still refused', 'registry.signup', bodies['signup'], 3110)
expect('lock', 'registry.lock', up(6)['lock'], 0, lambda x, y: True)
expect('propose after the lock', 'registry.propose_upgrade', up(7)['propose'], 3119)

# ---------------------------------------------------------------------------
# A contract-bound registry and a coin only verified people can claim.
# ---------------------------------------------------------------------------
t += DAY
wallet_code = package_of(wallet)
over = lambda sel, pkg: ['--package-id', pkg, '--selected-code-id', sel]
wallet2 = deployed(*over(*wallet_code), '--salt-hex', '02', '--init-json', 'null', '--owner-id', ids['user'], *times(),
                   '--fuel-fee-shells', 10000)
hus = deployed(*over(code_v1, package), '--salt-hex', '636f696e', '--init-json',
               json.dumps('0x' + subprocess.check_output([fixtures, 'init-contract'], text=True).strip()),
               '--owner-id', ids['package_owner'], *times(), '--fuel-fee-shells', 1100)
cart = coin_src / 'target/avm'
coin = deployed('--wasm', cart / 'contract.wasm', '--acab', cart / 'contract.acab', '--descriptor', cart / 'contract.descriptor',
                '--salt-hex', '01', '--init-json', json.dumps('0x' + hus.replace(':', '')), '--owner-id', ids['package_owner'],
                *times(), '--fuel-fee-shells', 1100)
L = json.loads(subprocess.check_output([fixtures, 'links', hus, coin, wallet, wallet2], text=True))
to_hus, to_coin, second = {'to': hus}, {'to': coin}, {'to': coin, 'by': wallet2}
for i in range(2):
    expect(f'contract-bound: enroll {i}', 'registry.enroll', L['enroll'][i], 0, grew, **to_hus)
expect('a sign-up before the coin is bound', 'registry.signup', L['first'], 3115, shells=100, **to_hus)
expect('bind the coin', 'registry.bind_consumer', L['bind'], 0, lambda x, y: bytes.fromhex(coin.replace(':', '')) in y, **to_hus)
expect('bind it again', 'registry.bind_consumer', L['bind'], 3116, **to_hus)

record = lambda: reg_state(coin)[100:]
claimed = lambda: [int.from_bytes(record()[i + 108:i + 116], 'little') for i in range(0, len(record()), 116)]
expect('claim by a wallet nobody verified', 'coin.claim', '', 3305, **to_coin)
expect('a forged notice, sent by a wallet', 'hus.verified', L['notice'], 3302, **to_coin)
expect('a sign-up that brings no SHELL for the notice', 'registry.signup', L['first'], 3122, **to_hus)
expect('a proof for one wallet sent with another', 'registry.signup', L['stolen'], 3100, shells=100, **to_hus)
expect('sign-up for wallet 1', 'registry.signup', L['first'], 0, grew, shells=100, **to_hus)
check('the registry told the coin: person and wallet recorded',
      record()[:96] == bytes.fromhex(L['nullifier'] + wallet.replace(':', '')))
expect('the same proof again', 'registry.signup', L['first'], 3117, shells=100, **to_hus)
expect('claim by wallet 1', 'coin.claim', '', 0, lambda x, y: x != y, **to_coin)
expect('claim again the same day', 'coin.claim', '', 3307, **to_coin)
expect('claim by wallet 2', 'coin.claim', '', 3305, **second)
# Too little FUEL for the coin: the registry records the move, the coin misses it.
expect('move to wallet 2, with the least SHELL', 'registry.signup', L['move'], 0, lambda x, y: len(x) == len(y) and x != y, shells=10, **to_hus)
print(json.dumps({'note': 'coin after the move with 10 SHELL', 'told': record()[32:96].hex() == wallet2.replace(':', '')}), flush=True)
expect('announce an old link', 'registry.announce', L['announce_old'], 3118, shells=100, **to_hus)
expect('announce the link', 'registry.announce', L['announce'], 0, lambda x, y: x == y, shells=100, **to_hus)
check('the coin has wallet 2 for the same person', len(record()) == 116 and record()[32:96].hex() == wallet2.replace(':', ''))
expect('claim by wallet 1 after the move', 'coin.claim', '', 3305, **to_coin)
expect('claim by wallet 2 the same day: one allowance per person', 'coin.claim', '', 3307, **second)
t += DAY
expect('claim by wallet 2 the next day', 'coin.claim', '', 0, lambda x, y: x != y, **second)
check('one person, two claims in two days', claimed() == [200], got=claimed())
expect('a second person on the same wallet', 'registry.signup', L['second_person_same_wallet'], 0, grew, shells=100, **to_hus)
check('the coin refused to share the wallet', len(record()) == 116)
t += 91 * DAY
expect('claim 91 days later without renewing', 'coin.claim', '', 3306, **second)
code, out = run('replay')
check('the stand replays the whole history to the same state', code == 0)
