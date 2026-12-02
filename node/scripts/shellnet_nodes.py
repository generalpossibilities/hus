"""The node registry on Shellnet, and the HUS operators joined to it.

  python3 shellnet_nodes.py --sdk <0.6.8+> --node-registry <artifacts> --chain <dir>/chain.json \\
      --owner-key nr-owner.json --publisher-key publisher.json --keys key0.json key1.json key2.json

1. builds the SDK's example wallet (its code is published on Shellnet);
2. deploys the node registry (committee 3, threshold 2, 30-second epochs,
   stakes in SHELL, ECC id 2, minimum 1,000), publishing its code;
3. for each operator: a wallet with its own key (not the operator's signing
   key), funded from the SHELL minter, which sends `node.join` with the
   operator's signing key and a 1,000 SHELL stake;
4. after epoch 0, `node.advance` (signed by the registry's owner key) draws
   the committee;
5. adds `node_registry` to chain.json.
"""
from pathlib import Path
import argparse, hashlib, json, os, subprocess, sys, time

NODE = 'http://94.156.178.12:8602'
READER = 'https://shellnet.ackinacki.org'
MINTER = '51f87c509122d9596d67f96e05f84bfdeb506ffa7cd70426a2d9109be3409896'
RECEIVE = 6078889363790058313
SHELL = 2
EPOCH, COMMIT, REVEAL, STAKE = 30, 10, 10, 1000

p = argparse.ArgumentParser()
p.add_argument('--sdk', required=True, type=Path)
p.add_argument('--node-registry', required=True, type=Path)
p.add_argument('--chain', required=True, type=Path)
p.add_argument('--owner-key', required=True, type=Path)
p.add_argument('--publisher-key', required=True, type=Path)
p.add_argument('--keys', nargs='+')
p.add_argument('--next-epoch', action='store_true', help='let --join join and --leave leave, then draw the next committee')
p.add_argument('--join', help="an operator key file to join (next epoch)")
p.add_argument('--leave', type=int, help='the wallet number whose node leaves (next epoch)')
a = p.parse_args()
sdk, nr = a.sdk.resolve(), a.node_registry.resolve()
stand, build, profile = str(sdk / 'bin/avm-local-stand'), str(sdk / 'bin/avm-contract-build'), str(sdk / 'profiles/wasmtime-release-profile.v1')
reader_py = sdk / 'examples/wallet/shellnet_read.py'
work = a.chain.resolve().parent
log = (work / 'shellnet.log').open('a')
le = lambda v, k: v.to_bytes(k, 'little').hex()

def net(cmd, *args):
    r = subprocess.run([stand, cmd, '--endpoint', NODE, '--wasmtime-profile', profile, *map(str, args)], capture_output=True, text=True)
    log.write(json.dumps({'cmd': cmd, 'args': [str(x) for x in args][:6], 'code': r.returncode, 'stdout': r.stdout[-1500:], 'stderr': r.stderr[-800:]}) + '\n'); log.flush()
    try:
        return r.returncode, json.loads(r.stdout)
    except json.JSONDecodeError:
        return r.returncode, {'stdout': r.stdout[-300:], 'stderr': r.stderr[-300:]}

def account(address):
    r = subprocess.run([sys.executable, '-I', str(reader_py), 'account', READER, address], capture_output=True, text=True)
    try:
        return json.loads(r.stdout)
    except json.JSONDecodeError:
        return {}

def shell(address):
    return int((account(address).get('balances') or {}).get(str(SHELL), 0))

def wait(what, ok, seconds):
    end = time.time() + seconds
    while time.time() < end:
        v = ok()
        if v:
            return v
        time.sleep(5)
    sys.exit(f'timed out waiting for {what}')

def mint(address, amount):
    args = json.dumps({'destination': address, 'amount': amount, 'fuel_fee_shells': 1, 'method_id': RECEIVE})
    code, m = net('network-call', '--key', a.owner_key, '--address', f'{MINTER}:{MINTER}',
                  '--acab', sdk / 'examples/wallet/shellnet-shell-minter.acab', '--method', 'shellnet.mint',
                  '--args-json', args, '--fuel-fee-shells', 100000)
    before = shell(address)
    wait(f'SHELL at {address[:12]}', lambda: shell(address) > before or shell(address) >= amount, 300)

def deploy(art, key, salt, init_hex, publish):
    """Quote, fund and deploy; `publish` names the publisher key, or None to
    deploy over code already published (falling back to publishing)."""
    base = ['--key', key, '--wasm', art / 'contract.wasm', '--acab', art / 'contract.acab', '--descriptor', art / 'contract.descriptor',
            '--salt-hex', salt, '--init-json', json.dumps(init_hex), '--fuel-fee-shells', 100000]
    code, q = net('network-deploy', *base, '--package-owner-key', a.publisher_key, '--quote-address')
    assert code == 0 and 'address' in q, q
    address, code_hash = q['address'], q['code_hash']
    if account(address).get('state') == 'active':
        return address
    if shell(address) < 10**9:
        mint(address, 10**11)
    active = lambda: account(address).get('state') == 'active' and account(address).get('code_hash') == code_hash
    if publish is None:
        net('network-deploy', *base, '--committed')
        end = time.time() + 120
        while time.time() < end and not active():
            time.sleep(5)
        if active():
            return address
    net('network-deploy', *base, '--package-owner-key', a.publisher_key)
    wait(f'{address[:12]} active', active, 600)
    return address

# 1. The wallet, built in the SDK tree (the quickstart's build).
env = os.environ.copy(); env['RUSTUP_TOOLCHAIN'] = '1.99.1'  # the guest toolchain the SDK pins
for name, prog in [('CARGO', 'cargo'), ('RUSTC', 'rustc')]:
    env[name] = subprocess.check_output(['rustup', 'which', '--toolchain', '1.99.1', prog], text=True).strip()
subprocess.run([build, 'build', '--manifest-path', str(sdk / 'examples/wallet/Cargo.toml')], check=True, stdout=log, stderr=log, env=env)
wallet_art = sdk / 'examples/wallet/target/avm'

def send(wallet, wkey, name, value, payload=''):
    extra = (le(1, 1) + le(SHELL, 4) + le(value, 16)) if value else le(0, 1)
    pay = (le(len(payload) // 2, 4) + payload) if payload else ''
    args = c_nr.replace(':', '') + le(method[name], 8) + le(1000, 16) + '01' + extra + pay
    code, r = net('network-call', '--key', wkey, '--address', wallet, '--acab', wallet_art / 'contract.acab',
                  '--method', 'wallet.send', '--args-json', json.dumps('0x' + args), '--fuel-fee-shells', 100000)
    return r.get('outcome', {}).get('status')

def join(k, path):
    wkey = work / f'wallet-{k}.json'
    if not wkey.exists():
        subprocess.run([str(work.parent / 'njd-node'), 'keygen', str(wkey)], check=True, stdout=subprocess.DEVNULL)
    wallet = deploy(wallet_art, wkey, f'{k + 1:02x}', None, None)
    sign = bytes.fromhex(json.load(open(path))['public'])
    transport = hashlib.sha256(b'demo transport key' + sign).digest()
    return {'wallet': wallet, 'sent': send(wallet, wkey, 'node.join', STAKE, (sign + transport).hex())}

def epoch_of(address):
    data = bytes.fromhex(account(address).get('data') or '')
    return int.from_bytes(data[88:96], 'little') if len(data) >= 96 else -1

def advance():
    before = epoch_of(c_nr)
    code, r = net('network-call', '--key', a.owner_key, '--address', c_nr, '--acab', nr / 'contract.acab',
                  '--method', 'node.advance', '--args-json', json.dumps('0x'), '--fuel-fee-shells', 100000)
    wait('the next epoch', lambda: epoch_of(c_nr) > before, 180)
    return {'advance': r.get('outcome', {}).get('status'), 'epoch': epoch_of(c_nr)}

abi = json.loads(subprocess.check_output([build, 'abi', '--acab', str(nr / 'contract.acab'), '--json'], text=True))
method = {m['name']: int(m['method_id'], 16) for m in abi['methods']}

if a.next_epoch:
    c = json.loads(a.chain.read_text())
    c_nr = c['node_registry']
    res = {}
    if a.join:
        k = len(list(work.glob('wallet-*.json')))
        res['joined'] = join(k, a.join)
    if a.leave is not None:
        wkey = work / f'wallet-{a.leave}.json'
        _, q = net('network-deploy', '--key', wkey, '--wasm', wallet_art / 'contract.wasm', '--acab', wallet_art / 'contract.acab',
                   '--descriptor', wallet_art / 'contract.descriptor', '--salt-hex', f'{a.leave + 1:02x}', '--init-json', 'null',
                   '--fuel-fee-shells', 100000, '--committed', '--quote-address')
        res['left'] = send(q['address'], wkey, 'node.leave', 0)
    res.update(advance())
    print(json.dumps(res), flush=True)
    sys.exit(0)

# 2. The node registry.
params = le(SHELL, 4) + le(STAKE, 16) + le(100, 16) + le(EPOCH, 4) + le(COMMIT, 4) + le(REVEAL, 4) + '030201' + os.urandom(32).hex()
node_registry = deploy(nr, a.owner_key, '6e6f6465', '0x' + params, a.publisher_key)
c_nr = node_registry
deployed_at = time.time()
print(json.dumps({'node_registry': node_registry}), flush=True)

# 3. One wallet per operator, each joining with its signing key and a stake.
print(json.dumps({'joined': [join(k, path) for k, path in enumerate(a.keys)]}), flush=True)

# 4. Draw the committee once epoch 0 is over (block time follows wall time).
time.sleep(max(0, deployed_at + EPOCH + 15 - time.time()))
c = json.loads(a.chain.read_text())
c['node_registry'] = node_registry
a.chain.write_text(json.dumps(c, indent=1))
print(json.dumps(advance()), flush=True)
