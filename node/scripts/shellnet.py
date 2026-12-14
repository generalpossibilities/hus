"""HUS on Shellnet, Acki Nacki's public AVM test network, with no key holders.

  python3 shellnet.py nodes    --sdk S --dir chain --artifacts <node-registry> --keys key0.json key1.json key2.json
  python3 shellnet.py registry --sdk S --dir chain --artifacts <registry> --committee committee.json \
                                    --app <package> --app-cert <signing cert SHA-256 hex>
  python3 shellnet.py wallet   --sdk S --dir chain --key user.json --salt 40 --out chain/user.json
  python3 shellnet.py epoch    --sdk S --dir chain --artifacts <node-registry> [--join key3.json] [--leave 2]

Neither registry has an owner: each writes an all-zero owner key in init,
so the network refuses every external call to it, and they are reached only
by internal messages from participants' wallets. The deploy key (`deployer`,
made here) only pays for and signs the deployments and the test-SHELL
minter calls; it holds no power over either contract. The code publisher
key only publishes code (the network wants it distinct from the deploy key).

`nodes`: builds the SDK's example wallet (its code is published on
Shellnet), deploys the node registry (committee 3, threshold 2, 30-second
epochs, stakes in SHELL, ECC id 2, minimum 1,000), gives each operator a
wallet with its own key (`wallet-<k>.json`, not the operator's signing key)
that joins with the operator's 64-byte hybrid key and a 1,000 SHELL stake,
then, after epoch 0, sends `node.advance` from wallet 0 (anyone may).
Writes <dir>/chain.json (backend and node registry) and <dir>/wallets.json.

`registry`: deploys the HUS registry bound to one Android app (--app, its
package name; --app-cert, the SHA-256 of its signing certificate, as
`apksigner verify --print-certs` shows it): only that app may ask the HUS
app for sign-ups to it, and the binding can never change. With the
committee (t = 2); checks
its owner slot is zero and that an external call is refused, and writes
the registry into <dir>/chain.json and one <dir>/op-<k>.json per operator
wallet (its own wallet, for submitting committee-signed calls).

`wallet`: a wallet for someone else (a user signing up), as a chain file.

`epoch`: lets --join join (a new wallet) and --leave leave, then advances.
"""
from pathlib import Path
import argparse, functools, hashlib, json, os, subprocess, sys, time

NODE = 'http://94.156.178.12:8602'
READER = 'https://shellnet.ackinacki.org'
MINTER = '51f87c509122d9596d67f96e05f84bfdeb506ffa7cd70426a2d9109be3409896'
RECEIVE = 6078889363790058313  # never run for an address without a contract
SHELL = 2
EPOCH, COMMIT, REVEAL, STAKE = 30, 10, 10, 1000

p = argparse.ArgumentParser()
p.add_argument('cmd', choices=['nodes', 'registry', 'wallet', 'epoch'])
p.add_argument('--sdk', required=True, type=Path)
p.add_argument('--dir', required=True, type=Path)
p.add_argument('--artifacts', type=Path)
p.add_argument('--keys', nargs='+')
p.add_argument('--committee', type=Path)
p.add_argument('--app')
p.add_argument('--app-cert')
p.add_argument('--key', type=Path)
p.add_argument('--salt', type=int)
p.add_argument('--out', type=Path)
p.add_argument('--join')
p.add_argument('--leave', type=int)
a = p.parse_args()
sdk = a.sdk.resolve()
stand, build, profile = str(sdk / 'bin/avm-local-stand'), str(sdk / 'bin/avm-contract-build'), str(sdk / 'profiles/wasmtime-release-profile.v1')
reader_py = sdk / 'examples/wallet/shellnet_read.py'
work = a.dir.resolve(); work.mkdir(parents=True, exist_ok=True)
node_bin = str(work.parent / 'njd-node')
log = (work / 'shellnet.log').open('a')
le = lambda v, k: v.to_bytes(k, 'little').hex()
say = lambda **kw: print(json.dumps(kw), flush=True)

def keyfile(path):
    """A network key file (deploys, wallets): Ed25519 alone, so the node's
    key, whose "public" is the 64-byte hybrid key, keeps its first half."""
    path = Path(path)
    if not path.exists():
        subprocess.run([node_bin, 'keygen', str(path)], check=True, stdout=subprocess.DEVNULL)
        k = json.loads(path.read_text())
        path.write_text(json.dumps({'public': k['public'][:64], 'secret': k['secret']}))
        os.chmod(path, 0o600)
    return path

deployer, publisher = keyfile(work / 'deployer.json'), keyfile(work / 'publisher.json')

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

def data(address):
    return bytes.fromhex(account(address).get('data') or '')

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
    before = shell(address)
    net('network-call', '--key', deployer, '--address', f'{MINTER}:{MINTER}',
        '--acab', sdk / 'examples/wallet/shellnet-shell-minter.acab', '--method', 'shellnet.mint',
        '--args-json', args, '--fuel-fee-shells', 100000)
    wait(f'SHELL at {address[:12]}', lambda: shell(address) > before, 300)

def deploy(art, key, salt, init_hex, amount, published=False):
    """Quote, fund and deploy (`published`: the code may already be on the
    network, so try without publishing first)."""
    base = ['--key', key, '--wasm', art / 'contract.wasm', '--acab', art / 'contract.acab', '--descriptor', art / 'contract.descriptor',
            '--salt-hex', salt, '--init-json', json.dumps(init_hex), '--fuel-fee-shells', 100000]
    code, q = net('network-deploy', *base, '--package-owner-key', publisher, '--quote-address')
    assert code == 0 and 'address' in q, q
    address, code_hash = q['address'], q['code_hash']
    active = lambda: (lambda x: x.get('state') == 'active' and x.get('code_hash') == code_hash)(account(address))
    if active():
        return address
    if shell(address) < amount // 2:
        mint(address, amount)
    if published:
        net('network-deploy', *base, '--committed')
        end = time.time() + 120
        while time.time() < end and not active():
            time.sleep(5)
        if active():
            return address
    net('network-deploy', *base, '--package-owner-key', publisher)
    wait(f'{address[:12]} active', active, 600)
    return address

@functools.cache
def wallet_art():
    env = os.environ.copy(); env['RUSTUP_TOOLCHAIN'] = '1.99.1'  # the guest toolchain the SDK pins
    for name, prog in [('CARGO', 'cargo'), ('RUSTC', 'rustc')]:
        env[name] = subprocess.check_output(['rustup', 'which', '--toolchain', '1.99.1', prog], text=True).strip()
    subprocess.run([build, 'build', '--manifest-path', str(sdk / 'examples/wallet/Cargo.toml')], check=True, stdout=log, stderr=log, env=env)
    return sdk / 'examples/wallet/target/avm'

def new_wallet(key, salt, amount=10**11):
    return deploy(wallet_art(), keyfile(key), f'{salt:02x}', None, amount, published=True)

def methods(art):
    abi = json.loads(subprocess.check_output([build, 'abi', '--acab', str(art / 'contract.acab'), '--json'], text=True))
    return {m['name']: int(m['method_id'], 16) for m in abi['methods']}

def send(wallet, wkey, dest, method_id, value=0, payload=''):
    """`wallet.send`: an internal message to `dest` carrying `value` SHELL."""
    extra = (le(1, 1) + le(SHELL, 4) + le(value, 16)) if value else le(0, 1)
    pay = (le(len(payload) // 2, 4) + payload) if payload else ''
    args = dest.replace(':', '') + le(method_id, 8) + le(1000, 16) + '01' + extra + pay
    code, r = net('network-call', '--key', wkey, '--address', wallet, '--acab', wallet_art() / 'contract.acab',
                  '--method', 'wallet.send', '--args-json', json.dumps('0x' + args), '--fuel-fee-shells', 100000)
    return r.get('outcome', {}).get('status', r)

def external_refused(address, art, method):
    code, r = net('network-call', '--key', deployer, '--address', address, '--acab', art / 'contract.acab',
                  '--method', method, '--args-json', json.dumps('0x00'), '--fuel-fee-shells', 100000)
    return code != 0 and 'AccountKeyNotAllowed' in json.dumps(r)

chain_path = work / 'chain.json'

def write_op(w):
    """<dir>/op-<k>.json: chain.json with operator k's own wallet."""
    c = json.loads(chain_path.read_text())
    k = Path(w['key']).stem.split('-')[1]
    acab = str(wallet_art() / 'contract.acab')
    (work / f'op-{k}.json').write_text(json.dumps({**c, 'wallet': {'address': w['wallet'], 'key': w['key'], 'acab': acab}}, indent=1))

wallets_path = work / 'wallets.json'
backend = {'node': NODE, 'reader': READER, 'stand_bin': stand, 'profile': profile}

def epoch_of(nr):
    d = data(nr)
    return int.from_bytes(d[88:96], 'little') if len(d) >= 96 else -1

def advance(nr, m):
    w = json.loads(wallets_path.read_text())[0]
    before = epoch_of(nr)
    status = send(w['wallet'], w['key'], nr, m['node.advance'])
    wait('the next epoch', lambda: epoch_of(nr) > before, 180)
    return {'advance_from_wallet_0': status, 'epoch': epoch_of(nr)}

def join(nr, m, k, path):
    wkey = work / f'wallet-{k}.json'
    wallet = new_wallet(wkey, k + 1)
    sign = bytes.fromhex(json.load(open(path))['public'])
    assert len(sign) == 64, f'{path}: not a hybrid key'
    transport = hashlib.sha256(b'demo transport key' + sign).digest()
    status = send(wallet, wkey, nr, m['node.join'], STAKE, (sign + transport).hex())
    return {'operator_key': str(Path(path).resolve()), 'wallet': wallet, 'key': str(wkey), 'join': status}

if a.cmd == 'nodes':
    art = a.artifacts.resolve()
    params = le(SHELL, 4) + le(STAKE, 16) + le(100, 16) + le(EPOCH, 4) + le(COMMIT, 4) + le(REVEAL, 4) + '030201' + os.urandom(32).hex()
    nr = deploy(art, deployer, '6e6f6465', '0x' + params, 10**11)
    deployed_at = time.time()
    say(node_registry=nr, owner_slot_zero=data(nr)[:32] == bytes(32), external_call_refused=external_refused(nr, art, 'node.advance'))
    m = methods(art)
    joined = [join(nr, m, k, path) for k, path in enumerate(a.keys)]
    wallets_path.write_text(json.dumps(joined, indent=1))
    say(joined=[{'wallet': j['wallet'][:16], 'join': j['join']} for j in joined])
    chain_path.write_text(json.dumps({'shellnet': backend, 'registry': '', 'node_registry': nr}, indent=1))
    time.sleep(max(0, deployed_at + EPOCH + 15 - time.time()))
    say(**advance(nr, m))

elif a.cmd == 'epoch':
    art = a.artifacts.resolve()
    nr = json.loads(chain_path.read_text())['node_registry']
    m = methods(art)
    ws = json.loads(wallets_path.read_text())
    res = {}
    if a.join:
        ws.append(join(nr, m, len(ws), a.join))
        wallets_path.write_text(json.dumps(ws, indent=1))
        write_op(ws[-1])
        res['joined'] = ws[-1]['join']
    if a.leave is not None:
        w = ws[a.leave]
        res['left'] = send(w['wallet'], w['key'], nr, m['node.leave'])
    res.update(advance(nr, m))
    say(**res)

elif a.cmd == 'registry':
    art = a.artifacts.resolve()
    members = json.loads(a.committee.read_text())['members']
    app, cert = (a.app or '').encode(), (a.app_cert or '').replace(':', '').lower()
    assert app and len(app) < 256 and len(cert) == 64 and cert != '0' * 64, '--app and --app-cert (64 hex digits) are required'
    binding = '01' + le(len(app), 1) + app.hex() + cert
    init = binding + '02' + le(len(members), 1) + ''.join(m['key'] for m in members)
    reg = deploy(art, deployer, '687573', '0x' + init, 10**12)
    d = data(reg)
    say(registry=reg, owner_slot_zero=d[:32] == bytes(32), version=d[36] if len(d) > 36 else None,
        external_call_refused=external_refused(reg, art, 'registry.enroll'))
    c = json.loads(chain_path.read_text())
    c['registry'] = reg
    chain_path.write_text(json.dumps(c, indent=1))
    for w in json.loads(wallets_path.read_text()):
        write_op(w)
    say(operator_chains=sorted(str(x.name) for x in work.glob('op-*.json')))

elif a.cmd == 'wallet':
    w = new_wallet(a.key.resolve(), a.salt)
    c = json.loads(chain_path.read_text())
    a.out.write_text(json.dumps({**c, 'wallet': {'address': w, 'key': str(a.key.resolve()), 'acab': str(wallet_art() / 'contract.acab')}}, indent=1))
    say(wallet=w, shell=shell(w))
