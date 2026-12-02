"""Deploy the HUS registry on Shellnet, Acki Nacki's public AVM test network.

  python3 shellnet_setup.py --sdk <0.6.8+> --registry <artifacts> --committee committee.json \\
      --owner-key owner.json --publisher-key publisher.json --out <dir>  → <dir>/chain.json

1. quote the registry's address (`network-deploy --quote-address`);
2. mint test SHELL to it with the Shellnet SHELL minter (anyone may call it);
3. wait until the Block Manager shows the balance;
4. deploy, publishing the code (three phases, about two minutes), and wait
   until the account is active with the quoted code hash;
5. write chain.json for the node's Shellnet backend.

The publisher key only publishes the code (the network wants it distinct
from the deploy key). The owner key signs every external call to the registry (on AVM only the
owner may send it external messages): it plays the forwarder's part, so
keep it private (mode 0600).
"""
from pathlib import Path
import argparse, json, subprocess, sys, time

NODE = 'http://94.156.178.12:8602'
READER = 'https://shellnet.ackinacki.org'
MINTER = '51f87c509122d9596d67f96e05f84bfdeb506ffa7cd70426a2d9109be3409896'
RECEIVE = 6078889363790058313  # never run for an address without a contract
AMOUNT = 10**12

p = argparse.ArgumentParser()
p.add_argument('--sdk', required=True, type=Path)
p.add_argument('--registry', required=True, type=Path)
p.add_argument('--committee', required=True, type=Path)
p.add_argument('--owner-key', required=True, type=Path)
p.add_argument('--publisher-key', required=True, type=Path)
p.add_argument('--out', required=True, type=Path)
a = p.parse_args()
sdk, art = a.sdk.resolve(), a.registry.resolve()
stand, profile = str(sdk / 'bin/avm-local-stand'), str(sdk / 'profiles/wasmtime-release-profile.v1')
reader = sdk / 'examples/wallet/shellnet_read.py'
out = a.out.resolve(); out.mkdir(parents=True, exist_ok=True)
log = (out / 'shellnet.log').open('a')

def net(cmd, *args):
    r = subprocess.run([stand, cmd, '--endpoint', NODE, '--wasmtime-profile', profile, *map(str, args)], capture_output=True, text=True)
    log.write(json.dumps({'cmd': cmd, 'code': r.returncode, 'stdout': r.stdout[-2000:], 'stderr': r.stderr[-1000:]}) + '\n'); log.flush()
    try:
        return r.returncode, json.loads(r.stdout)
    except json.JSONDecodeError:
        return r.returncode, {'stdout': r.stdout[-500:], 'stderr': r.stderr[-500:]}

def account(address):
    r = subprocess.run([sys.executable, '-I', str(reader), 'account', READER, address], capture_output=True, text=True)
    try:
        return json.loads(r.stdout)
    except json.JSONDecodeError:
        return None

def shell(acc):
    return int(((acc or {}).get('balances') or {}).get('2', 0))  # SHELL is ECC id 2

def wait(what, ok, seconds):
    end = time.time() + seconds
    while time.time() < end:
        v = ok()
        if v:
            return v
        time.sleep(5)
    sys.exit(f'timed out waiting for {what}')

members = json.loads(a.committee.read_text())['members']
init = (77).to_bytes(32, 'little').hex() + '02' + len(members).to_bytes(1, 'little').hex() + ''.join(m['key'] for m in members)
dep = ['--key', a.owner_key, '--package-owner-key', a.publisher_key, '--wasm', art / 'contract.wasm', '--acab', art / 'contract.acab',
       '--descriptor', art / 'contract.descriptor', '--salt-hex', '687573', '--init-json', json.dumps('0x' + init),
       '--fuel-fee-shells', 100000]

code, q = net('network-deploy', *dep, '--quote-address')
assert code == 0 and 'address' in q, q
address, code_hash = q['address'], q['code_hash']
print(json.dumps({'quoted': address, 'code_hash': code_hash}), flush=True)

if shell(account(address)) < AMOUNT // 2:
    args = json.dumps({'destination': address, 'amount': AMOUNT, 'fuel_fee_shells': 1, 'method_id': RECEIVE})
    code, m = net('network-call', '--key', a.owner_key, '--address', f'{MINTER}:{MINTER}',
                  '--acab', sdk / 'examples/wallet/shellnet-shell-minter.acab', '--method', 'shellnet.mint',
                  '--args-json', args, '--fuel-fee-shells', 100000)
    print(json.dumps({'mint': m.get('outcome', m)}), flush=True)
    wait('the minted SHELL', lambda: shell(account(address)) >= AMOUNT // 2, 300)
print(json.dumps({'balance_shell': shell(account(address))}), flush=True)

acc = account(address)
if not (acc and acc.get('state') == 'active' and acc.get('code_hash') == code_hash):
    code, d = net('network-deploy', *dep)
    print(json.dumps({'deploy': d.get('outcome', d)}), flush=True)
    acc = wait('the deployed registry', lambda: (lambda x: x if x and x.get('state') == 'active' and x.get('code_hash') == code_hash else None)(account(address)), 600)
print(json.dumps({'state': acc.get('state'), 'code_hash': acc.get('code_hash'), 'data_bytes': len(acc.get('data') or '') // 2}), flush=True)

chain = {'shellnet': {'node': NODE, 'reader': READER, 'stand_bin': stand, 'profile': profile,
                      'owner_key': str(a.owner_key.resolve()), 'acab': str(art / 'contract.acab')},
         'registry': address}
(out / 'chain.json').write_text(json.dumps(chain, indent=1))
print(json.dumps({'registry': address, 'chain': str(out / 'chain.json')}))
