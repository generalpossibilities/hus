#!/usr/bin/env bash
# HUS on Shellnet (node1, as ubuntu), with no key holders: the node registry
# and the HUS registry have no owner; three operators join through their own
# wallets, a wallet draws the committee, the HUS registry gets that committee,
# the operators run the key generation and enrol people, submitting the
# committee's hybrid-signed calls from their own wallets in turn, and a
# user's wallet signs up with a STARK membership proof.
#   needs: ./njd-node, shellnet.py here; contracts built in $HUS_CONTRACTS.
set -euo pipefail
D=${NJD_SHELLNET_DIR:-$HOME/njd-shellnet-v2}
mkdir -p $D && cd $D
SDK=${AVM_SDK:-$HOME/.local/share/avm-sdk/current}
C=${HUS_CONTRACTS:-$HOME/hus-066}
N="nice -n 15 ./njd-node"
JOB=hus-shellnet-v2
for i in 0 1 2; do [ -f key$i.json ] || { ./njd-node keygen key$i.json > /dev/null; chmod 600 key$i.json; }; done
idx() { python3 -c "import json;k=json.load(open('key$1.json'))['public'];print([m['key'] for m in json.load(open('${2:-committee.json}'))['members']].index(k))"; }

echo "== the node registry; operators join through their wallets; a wallet draws epoch 1"
python3 shellnet.py nodes --sdk $SDK --dir chain --artifacts $C/node-registry/contract/target/avm --keys key0.json key1.json key2.json
python3 -c "import json;print(json.dumps({json.load(open(f'key{i}.json'))['public']: f'127.0.0.1:{9500+i}' for i in range(3)}))" > addresses.json
for t in $(seq 1 30); do  # the Block Manager shows the draw once its block is final
  ./njd-node committee-from chain/chain.json addresses.json $JOB committee.json > committee.log 2>&1 || true
  python3 -c "import json,sys;sys.exit(0 if json.load(open('committee.json'))['members'] else 1)" 2>/dev/null && break
  sleep 5
done
echo "   committee: $(cut -c1-200 committee.log)"

echo "== the HUS registry (bound to a test app), with the node registry's committee, 2 of 3"
python3 shellnet.py registry --sdk $SDK --dir chain --artifacts $C/registry/contract/target/avm --committee committee.json \
  --app org.example.app --app-cert $(printf 'c5%.0s' $(seq 32))

echo "== key generation (the record key is never assembled)"
if [ ! -f out/pk.bin ]; then
  for i in 0 1 2; do $N dkg committee.json $(idx $i) key$i.json out > dkg-$i.log 2>&1 & done; wait
  cut -c1-200 dkg-0.log
fi

echo "== records, as stations seal them; the supervising agent vouches"
$N seal-store out/pk.bin chain/chain.json recs 4 > /dev/null
for k in agent rogue; do [ -f $k.json ] || ./njd-node keygen $k.json > /dev/null; done
python3 -c "import json;print(json.dumps({'agents': [json.load(open('agent.json'))['public']], 'require_agent': True}))" > admission.json
put() {  # <record> [agent key]: file it as an upload does; prints its commitment
  ev=""; if [ -n "${2:-}" ]; then ./njd-node vouch recs/$1.store chain/chain.json $2.json recs/$1.att > /dev/null; ev=recs/$1.att; fi
  ./njd-node put store-0 chain/chain.json recs/$1.store $ev | python3 -c "import json,sys;print(json.load(sys.stdin)['commitment'])"
}
enroll() {
  for i in 0 1 2; do m=$(idx $i)
    $N enroll committee.json $m key$i.json out/share-$m.bin chain/op-$i.json store-$i shares-$i $2 4 --audit=0 --admission=admission.json > enrol-$1-$i.log 2>&1 &
  done; wait
  for i in 0 1 2; do echo "   $1, operator $i: $(python3 -c "
import json;d=json.load(open('enrol-$1-$i.log'))
print(d.get('outcome'), '| submitted', d.get('submitted'), '| by', d.get('submitted_by'), '| count after', d.get('registry_count_after'))" 2>/dev/null || cut -c1-200 enrol-$1-$i.log)"; done
}
enroll no-evidence $(put poor)
enroll unlisted-agent $(put lenses-missed rogue)
enroll stored $(put stored agent)
enroll returning $(put returning agent)
enroll stranger $(put stranger agent)
for i in 0 1 2; do echo "   audit store-$i: $(./njd-node audit store-$i chain/chain.json)"; done

echo "== a user signs up from their own wallet (STARK proof, verified on chain)"
[ -f chain/user.json ] || python3 shellnet.py wallet --sdk $SDK --dir chain --key user.json --salt 40 --out chain/user.json
SIGNAL=$(printf 'demo account of stored' | sha256sum | cut -c1-64)
for try in first again; do
  echo "   signup ($try): $(./njd-node signup chain/user.json 'demo identity stored' $SIGNAL 2>&1 | python3 -c "
import json,sys
t=sys.stdin.read()
try: d=json.loads(t); print(d.get('status'), '| nullifier', d.get('nullifier','')[:16], '| prove', round(d.get('prove_seconds',0),2), 's | body', d.get('body_bytes'))
except Exception: print(t[:200])")"
done
echo "   signup (returning, never enrolled): $(./njd-node signup chain/user.json 'demo identity returning' $SIGNAL 2>&1 | cut -c1-120)"
python3 -I $SDK/examples/wallet/shellnet_read.py account https://shellnet.ackinacki.org "$(python3 -c "import json;print(json.load(open('chain/chain.json'))['registry'])")" \
  | python3 -c "import json,sys;a=json.load(sys.stdin);print('   registry:', {k:a.get(k) for k in ('state','code_hash','storage_bytes')}, 'SHELL', (a.get('balances') or {}).get('2'))"
