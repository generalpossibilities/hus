#!/usr/bin/env bash
# The committee from the node registry, on node1 (as ubuntu): three
# operators join the node registry, the registry draws the epoch's
# committee, committee.json and the HUS registry follow the drawn order,
# and jobs check both before running. Then a fourth node joins, one
# operator leaves, the next draw differs, and jobs with the old committee
# refuse until the HUS registry's committee is handed over.
set -euo pipefail
mkdir -p ~/njd-epoch-demo && cd ~/njd-epoch-demo
rm -rf chain out recs store-* shares-* committee*.json addresses.json key*.json dkg-*.log enrol-*.log
SDK=${AVM_SDK:-$HOME/.local/share/avm-sdk/current}
N="nice -n 15 ./njd-node"
for i in 0 1 2 3; do ./njd-node keygen key$i.json > /dev/null; done

echo "== node registry: operators 0-2 join, epoch 1 is drawn"
python3 nodes_setup.py nodes --sdk $SDK --node-registry ~/hus-066/node-registry/contract/target/avm \
  --wallet ~/hus-066/examples/njd-demo-wallet/target/avm --keys key0.json key1.json key2.json --out chain
# Addresses by key (the registry holds keys, not addresses).
python3 -c "import json;print(json.dumps({json.load(open(f'key{i}.json'))['public']: f'127.0.0.1:{9400+i}' for i in range(4)}))" > addresses.json
./njd-node committee-from chain/chain.json addresses.json epoch-demo committee.json
# The operator holding key i runs at its index in the committee.
idx() { python3 -c "import json;k=json.load(open('key$1.json'))['public'];print([m['key'] for m in json.load(open('${2:-committee.json}'))['members']].index(k))"; }
echo "   committee order (members sorted by join order): key0 -> $(idx 0), key1 -> $(idx 1), key2 -> $(idx 2)"
python3 nodes_setup.py hus --registry ~/hus-066/registry/contract/target/avm --committee committee.json --chain chain/chain.json

echo "== dkg by the drawn committee"
for i in 0 1 2; do $N dkg committee.json $(idx $i) key$i.json out > dkg-$i.log 2>&1 & done; wait
cut -c1-160 dkg-0.log
$N seal-store out/pk.bin recs 4 > /dev/null

for k in agent; do [ -f $k.json ] || ./njd-node keygen $k.json > /dev/null; done
python3 -c "import json;print(json.dumps({'agents': [json.load(open('agent.json'))['public']], 'require_agent': True}))" > admission.json
put() { ./njd-node vouch recs/$1.store chain/chain.json agent.json recs/$1.att > /dev/null; ./njd-node put store-0 chain/chain.json recs/$1.store recs/$1.att | python3 -c "import json,sys;print(json.load(sys.stdin)['commitment'])"; }
enroll() {  # enroll <label> <commitment> <committee file> <share dir> <key numbers…>
  local label=$1 c=$2 cf=$3 sd=$4; shift 4
  for i in "$@"; do $N enroll $cf $(idx $i $cf) key$i.json $sd/share-$(idx $i $cf).bin chain/chain.json store-$i shares-$i $c 4 --audit=0 --admission=admission.json \
    > enrol-$label-$i.log 2>&1 & done; wait
  echo "== $label"; for i in "$@"; do echo "   key$i: $(cut -c1-230 enrol-$label-$i.log)"; done
}
declare -A C
for n in stored returning stranger other; do C[$n]=$(put $n); done
enroll stored ${C[stored]} committee.json out 0 1 2
enroll returning ${C[returning]} committee.json out 0 1 2

echo "== a committee.json in another order is refused"
python3 -c "
import json; c=json.load(open('committee.json')); m=c['members']; m[0],m[1]=m[1],m[0]
for i,x in enumerate(m): x['index']=i
json.dump(c,open('committee-swapped.json','w'))"
enroll swapped ${C[stranger]} committee-swapped.json out 0 1 2

echo "== epoch 2: key3 joins, the operator holding key2 leaves"
python3 nodes_setup.py next-epoch --chain chain/chain.json --join key3.json --leave 2
./njd-node committee-from chain/chain.json addresses.json epoch-demo committee-2.json
python3 -c "import json;print('   epoch 2 committee:', [ [json.load(open(f'key{i}.json'))['public'] for i in range(4)].index(m['key']) for m in json.load(open('committee-2.json'))['members']], '(key numbers)')"
echo "== the old committee is refused: the node registry has moved on"
enroll stale ${C[stranger]} committee.json out 0 1 2

echo "== hand-over: the epoch-1 committee re-shares the key and the kept shares to epoch 2's, and rotates the HUS registry"
in_c() { python3 -c "import json;k=json.load(open('key$1.json'))['public'];print(int(k in [m['key'] for m in json.load(open('$2'))['members']]))"; }
for i in 0 1 2 3; do
  old=-; [ "$(in_c $i committee.json)" = 1 ] && old=out/share-$(idx $i).bin
  $N handover committee.json committee-2.json key$i.json $old chain/chain.json store-$i shares-$i epoch-$i new-share-$i.bin 4 \
    > handover-$i.log 2>&1 &
done; wait
for i in 0 1 2 3; do echo "   key$i: $(cut -c1-230 handover-$i.log)"; done
mkdir -p out2; cp out/pk.bin out2/
for i in 0 1 3; do mv new-share-$i.bin out2/share-$(idx $i committee-2.json).bin; done
echo "   key2 (left): share file $(ls out/share-$(idx 2).bin 2>/dev/null || echo deleted), kept shares $(ls shares-2 2>/dev/null | wc -l)"
enroll after-stranger ${C[stranger]} committee-2.json out2 0 1 3
enroll after-returning ${C[returning]} committee-2.json out2 0 1 3
