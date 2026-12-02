#!/usr/bin/env bash
# HUS on Shellnet (node1, as ubuntu): three operators on node1, the HUS
# registry on Acki Nacki's public AVM test network. Registry reads come from
# the Shellnet Block Manager, enrolments go to the Shellnet node signed with
# the registry's owner key.
set -euo pipefail
mkdir -p ~/njd-shellnet-demo && cd ~/njd-shellnet-demo
SDK=${AVM_SDK:-$HOME/.local/share/avm-sdk/current}
N="nice -n 15 ./njd-node"
for k in owner publisher; do [ -f $k.json ] || ./njd-node keygen $k.json > /dev/null; done
for i in 0 1 2; do [ -f key$i.json ] || ./njd-node keygen key$i.json > /dev/null; done
python3 -c "import json;print(json.dumps({'job':'hus-shellnet-1','members':[{'index':i,'addr':f'127.0.0.1:{9500+i}','key':json.load(open(f'key{i}.json'))['public']} for i in range(3)]}))" > committee.json

echo "== the HUS registry on Shellnet"
python3 shellnet_setup.py --sdk $SDK --registry ~/hus-066/registry/contract/target/avm --committee committee.json \
  --owner-key owner.json --publisher-key publisher.json --out chain
REG=$(python3 -c "import json;print(json.load(open('chain/chain.json'))['registry'])")
echo "   read back by the node: $(./njd-node audit store-0 chain/chain.json)"

echo "== dkg"
if [ ! -f out/pk.bin ]; then for i in 0 1 2; do $N dkg committee.json $i key$i.json out > dkg-$i.log 2>&1 & done; wait; cut -c1-150 dkg-0.log; fi
$N seal-store out/pk.bin recs 4 > /dev/null
for k in agent; do [ -f $k.json ] || ./njd-node keygen $k.json > /dev/null; done
python3 -c "import json;print(json.dumps({'agents': [json.load(open('agent.json'))['public']], 'require_agent': True}))" > admission.json
put() { ./njd-node vouch recs/$1.store chain/chain.json agent.json recs/$1.att > /dev/null; ./njd-node put store-0 chain/chain.json recs/$1.store recs/$1.att | python3 -c "import json,sys;print(json.load(sys.stdin)['commitment'])"; }
enroll() {
  for i in 0 1 2; do $N enroll committee.json $i key$i.json out/share-$i.bin chain/chain.json store-$i shares-$i $2 4 --audit=0 --admission=admission.json > enrol-$1-$i.log 2>&1 & done; wait
  echo "== $1: $(cut -c1-330 enrol-$1-0.log)"; grep -h "njd-node:" enrol-$1-*.log || true
}
for n in stored returning stranger; do enroll $n $(put $n); done
echo "== the registry as Shellnet's Block Manager shows it"
python3 -I $SDK/examples/wallet/shellnet_read.py account https://shellnet.ackinacki.org "$REG" | python3 -c "import json,sys;a=json.load(sys.stdin);print({k:a[k] for k in ('state','balances','code_hash','storage_bytes')})"
echo "   enrolled, read by the node: $(./njd-node audit store-0 chain/chain.json)"
