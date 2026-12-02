#!/usr/bin/env bash
# The node registry on Shellnet (node1, as ubuntu, after shellnet_run.sh):
# the three operators join it through their own wallets, it draws the
# committee, and enrolments then run only with that committee.
set -euo pipefail
cd ~/njd-shellnet-demo
SDK=${AVM_SDK:-$HOME/.local/share/avm-sdk/current}
N="nice -n 15 ./njd-node"
[ -f nr-owner.json ] || ./njd-node keygen nr-owner.json > /dev/null
echo "== the node registry on Shellnet; operators join through their wallets; epoch 1 drawn"
python3 shellnet_nodes.py --sdk $SDK --node-registry ~/hus-066/node-registry/contract/target/avm --chain chain/chain.json \
  --owner-key nr-owner.json --publisher-key publisher.json --keys key0.json key1.json key2.json
python3 -c "import json;print(json.dumps({m['key']: m['addr'] for m in json.load(open('committee.json'))['members']}))" > addresses.json
# The Block Manager shows the draw once its block is final: wait for it.
for t in $(seq 1 30); do
  ./njd-node committee-from chain/chain.json addresses.json hus-shellnet-1 committee-nr.json > committee-nr.log 2>&1 || true
  python3 -c "import json,sys;sys.exit(0 if json.load(open('committee-nr.json'))['members'] else 1)" 2>/dev/null && break
  sleep 5
done
cat committee-nr.log
python3 -c "
import json
a=[m['key'] for m in json.load(open('committee.json'))['members']]; b=[m['key'] for m in json.load(open('committee-nr.json'))['members']]
print('   committee.json matches the node registry:', a==b)"
enroll() {
  for i in 0 1 2; do $N enroll committee.json $i key$i.json out/share-$i.bin chain/chain.json store-$i shares-$i $2 4 --audit=0 --admission=admission.json > enrol-$1-$i.log 2>&1 & done; wait
  echo "== $1: $(cut -c1-330 enrol-$1-0.log)"; grep -h "njd-node:" enrol-$1-*.log || true
}
for k in agent; do [ -f $k.json ] || ./njd-node keygen $k.json > /dev/null; done
python3 -c "import json;print(json.dumps({'agents': [json.load(open('agent.json'))['public']], 'require_agent': True}))" > admission.json
put() { ./njd-node vouch recs/$1.store chain/chain.json agent.json recs/$1.att > /dev/null; ./njd-node put store-0 chain/chain.json recs/$1.store recs/$1.att | python3 -c "import json,sys;print(json.load(sys.stdin)['commitment'])"; }
enroll other $(put other)
enroll lenses $(put lenses)
