#!/usr/bin/env bash
# A hand-over on Shellnet (node1, as ubuntu, after shellnet_forwarder_run.sh
# and with the forwarder service running): key3 joins the node registry,
# key2 leaves, epoch 2 is drawn, the epoch-1 committee hands the key and the
# kept shares to epoch 2's and rotates the HUS registry through the
# forwarder, and jobs then run with the new committee.
set -euo pipefail
cd ~/njd-shellnet-demo
SDK=${AVM_SDK:-$HOME/.local/share/avm-sdk/current}
N="nice -n 15 ./njd-node"
idx() { python3 -c "import json;k=json.load(open('key$1.json'))['public'];print([m['key'] for m in json.load(open('$2'))['members']].index(k))"; }
in_c() { python3 -c "import json;k=json.load(open('key$1.json'))['public'];print(int(k in [m['key'] for m in json.load(open('$2'))['members']]))"; }
[ -f key3.json ] || ./njd-node keygen key3.json > /dev/null

echo "== node registry: key3 joins, key2 leaves, epoch 2 drawn"
python3 shellnet_nodes.py --sdk $SDK --node-registry ~/hus-066/node-registry/contract/target/avm --chain chain/chain.json \
  --owner-key nr-owner.json --publisher-key publisher.json --next-epoch --join key3.json --leave 2
python3 -c "import json;print(json.dumps({json.load(open(f'key{i}.json'))['public']: f'127.0.0.1:{9500+i}' for i in range(4)}))" > addresses.json
./njd-node committee-from chain-ops.json addresses.json hus-shellnet-2 committee-2.json
echo "   epoch 2: $(python3 -c "import json;ks=[json.load(open(f'key{i}.json'))['public'] for i in range(4)];print(['key%d' % ks.index(m['key']) for m in json.load(open('committee-2.json'))['members']])")"

echo "== jobs with the epoch-1 committee are refused now"
for i in 0 1 2; do $N enroll committee.json $i key$i.json out/share-$i.bin chain-ops.json store-$i shares-$i 00 4 --audit=0 > stale-$i.log 2>&1 & done; wait
for i in 0 1 2; do echo "   key$i: $(cut -c1-140 stale-$i.log)"; done

echo "== hand-over (the rotation goes through the forwarder service)"
for i in 0 1 2 3; do
  old=-; [ "$(in_c $i committee.json)" = 1 ] && old=out/share-$(idx $i committee.json).bin
  $N handover committee.json committee-2.json key$i.json $old chain-ops.json store-$i shares-$i epoch-$i new-share-$i.bin 4 > handover-$i.log 2>&1 &
done; wait
for i in 0 1 2 3; do echo "   key$i: $(cut -c1-220 handover-$i.log)"; done
mkdir -p out2 && cp out/pk.bin out2/
for i in 0 1 3; do mv new-share-$i.bin out2/share-$(idx $i committee-2.json).bin; done
echo "   key2 (left): old share $(ls out/share-2.bin 2>/dev/null || echo deleted), kept shares $(ls shares-2 2>/dev/null | wc -l)"

echo "== with the epoch-2 committee"
./njd-node seal-station out/pk.bin chain-ops.json recs 4 > station.log
for k in agent; do [ -f $k.json ] || ./njd-node keygen $k.json > /dev/null; done
python3 -c "import json;print(json.dumps({'agents': [json.load(open('agent.json'))['public']], 'require_agent': True}))" > admission.json
put() { ./njd-node vouch recs/$1.store chain-ops.json agent.json recs/$1.att > /dev/null; ./njd-node put store-0 chain-ops.json recs/$1.store recs/$1.att | python3 -c "import json,sys;print(json.load(sys.stdin)['commitment'])"; }
enroll2() {
  for i in 0 1 3; do $N enroll committee-2.json $(idx $i committee-2.json) key$i.json out2/share-$(idx $i committee-2.json).bin chain-ops.json store-$i shares-$i $2 4 --audit=0 --admission=admission.json > enrol-$1-$i.log 2>&1 & done; wait
  echo "== $1: $(python3 -c "import json;d=json.load(open('enrol-$1-0.log'));j=d.get('job',{});print(d.get('outcome'), '| node_epoch', j.get('node_epoch'), '| from kept shares', j.get('from_kept_shares'), '| converted', j.get('converted'), '| count after', d.get('registry_count_after'))" 2>/dev/null || cut -c1-200 enrol-$1-0.log)"
  grep -h "njd-node:" enrol-$1-*.log || true
}
enroll2 new-person $(put st-stored)
enroll2 returning $(put returning)
