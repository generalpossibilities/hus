#!/usr/bin/env bash
# A hand-over on Shellnet (node1, as ubuntu, after shellnet_run.sh): key3
# joins the node registry through a new wallet, key2's wallet leaves, a
# wallet draws epoch 2, the epoch-1 committee hands the key and the kept
# shares to epoch 2's and rotates the HUS registry (hybrid signatures,
# submitted from the operators' own wallets), and jobs then run with the
# new committee.
set -euo pipefail
D=${NJD_SHELLNET_DIR:-$HOME/njd-shellnet-v2}
cd $D
SDK=${AVM_SDK:-$HOME/.local/share/avm-sdk/current}
C=${HUS_CONTRACTS:-$HOME/hus-066}
N="nice -n 15 ./njd-node"
idx() { python3 -c "import json;k=json.load(open('key$1.json'))['public'];print([m['key'] for m in json.load(open('$2'))['members']].index(k))"; }
in_c() { python3 -c "import json;k=json.load(open('key$1.json'))['public'];print(int(k in [m['key'] for m in json.load(open('$2'))['members']]))"; }
[ -f key3.json ] || { ./njd-node keygen key3.json > /dev/null; chmod 600 key3.json; }

echo "== node registry: key3 joins, key2 leaves, a wallet draws epoch 2"
python3 shellnet.py epoch --sdk $SDK --dir chain --artifacts $C/node-registry/contract/target/avm --join key3.json --leave 2
python3 -c "import json;print(json.dumps({json.load(open(f'key{i}.json'))['public']: f'127.0.0.1:{9500+i}' for i in range(4)}))" > addresses.json
for t in $(seq 1 30); do
  ./njd-node committee-from chain/chain.json addresses.json hus-shellnet-v2-e2 committee-2.json > committee-2.log 2>&1 || true
  python3 -c "
import json,sys;ks=[json.load(open(f'key{i}.json'))['public'] for i in range(4)]
sys.exit(0 if ks[3] in [m['key'] for m in json.load(open('committee-2.json'))['members']] else 1)" 2>/dev/null && break
  sleep 5
done
echo "   epoch 2: $(python3 -c "import json;ks=[json.load(open(f'key{i}.json'))['public'] for i in range(4)];print(['key%d' % ks.index(m['key']) for m in json.load(open('committee-2.json'))['members']])")"

echo "== jobs with the epoch-1 committee are refused now"
for i in 0 1 2; do m=$(idx $i committee.json); $N enroll committee.json $m key$i.json out/share-$m.bin chain/op-$i.json store-$i shares-$i 00 4 --audit=0 > stale-$i.log 2>&1 & done; wait
for i in 0 1 2; do echo "   key$i: $(cut -c1-140 stale-$i.log)"; done

echo "== hand-over; the rotation goes from the operators' wallets"
for i in 0 1 2 3; do
  old=-; [ "$(in_c $i committee.json)" = 1 ] && old=out/share-$(idx $i committee.json).bin
  $N handover committee.json committee-2.json key$i.json $old chain/op-$i.json store-$i shares-$i epoch-$i new-share-$i.bin 4 > handover-$i.log 2>&1 &
done; wait
for i in 0 1 2 3; do echo "   key$i: $(cut -c1-220 handover-$i.log)"; done
mkdir -p out2 && cp out/pk.bin out2/
for i in 0 1 3; do mv new-share-$i.bin out2/share-$(idx $i committee-2.json).bin; done
echo "   key2 (left): old share $(ls out/share-$(idx 2 committee.json).bin 2>/dev/null || echo deleted), kept shares $(ls shares-2 2>/dev/null | wc -l)"

echo "== with the epoch-2 committee"
put() { ./njd-node vouch recs/$1.store chain/chain.json agent.json recs/$1.att > /dev/null; ./njd-node put store-0 chain/chain.json recs/$1.store recs/$1.att | python3 -c "import json,sys;print(json.load(sys.stdin)['commitment'])"; }
enroll2() {
  for i in 0 1 3; do m=$(idx $i committee-2.json)
    $N enroll committee-2.json $m key$i.json out2/share-$m.bin chain/op-$i.json store-$i shares-$i $2 4 --audit=0 --admission=admission.json > enrol-$1-$i.log 2>&1 &
  done; wait
  echo "   $1: $(python3 -c "import json;d=json.load(open('enrol-$1-0.log'));j=d.get('job',{});print(d.get('outcome'), '| node_epoch', j.get('node_epoch'), '| from kept shares', j.get('from_kept_shares'), '| count after', d.get('registry_count_after'))" 2>/dev/null || cut -c1-200 enrol-$1-0.log)"
  grep -h "njd-node:" enrol-$1-*.log || true
}
enroll2 newcomer $(put newcomer)
enroll2 returning-again $(put returning)
