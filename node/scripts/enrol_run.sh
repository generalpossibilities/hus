#!/usr/bin/env bash
# Runs on node1 as ubuntu. Three operators on node1 (the stand is local), nice 15.
set -euo pipefail
cd ~/njd-enrol-demo
SDK=~/.local/share/avm-sdk/current
N="nice -n 15 ./njd-node"
cp ~/njd-node-demo/key0.json ~/njd-node-demo/key1.json . 2>/dev/null || true
[ -f key2.json ] || ./njd-node keygen key2.json > /dev/null
python3 - <<'PY'
import json
keys=[json.load(open(f"key{i}.json"))["public"] for i in range(3)]
json.dump({"job":"node1-enrol-demo-1","members":[{"index":i,"addr":f"127.0.0.1:{9200+i}","key":keys[i]} for i in range(3)]},open("committee.json","w"),indent=1)
PY
for i in 0 1 2; do $N dkg committee.json $i key$i.json out > dkg$i.log 2>&1 & done; wait
echo "dkg: $(cut -c1-140 dkg0.log)"
$N seal-store out/pk.bin recs 4 | tee seal.log
LEN=$(python3 -c "import json;print(json.load(open('seal.log'))['record_bytes'])")
rm -rf chain
python3 enrol_demo.py setup --sdk $SDK --registry ~/hus-066/registry/contract/target/avm \
  --store ~/hus-store-066/record-store/contract/target/avm --committee committee.json --record-len $LEN --out chain
slot=0
for name in stored returning lenses stranger; do
  python3 enrol_demo.py append --chain chain/chain.json --file recs/$name.store
  for i in 0 1 2; do $N enroll committee.json $i key$i.json out/share-$i.bin chain/chain.json $slot 4 > enrol-$name-$i.log 2>&1 & done; wait
  echo "== slot $slot ($name)"; cat enrol-$name-0.log; cut -c1-160 enrol-$name-1.log enrol-$name-2.log
  slot=$((slot + 1))
done
