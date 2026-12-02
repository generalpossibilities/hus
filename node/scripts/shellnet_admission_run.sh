#!/usr/bin/env bash
# Admission on Shellnet (node1, as ubuntu, after shellnet_handover_run.sh,
# with the forwarder service running): records are matched only if the
# station vouched for them; here the supervising agent's signature (the
# registry's policy lists one agent key).
set -euo pipefail
cd ~/njd-shellnet-demo
N="nice -n 15 ./njd-node"
idx() { python3 -c "import json;k=json.load(open('key$1.json'))['public'];print([m['key'] for m in json.load(open('$2'))['members']].index(k))"; }
for k in agent rogue; do [ -f $k.json ] || ./njd-node keygen $k.json > /dev/null; done
python3 -c "import json;print(json.dumps({'agents': [json.load(open('agent.json'))['public']], 'require_agent': True}))" > admission.json
./njd-node seal-store out/pk.bin recs 4 > /dev/null
./njd-node vouch recs/newcomer.store chain-ops.json agent.json recs/newcomer.att > /dev/null
./njd-node vouch recs/returning.store chain-ops.json agent.json recs/returning.att > /dev/null
./njd-node vouch recs/lenses-missed.store chain-ops.json rogue.json recs/lenses-missed.att > /dev/null

put() { ./njd-node put store-0 chain-ops.json recs/$1.store ${2:-} | python3 -c "import json,sys;print(json.load(sys.stdin)['commitment'])"; }
enroll2() {
  for i in 0 1 3; do $N enroll committee-2.json $(idx $i committee-2.json) key$i.json out2/share-$(idx $i committee-2.json).bin chain-ops.json \
    store-$i shares-$i $2 4 --audit=0 --admission=admission.json > enrol-$1-$i.log 2>&1 & done; wait
  echo "== $1: $(python3 -c "import json;d=json.load(open('enrol-$1-0.log'));print(d.get('outcome'), '| vouched', d.get('job',{}).get('vouched'), '| count after', d.get('registry_count_after'))" 2>/dev/null || cut -c1-200 enrol-$1-0.log)"
  for i in 1 3; do echo "   key$i: $(python3 -c "import json;print(json.load(open('enrol-$1-$i.log')).get('outcome'))" 2>/dev/null || cut -c1-120 enrol-$1-$i.log)"; done
}
enroll2 no-evidence $(put poor)
enroll2 unlisted-agent $(put lenses-missed recs/lenses-missed.att)
enroll2 newcomer $(put newcomer recs/newcomer.att)
enroll2 returning $(put returning recs/returning.att)

echo "== the upload endpoint"
rm -rf upload-store
(setsid nohup ./njd-node serve upload-store chain-ops.json admission.json 127.0.0.1:9311 > serve-admission.log 2>&1 < /dev/null &)
sleep 1
bundle() { python3 -c "
import json, sys
rec = open('recs/$1.store', 'rb').read().hex()
ev = json.load(open('recs/$1.att')) if '$2' == 'with' else {'attestation': None, 'agent': None}
print(json.dumps({'record': rec, **ev}))"; }
echo "   without evidence:  $(bundle newcomer without | curl -s --data-binary @- http://127.0.0.1:9311/records)"
echo "   unlisted agent:    $(bundle lenses-missed with | curl -s --data-binary @- http://127.0.0.1:9311/records)"
echo "   vouched:           $(bundle newcomer with | curl -s --data-binary @- http://127.0.0.1:9311/records | cut -c1-120)"
pkill -u ubuntu -f "^\./njd-node serve upload-store " || true
