#!/usr/bin/env bash
# The forwarder on Shellnet (node1, as ubuntu, after shellnet_nodes_run.sh):
# only the forwarder holds the registry's owner key; the operators submit
# through it and hold no owner key. Then the forwarder is attacked.
set -euo pipefail
cd ~/njd-shellnet-demo
N="nice -n 15 ./njd-node"
F=http://127.0.0.1:9320
pkill -u ubuntu -f "^\./njd-node forwarder " || true
(setsid nohup ./njd-node forwarder chain/chain.json 127.0.0.1:9320 > forwarder.log 2>&1 < /dev/null &)
sleep 1; echo "== forwarder: $(curl -s $F/health)"
# The operators' chain.json: Shellnet reads, the forwarder for calls, no owner key.
python3 - <<'PY'
import json
c = json.load(open('chain/chain.json')); s = c['shellnet']
json.dump({'shellnet': {'node': s['node'], 'reader': s['reader']}, 'registry': c['registry'],
           'node_registry': c.get('node_registry'), 'forwarder': 'http://127.0.0.1:9320'}, open('chain-ops.json', 'w'), indent=1)
PY
echo "   the operators' chain.json names an owner key: $(grep -c owner_key chain-ops.json || true)"
for k in agent; do [ -f $k.json ] || ./njd-node keygen $k.json > /dev/null; done
python3 -c "import json;print(json.dumps({'agents': [json.load(open('agent.json'))['public']], 'require_agent': True}))" > admission.json
put() { ./njd-node vouch recs/$1.store chain-ops.json agent.json recs/$1.att > /dev/null; ./njd-node put store-0 chain-ops.json recs/$1.store recs/$1.att | python3 -c "import json,sys;print(json.load(sys.stdin)['commitment'])"; }
enroll() {
  for i in 0 1 2; do $N enroll committee.json $i key$i.json out/share-$i.bin chain-ops.json store-$i shares-$i $2 4 --audit=0 --admission=admission.json > enrol-$1-$i.log 2>&1 & done; wait
  echo "== $1: $(python3 -c "import json;d=json.load(open('enrol-$1-0.log'));print(d.get('outcome'), 'submitted:', d.get('submitted'), 'count after:', d.get('registry_count_after'))")"
  grep -h "njd-node:" enrol-$1-*.log || true
}
enroll late $(put late)
enroll late-again $(put late-again)
before=$(./njd-node audit store-0 chain-ops.json)

echo "== attacks on the forwarder"
echo "   not hex:            $(curl -s -d 'zz' $F/registry/enroll)"
echo "   signed by no one:   $(python3 -c "import os;print(os.urandom(64).hex()+'01'+'00'+os.urandom(64).hex())" | curl -s --data-binary @- $F/registry/enroll)"
body=$(grep -o "forwarded enroll: \"ok\" body=[0-9a-f]*" forwarder.log | tail -1 | sed 's/.*body=//')
echo "   replay of 'late':   $(echo -n $body | curl -s --data-binary @- $F/registry/enroll)"
echo "   another method:     $(curl -s -d '00' $F/registry/signup)"
echo "   registry before: $before"
echo "   registry after:  $(./njd-node audit store-0 chain-ops.json)"
echo "== forwarder log"; cut -c1-160 forwarder.log
pkill -u ubuntu -f "^\./njd-node forwarder " || true
