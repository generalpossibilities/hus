#!/usr/bin/env bash
# The laptop's half: operator 2, and the station uploading records to node1.
set -euo pipefail
S=${NET_DEMO_DIR:-$HOME/njd-net-demo-op2}
rm -rf $S && mkdir -p $S && cd $S
B=~/hus/target/debug/njd-node
NS() { timeout 900 ssh -o ConnectTimeout=15 njd-cloud "sudo -u ubuntu /home/ubuntu/njd-net-demo/net_side.sh $*"; }
cleanup() { NS stop > /dev/null 2>&1 || true; [ -n "${TUN:-}" ] && kill $TUN 2>/dev/null || true; }
trap cleanup EXIT

# Tunnels: node1's 127.0.0.1:9202 → this laptop's operator 2; this laptop's
# 9300 and 9310 → node1's chain RPC and upload endpoint.
ssh -N -o ExitOnForwardFailure=yes -L 9300:127.0.0.1:9300 -L 9310:127.0.0.1:9310 -R 9202:127.0.0.1:9202 njd-cloud &
TUN=$!; sleep 3

$B keygen key2.json > /dev/null
python3 - "$(NS init)" "$(python3 -c "import json;print(json.load(open('key2.json'))['public'])")" > committee.json <<'PY'
import json, sys
keys = json.loads(sys.argv[1]) + [sys.argv[2]]
print(json.dumps({"job": "cross-machine-demo-1", "members": [{"index": i, "addr": f"127.0.0.1:{9200+i}", "key": k} for i, k in enumerate(keys)]}))
PY
$B keygen agent.json > /dev/null
[ -f remover.json ] || ./njd-node keygen remover.json > /dev/null
python3 -c "import json;pub=lambda k: json.load(open(k+'.json'))['public'];print(json.dumps({'agents': [pub('agent')], 'require_agent': True, 'removers': [pub('remover')]}))" > admission.json
scp -q committee.json njd-cloud:/tmp/njd-net-committee.json && scp -q admission.json njd-cloud:/tmp/njd-net-admission.json && NS committee > /dev/null

op2() {  # op2 <log> <args…>: operator 2 here, in the background
  local log=$1; shift
  ( /usr/bin/time -f "%e s %M KB" $B "$@" > $log.json 2> $log.err ) &
  OP2=$!; sleep 2
}
show() { echo "   node1 op0: $(echo "$1" | cut -c1-300)"; echo "   laptop op2: $(cut -c1-300 $2.json) [$(tail -1 $2.err)]"; }

echo "== dkg"
op2 dkg dkg committee.json 2 key2.json out; R=$(NS dkg); wait $OP2; show "$R" dkg
echo "== chain and servers on node1"
REG=$(NS chain); NS servers > /dev/null
echo "{\"rpc\": \"http://127.0.0.1:9300\", \"registry\": \"$REG\"}" > chain.json
echo "   registry $REG, read over the RPC: $($B audit store-2 chain.json)"

echo "== the station seals records here and uploads them to node1"
$B seal-store out/pk.bin recs 4 > /dev/null
declare -A C
for n in stored returning lenses stranger other other-again late; do
  $B vouch recs/$n.store chain.json agent.json recs/$n.att > /dev/null
  C[$n]=$(python3 -c "import json;print(json.dumps({'record': open('recs/$n.store','rb').read().hex(), **json.load(open('recs/$n.att'))}))" \
    | curl -s --data-binary @- http://127.0.0.1:9310/records | python3 -c "import json,sys;print(json.load(sys.stdin)['commitment'])")
done
echo "   uploaded 7 vouched bundles; an unvouched one: $(python3 -c "import json;print(json.dumps({'record': open('recs/late.store','rb').read().hex(), 'attestation': None, 'agent': None}))" | curl -s --data-binary @- http://127.0.0.1:9310/records)"

E() {  # E <label> <commitment> [flags…]
  local label=$1 c=$2; shift 2
  echo "== $label"
  op2 e-$label enroll committee.json 2 key2.json out/share-2.bin chain.json store-2 shares-2 $c 4 --epoch=epoch-2 --groups=2 "$@" --audit=0 --admission=admission.json
  R=$(NS enroll $label $c "$@"); wait $OP2; show "$R" e-$label
}
E stored ${C[stored]}
E returning ${C[returning]}
E stranger ${C[stranger]}
E other ${C[other]}
echo "== reshuffle"
op2 shuffle reshuffle committee.json 2 key2.json out/share-2.bin chain.json store-2 shares-2 epoch-2 4; R=$(NS reshuffle); wait $OP2; show "$R" shuffle
E returning-epoch ${C[returning]}
E lenses-flagged ${C[lenses]}
IDX=$(python3 -c "import json;print(json.load(open('e-other.json'))['index'])")
echo "== remove index $IDX for cause (the listed remover); the record stays in the comparison"
echo "demo evidence" > evidence.txt
./njd-node removal chain.json remover.json $IDX fault evidence.txt req-cause.json > /dev/null
scp -q req-cause.json njd-cloud:/tmp/njd-net-req.json
op2 revoke revoke committee.json 2 key2.json chain.json store-2 shares-2 $IDX --request=req-cause.json --admission=admission.json; R=$(NS revoke $IDX); wait $OP2; show "$R" revoke
echo "-- person 82 again: refused, the removed slot still matches"
E other-again ${C[other-again]}
echo "== gc on node1 (records never enrolled: refused ones and 'late')"
NS gc
