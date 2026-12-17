#!/usr/bin/env bash
# Runs on node1 as ubuntu: three operators on node1 (the stand is local),
# nice 15, each with its own record store (store-0, store-1, store-2).
#
# Records go to operator 0's store only, as an upload reaches one node; the
# job's sync brings the others up to date. Each operator keeps the ring
# shares of enrolled templates in shares-<i> (secret), and later jobs
# screen against those instead of converting the records again. Drills:
#   heal:   operator 2 loses a record; the next job restores it.
#   shares: operator 2 loses a share file; that record is converted again.
#   loss:   every operator loses an enrolled record; enrolment stops.
set -euo pipefail
cd ~/njd-enrol-demo
SDK=${AVM_SDK:-$HOME/.local/share/avm-sdk/current}
N="nice -n 15 ./njd-node"
cp ~/njd-node-demo/key0.json ~/njd-node-demo/key1.json . 2>/dev/null || true
[ -f key2.json ] || ./njd-node keygen key2.json > /dev/null
python3 - <<'PY'
import json
keys=[json.load(open(f"key{i}.json"))["public"] for i in range(3)]
json.dump({"job":"node1-enrol-demo-2","members":[{"index":i,"addr":f"127.0.0.1:{9200+i}","key":keys[i]} for i in range(3)]},open("committee.json","w"),indent=1)
PY
for i in 0 1 2; do $N dkg committee.json $i key$i.json out > dkg$i.log 2>&1 & done; wait
echo "dkg: $(cut -c1-140 dkg0.log)"
rm -rf chain store-0 store-1 store-2 shares-0 shares-1 shares-2 epoch-0 epoch-1 epoch-2
python3 enrol_demo.py setup --sdk $SDK --registry ~/hus-066/registry/contract/target/avm --wallet ~/hus-066/examples/njd-demo-wallet/target/avm --committee committee.json --out chain | tee setup.log
$N seal-store out/pk.bin chain/chain.json recs 4 | tee seal.log

for k in agent remover rogue; do [ -f $k.json ] || ./njd-node keygen $k.json > /dev/null; done
python3 -c "import json;pub=lambda k: json.load(open(k+'.json'))['public'];print(json.dumps({'agents': [pub('agent')], 'require_agent': True, 'removers': [pub('remover')]}))" > admission.json
put() { ./njd-node vouch recs/$1.store chain/chain.json agent.json recs/$1.att > /dev/null; ./njd-node put store-0 chain/chain.json recs/$1.store recs/$1.att | python3 -c "import json,sys;print(json.load(sys.stdin)['commitment'])"; }
enroll() {  # enroll <label> <commitment> [flags…]; audits off unless a flag sets them
  local extra="${*:3}"
  for i in 0 1 2; do HUS_MPC_TRACE=1 /usr/bin/time -f "maxrss %M KB" $N enroll committee.json $i key$i.json out/share-$i.bin chain/chain.json store-$i shares-$i $2 4 --epoch=epoch-$i --groups=3 $extra --audit=0 --admission=admission.json > enrol-$1-$i.log 2> trace-$1-$i.log & done; wait
  echo "== $1"; cat enrol-$1-0.log; cut -c1-200 enrol-$1-1.log enrol-$1-2.log; grep -h "phase\|maxrss" trace-$1-0.log || true; grep -h "njd-node:" trace-$1-*.log || true
}
reshuffle() {
  for i in 0 1 2; do /usr/bin/time -f "maxrss %M KB" $N reshuffle committee.json $i key$i.json out/share-$i.bin chain/chain.json store-$i shares-$i epoch-$i 4 > shuffle-$i.log 2> shuffle-trace-$i.log & done; wait
  echo "== reshuffle"; cat shuffle-0.log; cut -c1-200 shuffle-1.log shuffle-2.log; grep -h "maxrss\|njd-node:" shuffle-trace-*.log || true
}
audit() { for i in 0 1 2; do echo "audit store-$i: $(./njd-node audit store-$i chain/chain.json)"; done; }

declare -A C
for name in stored returning poor lenses lenses-audited lenses-missed lenses-retry stranger other late late-again other-again other-scan withheld stalled racer; do C[$name]=$(put $name); done

echo "-- before any epoch: everyone compared in full"
for name in stored returning stranger other; do enroll $name ${C[$name]}; done
reshuffle

echo "-- with the epoch (irises only): stage 1 over shuffled positions, both irises decide for the close ones"
enroll returning-epoch ${C[returning]}
echo "-- the full path, irises and fingers against everyone"
enroll poor-capture ${C[poor]}
enroll lenses-flagged ${C[lenses]}
enroll lenses-audited ${C[lenses-audited]} --audit=1
echo "-- enrolled since the shuffle: compared in full as recent"
enroll late ${C[late]}
enroll late-again ${C[late-again]}
echo "-- an earlier attempt never finished (as if an operator aborted on seeing the audit coin): the retry takes the full path"
touch store-1/${C[lenses-retry]}.attempt
enroll lenses-retry ${C[lenses-retry]}
echo "-- lenses the station missed and no audit drawn: the accepted residual (it enrols)"
enroll lenses-missed ${C[lenses-missed]}
audit

echo "-- removal: never frees a person to enrol again (an app may still hold their pass); the slot's record stays in the comparison"
index_of() { python3 -c "import json;print(json.load(open('enrol-$1-0.log'))['index'])"; }
remove() {  # remove <label> <index> <request.json>
  for i in 0 1 2; do $N revoke committee.json $i key$i.json chain/chain.json store-$i shares-$i $2 --request=$3 --admission=admission.json --share=out/share-$i.bin --fingers=4 > rm-$1-$i.log 2>&1 & done; wait
  echo "== remove $1: $(python3 -c "import json;d=json.load(open('rm-$1-0.log'));print(d.get('outcome'), '|', d.get('detail', ''), '| still compared', d.get('still_compared', '-'))" 2>/dev/null || cut -c1-200 rm-$1-0.log)"
  for i in 1 2; do echo "   op$i: $(python3 -c "import json;print(json.load(open('rm-$1-$i.log')).get('outcome'))" 2>/dev/null || cut -c1-160 rm-$1-$i.log)"; done
}
consent() { ./njd-node consent chain/chain.json agent.json "$@" > /dev/null; }  # <index> <scan record> <valid s> <out> [--for-index=N]
consent $(index_of other) recs/poor.store 600 req-wrong-scan.json
echo "-- someone else's scan (person 80), with a consent, asks to remove person 82's slot: refused"
remove wrong-scan $(index_of other) req-wrong-scan.json
echo "-- person 82's fresh scan without a consent for the removal (its enrolment evidence doesn't count): refused"
echo '{"kind": "self", "scan": "'${C[other-scan]}'", "expires": '$(( $(date +%s) + 600 ))'}' > req-no-consent.json
remove no-consent $(index_of other) req-no-consent.json
echo "-- a consent signed for another slot: refused"
consent $(index_of other) recs/other-scan.store 600 req-other-slot.json --for-index=0
remove other-slot $(index_of other) req-other-slot.json
echo "-- an expired consent: refused"
consent $(index_of other) recs/other-scan.store -10 req-expired.json
remove expired $(index_of other) req-expired.json
echo "-- person 82 removes their own slot: a fresh scan and a consent for this slot, signed at the station"
consent $(index_of other) recs/other-scan.store 600 req-self.json
remove self $(index_of other) req-self.json
ls store-0/${C[other]}.rec store-0/${C[other]}.removal | sed 's/^/   kept: /'
echo "-- person 82 again, under another account: refused, the removed slot still matches"
enroll other-again ${C[other-again]}
echo "-- the duplicate the lenses got through (person 80, slot $(index_of lenses-missed)) against slot 0: proven by the committee, removed"
echo '{"kind": "duplicate", "of": 0}' > req-dup.json
remove duplicate $(index_of lenses-missed) req-dup.json
echo "-- two different people are not a duplicate: refused"
echo '{"kind": "duplicate", "of": 1}' > req-not-dup.json
remove not-duplicate $(index_of late) req-not-dup.json
echo "-- for cause: a remover not on the policy's list is refused; the listed remover removes slot $(index_of late) as fake"
echo "demo evidence: the capture was synthetic" > evidence.txt
./njd-node removal chain/chain.json rogue.json $(index_of late) fake evidence.txt req-rogue.json > /dev/null
remove rogue $(index_of late) req-rogue.json
./njd-node removal chain/chain.json remover.json $(index_of late) fake evidence.txt req-cause.json > /dev/null
remove cause $(index_of late) req-cause.json
audit

echo "-- operator 0 signs but withholds the submission: operator 1 submits from its own wallet after its turn (60 s)"
NJD_DRILL_WITHHOLD=0 enroll withheld ${C[withheld]}
for i in 0 1 2; do echo "   op$i: $(python3 -c "import json;d=json.load(open('enrol-withheld-$i.log'));print(d.get('submitted'), '|', d.get('submitted_by'), '| count after', d.get('registry_count_after'))")"; done

echo "-- every operator signs 'stalled' and withholds it: its slot stays bound to it"
NJD_DRILL_WITHHOLD=all enroll stalled ${C[stalled]}
echo "-- another record for that slot: no operator signs the slot twice; the stalled enrolment is submitted instead"
enroll racer ${C[racer]}
echo "-- the other record again: it gets the next slot"
enroll racer-again ${C[racer]}
for i in 0 1 2; do ls store-$i/sign-*.bound | wc -l | sed "s/^/   op$i slots bound: /"; done

echo "-- records sealed by the station pipeline: reflex, iris codes, lens check, report, encryption"
./njd-node seal-station out/pk.bin chain/chain.json recs 4 | tee station.log
for name in st-stored st-returning st-lenses; do
  C[$name]=$(put $name)
  echo "   $name: commitment from put ${C[$name]}"
done
enroll st-stored ${C[st-stored]}
enroll st-returning ${C[st-returning]}
enroll st-lenses ${C[st-lenses]}

echo "-- heal: operator 2 loses the stored record"
rm store-2/${C[stored]}.rec
enroll heal-returning ${C[returning]}
audit | tail -1

echo "-- loss: every operator loses the stored record"
rm store-0/${C[stored]}.rec store-1/${C[stored]}.rec store-2/${C[stored]}.rec
enroll loss-returning ${C[returning]}
