#!/usr/bin/env bash
# node1's half of the cross-machine demo: operators 0 and 1, the chain RPC
# (chain-serve) and the upload endpoint (serve), all on loopback; operator 2
# runs elsewhere, reached through an SSH tunnel on 127.0.0.1:9202.
set -euo pipefail
mkdir -p ~/njd-net-demo && cd ~/njd-net-demo
N="nice -n 15 ./njd-node"
cmd=$1; shift
case $cmd in
  init)
    for i in 0 1; do [ -f key$i.json ] || ./njd-node keygen key$i.json > /dev/null; done
    python3 -c "import json;print(json.dumps([json.load(open(f'key{i}.json'))['public'] for i in (0,1)]))" ;;
  committee) cp /tmp/njd-net-committee.json committee.json; cp /tmp/njd-net-admission.json admission.json; echo ok ;;
  dkg) for i in 0 1; do $N dkg committee.json $i key$i.json out > dkg$i.log 2>&1 & done; wait; cat dkg0.log ;;
  chain)
    rm -rf chain store-0 store-1 shares-0 shares-1 epoch-0 epoch-1
    python3 ~/njd-enrol-demo/enrol_demo.py setup --sdk ~/.local/share/avm-sdk/current \
      --registry ~/hus-066/registry/contract/target/avm --wallet ~/hus-066/examples/njd-demo-wallet/target/avm --committee committee.json --out chain > chain.log
    python3 -c "import json;print(json.load(open('chain/chain.json'))['registry'])" ;;
  servers)
    (setsid nohup ./njd-node chain-serve chain/chain.json 127.0.0.1:9300 > chain-serve.log 2>&1 < /dev/null &)
    (setsid nohup ./njd-node serve store-0 chain/chain.json admission.json 127.0.0.1:9310 > serve.log 2>&1 < /dev/null &)
    sleep 1; echo up ;;
  stop) pkill -u ubuntu -f "^\./njd-node (chain-serve|serve) " || true; echo stopped ;;
  enroll)
    label=$1; c=$2; shift 2
    for i in 0 1; do $N enroll committee.json $i key$i.json out/share-$i.bin chain/chain.json store-$i shares-$i $c 4 \
      --epoch=epoch-$i --groups=2 "$@" --audit=0 --admission=admission.json > enrol-$label-$i.log 2>&1 & done; wait
    cat enrol-$label-0.log ;;
  reshuffle) for i in 0 1; do $N reshuffle committee.json $i key$i.json out/share-$i.bin chain/chain.json store-$i shares-$i epoch-$i 4 > shuffle-$i.log 2>&1 & done; wait; cat shuffle-0.log ;;
  revoke) cp /tmp/njd-net-req.json req.json
    for i in 0 1; do $N revoke committee.json $i key$i.json chain/chain.json store-$i shares-$i $1 --request=req.json --admission=admission.json > revoke-$i.log 2>&1 & done; wait; cat revoke-0.log ;;
  gc) ./njd-node gc store-0 chain/chain.json 0 ;;
esac
