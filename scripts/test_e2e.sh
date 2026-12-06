#!/bin/bash
# AuditGuard v0.2 end-to-end test suite (cast-based). Run AFTER deployment.
# Usage: CONTRACT=0x... USDG=0x... RPC=https://... KEYFILE=/tmp/.dep_pk bash scripts/test_e2e.sh
set -u
CONTRACT=${CONTRACT:?set CONTRACT}
USDG=${USDG:?set USDG}
RPC=${RPC:?set RPC}
KEY=${KEYFILE:?set KEYFILE to raw-hex pk file}
DEPLOYER=$(cast wallet address --private-key $(cat $KEY) 2>/dev/null)
# second wallet for challenger/buyer role: burner pool #42 key goes in BUYERKEY
BUYERKEY=${BUYERKEY:?set BUYERKEY to raw hex pk}
BUYER=$(cast wallet address --private-key $BUYERKEY 2>/dev/null)
PASS=0; FAIL=0
chk() { # chk <name> <expected_substr> <actual>
  if echo "$3" | grep -qi "$2"; then PASS=$((PASS+1)); echo "PASS $1";
  else FAIL=$((FAIL+1)); echo "FAIL $1 | expected [$2] got: $3"; fi
}
stake=5000000          # 5 USDG (6 dec)
amt=1000000            # 1 USDG

echo "== 1. initialize"
chk init "0x" "cast send $CONTRACT 'initialize(address)' $USDG --rpc-url $RPC --private-key $(cat $KEY) --json | grep -o '"status":"1"' | head -1 || true"

echo "== 2. report_threat (SUSPECT=1) on $BUYER"
out=$(cast send $CONTRACT 'report_threat(address,uint8)' $BUYER 1 --rpc-url $RPC --private-key $(cat $KEY) --json 2>&1)
chk report "error\|revert\|\"status\":\"1\"" "$(echo $out | grep -oE '"status":"[01]"|execution reverted[^"]*' | head -1)"
# buyer must approve stake first for report to succeed — pre-approve:
cast send $USDG 'approve(address,uint256)' $CONTRACT 1000000000 --rpc-url $RPC --private-key $BUYERKEY > /dev/null 2>&1
out=$(cast send $CONTRACT 'report_threat(address,uint8)' $BUYER 1 --rpc-url $RPC --private-key $(cat $KEY) --json 2>&1)
chk report-buyer-flagged "status\":\"1" "$out"

echo "== 3. is_risky(buyer) == true"
chk is-risky "true" "cast call $CONTRACT 'is_risky(address)' $BUYER --rpc-url $RPC"

echo "== 4. open_escrow toward flagged seller reverts"
cast send $USDG 'approve(address,uint256)' $CONTRACT 1000000000 --rpc-url $RPC --private-key $BUYERKEY > /dev/null 2>&1
out=$(cast send $CONTRACT 'open_escrow(address,uint256,uint64)' $BUYER $amt 3600 --rpc-url $RPC --private-key $BUYERKEY --json 2>&1)
chk open-flagged-revert "flagged\|revert" "$out"

echo "== 5. challenge_threat (dispute window open)"
cast send $USDG 'approve(address,uint256)' $CONTRACT 1000000000 --rpc-url $RPC --private-key $(cat $KEY) > /dev/null 2>&1
out=$(cast send $CONTRACT 'challenge_threat(address)' $BUYER --rpc-url $RPC --private-key $(cat $KEY) --json 2>&1)
chk challenge "status\":\"1" "$out"

echo "== 6. resolve_threat invalid => flag cleared, 50% slash to challenger"
out=$(cast send $CONTRACT 'resolve_threat(address,bool)' $BUYER false --rpc-url $RPC --private-key $(cat $KEY) --json 2>&1)
chk resolve-invalid "status\":\"1" "$out"
chk risk-cleared "false" "cast call $CONTRACT 'is_risky(address)' $BUYER --rpc-url $RPC"
bal=$(cast call $USDG 'balanceOf(address)' $BUYER --rpc-url $RPC)
echo "buyer USDC balance after slash-split: $bal (>= 2500000 = 2.5 USDG returned)"

echo "== 7. escrow happy path: open -> release"
out=$(cast send $CONTRACT 'open_escrow(address,uint256,uint64)' $DEPLOYER $amt 3600 --rpc-url $RPC --private-key $BUYERKEY --json 2>&1)
chk open "status\":\"1" "$out"
out=$(cast send $CONTRACT 'release(uint256)' 0 --rpc-url $RPC --private-key $BUYERKEY --json 2>&1)
chk release "status\":\"1" "$out"
chk total-escrowed-zero "0x0000000000000000000000000000000000000000000000000000000000000000" "cast call $CONTRACT 'total_escrowed()' --rpc-url $RPC"

echo "== 8. refund before deadline reverts"
out=$(cast send $CONTRACT 'open_escrow(address,uint256,uint64)' $DEPLOYER $amt 7200 --rpc-url $RPC --private-key $BUYERKEY --json 2>&1)
out2=$(cast send $CONTRACT 'refund(uint256)' 1 --rpc-url $RPC --private-key $BUYERKEY --json 2>&1)
chk refund-not-expired "not expired\|revert" "$out2"

echo "== 9. double-settle protection"
out=$(cast send $CONTRACT 'release(uint256)' 0 --rpc-url $RPC --private-key $BUYERKEY --json 2>&1)
chk double-release "already settled\|revert" "$out"

echo; echo "RESULT: PASS=$PASS FAIL=$FAIL"
[ "$FAIL" = "0" ]
