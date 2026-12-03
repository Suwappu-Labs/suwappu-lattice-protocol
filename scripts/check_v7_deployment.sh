#!/usr/bin/env bash
# Read a v7 deployment back from the chain and compare it with what
# docs/OPERATOR_RUNBOOK.md §13 and the mainnet deploy scripts promise.
# Exits non-zero if any check fails. Read-only: sends no transaction.
#
# Required environment:
#   RPC_URL              chain RPC endpoint
#   REGISTRY             LTPAnchorRegistry proxy
#   REGISTRY_IMPL        expected implementation behind the proxy
#   MULTISIG             LTPMultiSig
#   TIMELOCK             TimelockController
#   CHALLENGE            OptimisticBridgeChallenge
#   ZK_VERIFIER          ZKBridgeVerifier
#   SP1_VERIFIER         expected Succinct SP1 verifier bound to ZK_VERIFIER
#   SP1_VKEY             expected program verification key
# Optional (runbook defaults):
#   EXPECT_VERSION=7 EXPECT_MIN_DELAY=172800 EXPECT_THRESHOLD=5
#   EXPECT_OWNERS=7  EXPECT_MIN_CHALLENGE_PERIOD=86400
#
# Usage: scripts/check_v7_deployment.sh            (needs `cast` on PATH)
set -uo pipefail

: "${RPC_URL:?}" "${REGISTRY:?}" "${REGISTRY_IMPL:?}" "${MULTISIG:?}" "${TIMELOCK:?}"
: "${CHALLENGE:?}" "${ZK_VERIFIER:?}" "${SP1_VERIFIER:?}" "${SP1_VKEY:?}"
EXPECT_VERSION="${EXPECT_VERSION:-7}"
EXPECT_MIN_DELAY="${EXPECT_MIN_DELAY:-172800}"
EXPECT_THRESHOLD="${EXPECT_THRESHOLD:-5}"
EXPECT_OWNERS="${EXPECT_OWNERS:-7}"
EXPECT_MIN_CHALLENGE_PERIOD="${EXPECT_MIN_CHALLENGE_PERIOD:-86400}"
CAST="${CAST:-cast}"
EIP1967_IMPL_SLOT=0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc

fails=0
lc() { tr '[:upper:]' '[:lower:]'; }
call() { "$CAST" call "$1" "$2" --rpc-url "$RPC_URL" 2>/dev/null | awk '{print $1}'; }
check() { # name, actual, op, expected
  local name=$1 actual=$2 op=$3 expected=$4 ok=1
  case $op in
    eq) [ "$(echo "$actual" | lc)" = "$(echo "$expected" | lc)" ] || ok=0 ;;
    ge) [ -n "$actual" ] && [ "$actual" -ge "$expected" ] 2>/dev/null || ok=0 ;;
  esac
  if [ $ok = 1 ]; then printf 'PASS  %-46s %s\n' "$name" "$actual"
  else printf 'FAIL  %-46s got %s, want %s %s\n' "$name" "${actual:-<call reverted>}" "$op" "$expected"; fails=$((fails+1)); fi
}

echo "== Registry (runbook §13.4)"
check "registry version()" "$(call "$REGISTRY" 'version()(uint256)')" eq "$EXPECT_VERSION"
check "registry admin() is the Timelock" "$(call "$REGISTRY" 'admin()(address)')" eq "$TIMELOCK"
check "registry paused() is false" "$(call "$REGISTRY" 'paused()(bool)')" eq false
impl="0x$("$CAST" storage "$REGISTRY" "$EIP1967_IMPL_SLOT" --rpc-url "$RPC_URL" 2>/dev/null | tail -c 41)"
check "EIP-1967 implementation slot" "$impl" eq "$REGISTRY_IMPL"

echo "== Timelock (runbook §13.4)"
check "timelock getMinDelay()" "$(call "$TIMELOCK" 'getMinDelay()(uint256)')" ge "$EXPECT_MIN_DELAY"
proposer=$("$CAST" keccak PROPOSER_ROLE)
check "multisig holds PROPOSER_ROLE" "$("$CAST" call "$TIMELOCK" 'hasRole(bytes32,address)(bool)' "$proposer" "$MULTISIG" --rpc-url "$RPC_URL" 2>/dev/null | tail -1)" eq true

echo "== MultiSig (runbook §13.4)"
check "multisig threshold()" "$(call "$MULTISIG" 'threshold()(uint256)')" eq "$EXPECT_THRESHOLD"
check "multisig ownerCount() (as the runbook calls it)" "$(call "$MULTISIG" 'ownerCount()(uint256)')" eq "$EXPECT_OWNERS"
owners=$("$CAST" call "$MULTISIG" 'getOwners()(address[])' --rpc-url "$RPC_URL" 2>/dev/null | tr -d '[] ' | tr ',' '\n' | grep -c 0x)
check "multisig getOwners() length" "$owners" eq "$EXPECT_OWNERS"

echo "== Bridge fast path (LTP-A-007)"
check "verifier productionMode()" "$(call "$ZK_VERIFIER" 'productionMode()(bool)')" eq true
check "verifier verificationMode() is SP1" "$(call "$ZK_VERIFIER" 'verificationMode()(uint8)')" eq 1
check "verifier sp1Verifier()" "$(call "$ZK_VERIFIER" 'sp1Verifier()(address)')" eq "$SP1_VERIFIER"
check "verifier sp1ProgramVKey()" "$(call "$ZK_VERIFIER" 'sp1ProgramVKey()(bytes32)')" eq "$SP1_VKEY"
check "verifier admin() is the Timelock" "$(call "$ZK_VERIFIER" 'admin()(address)')" eq "$TIMELOCK"
check "challenge admin() is the Timelock" "$(call "$CHALLENGE" 'admin()(address)')" eq "$TIMELOCK"
check "challenge zkVerifier() is the verifier" "$(call "$CHALLENGE" 'zkVerifier()(address)')" eq "$ZK_VERIFIER"
check "challenge challengePeriod()" "$(call "$CHALLENGE" 'challengePeriod()(uint256)')" ge "$EXPECT_MIN_CHALLENGE_PERIOD"

echo
if [ $fails -eq 0 ]; then echo "ALL CHECKS PASSED"; else echo "$fails CHECK(S) FAILED"; fi
exit $((fails > 0))
