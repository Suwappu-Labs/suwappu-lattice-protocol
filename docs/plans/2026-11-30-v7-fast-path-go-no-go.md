# Go/No-Go — v7 bridge fast path on Base Sepolia

**Date:** 2026-11-30
**Status:** criteria fixed before evidence was gathered (this commit).
Results are filled in by later commits; the criteria themselves do not
change.

## The claim

> A v7 deployment made by this repository's own mainnet scripts cannot
> finalize an anchor without a real proof, and what is on-chain is exactly
> what is in source.

## Rules

- Each criterion is a statement that can fail.
- Evidence must be checkable by a third party: a transaction hash, a
  named test, or a command that runs from a clean clone.
- "Could not test" is a failure to establish the claim, and is recorded
  as such. It is not a pass.
- Nothing is sent to a mainnet.

## Criteria

### A. The problem is real on what is deployed today

| ID | Statement |
|---|---|
| A1 | The live Base Sepolia `ZKBridgeVerifier` reports `MODE_SIMULATED` and has no `lockProduction()`/`productionMode()` in its bytecode |
| A2 | A proof built from public values alone, with no secret, is accepted by the live v6 verifier's bytecode and state (shown without sending a state-changing transaction to it) |

### B. The fix does what it says, and the tests would notice if it did not

| ID | Statement |
|---|---|
| B1 | For LTP-A-007 and each other "fixed in source" finding the v7 bridge depends on, reverting the fix makes at least one named test fail |
| B2 | Invariant campaign: over the stated number of runs, no anchor is finalized through a production-locked verifier unless the SP1 verifier accepted the proof |
| B3 | Echidna campaign on the same property finds no counterexample at the stated run count |
| B4 | Symbolic check: from any reachable admin/mode/verifier configuration, once `productionMode` is true it stays true and the mode stays production-ready |
| B5 | Mutation testing of `ZKBridgeVerifier.sol`: every behaviour-changing mutant is killed by the test suite; survivors are listed and explained |
| B6 | The storage layout of `LTPAnchorRegistry` at HEAD only appends to the layout of the deployed v6 implementation |

### C. A real proof exists

| ID | Statement |
|---|---|
| C1 | The ML-DSA-65 guest executes to completion and its cycle count is recorded |
| C2 | The guest is built on an SP1 version outside advisory GHSA-p7v2-jjv3-8p8f |
| C3 | A Groth16 proof of one real ML-DSA-65 signature verification is produced |

### D. The rehearsal on Base Sepolia behaves as claimed

| ID | Statement |
|---|---|
| D1 | `DeployMainnet.s.sol` and `DeployMainnetBridge.s.sol`, run with `ALLOW_TESTNET_DEPLOY=true`, complete on Base Sepolia |
| D2 | The rehearsed verifier is bound to Succinct's deployed SP1 verifier and is production-locked, read back from the chain |
| D3 | Admin of both bridge contracts is a Timelock whose minimum delay is at least 24 hours, read back from the chain |
| D4 | A transaction carrying the real proof (C3) finalizes an anchor on the rehearsed verifier |
| D5 | A transaction carrying the forged proof from A2 reverts on the rehearsed verifier |

### E. On-chain equals source

| ID | Statement |
|---|---|
| E1 | The runbook §13.4 checks, as one script, exit zero against the rehearsal and non-zero against a deliberately wrong expectation |
| E2 | Every rehearsed contract is source-verified on an explorer with an exact bytecode match to this branch's build |

## Verdict rule

**Go** only if every criterion passes. Any failure or "could not test" in
C or D4 means the claim "cannot finalize without a real proof" is
established only in the negative direction (forged proofs are rejected),
not the positive one (real proofs are accepted), and must be reported
that way.
