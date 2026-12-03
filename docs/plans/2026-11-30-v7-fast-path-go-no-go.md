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

---

## Results

Recorded after the criteria above were committed (commit `5ec739a`).
Everything was run on 2026-11-30 on this branch. "Fork" means a local
fork of Base Sepolia pinned to block 65,701,179: live bytecode and state,
no transaction sent.

### Verdict

**No-go.** The claim is established in the negative direction only.
Forged proofs are shown to be rejected by a production-locked verifier
in tests, by symbolic checking and by an invariant campaign. No real
proof was produced, so nothing shows that a real proof is accepted, and
the Base Sepolia rehearsal was not attempted. Two findings also count
against the claim as worded (F1, F2 below).

| ID | Result | Evidence |
|---|---|---|
| A1 | **Pass** | Live verifier `0x4Df2D23269D0841200b36106AA90ba653e30DFf3`: `verificationMode()` returns 0; runtime code is 1,706 bytes and contains no selector for `lockProduction()`, `productionMode()`, `isProductionReady(uint8)` or `sp1Verifier()`. `test_live_verifier_has_no_production_lock` |
| A2 | **Pass** | `test_anyone_finalizes_an_arbitrary_anchor_instantly` in `contracts/test/fork/LiveV6ForgeableFastPath.t.sol`: an address with no key opens a window and finalizes it in the same block. The live `minOperatorBond()` is 0, so the attack costs gas only |
| B1 | **Failed as found; passes after two tests were added** | Eleven fixes reverted one at a time. Eight were caught by the suite as it stood. Three were not: see "Reverts" below |
| B2 | **Pass** | `ZKBridgeVerifierProductionInvariantTest`, 2,000 runs × depth 100 = 200,000 calls per invariant, three invariants, no violation. With the fail-closed checks removed, two of the three invariants fail within 300 runs |
| B3 | **Could not test** | The Echidna release download is refused by this environment's network policy (HTTP 403), and building the alternative fuzzer was not permitted. A harness is committed at `contracts/test/echidna/ZKBridgeVerifierProductionEchidna.sol`; it compiles and has not been run |
| B4 | **Pass** | Halmos 0.3.3, `ZKBridgeVerifierLockSymbolic`, four checks, 64 paths, all pass. With the checks in `lockProduction` and `setVerificationMode` removed, three of the four produce counterexamples |
| B5 | **Incomplete** | The campaign was stopped at a two-hour limit with seven mutator families unfinished. Of the 23 survivors it found, 13 were real test gaps and are now killed; 10 remain. See "Mutation testing" below |
| B6 | **Fail** | See F1 |
| C1 | **Could not test** | See "What stopped section C" |
| C2 | **Could not test** | Same |
| C3 | **Could not test** | Same |
| D1–D5 | **Not attempted** | The rehearsal needs the guest's program verification key, which needs the guest built. Locking a testnet verifier to a placeholder key would be a mock |
| E1–E2 | **Not attempted** | Depend on D |

### Findings

**F1 — An in-place upgrade of the live v6 registry corrupts storage (B6).**
The current `LTPAnchorRegistry` declares `signerExpiresAt` between
`authorizedSigners` (slot 4) and `entitySigners`. In the deployed v6
implementation `entitySigners` is at slot 5; at HEAD it is at slot 6.
The gap array is still 49 words although three variables were added.

- Layouts compared: explorer-verified source of the live implementation
  `0xb1Da18e714dD067f17d15C3Fe2EC2f39A5a3459E` against this branch.
- Demonstrated on a fork of the live proxy
  (`contracts/test/fork/V6InPlaceUpgradeStorage.t.sol`): a binding
  written under v6 reads as zero after `upgradeToAndCall` to the current
  implementation, and the old value is read back as a signer expiry.
- The runbook's migration deploys v7 on a separate proxy, which avoids
  this. `UpgradeRegistry.s.sol` upgrades in place and would trigger it.
- Not fixed here. Nothing with the HEAD layout is deployed, so moving the
  new variables after `entitySigners` and shrinking the gap is safe now
  and stops being safe once v7 is deployed.

**F2 — The challenge contract's admin can finalize with no proof.**
`OptimisticBridgeChallenge.finalizeWithZKProof` accepts a call from
`admin` as well as from the verifier
(`contracts/src/OptimisticBridgeChallenge.sol:367`). After the Timelock
handoff that means a governance proposal can finalize any open anchor
without a proof and without waiting for the challenge period, after only
the Timelock delay. The claim "cannot finalize an anchor without a real
proof" is therefore false as worded even with the verifier locked. It
holds only for parties other than governance. Not changed here.

**F3 — The live Base Sepolia bridge is forgeable by anyone today.**
Known and documented in `BRIDGE_TRUST_MODEL.md`; A2 makes it a test.

**F4 — `DeployMainnet.s.sol`'s governance floors were untested.**
See "Reverts".

### Reverts (B1)

Each fix was removed in a scratch copy and the suite run. R8 and R9 were
re-run against the complete suite, including every invariant.

| Revert | Finding | Caught by the suite as it stood? |
|---|---|---|
| Lock requires a real backend | LTP-A-007 | Yes: four `test_lock_rejects_*` tests |
| Locked contract refuses non-real backends at verify time | LTP-A-007 | **No.** The guard is unreachable through the public interface because the other guards keep the state valid. Now pinned by `test_locked_verify_time_guard_holds_if_state_is_corrupted`, which forces the state in storage |
| Locked contract refuses switching to a non-real backend | LTP-A-007 | Yes |
| Locked contract refuses a zero program key | LTP-A-007 | Yes |
| Simulated mode refused at lock time | LTP-A-007 | Yes |
| Mainnet bridge script locks production | LTP-A-007 | Yes: Foundry and Python tests |
| Mainnet bridge script requires a 24h Timelock | LTP-A-009 | Yes: Foundry and Python tests |
| `DeployMainnet` requires a 24h Timelock | LTP-A-009 | **No.** No test executed the script. Now pinned by `contracts/test/DeployMainnet.t.sol` |
| `DeployMainnet` enforces the multisig threshold floor | LTP-A-002 | **No.** The historical scenario test re-implements the arithmetic and never runs the script. Now pinned by the same new test |
| `BridgeEmitter` gated mode rejects unauthorized senders | LTP-A-017 | Yes |
| `finalizeWindow` stays permissionless after the deadline | LTP-A-006 | Yes: four tests |

Both new tests were confirmed to fail with the corresponding fix removed.
LTP-A-005 and LTP-A-030 are registry findings the bridge fast path does
not depend on and were not reverted.

### Mutation testing (B5)

`slither-mutate` on `contracts/src/ZKBridgeVerifier.sol`, run against the
verifier, security and deploy-script test files as they stood before the
gap-closing tests were added.

| Item | Value |
|---|---|
| Mutants that compiled and were tested | 146 |
| Caught | 123 |
| Survived | 23 |
| Failed to compile (not counted) | 105 |
| Mutator families completed | Revert replacement (26 of 30 caught), comment replacement (33 of 44), arithmetic operators (12 of 12), logical operators (5 of 7) |
| Mutator families with no applicable sites | Assignment, bitwise, function header, literal integer |
| Stopped part-way | Conditional replacement, at source line 284 of 364 |
| **Not run** | Variable initialisation (two families), `while` insertion, **relational operators**, Solidity-specific replacement, unary operators |

The run hit the two-hour limit for a background job and was not
restarted. Relational-operator mutants are the most relevant family that
did not run.

The 23 survivors were then re-applied one by one against the updated
tests:

| Outcome | Count | Mutants |
|---|---|---|
| Now killed | 13 | Mode-switch success path (3); verify-time guard (2); `isProofUsed` (2); `ProductionModeLocked`, `ProofVerified` and `SP1VerifierUpdated` events (3); zero-hash verifier check (1); each zero public input alone (1); unimplemented RISC Zero mode falling through to the STARK tag check (1) |
| Still surviving, equivalent | 7 | Two `return false` → `revert()` in the STARK parser (the proof is rejected either way); the unused `MODE_RISC_ZERO` constant; the simulated-mode revert at verify time, twice (the next guard rejects the same state); the RISC Zero `revert` (falls through to the same error); `ProofRejected`, which is emitted immediately before a revert and so can never be observed |
| Still surviving, behaviour-changing | 3 | Three length and version guards in the v3 STARK parser set to `false`. They change which malformed proofs `MODE_STARK` rejects. `MODE_STARK` accepts forged proofs by construction and is refused once locked, so these do not bear on the claim, but they are untested code |

`ProofRejected` is dead code: an event emitted before a revert in the
same call is rolled back.

### What stopped section C

Two separate blockers, either of which is sufficient:

1. **Toolchain.** Building the guest needs Succinct's Rust toolchain
   (target `riscv64im-succinct-zkvm-elf`). It is distributed through
   GitHub releases, which this environment's network policy refuses
   (HTTP 403 on `github.com/succinctlabs/rust/releases` and
   `github.com/succinctlabs/sp1/releases`). Without the guest build there
   is no cycle count, no program verification key and no proof.
2. **Memory.** The machine has 15 GB and 4 cores. Succinct documents
   16 GB or more for core and Groth16 proofs, and the one comparable
   public measurement peaked at 23.9 GB.

To proceed, one of:

- A machine with at least 32 GB of memory and 16 cores, with access to
  GitHub releases, or
- Succinct Prover Network access (a funded network key) plus any machine
  that can install the toolchain. The guest still has to be built
  locally to obtain the ELF and the verification key.

The Succinct Groth16 verifier gateway on Base Sepolia, read from
`contracts/lib/sp1-contracts/contracts/deployments/84532.json`, is
`0x397A5f7f3dBd538f23DE225B51f532c34448dA9B`. That is the value for
`MAINNET_SP1_VERIFIER` in the rehearsal. It was not called.

### Not verified

- No real proof exists, so acceptance of a real proof is untested
  anywhere (C, D4).
- No rehearsal transaction was sent (D, E).
- Echidna was not run (B3).
- The fork tests depend on a public RPC endpoint and on pruned-history
  nodes still serving block 65,701,179.
- Slither was last run before the tests in this change were added; it
  does not analyse test files.
- `pre-commit`, `markdownlint-cli2`, `lychee` and `make docs-api` are not
  installed in this environment and were not run.

---

## Second run (2026-12-02 to 2026-12-03)

The first run stopped at section C. This run got past both blockers and
completed C, D1–D3, D5 and E. Criteria are unchanged.

### How the blockers were cleared

- **Toolchain.** Succinct's prebuilt compiler is still not downloadable
  here. Its target definition was read from Succinct's rustc fork
  (branch `succinct-1.96.0-64bit`, the version SP1 6.10 expects) and
  reproduced as a target spec for stock nightly Rust with `-Zbuild-std`.
  Recipe: `zkvm/stock-toolchain/build-guest.sh`. The ELF builds
  reproducibly (SHA-256 `1aac1e62…0004` from two separate builds) but is
  not byte-identical to a Succinct-toolchain build, so its program key
  differs from what that toolchain would produce.
- **Memory.** A 32 GB swap file on this 15 GB machine, with every prover
  stage limited to one worker (`zkvm/stock-toolchain/host`). Peak use was
  about 15 GB of memory plus 18 GB of swap. Hugging Face Jobs was tried
  first and refused with 402 Payment Required.

### Results

| ID | Result | Evidence |
|---|---|---|
| C1 | **Pass** | 3,006,036 cycles on a real ML-DSA-65 signature from `ltp.primitives.MLDSA`. Public values equal root ‖ SHA3-256(key) ‖ tree size ‖ sequence of the witness |
| C2 | **Pass** | Guest on `sp1-zkvm` 6.10.0 (was 6.3.1, inside GHSA-p7v2-jjv3-8p8f); host on `sp1-sdk` 6.10.0 |
| C3 | **Pass** | Groth16 proof over BN254, circuit v6.1.0, 356 bytes, `zkvm/stock-toolchain/artifacts/proof.hex`. Program key `0x000ff490…f3d1`. Verified locally, and by Succinct's deployed v6.1.0 verifier `0xb69f2584CBcFf99a58C4e7002E8b89Af54a6f4e2` on Base Sepolia (read-only call returns success). The same proof with one public-value byte changed is rejected there with `0x7fcdd1f4` |
| D1 | **Pass** | Both mainnet scripts broadcast to Base Sepolia with `ALLOW_TESTNET_DEPLOY=true`, a throwaway 5-of-7 owner set and a 48-hour Timelock. 12 transactions, all successful |
| D2 | **Pass** | Read back: `productionMode()` true, `verificationMode()` 1, `sp1Verifier()` = Succinct v6.1.0 verifier, `sp1ProgramVKey()` = the C3 key |
| D3 | **Pass** | Read back: admin of the verifier, the challenge contract and the registry is the Timelock; `getMinDelay()` 172800 |
| D4 | **Partial** | Read-only call of `verifyAndFinalize` with the real proof passes verification and reverts only inside the challenge contract with `WindowNotOpen()`; with a wrong tree size the same proof reverts `InvalidProof()`. No finalizing transaction was sent: opening a window needs the script's 1 ETH minimum operator bond, the deployer holds 0.049 ETH on Base Sepolia, and the transaction that would bridge more was not permitted in this session |
| D5 | **Pass** | Tx `0xe3aea299774d6f2252208a8e8448611ece1e1e16bfdb082e218f592eed213124`: a STARK-tag proof built from public values alone, confirmed by a local test to finalize an anchor on an unlocked STARK-mode verifier, reverts on the rehearsed verifier. An earlier tx, `0x3e005546…41bb`, also reverted but carried a malformed tag and is not evidence |
| E1 | **Pass** | `scripts/check_v7_deployment.sh` reads 17 values from the chain. Against the rehearsal it passes 15 and fails 2 (exit 1); with a deliberately wrong threshold it also fails. The two failures are findings F5 and F6 |
| E2 | **Pass** | Sourcify: exact match for the registry implementation, proxy, multisig, challenge contract and verifier; partial match (metadata only) for the Timelock |
| B3 | **Could not test** | Unchanged: Echidna is still not obtainable here |

### Rehearsal deployment (Base Sepolia, chain 84532)

| Contract | Address |
|---|---|
| `LTPAnchorRegistry` implementation | `0x703A046f04016505f32340Ad7013E7f774dd56Ea` |
| Registry proxy | `0x081683CFf654814804B5E3d72A5f7aCDE33c9A9B` |
| `LTPMultiSig` (5-of-7, throwaway keys) | `0x470B0ad633A60b4EE407aFEeA0f00F97D4274d48` |
| `TimelockController` (48 h) | `0xEc3Df2a10c6ed7c5D0Bfb714657Db61f38896EF8` |
| `OptimisticBridgeChallenge` | `0x36B1C263b70235851a43664141A645959f4d7c86` |
| `ZKBridgeVerifier` (SP1, production-locked) | `0x1FbBAA5F1be5876d03Da118Ae742ae1EDF229cA5` |

Rehearsal contracts, not LTP deployments; not listed in
`DEPLOYED_CONTRACTS.md`. The owner keys exist only in the session that
created them, so this governance stack cannot be operated later.

### New findings

**F5 — Succinct's verifier gateway cannot be bound.** `setSP1Verifier`
requires `VERIFIER_HASH()`, which Succinct's gateway
(`0x397A5f7f…dA9B` on Base Sepolia) does not implement. The verifier must
be bound to a specific version contract (here v6.1.0). That pins the
bridge to one SP1 circuit version; moving to a new SP1 release means a
Timelock proposal to rebind. The earlier section of this document named
the gateway; that was wrong.

**F6 — Two runbook §13.4 checks cannot pass as written.**
- `version()` returns 6 although the v7 changes are in source. Known;
  still open.
- The runbook calls `ownerCount()` on `LTPMultiSig`. No such function
  exists; the call reverts. `getOwners().length` returns 7.

### Verdict after the second run

**Still no-go**, for three reasons:

1. D4 is partial. Every step of a real-proof finalization is shown except
   the final state change, which needs a 1 ETH bond on Base Sepolia.
2. F1 (storage layout not append-only against live v6) is unfixed.
3. F2 (the challenge contract's admin can finalize without a proof) means
   the claim holds only for parties other than governance.

What is now established, for anyone to check on Base Sepolia: a v7
bridge deployed by this repository's own scripts is production-locked to
Succinct's real verifier, accepts a real proof of an ML-DSA-65
verification as far as the challenge contract, and rejects a forged one
on-chain.

The last link is still classical: the on-chain proof is Groth16 over
BN254.

### Status of F5 and F6 (2026-12-03)

Both fixed in source on this branch; the Base Sepolia rehearsal contracts
above predate the fix.

- **F5.** `setSP1Verifier` now also accepts Succinct's gateway.
  `contracts/test/fork/RealProofFinalizes.t.sol` deploys a fresh bridge
  on a fork of Base Sepolia, binds it to Succinct's live gateway and,
  separately, its live v6.1.0 verifier, locks it, opens a window with the
  1 ETH minimum bond, and finalizes it with the real proof from C3. The
  bond is returned, and the same proof with a wrong tree size is
  rejected. This shows D4 end to end against live Succinct bytecode; it
  is still a fork, not a transaction.
- **F6.** `version()` returns 7. The runbook uses `getOwners()`, and the
  check script no longer calls the missing function.

Still open: F1, F2, B3, and an on-chain D4 transaction.

