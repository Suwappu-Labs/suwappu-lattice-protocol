# Plan — What stands between this repository and a release

**Date:** 2026-11-30
**Status:** assessment + proposed sequencing. The only committed work is
the change listed in §3. Everything else needs an owner.
**Decisions required:** see §6.

## 1. "Release" means three things here

| Meaning | Defined in | Owned by |
|---|---|---|
| **GA**: v1.0 cut against the suwappu-dag mainnet genesis | `ROADMAP.md` | Mostly `suwappu-dag` and `suwappu-db`. This repository has no genesis, validator set or consensus node |
| **v7 contract deploy** on a production owner set | [`OPERATOR_RUNBOOK.md`](../OPERATOR_RUNBOOK.md) §13 | This repository, plus seven key holders |
| **Tagged SDK release** to PyPI | `docs/RELEASE_ENGINEERING.md` | This repository, blocked on a licence decision (GLO-785) |

"Finishing the release of the chain" is therefore not something this
repository can do alone. What it can do is make its own three surfaces
(SDK, contracts, corridor) ready so they are not what holds GA back.
This plan covers only that.

## 2. Where things stand

Read from the tree on 2026-11-30. "Verified" means checked in code, not
taken from a document.

### 2.1 Contracts

| Item | State |
|---|---|
| Deployed: SUWAPPU Testnet | Registry v5, 2-of-2 multisig, 60 s timelock, `ZKBridgeVerifier` in `MODE_SIMULATED` |
| Deployed: Base Sepolia | Registry v6, same governance, same simulated verifier |
| v7 fixes (LTP-A-002, -005, -006, -007, -009, -017, -030) | In source, not deployed |
| `LTPAnchorRegistry.version()` | Returns 6 although v7 changes are in source. The runbook's post-deploy check expects 7 (verified) |
| Upgrade plan for v7 under `docs/plans/` | None. Required before any address in `DEPLOYED_CONTRACTS.md` changes |
| External audit | None. All three vendor tables read "none yet" |
| LTP-A-018 (pause delay) | The audit says fixed in source via `_pauseTimelockedUntil`. That identifier is not in the tree and `pause()` is instant, which the runbook says is intended (verified). The audit text and the code disagree |
| Mainnet threshold check | `DeployMainnet.s.sol` computes `N/2 + 1` with integer division: 4-of-7 passes. Comments and the runbook say `ceil(N/2) + 1`, which is 5-of-7. Existing tests pin the floor behaviour, so this is a wording-versus-intent question, not a silent regression |

### 2.2 The ZK fast path

| Item | State |
|---|---|
| SP1 guest for ML-DSA-65 | Written; a full proof has never completed |
| Why | Unaccelerated hashing path, core proof requested where Groth16 is needed, 15 GB sandbox, and a pinned SP1 version inside a published advisory. Detail in [`PQ_ZK_PARITY_LANDSCAPE.md`](../design-decisions/PQ_ZK_PARITY_LANDSCAPE.md) §5.6 |
| RISC Zero host | Placeholder |
| `zkvm/` in CI | Not built |
| Production lock | Fixed in this change set, see §3 |

### 2.3 Corridor and operators

| Item | State |
|---|---|
| 7-of-9 attestation | Classical BLS12-381; aggregate not verified on-chain |
| Post-quantum quorum | Demonstrated, not integrated: seven ML-DSA-65 signatures from LTP's signing code verified in one Base Sepolia transaction ([`PQ_ZK_PARITY_LANDSCAPE.md`](../design-decisions/PQ_ZK_PARITY_LANDSCAPE.md) §5.5) |
| DKG transport | Only an in-process fake exists |
| Node registry contract | Does not exist |
| Public endpoints | Placeholders; the project domain does not resolve. See [`2026-08-04-external-validator-onboarding.md`](2026-08-04-external-validator-onboarding.md) blockers B1–B7 |

### 2.4 Release engineering

| Item | State |
|---|---|
| Version | `pyproject.toml` says 3.0.0; the changelog's latest release is 5.0.0, with a long Unreleased section |
| PyPI | Blocked: `pyproject.toml` says MIT, `LICENSE` is Elastic 2.0 (GLO-785) |
| Slither and solhint job | `continue-on-error`, although the audit treats it as a gate |
| pip-audit job | `continue-on-error` |
| `release.yml` | Runs no tests and does not depend on CI; contains `make abi \|\| true` |
| SBOM | Triggered by a published release, which a token-created release may not fire |
| Audit summary table | Stale against the finding bodies for five findings |

## 3. Closed in this change set

The most serious gap found was that the production lock did not make the
fast path real (LTP-A-007):

- `lockProduction()` refused only `MODE_SIMULATED`.
- `MODE_STARK` checks a keccak tag over bytes the caller supplies. Anyone
  can compute it.
- `MODE_SP1` with no verifier set accepted any 128-byte blob.
- `DeployMainnetBridge.s.sol` defaulted to `MODE_STARK`, never called
  `lockProduction()`, and did not refuse testnets or check the timelock.

A mainnet bridge deployed with the script as it stood would have let
anyone finalize any anchor instantly, bypassing the challenge window.

Now:

- Production mode accepts only `MODE_SP1` with a configured verifier and
  a non-zero program key. Every other backend is refused at lock time, at
  verify time and in `setVerificationMode`.
- The mainnet bridge script requires the SP1 verifier and program key,
  locks before the Timelock handoff, requires a real Timelock with at
  least a 24-hour delay, and refuses known testnets.
- 15 new Foundry tests, including one that executes the script.

Unlocked (testnet) behaviour is unchanged. Nothing was deployed.

## 4. Critical path

In order. Each step lists who can do it.

### Stage A — finish what is repository-only

| # | Work | Needs |
|---|---|---|
| A1 | Write the v7 upgrade plan and bump `version()` to 7 with its tests | Engineering |
| A2 | Decide LTP-A-018: implement the pause delay, or correct the audit text to match the instant pause the runbook specifies | A decision (§6), then engineering |
| A3 | Make Slither, solhint and pip-audit blocking; gate `release.yml` on tests; drop `\|\| true`; run the SBOM job inside the release workflow | Engineering, CODEOWNERS review |
| A4 | Reconcile the audit summary table, the `DeployProduction.s.sol` name and the `security_regression` marker with the tree | Engineering |
| A5 | Reconcile `pyproject.toml` version with the changelog | A decision (§6) |
| A6 | Build `zkvm/` in CI | Engineering |

### Stage B — make the fast path real

| # | Work | Needs |
|---|---|---|
| B1 | Measure guest cycles with `execute`; move off the advised SP1 version; request Groth16 | Engineering |
| B2 | Produce one real proof | A 32 GB+ machine or Succinct Prover Network credit |
| B3 | Deploy with a real SP1 verifier on a testnet and lock | Testnet funds |

Until B is done the fast path cannot be production-locked at all, which
is now the safe failure: the bridge runs on the optimistic path only.

### Stage C — testnet rehearsal of v7

| # | Work | Needs |
|---|---|---|
| C1 | Rehearse the full v7 deploy on Base Sepolia with `ALLOW_TESTNET_DEPLOY=true` and a throwaway owner set | Testnet funds |
| C2 | Run runbook §13.4 verification against the rehearsal | Engineering |
| C3 | Update `DEPLOYED_CONTRACTS.md` under the A1 plan | CODEOWNERS |

### Stage D — only people can do these

| # | Work |
|---|---|
| D1 | Seven owner keys and their custody (runbook §13.1), including an audit-firm and a partner cosigner |
| D2 | An external audit of the contracts. None exists |
| D3 | Licence decision (GLO-785) |
| D4 | HSM or MPC custody for operator keys (LTP-A-001, LTP-A-004) |
| D5 | Real bond and stake values |
| D6 | A resolvable domain and reachable RPC endpoints |
| D7 | The suwappu-dag mainnet genesis that GA is defined against |

## 5. What should not be claimed yet

- That the bridge has a post-quantum fast path. The only real backend
  ends in a pairing-based proof.
- That the corridor quorum is post-quantum. It is BLS.
- That the contracts are audited.
- That the STARK stack verifies signatures on-chain. It does not.

## 6. Decisions for the owner

1. **LTP-A-018.** Is an instant pause intended? If yes, the audit text is
   wrong and should say so. If no, the delay needs implementing.
2. **Multisig threshold.** Is the intended mainnet floor a strict
   majority (4-of-7 allowed) or `ceil(N/2) + 1` (5-of-7 minimum)? The
   code enforces the first; the prose promises the second.
3. **Version number.** Which is right, 3.0.0 or the 5.x line?
4. **Scope of "release".** Is the near-term target a v7 testnet
   rehearsal (Stages A–C, reachable without outside parties) or GA
   (needs all of Stage D and another repository)?
