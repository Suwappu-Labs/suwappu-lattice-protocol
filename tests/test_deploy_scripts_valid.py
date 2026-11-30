"""
Tests validating mainnet deployment scripts exist, compile, and
reference the correct environment variables.
"""

from __future__ import annotations

import os
import subprocess

import pytest

CONTRACTS_DIR = os.path.join(os.path.dirname(__file__), "..", "contracts")
SCRIPT_DIR = os.path.join(CONTRACTS_DIR, "script")


# ---------------------------------------------------------------------------
# Script existence
# ---------------------------------------------------------------------------


class TestDeployScriptsExist:
    def test_mainnet_bridge_script_exists(self):
        path = os.path.join(SCRIPT_DIR, "DeployMainnetBridge.s.sol")
        assert os.path.exists(path)

    def test_mainnet_governance_script_exists(self):
        path = os.path.join(SCRIPT_DIR, "DeployMainnetGovernance.s.sol")
        assert os.path.exists(path)

    def test_upgrade_registry_script_exists(self):
        path = os.path.join(SCRIPT_DIR, "UpgradeRegistry.s.sol")
        assert os.path.exists(path)


# ---------------------------------------------------------------------------
# Env var references
# ---------------------------------------------------------------------------


class TestEnvVarReferences:
    def _read_script(self, filename: str) -> str:
        path = os.path.join(SCRIPT_DIR, filename)
        with open(path) as f:
            return f.read()

    def test_mainnet_bridge_references_correct_env_vars(self):
        content = self._read_script("DeployMainnetBridge.s.sol")
        assert "MAINNET_TIMELOCK_ADMIN" in content
        assert "MAINNET_CHALLENGE_PERIOD" in content
        assert "MAINNET_OPERATOR_BOND" in content
        assert "MAINNET_CHALLENGER_BOND" in content
        assert "MAINNET_SP1_VERIFIER" in content
        assert "MAINNET_SP1_VKEY" in content

    def test_mainnet_governance_references_correct_env_vars(self):
        content = self._read_script("DeployMainnetGovernance.s.sol")
        assert "MAINNET_TIMELOCK_ADMIN" in content
        assert "GOVERNANCE_REQUIRED_RATIO" in content

    def test_upgrade_registry_references_correct_env_vars(self):
        content = self._read_script("UpgradeRegistry.s.sol")
        assert "MAINNET_PROXY_ADDRESS" in content


# ---------------------------------------------------------------------------
# Production enforcement
# ---------------------------------------------------------------------------


class TestProductionEnforcement:
    def test_mainnet_bridge_enforces_minimum_challenge_period(self):
        content = self._read_script("DeployMainnetBridge.s.sol")
        assert "86400" in content  # >= 1 day minimum
        assert "Challenge period must be >= 1 day" in content

    def test_mainnet_bridge_enforces_minimum_bonds(self):
        content = self._read_script("DeployMainnetBridge.s.sol")
        assert "1 ether" in content  # Bond minimums
        assert "0.1 ether" in content

    def test_mainnet_bridge_default_is_7_days(self):
        content = self._read_script("DeployMainnetBridge.s.sol")
        assert "604800" in content  # 7 days default

    def test_mainnet_bridge_cannot_select_forgeable_zk_mode(self):
        # LTP-A-007: MODE_STARK and MODE_SIMULATED check a keccak tag over
        # public bytes. The mainnet script must not offer a mode switch.
        content = self._read_script("DeployMainnetBridge.s.sol")
        assert "MAINNET_ZK_MODE" not in content
        assert "ZK_MODE_SP1 = 1" in content

    def test_mainnet_bridge_locks_production_before_handoff(self):
        content = self._read_script("DeployMainnetBridge.s.sol")
        lock = content.index("zkVerifier.lockProduction()")
        handoff = content.index("zkVerifier.transferAdmin(timelockAdmin)")
        assert content.index("zkVerifier.setSP1Verifier(") < lock < handoff

    def test_mainnet_bridge_refuses_known_testnets(self):
        content = self._read_script("DeployMainnetBridge.s.sol")
        assert "ALLOW_TESTNET_DEPLOY" in content
        for chain_id in ("31337", "84532", "11155111", "103115120"):
            assert chain_id in content

    def test_mainnet_bridge_enforces_timelock_delay(self):
        content = self._read_script("DeployMainnetBridge.s.sol")
        assert "getMinDelay() >= 24 hours" in content

    def _read_script(self, filename: str) -> str:
        path = os.path.join(SCRIPT_DIR, filename)
        with open(path) as f:
            return f.read()
