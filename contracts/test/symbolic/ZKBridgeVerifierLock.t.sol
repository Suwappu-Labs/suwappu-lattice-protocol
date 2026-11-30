// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "forge-std/Test.sol";
import {OptimisticBridgeChallenge} from "../../src/OptimisticBridgeChallenge.sol";
import {ZKBridgeVerifier} from "../../src/ZKBridgeVerifier.sol";
import {ISP1VerifierWithHash} from "sp1-contracts/ISP1Verifier.sol";

contract SymbolicSP1Verifier is ISP1VerifierWithHash {
    function verifyProof(bytes32, bytes calldata, bytes calldata) external pure override {}

    function VERIFIER_HASH() external pure override returns (bytes32) {
        return keccak256("symbolic-sp1-verifier");
    }
}

/// @title ZKBridgeVerifierLockSymbolic
/// @notice Symbolic checks of the production-lock state machine (LTP-A-007).
///         Halmos explores every value of the symbolic arguments, so these
///         are exhaustive over modes, keys and callers rather than sampled.
///
///         Run: cd contracts && halmos --match-contract ZKBridgeVerifierLockSymbolic
///
///         The functions use the `check_` prefix Halmos looks for, so
///         `forge test` does not pick them up.
contract ZKBridgeVerifierLockSymbolic is Test {
    address internal constant ADMIN = address(0xA11CE);
    OptimisticBridgeChallenge internal ch;
    SymbolicSP1Verifier internal v1;
    SymbolicSP1Verifier internal v2;

    function setUp() public {
        ch = new OptimisticBridgeChallenge(ADMIN, 1 hours, 1, 1);
        v1 = new SymbolicSP1Verifier();
        v2 = new SymbolicSP1Verifier();
    }

    function _locked() internal returns (ZKBridgeVerifier zk) {
        zk = new ZKBridgeVerifier(ADMIN, address(ch), 1);
        vm.startPrank(ADMIN);
        zk.setSP1Verifier(address(v1), bytes32(uint256(1)));
        zk.lockProduction();
        vm.stopPrank();
    }

    /// The lock can only be taken from MODE_SP1 with a verifier and a
    /// non-zero program key, for every starting mode and key.
    function check_lockOnlyFromRealBackend(uint8 mode, bool configure, bytes32 vkey) public {
        ZKBridgeVerifier zk = new ZKBridgeVerifier(ADMIN, address(ch), mode);
        vm.startPrank(ADMIN);
        if (configure) zk.setSP1Verifier(address(v1), vkey);
        try zk.lockProduction() {
            assert(mode == 1);
            assert(configure);
            assert(vkey != bytes32(0));
        } catch {
            assert(!zk.productionMode());
        }
        vm.stopPrank();
    }

    /// From the locked state, no single admin action unlocks the contract
    /// or leaves it on a backend that is not production-ready.
    function check_lockedStateIsClosedUnderAdminActions(uint8 action, uint8 newMode, bytes32 newKey, address newAdmin)
        public
    {
        ZKBridgeVerifier zk = _locked();
        vm.startPrank(ADMIN);
        if (action == 0) {
            try zk.setVerificationMode(newMode) {} catch {}
        } else if (action == 1) {
            try zk.setSP1Verifier(address(v2), newKey) {} catch {}
        } else if (action == 2) {
            try zk.lockProduction() {} catch {}
        } else {
            try zk.transferAdmin(newAdmin) {} catch {}
        }
        vm.stopPrank();

        assert(zk.productionMode());
        assert(zk.verificationMode() == 1);
        assert(zk.sp1Verifier() != address(0));
        assert(zk.sp1ProgramVKey() != bytes32(0));
        assert(zk.isProductionReady(zk.verificationMode()));
    }

    /// Two admin actions in sequence, to cover interactions a single step
    /// cannot (for example: rotate the verifier, then change the mode).
    function check_lockedStateIsClosedUnderTwoAdminActions(
        uint8 a1,
        uint8 m1,
        bytes32 k1,
        uint8 a2,
        uint8 m2,
        bytes32 k2
    ) public {
        ZKBridgeVerifier zk = _locked();
        vm.startPrank(ADMIN);
        _act(zk, a1, m1, k1);
        _act(zk, a2, m2, k2);
        vm.stopPrank();

        assert(zk.productionMode());
        assert(zk.isProductionReady(zk.verificationMode()));
    }

    function _act(ZKBridgeVerifier zk, uint8 action, uint8 mode, bytes32 key) internal {
        if (action == 0) {
            try zk.setVerificationMode(mode) {} catch {}
        } else if (action == 1) {
            try zk.setSP1Verifier(address(v2), key) {} catch {}
        } else {
            try zk.lockProduction() {} catch {}
        }
    }

    /// No caller other than the admin can change the lock, the mode or the
    /// verifier, in either the locked or the unlocked state.
    function check_nonAdminCannotChangeConfiguration(address caller, bool startLocked, uint8 mode, bytes32 key)
        public
    {
        vm.assume(caller != ADMIN);
        ZKBridgeVerifier zk = startLocked ? _locked() : new ZKBridgeVerifier(ADMIN, address(ch), 3);
        bool lockedBefore = zk.productionMode();
        uint8 modeBefore = zk.verificationMode();
        address verifierBefore = zk.sp1Verifier();

        vm.startPrank(caller);
        try zk.setVerificationMode(mode) {
            assert(false);
        } catch {}
        try zk.setSP1Verifier(address(v2), key) {
            assert(false);
        } catch {}
        try zk.lockProduction() {
            assert(false);
        } catch {}
        try zk.transferAdmin(caller) {
            assert(false);
        } catch {}
        vm.stopPrank();

        assert(zk.productionMode() == lockedBefore);
        assert(zk.verificationMode() == modeBefore);
        assert(zk.sp1Verifier() == verifierBefore);
        assert(zk.admin() == ADMIN);
    }
}
