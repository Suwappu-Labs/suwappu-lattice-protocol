// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "forge-std/Test.sol";
import {DeployMainnetBridge} from "../script/DeployMainnetBridge.s.sol";
import {OptimisticBridgeChallenge} from "../src/OptimisticBridgeChallenge.sol";
import {ZKBridgeVerifier} from "../src/ZKBridgeVerifier.sol";
import {ISP1VerifierWithHash} from "sp1-contracts/ISP1Verifier.sol";
import {TimelockController} from "@openzeppelin/contracts/governance/TimelockController.sol";

contract ScriptTestSP1Verifier is ISP1VerifierWithHash {
    function verifyProof(bytes32, bytes calldata, bytes calldata) external pure override {}

    function VERIFIER_HASH() external pure override returns (bytes32) {
        return keccak256("script-test-sp1-verifier");
    }
}

/// @notice Executes DeployMainnetBridge end to end. LTP-A-007 / LTP-A-009.
/// @dev One test function on purpose: the script reads process-wide
///      environment variables, so separate tests would race.
contract DeployMainnetBridgeTest is Test {
    function _timelock(uint256 delay) internal returns (address) {
        address[] memory none = new address[](0);
        return address(new TimelockController(delay, none, none, address(this)));
    }

    function test_script_preconditions_and_locked_result() public {
        DeployMainnetBridge script = new DeployMainnetBridge();
        address sp1 = address(new ScriptTestSP1Verifier());
        address goodTimelock = _timelock(24 hours);

        vm.setEnv("MAINNET_SP1_VERIFIER", vm.toString(sp1));
        vm.setEnv("MAINNET_SP1_VKEY", vm.toString(keccak256("script-test-vkey")));
        vm.setEnv("MAINNET_TIMELOCK_ADMIN", vm.toString(goodTimelock));

        // 1. Known testnet (anvil chain id) without the rehearsal flag.
        vm.setEnv("ALLOW_TESTNET_DEPLOY", "false");
        vm.expectRevert(
            bytes(
                "DeployMainnetBridge refuses to deploy on a known testnet without ALLOW_TESTNET_DEPLOY=true"
            )
        );
        script.run();

        vm.setEnv("ALLOW_TESTNET_DEPLOY", "true");

        // 2. Admin that is not a contract.
        vm.setEnv("MAINNET_TIMELOCK_ADMIN", vm.toString(address(0xE0A)));
        vm.expectRevert(bytes("MAINNET_TIMELOCK_ADMIN must be a contract"));
        script.run();

        // 3. Timelock with a testnet-grade delay.
        vm.setEnv("MAINNET_TIMELOCK_ADMIN", vm.toString(_timelock(60)));
        vm.expectRevert(bytes("mainnet requires timelock >= 24 hours"));
        script.run();

        // 4. Zero program key.
        vm.setEnv("MAINNET_TIMELOCK_ADMIN", vm.toString(goodTimelock));
        vm.setEnv("MAINNET_SP1_VKEY", vm.toString(bytes32(0)));
        vm.expectRevert(bytes("MAINNET_SP1_VKEY required"));
        script.run();

        // 5. Valid configuration: deployed, locked, handed to the Timelock.
        vm.setEnv("MAINNET_SP1_VKEY", vm.toString(keccak256("script-test-vkey")));
        (OptimisticBridgeChallenge challenge, ZKBridgeVerifier zk) = script.run();

        assertTrue(zk.productionMode(), "verifier must be production-locked");
        assertEq(zk.verificationMode(), 1, "mode must be SP1");
        assertEq(zk.sp1Verifier(), sp1);
        assertTrue(zk.isProductionReady(1));
        assertEq(zk.admin(), goodTimelock);
        assertEq(challenge.admin(), goodTimelock);
        assertEq(challenge.zkVerifier(), address(zk));

        // The handed-over admin cannot re-open a forgeable backend.
        vm.prank(goodTimelock);
        vm.expectRevert(
            abi.encodeWithSelector(ZKBridgeVerifier.BackendNotProductionReady.selector, uint8(3))
        );
        zk.setVerificationMode(3);
    }
}
