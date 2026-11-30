// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "forge-std/Test.sol";
import {DeployMainnet} from "../script/DeployMainnet.s.sol";

/// @notice Executes the governance preconditions of DeployMainnet.s.sol
///         (LTP-A-002 threshold floor, LTP-A-009 timelock floor).
///
///         Before this file, no test ran the script: the historical
///         scenario tests re-implement its arithmetic, so deleting either
///         `require` from the script left the whole suite green.
///
/// @dev One test function on purpose: the script reads process-wide
///      environment variables, so separate tests would race. Only
///      variables no other test file sets are used here; both checks
///      run before the script's testnet refusal, so ALLOW_TESTNET_DEPLOY
///      is never read.
contract DeployMainnetPreconditionsTest is Test {
    string constant SEVEN_OWNERS =
        "0x00000000000000000000000000000000000000A1,0x00000000000000000000000000000000000000A2,"
        "0x00000000000000000000000000000000000000A3,0x00000000000000000000000000000000000000A4,"
        "0x00000000000000000000000000000000000000A5,0x00000000000000000000000000000000000000A6,"
        "0x00000000000000000000000000000000000000A7";

    function test_script_enforces_threshold_and_timelock_floors() public {
        DeployMainnet script = new DeployMainnet();
        vm.setEnv("MULTISIG_OWNERS", SEVEN_OWNERS);

        // LTP-A-002: 3-of-7 is below the floor the script computes (4).
        vm.setEnv("MULTISIG_THRESHOLD", "3");
        vm.setEnv("TIMELOCK_DELAY", "172800");
        vm.expectRevert(bytes("mainnet requires threshold >= ceil(N/2) + 1"));
        script.run();

        // LTP-A-009: a 60-second testnet timelock is refused.
        vm.setEnv("MULTISIG_THRESHOLD", "5");
        vm.setEnv("TIMELOCK_DELAY", "60");
        vm.expectRevert(bytes("mainnet requires timelock >= 24 hours"));
        script.run();

        // Just under 24 hours is still refused.
        vm.setEnv("TIMELOCK_DELAY", "86399");
        vm.expectRevert(bytes("mainnet requires timelock >= 24 hours"));
        script.run();
    }
}
