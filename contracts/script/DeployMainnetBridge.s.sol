// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "forge-std/Script.sol";
import {OptimisticBridgeChallenge} from "../src/OptimisticBridgeChallenge.sol";
import {ZKBridgeVerifier} from "../src/ZKBridgeVerifier.sol";
import {TimelockController} from "@openzeppelin/contracts/governance/TimelockController.sol";

/// @title DeployMainnetBridge
/// @notice Production deployment of bridge contracts with enforced minimums.
///
/// TURNKEY: The node team runs this script when mainnet is ready.
/// Enforces production-grade parameters — testnet values are rejected.
///
/// The ZK fast path is deployed in MODE_SP1 against a real SP1 verifier and
/// production-locked before admin is handed to the Timelock (LTP-A-007).
/// MODE_STARK and MODE_SIMULATED check a keccak tag over public bytes that
/// anyone can compute, so this script cannot deploy them.
///
/// Required environment variables:
///   MAINNET_TIMELOCK_ADMIN — TimelockController address (24hr+ min delay)
///   MAINNET_SP1_VERIFIER   — Succinct SP1 verifier on this chain: either a
///                            version-pinned verifier (e.g. V6_1_0) or the
///                            SP1VerifierGateway. See
///                            ZKBridgeVerifier.setSP1Verifier for the trust
///                            difference.
///   MAINNET_SP1_VKEY       — program verification key of the ML-DSA guest
///
/// Optional (with production defaults):
///   MAINNET_CHALLENGE_PERIOD    — (default: 604800 = 7 days)
///   MAINNET_OPERATOR_BOND       — (default: 10 ether)
///   MAINNET_CHALLENGER_BOND     — (default: 1 ether)
///   ALLOW_TESTNET_DEPLOY        — (default: false) rehearsal on a known testnet
///
/// Usage:
///   forge script script/DeployMainnetBridge.s.sol:DeployMainnetBridge \
///     --rpc-url $MAINNET_RPC_URL \
///     --private-key $DEPLOYER_KEY \
///     --broadcast --verify -vvvv
contract DeployMainnetBridge is Script {
    uint8 internal constant ZK_MODE_SP1 = 1;

    function run() external returns (OptimisticBridgeChallenge, ZKBridgeVerifier) {
        address timelockAdmin = vm.envAddress("MAINNET_TIMELOCK_ADMIN");
        address sp1Verifier = vm.envAddress("MAINNET_SP1_VERIFIER");
        bytes32 sp1VKey = vm.envBytes32("MAINNET_SP1_VKEY");
        uint256 challengePeriod = vm.envOr("MAINNET_CHALLENGE_PERIOD", uint256(604800));
        uint256 minOperatorBond = vm.envOr("MAINNET_OPERATOR_BOND", uint256(10 ether));
        uint256 minChallengerBond = vm.envOr("MAINNET_CHALLENGER_BOND", uint256(1 ether));

        // Enforce mainnet minimums — reject testnet-grade parameters
        require(timelockAdmin != address(0), "MAINNET_TIMELOCK_ADMIN required");
        require(challengePeriod >= 86400, "Challenge period must be >= 1 day (86400s) for mainnet");
        require(minOperatorBond >= 1 ether, "Operator bond must be >= 1 ETH for mainnet");
        require(minChallengerBond >= 0.1 ether, "Challenger bond must be >= 0.1 ETH for mainnet");
        require(sp1Verifier != address(0), "MAINNET_SP1_VERIFIER required");
        require(sp1VKey != bytes32(0), "MAINNET_SP1_VKEY required");

        // The admin handed over below must be a real Timelock with a real
        // delay (LTP-A-009). An EOA or a 60-second testnet Timelock would
        // let one key swap the verifier.
        require(timelockAdmin.code.length > 0, "MAINNET_TIMELOCK_ADMIN must be a contract");
        require(
            TimelockController(payable(timelockAdmin)).getMinDelay() >= 24 hours,
            "mainnet requires timelock >= 24 hours"
        );

        // Same testnet refusal as DeployMainnet.s.sol.
        uint256 chainId = block.chainid;
        bool allowTestnet = vm.envOr("ALLOW_TESTNET_DEPLOY", false);
        bool isTestnet =
            chainId == 31337 ||
            chainId == 84532 ||
            chainId == 11155111 ||
            chainId == 103115120;
        require(
            !isTestnet || allowTestnet,
            "DeployMainnetBridge refuses to deploy on a known testnet without ALLOW_TESTNET_DEPLOY=true"
        );

        vm.startBroadcast();
        // The broadcasting account is the temporary admin. Read it from the
        // VM rather than assuming it equals msg.sender, so the wiring calls
        // below are authorised however the script is invoked.
        (, address deployer,) = vm.readCallers();

        // 1. Deploy OptimisticBridgeChallenge with production bonds
        OptimisticBridgeChallenge challenge = new OptimisticBridgeChallenge(
            deployer,         // Temporary admin (transferred below)
            challengePeriod,
            minOperatorBond,
            minChallengerBond
        );

        // 2. Deploy ZKBridgeVerifier in SP1 mode
        ZKBridgeVerifier zkVerifier = new ZKBridgeVerifier(
            deployer,
            address(challenge),
            ZK_MODE_SP1
        );

        // 3. Bind the real SP1 verifier and lock production. lockProduction
        //    reverts unless the backend performs real verification, and the
        //    lock cannot be undone by any later admin.
        zkVerifier.setSP1Verifier(sp1Verifier, sp1VKey);
        zkVerifier.lockProduction();
        require(zkVerifier.productionMode(), "ZKBridgeVerifier not production-locked");

        // 4. Wire ZK verifier into challenge contract
        challenge.setZKVerifier(address(zkVerifier));

        // 5. Transfer admin to Timelock (irreversible governance handoff)
        challenge.transferAdmin(timelockAdmin);
        zkVerifier.transferAdmin(timelockAdmin);

        vm.stopBroadcast();

        // Summary
        console.log("=== Mainnet Bridge Deployment ===");
        console.log("OptimisticBridgeChallenge:", address(challenge));
        console.log("ZKBridgeVerifier:", address(zkVerifier));
        console.log("Admin (Timelock):", timelockAdmin);
        console.log("Challenge period:", challengePeriod, "seconds");
        console.log("Operator bond:", minOperatorBond / 1 ether, "ETH");
        console.log("Challenger bond:", minChallengerBond / 1 ether, "ETH");
        console.log("ZK mode: 1 (SP1), production-locked");
        console.log("SP1 verifier:", sp1Verifier);
        console.log("Chain ID:", block.chainid);

        return (challenge, zkVerifier);
    }
}
