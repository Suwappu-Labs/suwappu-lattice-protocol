// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "forge-std/Test.sol";
import {OptimisticBridgeChallenge} from "../../src/OptimisticBridgeChallenge.sol";
import {ZKBridgeVerifier} from "../../src/ZKBridgeVerifier.sol";

/// @title RealProofFinalizes
/// @notice End-to-end check of the ZK fast path against Succinct's LIVE
///         verifier contracts on Base Sepolia, with a real SP1 Groth16 proof
///         that an LTP ML-DSA-65 signature verifies
///         (zkvm/stock-toolchain/artifacts/, program key below).
///
///         A fresh bridge is deployed on a fork, bound to Succinct's
///         contract, production-locked, and a window is opened with the
///         mainnet script's minimum 1 ETH bond. The real proof must
///         finalize it; a tampered statement must not.
///
///         Skips automatically when BASE_SEPOLIA_RPC_URL is not set.
///         Runs on a fork: nothing is sent to any network.
contract RealProofFinalizes is Test {
    // Succinct deployments on Base Sepolia (lib/sp1-contracts/contracts/deployments/84532.json).
    address constant SP1_GATEWAY_GROTH16 = 0x397A5f7f3dBd538f23DE225B51f532c34448dA9B;
    address constant SP1_VERIFIER_V6_1_0 = 0xb69f2584CBcFf99a58C4e7002E8b89Af54a6f4e2;
    uint256 constant PINNED_BLOCK = 67091092;

    // zkvm/stock-toolchain/artifacts/
    bytes32 constant VKEY = 0x000ff490e9b2912d324a02a1437388ffaf37695e80e99658de2cfb0e8402f3d1;
    bytes32 constant STH_ROOT = 0x5836e0f0afcf88ae3629fbb622bc7c9a1e54dc36a8a147caa61c1c24fe9f44ef;
    bytes32 constant OP_VK_HASH = 0xc45764f32b942df46243ae9cd13333d63321922d6ae202f8da9dddbe7c4ef6dd;
    uint64 constant TREE_SIZE = 1024;
    uint64 constant STH_SEQ = 7;
    bytes constant PROOF = hex"4388a21c0000000000000000000000000000000000000000000000000000000000000000002f850ee998974d6cc00e50cd0814b098c05bfade466d28573240d057f2535200000000000000000000000000000000000000000000000000000000000000001e4b7ff15bc8f0fa125ad2b66587404928cf1df1b4574291326a62ef2f3761fa0411c099aba99b9f8d6c3452fee3d12882e3ac841a2a18330dae37e80f745ddb27d5565c53f1737fbc6e6ff3ea43bd47c1a8dbcdb10690352bbe37e4e48b8afc1faa086978c2dcf9fb55dc5b0f54031df3262c3dc92ac9c1cd39fd6cd5a0529705d1bcff585efd204027e86b23f6bf7faff8bf320816eed36cdf4c23bf6c54742415398099103f977d6335e8b4e055c823cf2b1bbb9afcb0079b21c021f69845302d756374d0bf35da78f59ca708657aa5efe96850a241b4516452ddb3fb6ef304f47b73488a87e580439c7acb8b60a90dcb577eb1ae34858c34b22248badf39";

    address admin = address(0xA11CE);
    address operator = address(0x0BE7);
    bool private _skipped;

    function setUp() public {
        string memory rpcUrl = vm.envOr("BASE_SEPOLIA_RPC_URL", string(""));
        if (bytes(rpcUrl).length == 0) {
            vm.skip(true);
            _skipped = true;
            return;
        }
        vm.createSelectFork(rpcUrl, PINNED_BLOCK);
    }

    function _bridge(address sp1) internal returns (OptimisticBridgeChallenge ch, ZKBridgeVerifier zk) {
        ch = new OptimisticBridgeChallenge(admin, 7 days, 1 ether, 0.1 ether);
        zk = new ZKBridgeVerifier(admin, address(ch), 1);
        vm.startPrank(admin);
        zk.setSP1Verifier(sp1, VKEY);
        zk.lockProduction();
        ch.setZKVerifier(address(zk));
        vm.stopPrank();
    }

    function _inputs(uint64 treeSize) internal pure returns (ZKBridgeVerifier.PublicInputs memory) {
        return ZKBridgeVerifier.PublicInputs(STH_ROOT, OP_VK_HASH, treeSize, STH_SEQ);
    }

    function _finalizes(address sp1) internal {
        (OptimisticBridgeChallenge ch, ZKBridgeVerifier zk) = _bridge(sp1);
        bytes32 digest = keccak256("ltp-v7-real-proof-anchor");
        vm.deal(operator, 2 ether);
        vm.prank(operator);
        ch.openWindow{value: 1 ether}(digest);

        // Anyone may submit the proof; the window closes instantly.
        vm.prank(address(0xC0FFEE));
        zk.verifyAndFinalize(digest, PROOF, _inputs(TREE_SIZE));
        assertTrue(ch.isFinalized(digest), "real proof did not finalize");
        assertEq(operator.balance, 2 ether, "operator bond not returned");
    }

    function test_real_proof_finalizes_via_live_v6_1_0_verifier() public {
        if (_skipped) return;
        _finalizes(SP1_VERIFIER_V6_1_0);
    }

    function test_real_proof_finalizes_via_live_gateway() public {
        if (_skipped) return;
        (, ZKBridgeVerifier zk) = _bridge(SP1_GATEWAY_GROTH16);
        assertTrue(zk.sp1VerifierIsGateway(), "gateway not detected");
        _finalizes(SP1_GATEWAY_GROTH16);
    }

    function test_real_proof_with_wrong_statement_is_rejected() public {
        if (_skipped) return;
        (OptimisticBridgeChallenge ch, ZKBridgeVerifier zk) = _bridge(SP1_GATEWAY_GROTH16);
        bytes32 digest = keccak256("ltp-v7-real-proof-anchor");
        vm.deal(operator, 2 ether);
        vm.prank(operator);
        ch.openWindow{value: 1 ether}(digest);

        vm.expectRevert(ZKBridgeVerifier.InvalidProof.selector);
        zk.verifyAndFinalize(digest, PROOF, _inputs(TREE_SIZE + 1));
        assertFalse(ch.isFinalized(digest));
    }
}
