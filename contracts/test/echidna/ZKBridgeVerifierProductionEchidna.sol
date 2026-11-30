// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {OptimisticBridgeChallenge} from "../../src/OptimisticBridgeChallenge.sol";
import {ZKBridgeVerifier} from "../../src/ZKBridgeVerifier.sol";
import {ISP1VerifierWithHash} from "sp1-contracts/ISP1Verifier.sol";

contract EchidnaToggleSP1Verifier is ISP1VerifierWithHash {
    bool public accept;

    function setAccept(bool a) external {
        accept = a;
    }

    function verifyProof(bytes32, bytes calldata, bytes calldata) external view override {
        require(accept, "proof rejected");
    }

    function VERIFIER_HASH() external pure override returns (bytes32) {
        return keccak256("echidna-toggle-sp1-verifier");
    }
}

/// @title ZKBridgeVerifierProductionEchidna
/// @notice Property-based fuzz harness for the production lock (LTP-A-007).
///         Run with: `cd contracts && echidna . --contract ZKBridgeVerifierProductionEchidna --config echidna.yaml`
///
/// The harness is the admin of both contracts, so every fuzzed entrypoint
/// below is an admin action or a proof submission. Properties pinned
/// (assertion mode):
///   1. Once production-locked, no anchor is finalized unless the SP1
///      verifier accepted the proof.
///   2. The lock is irreversible.
///   3. While locked, the selected backend is production-ready.
///
/// The same properties run under Foundry in
/// test/invariant/ZKBridgeVerifierProduction.invariant.t.sol.
contract ZKBridgeVerifierProductionEchidna {
    OptimisticBridgeChallenge internal ch;
    ZKBridgeVerifier internal zk;
    EchidnaToggleSP1Verifier internal vA;
    EchidnaToggleSP1Verifier internal vB;

    bool internal everLocked;
    uint256 internal nonce;

    constructor() {
        ch = new OptimisticBridgeChallenge(address(this), 1 hours, 0, 0);
        zk = new ZKBridgeVerifier(address(this), address(ch), 0);
        ch.setZKVerifier(address(zk));
        vA = new EchidnaToggleSP1Verifier();
        vB = new EchidnaToggleSP1Verifier();
    }

    function _check() internal {
        if (zk.productionMode()) everLocked = true;
        // Property 2
        if (everLocked) assert(zk.productionMode());
        // Property 3
        if (zk.productionMode()) assert(zk.isProductionReady(zk.verificationMode()));
    }

    // ----------------------------------------------------------------
    // Fuzzed entrypoints
    // ----------------------------------------------------------------

    function setMode(uint8 mode) external {
        try zk.setVerificationMode(mode % 5) {} catch {}
        _check();
    }

    function setVerifier(bool useA, bool zeroKey, uint256 keySeed) external {
        bytes32 key = zeroKey ? bytes32(0) : keccak256(abi.encode(keySeed));
        try zk.setSP1Verifier(address(useA ? vA : vB), key) {} catch {}
        _check();
    }

    function setVerifierToJunk(address junk, bytes32 key) external {
        try zk.setSP1Verifier(junk, key) {} catch {}
        _check();
    }

    function toggleAccept(bool useA, bool a) external {
        (useA ? vA : vB).setAccept(a);
    }

    function lock() external {
        try zk.lockProduction() {} catch {}
        _check();
    }

    function configureAndLock(bool useA, uint256 keySeed) external {
        try zk.setSP1Verifier(address(useA ? vA : vB), keccak256(abi.encode(keySeed))) {} catch {}
        try zk.setVerificationMode(1) {} catch {}
        try zk.lockProduction() {} catch {}
        _check();
    }

    function submit(uint8 shape, bytes calldata junk, bytes32 root, bytes32 vk) external {
        if (root == bytes32(0)) root = bytes32(uint256(1));
        if (vk == bytes32(0)) vk = bytes32(uint256(1));
        bytes32 digest = keccak256(abi.encode("digest", nonce++));
        uint64 seq = uint64(nonce);
        ch.openWindow(digest);

        ZKBridgeVerifier.PublicInputs memory inp =
            ZKBridgeVerifier.PublicInputs({sthRootHash: root, operatorVkHash: vk, treeSize: 1, sthSequence: seq});

        bytes memory proof;
        uint8 s = shape % 4;
        if (s == 0) {
            bytes memory layers = abi.encodePacked(bytes32(0), bytes32(0), bytes32(0));
            proof =
                abi.encodePacked(layers, keccak256(abi.encodePacked(root, vk, uint64(1), seq, layers, "stark-verify")));
        } else if (s == 1) {
            proof = abi.encodePacked(
                bytes32(0), keccak256(abi.encodePacked(root, vk, uint64(1), seq, bytes32(0), "sim-verify"))
            );
        } else if (s == 2) {
            proof = new bytes(128);
        } else {
            proof = junk;
        }

        bool locked = zk.productionMode();
        address v = zk.sp1Verifier();
        bool realAccept = zk.verificationMode() == 1 && zk.sp1ProgramVKey() != bytes32(0)
            && (v == address(vA) || v == address(vB)) && EchidnaToggleSP1Verifier(v).accept();

        try zk.verifyAndFinalize(digest, proof, inp) {
            // Property 1
            if (locked) assert(realAccept);
        } catch {}
        _check();
    }
}
