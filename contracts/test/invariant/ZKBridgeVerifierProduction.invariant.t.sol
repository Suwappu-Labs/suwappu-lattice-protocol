// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "forge-std/Test.sol";
import {OptimisticBridgeChallenge} from "../../src/OptimisticBridgeChallenge.sol";
import {ZKBridgeVerifier} from "../../src/ZKBridgeVerifier.sol";
import {ISP1VerifierWithHash} from "sp1-contracts/ISP1Verifier.sol";

/// @dev SP1 verifier stand-in whose verdict the fuzzer can flip.
contract ToggleSP1Verifier is ISP1VerifierWithHash {
    bool public accept;

    function setAccept(bool a) external {
        accept = a;
    }

    function verifyProof(bytes32, bytes calldata, bytes calldata) external view override {
        require(accept, "proof rejected");
    }

    function VERIFIER_HASH() external pure override returns (bytes32) {
        return keccak256("toggle-sp1-verifier");
    }
}

/// @dev Every admin and attacker action on the verifier, in any order.
contract ProductionHandler is Test {
    OptimisticBridgeChallenge public ch;
    ZKBridgeVerifier public zk;
    ToggleSP1Verifier public vA;
    ToggleSP1Verifier public vB;
    address public admin;

    // Ghost state
    uint256 public finalizations;
    uint256 public lockedFinalizations;
    uint256 public unsoundFinalizations; // locked, but the SP1 verifier had not accepted
    bool public everLocked;
    uint256 public unlockEvents; // productionMode observed false after being true
    uint256 internal nonce;

    constructor(OptimisticBridgeChallenge _ch, ZKBridgeVerifier _zk, address _admin) {
        ch = _ch;
        zk = _zk;
        admin = _admin;
        vA = new ToggleSP1Verifier();
        vB = new ToggleSP1Verifier();
    }

    function _observe() internal {
        if (zk.productionMode()) {
            everLocked = true;
        } else if (everLocked) {
            unlockEvents++;
        }
    }

    function setMode(uint8 mode) external {
        mode = uint8(bound(mode, 0, 4));
        vm.prank(admin);
        try zk.setVerificationMode(mode) {} catch {}
        _observe();
    }

    function setVerifier(bool useA, bool zeroKey, uint256 keySeed) external {
        bytes32 key = zeroKey ? bytes32(0) : keccak256(abi.encode(keySeed, "vkey"));
        vm.prank(admin);
        try zk.setSP1Verifier(address(useA ? vA : vB), key) {} catch {}
        _observe();
    }

    function setVerifierToJunk(address junk, bytes32 key) external {
        vm.prank(admin);
        try zk.setSP1Verifier(junk, key) {} catch {}
        _observe();
    }

    function toggleAccept(bool useA, bool a) external {
        (useA ? vA : vB).setAccept(a);
    }

    /// Shortcut to the locked state so the campaign spends most of its
    /// calls there instead of rediscovering the three-step setup.
    function configureAndLock(bool useA, uint256 keySeed) external {
        vm.startPrank(admin);
        try zk.setSP1Verifier(address(useA ? vA : vB), keccak256(abi.encode(keySeed, "vkey"))) {} catch {}
        try zk.setVerificationMode(1) {} catch {}
        try zk.lockProduction() {} catch {}
        vm.stopPrank();
        _observe();
    }

    function lock() external {
        vm.prank(admin);
        try zk.lockProduction() {} catch {}
        _observe();
    }

    function attackerCalls(address who, uint8 action, uint8 mode, bytes32 key) external {
        vm.assume(who != admin);
        vm.startPrank(who);
        if (action % 3 == 0) {
            try zk.setVerificationMode(mode) {
                revert("non-admin changed mode");
            } catch {}
        } else if (action % 3 == 1) {
            try zk.lockProduction() {
                revert("non-admin locked");
            } catch {}
        } else {
            try zk.setSP1Verifier(address(vA), key) {
                revert("non-admin set verifier");
            } catch {}
        }
        vm.stopPrank();
        _observe();
    }

    /// Submit a proof. `shape` selects forged-STARK, forged-simulated,
    /// 128-byte mock, or arbitrary bytes.
    function submit(address who, uint8 shape, bytes calldata junk, bytes32 root, bytes32 vk) external {
        if (root == bytes32(0)) root = bytes32(uint256(1));
        if (vk == bytes32(0)) vk = bytes32(uint256(1));
        bytes32 digest = keccak256(abi.encode("digest", nonce++));
        ch.openWindow{value: 1}(digest);
        uint64 seq = uint64(nonce);

        ZKBridgeVerifier.PublicInputs memory inp =
            ZKBridgeVerifier.PublicInputs({sthRootHash: root, operatorVkHash: vk, treeSize: 1, sthSequence: seq});

        bytes memory proof;
        uint8 s = shape % 4;
        if (s == 0) {
            bytes memory layers = abi.encodePacked(bytes32(0), bytes32(0), bytes32(0));
            proof = abi.encodePacked(
                layers, keccak256(abi.encodePacked(root, vk, uint64(1), seq, layers, "stark-verify"))
            );
        } else if (s == 1) {
            proof = abi.encodePacked(
                bytes32(0), keccak256(abi.encodePacked(root, vk, uint64(1), seq, bytes32(0), "sim-verify"))
            );
        } else if (s == 2) {
            proof = new bytes(128);
        } else {
            proof = junk;
        }

        // Snapshot what "a real proof was accepted" means before the call.
        bool locked = zk.productionMode();
        address v = zk.sp1Verifier();
        bool realAccept = zk.verificationMode() == 1 && v != address(0) && zk.sp1ProgramVKey() != bytes32(0)
            && (v == address(vA) || v == address(vB)) && ToggleSP1Verifier(v).accept();

        vm.prank(who);
        try zk.verifyAndFinalize(digest, proof, inp) {
            finalizations++;
            if (locked) {
                lockedFinalizations++;
                if (!realAccept) unsoundFinalizations++;
            }
        } catch {}
        _observe();
    }

    receive() external payable {}
}

/// @title ZKBridgeVerifierProductionInvariantTest
/// @notice LTP-A-007. Stateful campaign over every admin and attacker
///         action on `ZKBridgeVerifier`.
///
///   P1: once production-locked, no anchor is finalized unless the SP1
///       verifier accepted the proof.
///   P2: the lock is irreversible.
///   P3: while locked, the selected backend is always production-ready.
contract ZKBridgeVerifierProductionInvariantTest is Test {
    OptimisticBridgeChallenge internal ch;
    ZKBridgeVerifier internal zk;
    ProductionHandler internal handler;
    address internal constant ADMIN = address(0xA11CE);

    function setUp() public {
        ch = new OptimisticBridgeChallenge(ADMIN, 1 hours, 1, 1);
        zk = new ZKBridgeVerifier(ADMIN, address(ch), 0);
        vm.prank(ADMIN);
        ch.setZKVerifier(address(zk));
        handler = new ProductionHandler(ch, zk, ADMIN);
        vm.deal(address(handler), 100 ether);
        targetContract(address(handler));
    }

    function invariant_P1_lockedFinalizationNeedsRealAcceptance() public view {
        assertEq(handler.unsoundFinalizations(), 0, "finalized while locked without verifier acceptance");
    }

    function invariant_P2_lockIsIrreversible() public view {
        assertEq(handler.unlockEvents(), 0, "productionMode went from true to false");
        if (handler.everLocked()) assertTrue(zk.productionMode());
    }

    function invariant_P3_lockedBackendIsProductionReady() public view {
        if (zk.productionMode()) {
            assertTrue(zk.isProductionReady(zk.verificationMode()), "locked with a non-production backend");
        }
    }

    /// Guards against a vacuous campaign: reported by the afterInvariant hook.
    function afterInvariant() public view {
        console.log("finalizations", handler.finalizations());
        console.log("locked finalizations", handler.lockedFinalizations());
        console.log("ever locked", handler.everLocked());
    }
}
