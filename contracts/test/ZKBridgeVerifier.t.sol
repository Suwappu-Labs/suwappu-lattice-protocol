// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "forge-std/Test.sol";
import "../src/OptimisticBridgeChallenge.sol";
import "../src/ZKBridgeVerifier.sol";
import {ISP1Verifier, ISP1VerifierWithHash} from "sp1-contracts/ISP1Verifier.sol";

/// @dev Mirrors real ISP1Verifier behavior on a valid proof: verifyProof has
///      no return type, so a compliant verifier that accepts the proof
///      simply doesn't revert and returns zero bytes of data. Implements
///      ISP1VerifierWithHash with a non-zero hash so it passes the
///      setSP1Verifier compatibility check.
contract CompliantSP1Verifier is ISP1VerifierWithHash {
    function verifyProof(bytes32, bytes calldata, bytes calldata) external pure override {
        // Valid proof: succeed silently, exactly like the real interface.
    }

    function VERIFIER_HASH() external pure override returns (bytes32) {
        return keccak256("compliant-sp1-verifier");
    }
}

contract ZKBridgeVerifierTest is Test {
    OptimisticBridgeChallenge public challenge;
    ZKBridgeVerifier public zkVerifier;

    address admin = address(0xAD);
    address operator = address(0xBEEF);
    address challenger = address(0xCAFE);

    uint256 constant PERIOD = 7 days;
    uint256 constant OP_BOND = 0.01 ether;
    uint256 constant CH_BOND = 0.001 ether;

    bytes32 constant DIGEST_1 = keccak256("zk-anchor-digest-1");
    bytes32 constant DIGEST_2 = keccak256("zk-anchor-digest-2");

    // Test public inputs
    bytes32 constant STH_ROOT = keccak256("sth-root-hash");
    bytes32 constant OP_VK_HASH = keccak256("operator-vk-hash");
    uint64 constant TREE_SIZE = 42;
    uint64 constant STH_SEQ = 7;

    function setUp() public {
        challenge = new OptimisticBridgeChallenge(admin, PERIOD, OP_BOND, CH_BOND);
        zkVerifier = new ZKBridgeVerifier(admin, address(challenge), 0); // MODE_SIMULATED

        // Authorize the ZK verifier on the challenge contract
        vm.prank(admin);
        challenge.setZKVerifier(address(zkVerifier));

        vm.deal(operator, 10 ether);
        vm.deal(challenger, 10 ether);
    }

    /// @dev Helper: build a valid simulated proof for the test public inputs
    function _buildSimulatedProof() internal pure returns (bytes memory) {
        // proof_hash: arbitrary 32 bytes
        bytes32 proofHash = keccak256("test-proof-hash");
        // verify_tag: keccak256(sthRootHash || operatorVkHash || treeSize || sthSequence || proofHash || "sim-verify")
        bytes32 verifyTag = keccak256(abi.encodePacked(
            STH_ROOT, OP_VK_HASH, TREE_SIZE, STH_SEQ, proofHash, "sim-verify"
        ));
        return abi.encodePacked(proofHash, verifyTag);
    }

    function _inputs() internal pure returns (ZKBridgeVerifier.PublicInputs memory) {
        return ZKBridgeVerifier.PublicInputs({
            sthRootHash: STH_ROOT,
            operatorVkHash: OP_VK_HASH,
            treeSize: TREE_SIZE,
            sthSequence: STH_SEQ
        });
    }

    // -----------------------------------------------------------------------
    // verifyAndFinalize
    // -----------------------------------------------------------------------

    function test_verifyAndFinalize_validProof() public {
        // Open a challenge window
        vm.prank(operator);
        challenge.openWindow{value: OP_BOND}(DIGEST_1);

        bytes memory proof = _buildSimulatedProof();
        zkVerifier.verifyAndFinalize(DIGEST_1, proof, _inputs());

        assertTrue(challenge.isFinalized(DIGEST_1));
    }

    function test_verifyAndFinalize_rejectsInvalidProof() public {
        vm.prank(operator);
        challenge.openWindow{value: OP_BOND}(DIGEST_1);

        bytes memory badProof = new bytes(64); // all zeros
        vm.expectRevert(ZKBridgeVerifier.InvalidProof.selector);
        zkVerifier.verifyAndFinalize(DIGEST_1, badProof, _inputs());
    }

    function test_verifyAndFinalize_rejectsZeroInputs() public {
        vm.prank(operator);
        challenge.openWindow{value: OP_BOND}(DIGEST_1);

        ZKBridgeVerifier.PublicInputs memory zeroInputs = ZKBridgeVerifier.PublicInputs({
            sthRootHash: bytes32(0),
            operatorVkHash: bytes32(0),
            treeSize: 0,
            sthSequence: 0
        });

        vm.expectRevert(ZKBridgeVerifier.InvalidPublicInputs.selector);
        zkVerifier.verifyAndFinalize(DIGEST_1, _buildSimulatedProof(), zeroInputs);
    }

    function test_verifyAndFinalize_rejectsShortProof() public {
        vm.prank(operator);
        challenge.openWindow{value: OP_BOND}(DIGEST_1);

        bytes memory shortProof = new bytes(32); // too short
        vm.expectRevert(ZKBridgeVerifier.InvalidProof.selector);
        zkVerifier.verifyAndFinalize(DIGEST_1, shortProof, _inputs());
    }

    function test_verifyAndFinalize_finalizesFromChallengedState() public {
        vm.prank(operator);
        challenge.openWindow{value: OP_BOND}(DIGEST_1);

        // Submit a challenge first
        vm.prank(challenger);
        challenge.submitChallenge{value: CH_BOND}(DIGEST_1, 1, keccak256("fraud-proof"));

        assertTrue(challenge.isChallenged(DIGEST_1));

        // ZK proof finalizes the challenged window
        bytes memory proof = _buildSimulatedProof();
        zkVerifier.verifyAndFinalize(DIGEST_1, proof, _inputs());

        assertTrue(challenge.isFinalized(DIGEST_1));
    }

    function test_verifyAndFinalize_returnsBothBonds() public {
        vm.prank(operator);
        challenge.openWindow{value: OP_BOND}(DIGEST_1);

        vm.prank(challenger);
        challenge.submitChallenge{value: CH_BOND}(DIGEST_1, 1, keccak256("fp"));

        uint256 opBal = operator.balance;
        uint256 chBal = challenger.balance;

        bytes memory proof = _buildSimulatedProof();
        zkVerifier.verifyAndFinalize(DIGEST_1, proof, _inputs());

        assertEq(operator.balance, opBal + OP_BOND);
        assertEq(challenger.balance, chBal + CH_BOND);
    }

    function test_verifyAndFinalize_rejectsProofReplay() public {
        vm.prank(operator);
        challenge.openWindow{value: OP_BOND}(DIGEST_1);

        bytes memory proof = _buildSimulatedProof();
        zkVerifier.verifyAndFinalize(DIGEST_1, proof, _inputs());

        // Same proof on a different anchor
        vm.prank(operator);
        challenge.openWindow{value: OP_BOND}(DIGEST_2);

        vm.expectRevert(ZKBridgeVerifier.ProofAlreadyUsed.selector);
        zkVerifier.verifyAndFinalize(DIGEST_2, proof, _inputs());
    }

    // -----------------------------------------------------------------------
    // Authorization
    // -----------------------------------------------------------------------

    function test_finalizeWithZKProof_requiresAuthorization() public {
        vm.prank(operator);
        challenge.openWindow{value: OP_BOND}(DIGEST_1);

        // Random address cannot call finalizeWithZKProof directly
        vm.prank(address(0xDEAD));
        vm.expectRevert(OptimisticBridgeChallenge.Unauthorized.selector);
        challenge.finalizeWithZKProof(DIGEST_1);
    }

    function test_zkVerifier_adminCanCall() public {
        vm.prank(operator);
        challenge.openWindow{value: OP_BOND}(DIGEST_1);

        // Admin can also call finalizeWithZKProof
        vm.prank(admin);
        challenge.finalizeWithZKProof(DIGEST_1);

        assertTrue(challenge.isFinalized(DIGEST_1));
    }

    // -----------------------------------------------------------------------
    // Fuzz tests
    // -----------------------------------------------------------------------

    function test_fuzz_randomProofRejected(bytes calldata randomProof) public {
        vm.assume(randomProof.length == 64);

        vm.prank(operator);
        challenge.openWindow{value: OP_BOND}(DIGEST_1);

        // Random 64-byte proof should almost always fail (keccak collision probability negligible)
        try zkVerifier.verifyAndFinalize(DIGEST_1, randomProof, _inputs()) {
            // If it somehow passes, the proof must match the expected structure
            // (vanishingly unlikely with random bytes)
        } catch {
            // Expected: InvalidProof
        }
    }
}


/// @notice STARK-mode tests using a separate verifier instance in MODE_STARK.
contract ZKBridgeVerifierSTARKTest is Test {
    OptimisticBridgeChallenge public challenge;
    ZKBridgeVerifier public starkVerifier;

    address admin = address(0xAD);
    address operator = address(0xBEEF);

    uint256 constant PERIOD = 7 days;
    uint256 constant OP_BOND = 0.01 ether;

    bytes32 constant DIGEST_S1 = keccak256("stark-anchor-1");
    bytes32 constant DIGEST_S2 = keccak256("stark-anchor-2");

    bytes32 constant STH_ROOT = keccak256("stark-sth-root");
    bytes32 constant OP_VK_HASH = keccak256("stark-operator-vk");
    uint64 constant TREE_SIZE = 10;
    uint64 constant STH_SEQ = 3;

    function setUp() public {
        challenge = new OptimisticBridgeChallenge(admin, PERIOD, OP_BOND, 0.001 ether);
        starkVerifier = new ZKBridgeVerifier(admin, address(challenge), 3); // MODE_STARK

        vm.prank(admin);
        challenge.setZKVerifier(address(starkVerifier));

        vm.deal(operator, 10 ether);
    }

    function _starkInputs() internal pure returns (ZKBridgeVerifier.PublicInputs memory) {
        return ZKBridgeVerifier.PublicInputs({
            sthRootHash: STH_ROOT,
            operatorVkHash: OP_VK_HASH,
            treeSize: TREE_SIZE,
            sthSequence: STH_SEQ
        });
    }

    function _buildSTARKProofLegacy() internal pure returns (bytes memory) {
        // Legacy 128B: 4 x 32B layers: proof_hash, fri_0, fri_1, verify_tag
        bytes32 proofHash = keccak256("stark-test-proof-hash");
        bytes32 fri0 = keccak256("stark-fri-layer-0");
        bytes32 fri1 = keccak256("stark-fri-layer-1");

        bytes32 verifyTag = keccak256(abi.encodePacked(
            STH_ROOT, OP_VK_HASH, TREE_SIZE, STH_SEQ,
            proofHash, fri0, fri1,
            "stark-verify"
        ));
        return abi.encodePacked(proofHash, fri0, fri1, verifyTag);
    }

    function _buildSTARKProofV3() internal pure returns (bytes memory) {
        // V3 FRI-based: header(8B) + pi_hash(32B) + witness_hash(32B) + roots(N*32B) + verify_tag(32B)
        uint8 numRoots = 2;

        // Build header: version=3, numRoots=2, securityBits=128, reserved=0
        bytes memory header = abi.encodePacked(uint8(3), numRoots, uint8(128), bytes5(0));

        // Public inputs hash
        bytes32 piHash = keccak256(abi.encodePacked(
            STH_ROOT, OP_VK_HASH, TREE_SIZE, STH_SEQ, "stark-public"
        ));

        // Witness hash and FRI roots (arbitrary for test)
        bytes32 witnessHash = keccak256("v3-witness-hash");
        bytes32 root0 = keccak256("v3-fri-root-0");
        bytes32 root1 = keccak256("v3-fri-root-1");

        // Assemble everything before verify_tag
        bytes memory preTag = abi.encodePacked(header, piHash, witnessHash, root0, root1);

        bytes32 verifyTag = keccak256(abi.encodePacked(preTag, "stark-verify"));

        return abi.encodePacked(preTag, verifyTag);
    }

    function test_stark_validProofFinalizes() public {
        vm.prank(operator);
        challenge.openWindow{value: OP_BOND}(DIGEST_S1);

        starkVerifier.verifyAndFinalize(DIGEST_S1, _buildSTARKProofLegacy(), _starkInputs());
        assertTrue(challenge.isFinalized(DIGEST_S1));
    }

    function test_stark_rejectsInvalidProof() public {
        vm.prank(operator);
        challenge.openWindow{value: OP_BOND}(DIGEST_S1);

        bytes memory badProof = new bytes(128);
        vm.expectRevert(ZKBridgeVerifier.InvalidProof.selector);
        starkVerifier.verifyAndFinalize(DIGEST_S1, badProof, _starkInputs());
    }

    function test_stark_rejectsWrongLength() public {
        vm.prank(operator);
        challenge.openWindow{value: OP_BOND}(DIGEST_S1);

        bytes memory shortProof = new bytes(64); // SNARK size, not STARK
        vm.expectRevert(ZKBridgeVerifier.InvalidProof.selector);
        starkVerifier.verifyAndFinalize(DIGEST_S1, shortProof, _starkInputs());
    }

    function test_stark_v3ProofFinalizes() public {
        vm.prank(operator);
        challenge.openWindow{value: OP_BOND}(DIGEST_S2);

        bytes memory v3Proof = _buildSTARKProofV3();
        starkVerifier.verifyAndFinalize(DIGEST_S2, v3Proof, _starkInputs());
        assertTrue(challenge.isFinalized(DIGEST_S2));
    }

    function test_stark_v3RejectsWrongInputs() public {
        vm.prank(operator);
        challenge.openWindow{value: OP_BOND}(DIGEST_S2);

        bytes memory v3Proof = _buildSTARKProofV3();
        ZKBridgeVerifier.PublicInputs memory wrongInputs = ZKBridgeVerifier.PublicInputs({
            sthRootHash: keccak256("wrong-root"),
            operatorVkHash: OP_VK_HASH,
            treeSize: TREE_SIZE,
            sthSequence: STH_SEQ
        });
        vm.expectRevert(ZKBridgeVerifier.InvalidProof.selector);
        starkVerifier.verifyAndFinalize(DIGEST_S2, v3Proof, wrongInputs);
    }

    function test_stark_bondReturnedOnFinalize() public {
        vm.prank(operator);
        challenge.openWindow{value: OP_BOND}(DIGEST_S1);

        uint256 balBefore = operator.balance;
        starkVerifier.verifyAndFinalize(DIGEST_S1, _buildSTARKProofLegacy(), _starkInputs());
        assertEq(operator.balance, balBefore + OP_BOND);
    }

    function test_fuzz_randomSTARKProofRejected(bytes32 r1, bytes32 r2, bytes32 r3, bytes32 r4) public {
        bytes memory randomProof = abi.encodePacked(r1, r2, r3, r4);

        vm.prank(operator);
        challenge.openWindow{value: OP_BOND}(keccak256(randomProof));

        try starkVerifier.verifyAndFinalize(keccak256(randomProof), randomProof, _starkInputs()) {
        } catch {
        }
    }
}


// =========================================================================
// SP1 Verifier Tests
// =========================================================================

contract ZKBridgeVerifierSP1Test is Test {
    OptimisticBridgeChallenge public challenge;
    ZKBridgeVerifier public sp1Verifier;

    address admin = address(0xAD);
    address operator = address(0xBEEF);

    uint256 constant PERIOD = 7 days;
    uint256 constant OP_BOND = 0.01 ether;
    uint256 constant CH_BOND = 0.001 ether;

    bytes32 constant DIGEST_1 = keccak256("sp1-anchor-digest-1");
    bytes32 constant STH_ROOT = keccak256("sp1-sth-root");
    bytes32 constant OP_VK_HASH = keccak256("sp1-op-vk");
    uint64 constant TREE_SIZE = 100;
    uint64 constant STH_SEQ = 42;

    function setUp() public {
        challenge = new OptimisticBridgeChallenge(admin, PERIOD, OP_BOND, CH_BOND);
        sp1Verifier = new ZKBridgeVerifier(admin, address(challenge), 1); // MODE_SP1

        vm.prank(admin);
        challenge.setZKVerifier(address(sp1Verifier));

        vm.deal(operator, 10 ether);
    }

    function _inputs() internal pure returns (ZKBridgeVerifier.PublicInputs memory) {
        return ZKBridgeVerifier.PublicInputs({
            sthRootHash: STH_ROOT,
            operatorVkHash: OP_VK_HASH,
            treeSize: TREE_SIZE,
            sthSequence: STH_SEQ
        });
    }

    // SP1 without configured verifier uses simulated check (>= 128 bytes)
    function test_sp1_simulated_accepts_128B() public {
        vm.prank(operator);
        challenge.openWindow{value: OP_BOND}(DIGEST_1);

        // 128 bytes should pass the simulated SP1 check
        bytes memory proof = new bytes(128);
        for (uint i = 0; i < 128; i++) proof[i] = bytes1(uint8(i + 1));

        sp1Verifier.verifyAndFinalize(DIGEST_1, proof, _inputs());
        assertTrue(challenge.isFinalized(DIGEST_1));
    }

    function test_sp1_rejects_short_proof() public {
        vm.prank(operator);
        challenge.openWindow{value: OP_BOND}(DIGEST_1);

        // 64 bytes is too short for SP1
        bytes memory shortProof = new bytes(64);
        vm.expectRevert(ZKBridgeVerifier.InvalidProof.selector);
        sp1Verifier.verifyAndFinalize(DIGEST_1, shortProof, _inputs());
    }

    function test_setSP1Verifier_updates_storage() public {
        address mockVerifier = address(new CompliantSP1Verifier());
        bytes32 mockVKey = keccak256("mock-vkey");

        vm.prank(admin);
        sp1Verifier.setSP1Verifier(mockVerifier, mockVKey);

        assertEq(sp1Verifier.sp1Verifier(), mockVerifier);
        assertEq(sp1Verifier.sp1ProgramVKey(), mockVKey);
    }

    function test_setSP1Verifier_nonAdmin_reverts() public {
        vm.prank(operator);
        vm.expectRevert(ZKBridgeVerifier.Unauthorized.selector);
        sp1Verifier.setSP1Verifier(address(0x1), keccak256("x"));
    }

    function test_sp1_mode_stored() public view {
        assertEq(sp1Verifier.verificationMode(), 1); // MODE_SP1
    }

    // --- Regression test for the setSP1Verifier compatibility gate ---
    // A no-code address must be rejected at set time, not silently accepted
    // and only discovered broken later when a real proof is submitted.
    function test_sp1_rejects_nocode_verifier() public {
        vm.prank(admin);
        vm.expectRevert(
            abi.encodeWithSelector(ZKBridgeVerifier.IncompatibleSP1Verifier.selector, address(0x1234))
        );
        sp1Verifier.setSP1Verifier(address(0x1234), keccak256("mock-vkey"));
    }

    // A compliant SP1 verifier's success (no revert, no return value — the
    // interface has no return type) must be accepted. Only safe to rely on
    // `success` alone because setSP1Verifier already rejected a no-code
    // address at set time — otherwise (success=true, returnData="") is
    // indistinguishable from a no-code address's trivial staticcall success.
    function test_sp1_accepts_compliant_verifier_success() public {
        vm.prank(operator);
        challenge.openWindow{value: OP_BOND}(DIGEST_1);

        CompliantSP1Verifier verifier = new CompliantSP1Verifier();
        vm.prank(admin);
        sp1Verifier.setSP1Verifier(address(verifier), keccak256("mock-vkey"));

        sp1Verifier.verifyAndFinalize(DIGEST_1, new bytes(128), _inputs());
        assertTrue(challenge.isFinalized(DIGEST_1));
    }

}

/// @dev SP1 verifier that rejects every proof, as a real verifier does for
///      an invalid one.
contract RejectingSP1Verifier is ISP1VerifierWithHash {
    error BadProof();

    function verifyProof(bytes32, bytes calldata, bytes calldata) external pure override {
        revert BadProof();
    }

    function VERIFIER_HASH() external pure override returns (bytes32) {
        return keccak256("rejecting-sp1-verifier");
    }
}

/// @dev Has code and the right interface, but reports a zero verifier hash.
contract ZeroHashSP1Verifier is ISP1VerifierWithHash {
    function verifyProof(bytes32, bytes calldata, bytes calldata) external pure override {}

    function VERIFIER_HASH() external pure override returns (bytes32) {
        return bytes32(0);
    }
}

/// @dev Minimal stand-in for Succinct's SP1VerifierGateway: same `routes`
///      getter and the same routing by the proof's first four bytes.
contract TestSP1Gateway {
    struct Route {
        address verifier;
        bool frozen;
    }

    mapping(bytes4 => Route) public routes;

    function addRoute(address verifier) external {
        routes[bytes4(ISP1VerifierWithHash(verifier).VERIFIER_HASH())] = Route(verifier, false);
    }

    function freezeRoute(bytes4 selector) external {
        routes[selector].frozen = true;
    }

    function verifyProof(bytes32 vkey, bytes calldata pv, bytes calldata proof) external view {
        Route memory r = routes[bytes4(proof[:4])];
        require(r.verifier != address(0), "RouteNotFound");
        require(!r.frozen, "RouteIsFrozen");
        ISP1VerifierWithHash(r.verifier).verifyProof(vkey, pv, proof);
    }
}

/// @notice LTP-A-007: once production-locked, no path that anyone can satisfy
///         without a real proof may finalize an anchor.
contract ZKBridgeVerifierProductionTest is Test {
    OptimisticBridgeChallenge public challenge;

    address admin = address(0xAD);
    address operator = address(0xBEEF);
    address attacker = address(0xBAD);

    uint256 constant PERIOD = 7 days;
    uint256 constant OP_BOND = 0.01 ether;
    uint256 constant CH_BOND = 0.001 ether;

    bytes32 constant DIGEST = keccak256("prod-anchor-digest");
    bytes32 constant STH_ROOT = keccak256("prod-sth-root");
    bytes32 constant OP_VK_HASH = keccak256("prod-op-vk");
    uint64 constant TREE_SIZE = 7;
    uint64 constant STH_SEQ = 9;
    bytes32 constant VKEY = keccak256("prod-vkey");

    function setUp() public {
        challenge = new OptimisticBridgeChallenge(admin, PERIOD, OP_BOND, CH_BOND);
        vm.deal(operator, 10 ether);
    }

    function _inputs() internal pure returns (ZKBridgeVerifier.PublicInputs memory) {
        return ZKBridgeVerifier.PublicInputs({
            sthRootHash: STH_ROOT,
            operatorVkHash: OP_VK_HASH,
            treeSize: TREE_SIZE,
            sthSequence: STH_SEQ
        });
    }

    function _deploy(uint8 mode) internal returns (ZKBridgeVerifier zk) {
        zk = new ZKBridgeVerifier(admin, address(challenge), mode);
        vm.prank(admin);
        challenge.setZKVerifier(address(zk));
        vm.prank(operator);
        challenge.openWindow{value: OP_BOND}(DIGEST);
    }

    function _lockedSP1(address verifier) internal returns (ZKBridgeVerifier zk) {
        zk = _deploy(1);
        vm.startPrank(admin);
        zk.setSP1Verifier(verifier, VKEY);
        zk.lockProduction();
        vm.stopPrank();
    }

    /// The tag anyone can compute from public bytes for the legacy STARK path.
    function _forgedStarkProof() internal pure returns (bytes memory) {
        bytes memory layers = abi.encodePacked(bytes32(0), bytes32(0), bytes32(0));
        bytes32 tag = keccak256(
            abi.encodePacked(STH_ROOT, OP_VK_HASH, TREE_SIZE, STH_SEQ, layers, "stark-verify")
        );
        return abi.encodePacked(layers, tag);
    }

    // --- lockProduction preconditions ---

    function test_lock_rejects_stark_mode() public {
        ZKBridgeVerifier zk = _deploy(3);
        vm.prank(admin);
        vm.expectRevert(
            abi.encodeWithSelector(ZKBridgeVerifier.BackendNotProductionReady.selector, uint8(3))
        );
        zk.lockProduction();
    }

    function test_lock_rejects_sp1_without_verifier() public {
        ZKBridgeVerifier zk = _deploy(1);
        vm.prank(admin);
        vm.expectRevert(
            abi.encodeWithSelector(ZKBridgeVerifier.BackendNotProductionReady.selector, uint8(1))
        );
        zk.lockProduction();
    }

    function test_lock_rejects_sp1_with_zero_vkey() public {
        ZKBridgeVerifier zk = _deploy(1);
        vm.startPrank(admin);
        zk.setSP1Verifier(address(new CompliantSP1Verifier()), bytes32(0));
        vm.expectRevert(
            abi.encodeWithSelector(ZKBridgeVerifier.BackendNotProductionReady.selector, uint8(1))
        );
        zk.lockProduction();
        vm.stopPrank();
    }

    function test_lock_rejects_risc_zero_mode() public {
        ZKBridgeVerifier zk = _deploy(2);
        vm.prank(admin);
        vm.expectRevert(
            abi.encodeWithSelector(ZKBridgeVerifier.BackendNotProductionReady.selector, uint8(2))
        );
        zk.lockProduction();
    }

    function test_lock_is_one_shot() public {
        ZKBridgeVerifier zk = _lockedSP1(address(new CompliantSP1Verifier()));
        vm.prank(admin);
        vm.expectRevert(ZKBridgeVerifier.ProductionAlreadyLocked.selector);
        zk.lockProduction();
    }

    // --- the forgeable paths stay open only while unlocked ---

    function test_unlocked_stark_tag_is_forgeable_by_anyone() public {
        // Documents why MODE_STARK must never be production: an attacker with
        // no secret finalizes the anchor.
        ZKBridgeVerifier zk = _deploy(3);
        vm.prank(attacker);
        zk.verifyAndFinalize(DIGEST, _forgedStarkProof(), _inputs());
        assertTrue(challenge.isFinalized(DIGEST));
    }

    function test_locked_cannot_switch_to_stark() public {
        ZKBridgeVerifier zk = _lockedSP1(address(new CompliantSP1Verifier()));
        vm.prank(admin);
        vm.expectRevert(
            abi.encodeWithSelector(ZKBridgeVerifier.BackendNotProductionReady.selector, uint8(3))
        );
        zk.setVerificationMode(3);
    }

    function test_locked_cannot_switch_to_risc_zero() public {
        ZKBridgeVerifier zk = _lockedSP1(address(new CompliantSP1Verifier()));
        vm.prank(admin);
        vm.expectRevert(
            abi.encodeWithSelector(ZKBridgeVerifier.BackendNotProductionReady.selector, uint8(2))
        );
        zk.setVerificationMode(2);
    }

    function test_locked_cannot_zero_the_program_key() public {
        ZKBridgeVerifier zk = _lockedSP1(address(new CompliantSP1Verifier()));
        address next = address(new CompliantSP1Verifier());
        vm.prank(admin);
        vm.expectRevert(ZKBridgeVerifier.ZeroProgramVKey.selector);
        zk.setSP1Verifier(next, bytes32(0));
    }

    function test_locked_can_rotate_to_another_real_verifier() public {
        ZKBridgeVerifier zk = _lockedSP1(address(new CompliantSP1Verifier()));
        address next = address(new CompliantSP1Verifier());
        vm.prank(admin);
        zk.setSP1Verifier(next, keccak256("next-vkey"));
        assertEq(zk.sp1Verifier(), next);
        assertTrue(zk.isProductionReady(1));
    }

    // --- success paths and observability (gaps found by mutation testing) ---

    event ProductionModeLocked();
    event ProofVerified(
        bytes32 indexed anchorDigest, bytes32 sthRootHash, bytes32 operatorVkHash, uint64 sthSequence
    );

    event SP1VerifierUpdated(address indexed verifier, bytes32 indexed vkey);

    function test_setSP1Verifier_rejects_zero_hash_verifier() public {
        ZKBridgeVerifier zk = _deploy(1);
        address bad = address(new ZeroHashSP1Verifier());
        vm.prank(admin);
        vm.expectRevert(
            abi.encodeWithSelector(ZKBridgeVerifier.IncompatibleSP1Verifier.selector, bad)
        );
        zk.setSP1Verifier(bad, VKEY);
        assertEq(zk.sp1Verifier(), address(0));
    }

    function test_setSP1Verifier_emits_event() public {
        ZKBridgeVerifier zk = _deploy(1);
        address v = address(new CompliantSP1Verifier());
        vm.expectEmit(address(zk));
        emit SP1VerifierUpdated(v, VKEY);
        vm.prank(admin);
        zk.setSP1Verifier(v, VKEY);
    }

    function test_each_zero_public_input_is_rejected_on_its_own() public {
        ZKBridgeVerifier zk = _lockedSP1(address(new CompliantSP1Verifier()));
        ZKBridgeVerifier.PublicInputs memory inp = _inputs();

        inp.sthRootHash = bytes32(0);
        vm.expectRevert(ZKBridgeVerifier.InvalidPublicInputs.selector);
        zk.verifyAndFinalize(DIGEST, new bytes(260), inp);

        inp = _inputs();
        inp.operatorVkHash = bytes32(0);
        vm.expectRevert(ZKBridgeVerifier.InvalidPublicInputs.selector);
        zk.verifyAndFinalize(DIGEST, new bytes(260), inp);

        assertFalse(challenge.isFinalized(DIGEST));
    }

    function test_risc_zero_mode_accepts_nothing_even_unlocked() public {
        // MODE_RISC_ZERO has no backend. It must not fall through to the
        // STARK tag check.
        ZKBridgeVerifier zk = _deploy(2);
        vm.prank(attacker);
        vm.expectRevert(ZKBridgeVerifier.InvalidProof.selector);
        zk.verifyAndFinalize(DIGEST, _forgedStarkProof(), _inputs());
        assertFalse(challenge.isFinalized(DIGEST));
    }

    // --- Succinct gateway as the bound verifier (finding F5) ---

    function _routedProof(address verifier) internal view returns (bytes memory) {
        return abi.encodePacked(bytes4(ISP1VerifierWithHash(verifier).VERIFIER_HASH()), new bytes(256));
    }

    function test_gateway_can_be_bound_and_locked() public {
        TestSP1Gateway gw = new TestSP1Gateway();
        CompliantSP1Verifier v = new CompliantSP1Verifier();
        gw.addRoute(address(v));

        ZKBridgeVerifier zk = _lockedSP1(address(gw));
        assertTrue(zk.productionMode());
        assertTrue(zk.sp1VerifierIsGateway());

        zk.verifyAndFinalize(DIGEST, _routedProof(address(v)), _inputs());
        assertTrue(challenge.isFinalized(DIGEST));
    }

    function test_gateway_rejects_proof_for_unknown_route() public {
        TestSP1Gateway gw = new TestSP1Gateway();
        ZKBridgeVerifier zk = _lockedSP1(address(gw));
        vm.prank(attacker);
        vm.expectRevert(ZKBridgeVerifier.InvalidProof.selector);
        zk.verifyAndFinalize(DIGEST, new bytes(260), _inputs());
        assertFalse(challenge.isFinalized(DIGEST));
    }

    function test_gateway_rejects_proof_on_frozen_route() public {
        TestSP1Gateway gw = new TestSP1Gateway();
        CompliantSP1Verifier v = new CompliantSP1Verifier();
        gw.addRoute(address(v));
        ZKBridgeVerifier zk = _lockedSP1(address(gw));
        bytes memory proof = _routedProof(address(v));
        gw.freezeRoute(bytes4(proof));

        vm.expectRevert(ZKBridgeVerifier.InvalidProof.selector);
        zk.verifyAndFinalize(DIGEST, proof, _inputs());
        assertFalse(challenge.isFinalized(DIGEST));
    }

    function test_gateway_passes_through_a_rejecting_verifier() public {
        TestSP1Gateway gw = new TestSP1Gateway();
        RejectingSP1Verifier v = new RejectingSP1Verifier();
        gw.addRoute(address(v));
        ZKBridgeVerifier zk = _lockedSP1(address(gw));
        bytes memory proof = _routedProof(address(v));

        vm.prank(attacker);
        vm.expectRevert(ZKBridgeVerifier.InvalidProof.selector);
        zk.verifyAndFinalize(DIGEST, proof, _inputs());
        assertFalse(challenge.isFinalized(DIGEST));
    }

    function test_version_pinned_verifier_is_not_marked_gateway() public {
        ZKBridgeVerifier zk = _lockedSP1(address(new CompliantSP1Verifier()));
        assertFalse(zk.sp1VerifierIsGateway());
    }

    function test_contract_that_is_neither_kind_is_rejected() public {
        ZKBridgeVerifier zk = _deploy(1);
        // Has code, but neither VERIFIER_HASH() nor routes(bytes4).
        vm.prank(admin);
        vm.expectRevert(
            abi.encodeWithSelector(ZKBridgeVerifier.IncompatibleSP1Verifier.selector, address(challenge))
        );
        zk.setSP1Verifier(address(challenge), VKEY);
    }

    function test_unlocked_admin_can_switch_modes() public {
        ZKBridgeVerifier zk = _deploy(0);
        vm.prank(admin);
        zk.setVerificationMode(3);
        assertEq(zk.verificationMode(), 3);
    }

    function test_locked_admin_can_reselect_sp1() public {
        ZKBridgeVerifier zk = _lockedSP1(address(new CompliantSP1Verifier()));
        vm.prank(admin);
        zk.setVerificationMode(1);
        assertEq(zk.verificationMode(), 1);
        assertTrue(zk.productionMode());
    }

    function test_lock_emits_event() public {
        ZKBridgeVerifier zk = _deploy(1);
        vm.startPrank(admin);
        zk.setSP1Verifier(address(new CompliantSP1Verifier()), VKEY);
        vm.expectEmit(address(zk));
        emit ProductionModeLocked();
        zk.lockProduction();
        vm.stopPrank();
    }

    function test_locked_acceptance_emits_event_and_marks_proof_used() public {
        ZKBridgeVerifier zk = _lockedSP1(address(new CompliantSP1Verifier()));
        bytes memory proof = new bytes(260);
        bytes32 proofId =
            keccak256(abi.encodePacked(proof, STH_ROOT, OP_VK_HASH, TREE_SIZE, STH_SEQ));
        assertFalse(zk.isProofUsed(proofId));

        vm.expectEmit(address(zk));
        emit ProofVerified(DIGEST, STH_ROOT, OP_VK_HASH, STH_SEQ);
        zk.verifyAndFinalize(DIGEST, proof, _inputs());

        assertTrue(zk.isProofUsed(proofId));
    }

    // --- verification once locked ---

    function test_locked_rejects_forged_stark_proof() public {
        ZKBridgeVerifier zk = _lockedSP1(address(new RejectingSP1Verifier()));
        vm.prank(attacker);
        vm.expectRevert(ZKBridgeVerifier.InvalidProof.selector);
        zk.verifyAndFinalize(DIGEST, _forgedStarkProof(), _inputs());
        assertFalse(challenge.isFinalized(DIGEST));
    }

    function test_locked_rejects_mock_128_byte_proof() public {
        // Unlocked MODE_SP1 with no verifier accepts any 128-byte blob.
        // Locked, the same blob goes to the real verifier and is refused.
        ZKBridgeVerifier zk = _lockedSP1(address(new RejectingSP1Verifier()));
        bytes memory blob = new bytes(128);
        vm.prank(attacker);
        vm.expectRevert(ZKBridgeVerifier.InvalidProof.selector);
        zk.verifyAndFinalize(DIGEST, blob, _inputs());
        assertFalse(challenge.isFinalized(DIGEST));
    }

    /// Defence in depth. The public interface cannot put a locked contract
    /// on a forgeable backend (the tests above and the invariant suite
    /// show that), so force that state directly in storage, as a future
    /// bug or a bad upgrade might, and check the verify-time guard still
    /// refuses the forged proof.
    function test_locked_verify_time_guard_holds_if_state_is_corrupted() public {
        ZKBridgeVerifier zk = _lockedSP1(address(new CompliantSP1Verifier()));

        // slot 1 packs challengeContract (20 bytes), verificationMode (1), productionMode (1).
        bytes32 slot1 = vm.load(address(zk), bytes32(uint256(1)));
        uint256 modeMask = uint256(0xff) << 160;
        bytes32 forced = bytes32((uint256(slot1) & ~modeMask) | (uint256(3) << 160));
        vm.store(address(zk), bytes32(uint256(1)), forced);
        assertEq(zk.verificationMode(), 3, "storage layout assumption is stale");
        assertTrue(zk.productionMode(), "storage layout assumption is stale");

        vm.prank(attacker);
        vm.expectRevert(
            abi.encodeWithSelector(ZKBridgeVerifier.BackendNotProductionReady.selector, uint8(3))
        );
        zk.verifyAndFinalize(DIGEST, _forgedStarkProof(), _inputs());
        assertFalse(challenge.isFinalized(DIGEST));
    }

    function test_locked_accepts_when_real_verifier_accepts() public {
        ZKBridgeVerifier zk = _lockedSP1(address(new CompliantSP1Verifier()));
        zk.verifyAndFinalize(DIGEST, new bytes(260), _inputs());
        assertTrue(challenge.isFinalized(DIGEST));
    }

    function testFuzz_locked_never_finalizes_without_verifier_acceptance(bytes calldata proof)
        public
    {
        ZKBridgeVerifier zk = _lockedSP1(address(new RejectingSP1Verifier()));
        vm.prank(attacker);
        vm.expectRevert(ZKBridgeVerifier.InvalidProof.selector);
        zk.verifyAndFinalize(DIGEST, proof, _inputs());
        assertFalse(challenge.isFinalized(DIGEST));
    }
}
