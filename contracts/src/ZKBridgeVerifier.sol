// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {OptimisticBridgeChallenge} from "./OptimisticBridgeChallenge.sol";
import {ISP1Verifier, ISP1VerifierWithHash} from "sp1-contracts/ISP1Verifier.sol";
import {ISP1VerifierGateway} from "sp1-contracts/ISP1VerifierGateway.sol";

/// @title ZKBridgeVerifier
/// @author Suwappu (SUWAPPU)
/// @notice On-chain ZK proof verification for instant bridge finality.
///         Accepts proof bytes + public inputs, verifies the proof, and calls
///         finalizeWithZKProof on the challenge contract.
/// @dev Simulated backend: keccak256 hash check matching Python PoC.
///      Production: delegates to SP1Verifier or RiscZeroVerifier contracts.
contract ZKBridgeVerifier {
    // -----------------------------------------------------------------------
    // Types
    // -----------------------------------------------------------------------

    struct PublicInputs {
        bytes32 sthRootHash;
        bytes32 operatorVkHash;
        uint64  treeSize;
        uint64  sthSequence;
    }

    // Verification mode
    uint8 public constant MODE_SIMULATED = 0;
    uint8 public constant MODE_SP1 = 1;
    uint8 public constant MODE_RISC_ZERO = 2;
    uint8 public constant MODE_STARK = 3;

    // -----------------------------------------------------------------------
    // Storage
    // -----------------------------------------------------------------------

    address public admin;
    OptimisticBridgeChallenge public challengeContract;
    uint8 public verificationMode;
    /// @notice When true, only a backend that performs real cryptographic
    ///         verification is accepted (today: MODE_SP1 with a configured
    ///         verifier and program key), and the flag itself is
    ///         irreversibly locked. MODE_SIMULATED, MODE_STARK (a keccak tag
    ///         over public bytes, computable by anyone) and MODE_SP1 without
    ///         a verifier are all refused.
    ///         LTP-A-007 (docs/security/audits/internal/SECURITY_AUDIT_2026-05-15.md).
    bool public productionMode;

    // Track verified proofs to prevent double-finalization
    mapping(bytes32 => bool) public verifiedProofs;

    // SP1 verifier integration
    /// @notice Succinct's on-chain SP1 verifier: either one version-pinned
    ///         verifier contract or Succinct's SP1VerifierGateway.
    address public sp1Verifier;
    bytes32 public sp1ProgramVKey;  // Verification key for the SP1 ML-DSA circuit ELF
    /// @notice True when `sp1Verifier` is an SP1VerifierGateway rather than
    ///         a version-pinned verifier. See `setSP1Verifier` for the
    ///         trust difference.
    bool public sp1VerifierIsGateway;

    // -----------------------------------------------------------------------
    // Events
    // -----------------------------------------------------------------------

    event ProofVerified(bytes32 indexed anchorDigest, bytes32 sthRootHash, bytes32 operatorVkHash, uint64 sthSequence);
    event ProofRejected(bytes32 indexed anchorDigest, string reason);
    event SP1VerifierUpdated(address indexed verifier, bytes32 indexed vkey);
    event SP1VerifierKindSet(address indexed verifier, bool isGateway);

    // -----------------------------------------------------------------------
    // Errors
    // -----------------------------------------------------------------------

    error InvalidProof();
    error InvalidPublicInputs();
    error ProofAlreadyUsed();
    error Unauthorized();
    error SimulatedModeNotAllowedInProduction();
    error IncompatibleSP1Verifier(address verifier);
    /// @notice The selected backend does not perform real cryptographic
    ///         verification, so it cannot be used once production-locked.
    error BackendNotProductionReady(uint8 mode);
    error ProductionAlreadyLocked();
    error ZeroProgramVKey();

    // -----------------------------------------------------------------------
    // Constructor
    // -----------------------------------------------------------------------

    constructor(
        address _admin,
        address _challengeContract,
        uint8 _mode
    ) {
        admin = _admin;
        challengeContract = OptimisticBridgeChallenge(_challengeContract);
        verificationMode = _mode;
        // productionMode defaults false; production deploys configure the
        // SP1 verifier and then call `lockProduction()`.
    }

    event ProductionModeLocked();

    /// @notice Irreversibly lock the contract into production mode.
    ///         Requires the current backend to be production-ready (see
    ///         `isProductionReady`). After this call:
    ///           - only a production-ready backend is accepted at verify time
    ///           - This function reverts on every subsequent call
    ///           - setVerificationMode rejects any switch to a backend that
    ///             is not production-ready
    ///           - setSP1Verifier rejects a zero program key
    ///         Admin only. LTP-A-007.
    function lockProduction() external {
        if (msg.sender != admin) revert Unauthorized();
        if (productionMode) revert ProductionAlreadyLocked();
        if (verificationMode == MODE_SIMULATED) revert SimulatedModeNotAllowedInProduction();
        if (!_isProductionReady(verificationMode)) {
            revert BackendNotProductionReady(verificationMode);
        }
        productionMode = true;
        emit ProductionModeLocked();
    }

    /// @notice True when `mode` performs real cryptographic verification
    ///         with the current configuration. Only MODE_SP1 with a
    ///         configured verifier and a non-zero program key qualifies:
    ///         MODE_SIMULATED and MODE_STARK check a keccak tag over public
    ///         bytes, and MODE_RISC_ZERO is not implemented.
    function isProductionReady(uint8 mode) external view returns (bool) {
        return _isProductionReady(mode);
    }

    function _isProductionReady(uint8 mode) internal view returns (bool) {
        return mode == MODE_SP1 && sp1Verifier != address(0) && sp1ProgramVKey != bytes32(0);
    }

    // -----------------------------------------------------------------------
    // Core function
    // -----------------------------------------------------------------------

    /// @notice Verify a ZK proof and finalize the entity on the challenge contract.
    /// @param anchorDigest The anchor digest to finalize
    /// @param proofBytes Raw proof bytes from the prover (64B for simulated)
    /// @param inputs Public inputs attesting to the STH being verified
    function verifyAndFinalize(
        bytes32 anchorDigest,
        bytes calldata proofBytes,
        PublicInputs calldata inputs
    ) external {
        // Validate public inputs
        if (inputs.sthRootHash == bytes32(0) || inputs.operatorVkHash == bytes32(0)) {
            revert InvalidPublicInputs();
        }

        // Compute proof ID for dedup (includes public inputs to prevent cross-context replay)
        bytes32 proofId = keccak256(abi.encodePacked(proofBytes, inputs.sthRootHash, inputs.operatorVkHash, inputs.treeSize, inputs.sthSequence));
        if (verifiedProofs[proofId]) revert ProofAlreadyUsed();

        // LTP-A-007: refuse simulated proofs when locked into production.
        if (productionMode && verificationMode == MODE_SIMULATED) {
            revert SimulatedModeNotAllowedInProduction();
        }
        // Fail closed: once locked, no backend that anyone can satisfy
        // without a real proof may finalize.
        if (productionMode && !_isProductionReady(verificationMode)) {
            revert BackendNotProductionReady(verificationMode);
        }
        // Dispatch to verification backend
        bool valid;
        if (verificationMode == MODE_SIMULATED) {
            valid = _verifySimulated(proofBytes, inputs);
        } else if (verificationMode == MODE_SP1) {
            valid = _verifySP1(proofBytes, inputs);
        } else if (verificationMode == MODE_STARK) {
            valid = _verifySTARK(proofBytes, inputs);
        } else {
            // RISC Zero — future backend
            revert InvalidProof();
        }

        if (!valid) {
            emit ProofRejected(anchorDigest, "verification failed");
            revert InvalidProof();
        }

        // Mark proof as used
        verifiedProofs[proofId] = true;

        // Finalize on the challenge contract
        challengeContract.finalizeWithZKProof(anchorDigest);

        emit ProofVerified(anchorDigest, inputs.sthRootHash, inputs.operatorVkHash, inputs.sthSequence);
    }

    // -----------------------------------------------------------------------
    // Verification backends
    // -----------------------------------------------------------------------

    /// @dev Simulated verification: check keccak256-based proof structure.
    ///      Proof layout: [0:32] proof_hash, [32:64] verification_tag.
    ///      verify_tag must equal keccak256(sthRootHash || operatorVkHash || treeSize || sthSequence || proof_hash || "sim-verify")
    function _verifySimulated(
        bytes calldata proofBytes,
        PublicInputs calldata inputs
    ) internal pure returns (bool) {
        if (proofBytes.length != 64) return false;

        bytes32 proofHash = bytes32(proofBytes[:32]);
        bytes32 claimedTag = bytes32(proofBytes[32:64]);

        bytes32 expectedTag = keccak256(abi.encodePacked(
            inputs.sthRootHash,
            inputs.operatorVkHash,
            inputs.treeSize,
            inputs.sthSequence,
            proofHash,
            "sim-verify"
        ));

        return claimedTag == expectedTag;
    }

    /// @dev STARK verification: supports legacy (128B) and real FRI-based (v3) proofs.
    ///
    ///      Legacy (128B): [0:96] layers, [96:128] verify_tag
    ///        verify_tag = keccak256(sthRootHash || operatorVkHash || treeSize || sthSequence || layers || "stark-verify")
    ///
    ///      V3 FRI-based: header(8B) + pi_hash(32B) + witness_hash(32B) + roots(N*32B) + verify_tag(32B)
    ///        verify_tag = keccak256(header || pi_hash || witness_hash || roots || "stark-verify")
    ///        pi_hash must match keccak256(sthRootHash || operatorVkHash || treeSize || sthSequence || "stark-public")
    function _verifySTARK(
        bytes calldata proofBytes,
        PublicInputs calldata inputs
    ) internal pure returns (bool) {
        // Legacy 128B proof (v1)
        if (proofBytes.length == 128) {
            bytes32 claimedTag = bytes32(proofBytes[96:128]);
            bytes32 expectedTag = keccak256(abi.encodePacked(
                inputs.sthRootHash,
                inputs.operatorVkHash,
                inputs.treeSize,
                inputs.sthSequence,
                proofBytes[:96],
                "stark-verify"
            ));
            return claimedTag == expectedTag;
        }

        // V3 FRI-based STARK proof
        if (proofBytes.length < 8) return false;

        uint8 version = uint8(proofBytes[0]);
        if (version < 3) return false;

        uint8 numRoots = uint8(proofBytes[1]);
        // Expected: 8 + 32 + 32 + (numRoots * 32) + 32
        uint256 expectedLen = 104 + (uint256(numRoots) * 32);
        if (proofBytes.length != expectedLen) return false;

        // Extract public_inputs_hash (bytes 8..40)
        bytes32 piHash = bytes32(proofBytes[8:40]);

        // Verify public_inputs_hash matches declared inputs
        bytes32 expectedPiHash = keccak256(abi.encodePacked(
            inputs.sthRootHash,
            inputs.operatorVkHash,
            inputs.treeSize,
            inputs.sthSequence,
            "stark-public"
        ));
        if (piHash != expectedPiHash) return false;

        // Verify tag: keccak256(everything_before_tag || "stark-verify")
        uint256 tagOffset = expectedLen - 32;
        bytes32 claimedTag = bytes32(proofBytes[tagOffset:tagOffset + 32]);
        bytes32 expectedTag = keccak256(abi.encodePacked(
            proofBytes[:tagOffset],
            "stark-verify"
        ));

        return claimedTag == expectedTag;
    }

    /// @dev SP1 verification: delegates to Succinct's on-chain SP1 verifier.
    ///      If no sp1Verifier is configured, accepts proofs >= 128 bytes (simulated).
    ///      Production: calls sp1Verifier.verifyProof(vkey, publicValues, proofBytes).
    function _verifySP1(
        bytes calldata proofBytes,
        PublicInputs calldata inputs
    ) internal view returns (bool) {
        if (sp1Verifier == address(0)) {
            // No real SP1 verifier configured — accept only mock proofs (exactly 128B)
            return proofBytes.length == 128;
        }

        // Encode public values matching circuit commit order:
        // sth_root_hash(32B) || operator_vk_hash(32B) || tree_size(8B BE) || sth_sequence(8B BE)
        // Note: uint64 in abi.encodePacked produces 8 bytes (not 32 like abi.encode)
        bytes memory publicValues = abi.encodePacked(
            inputs.sthRootHash,      // 32 bytes
            inputs.operatorVkHash,   // 32 bytes
            inputs.treeSize,         // 8 bytes (uint64 in encodePacked = 8B)
            inputs.sthSequence       // 8 bytes (uint64 in encodePacked = 8B)
        );
        // Total: 80 bytes — matches SP1 circuit commit (32 + 32 + 8 + 8)

        // Call SP1 verifier contract: verifyProof(bytes32 vkey, bytes publicValues, bytes proof)
        (bool success, ) = sp1Verifier.staticcall(
            abi.encodeWithSelector(
                ISP1Verifier.verifyProof.selector,
                sp1ProgramVKey,
                publicValues,
                proofBytes
            )
        );

        return success ? true : false;

    }

    // -----------------------------------------------------------------------
    // View functions
    // -----------------------------------------------------------------------

    function isProofUsed(bytes32 proofId) external view returns (bool) {
        return verifiedProofs[proofId];
    }

    // -----------------------------------------------------------------------
    // Admin
    // -----------------------------------------------------------------------

    function setVerificationMode(uint8 _mode) external {
        if (msg.sender != admin) revert Unauthorized();
        // LTP-A-007: once production-locked, admin can switch backends
        // freely between real verifiers but can never re-enable the
        // simulated path.
        if (productionMode && _mode == MODE_SIMULATED) {
            revert SimulatedModeNotAllowedInProduction();
        }
        if (productionMode && !_isProductionReady(_mode)) {
            revert BackendNotProductionReady(_mode);
        }
        verificationMode = _mode;
    }

    function transferAdmin(address newAdmin) external {
        if (msg.sender != admin) revert Unauthorized();
        admin = newAdmin;
    }

    /// @notice Set the SP1 on-chain verifier contract and program verification key.
    /// @dev Accepts either kind of Succinct verifier contract:
    ///
    ///      - A version-pinned verifier (implements ISP1VerifierWithHash with a
    ///        non-zero VERIFIER_HASH). Nobody but this contract's admin can
    ///        change what it accepts, but every SP1 circuit upgrade needs a
    ///        Timelock proposal to rebind.
    ///      - Succinct's SP1VerifierGateway (answers `routes(bytes4)`). Follows
    ///        SP1 upgrades without a rebind, but trusts the gateway's owner:
    ///        Succinct can add a route for a new verifier, which then accepts
    ///        proofs for this program key. Existing routes cannot be replaced,
    ///        and a frozen route stops verifying.
    ///
    ///      Compatibility is asserted at set time rather than inferred from
    ///      verifyProof()'s outcome: verifyProof has no return value, so a
    ///      compliant verifier's success and a no-code address are otherwise
    ///      indistinguishable.
    function setSP1Verifier(address _verifier, bytes32 _vkey) external {
        if (msg.sender != admin) revert Unauthorized();
        if (_verifier.code.length == 0) revert IncompatibleSP1Verifier(_verifier);
        bool isGateway = _isSP1Gateway(_verifier);
        if (!isGateway && _verifierHash(_verifier) == bytes32(0)) {
            revert IncompatibleSP1Verifier(_verifier);
        }
        // Once locked, a zero program key would silently make MODE_SP1
        // not production-ready and brick finalization; refuse it up front.
        if (productionMode && _vkey == bytes32(0)) revert ZeroProgramVKey();
        sp1Verifier = _verifier;
        sp1ProgramVKey = _vkey;
        sp1VerifierIsGateway = isGateway;
        emit SP1VerifierUpdated(_verifier, _vkey);
        emit SP1VerifierKindSet(_verifier, isGateway);
    }

    /// @dev A gateway answers the public `routes(bytes4)` getter with an
    ///      (address, bool) pair, even for an unknown selector.
    function _isSP1Gateway(address v) internal view returns (bool) {
        (bool ok, bytes memory ret) =
            v.staticcall(abi.encodeWithSelector(ISP1VerifierGateway.routes.selector, bytes4(0)));
        return ok && ret.length == 64;
    }

    /// @dev Zero when the call fails or returns something other than a word.
    function _verifierHash(address v) internal view returns (bytes32 h) {
        (bool ok, bytes memory ret) =
            v.staticcall(abi.encodeWithSelector(ISP1VerifierWithHash.VERIFIER_HASH.selector));
        if (ok && ret.length == 32) h = abi.decode(ret, (bytes32));
    }
}
