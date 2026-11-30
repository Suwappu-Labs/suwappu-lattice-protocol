// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "forge-std/Test.sol";
import {LTPAnchorRegistry} from "../../src/LTPAnchorRegistry.sol";

interface ILiveV6Registry {
    function admin() external view returns (address);
    function version() external pure returns (uint256);
    function registerSigner(bytes32 vkHash) external;
    function reassignEntitySigner(bytes32 entityIdHash, bytes32 newSignerVkHash) external;
    function entitySigners(bytes32 entityIdHash) external view returns (bytes32);
    function upgradeToAndCall(address newImplementation, bytes calldata data) external payable;
}

/// @title V6InPlaceUpgradeStorage
/// @notice Storage-layout check of the current `LTPAnchorRegistry` source
///         against the LIVE v6 proxy on Base Sepolia.
///
///         The current source declares `signerExpiresAt` between
///         `authorizedSigners` (slot 4) and `entitySigners`, moving
///         `entitySigners` from slot 5 to slot 6. An in-place UUPS upgrade
///         of the live proxy therefore orphans every existing
///         entity-to-signer binding and reinterprets the old data as
///         signer expiry timestamps.
///
///         This test PASSES while that hazard exists. If it starts
///         failing, the layout has been made append-only and the test
///         should be inverted to pin the safe behaviour.
///
///         Skips automatically when BASE_SEPOLIA_RPC_URL is not set.
///         Runs on a fork: nothing is sent to the live contract.
contract V6InPlaceUpgradeStorage is Test {
    address constant LIVE_PROXY = 0x79eF1B7914f98C5C1404617449AB1f377c475996;
    uint256 constant PINNED_BLOCK = 65701179;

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

    function test_inplace_upgrade_of_live_v6_orphans_entity_signer_bindings() public {
        if (_skipped) return;
        ILiveV6Registry live = ILiveV6Registry(LIVE_PROXY);
        assertEq(live.version(), 6, "expected the live proxy to be v6");
        address admin = live.admin();

        // Create one binding through the live v6 code path.
        bytes32 signer = keccak256("storage-layout-test-signer");
        bytes32 entity = keccak256("storage-layout-test-entity");
        vm.startPrank(admin);
        live.registerSigner(signer);
        live.reassignEntitySigner(entity, signer);
        assertEq(live.entitySigners(entity), signer, "binding not stored under v6");

        // Upgrade the live proxy in place to the current source.
        LTPAnchorRegistry head = new LTPAnchorRegistry();
        live.upgradeToAndCall(address(head), "");
        vm.stopPrank();

        LTPAnchorRegistry upgraded = LTPAnchorRegistry(LIVE_PROXY);

        // The binding is gone: `entitySigners` now reads a different slot.
        assertEq(upgraded.entitySigners(entity), bytes32(0), "binding survived: layout is now safe");

        // And the old data is read back as an expiry for a "signer" whose
        // hash is the entity id: the low 8 bytes of the old signer hash.
        assertEq(
            upgraded.signerExpiresAt(entity),
            uint64(uint256(signer)),
            "old binding not reinterpreted as an expiry: layout changed"
        );
    }
}
