// SPDX-License-Identifier: MIT
pragma solidity ^0.8.13;

import {
    Capability,
    DepositPayload,
    DepositType,
    ENCRYPTION_KEY_GRACE_PERIOD,
    ForcedExit,
    IZonePortal,
    ZONE_FACTORY_ADDRESS,
    ZONE_MESSENGER_ADDRESS,
    ZONE_VERIFIER_ADDRESS
} from "../../src/runtime/interfaces/IZone.sol";
import { ZonePortal } from "../../src/runtime/tempo/ZonePortal.sol";
import { BaseTest } from "../BaseTest.t.sol";
import { Vm } from "forge-std/Vm.sol";
import { StdPrecompiles } from "tempo-std/StdPrecompiles.sol";
import { ITIP20 } from "tempo-std/interfaces/ITIP20.sol";
import { ITIP403Registry } from "tempo-std/interfaces/ITIP403Registry.sol";

contract ForcedExitTest is BaseTest {

    ZonePortal portal;
    bytes32 constant G_X = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798;
    uint128 constant FEE = 100_000;
    uint64 constant REJECT_ALL_POLICY_ID = 0;
    uint64 constant ALLOW_ALL_POLICY_ID = 1;

    function setUp() public virtual override {
        super.setUp();
        vm.startPrank(pathUSDAdmin);
        pathUSD.grantRole(_ISSUER_ROLE, pathUSDAdmin);
        pathUSD.mint(alice, 1000e6);
        pathUSD.mint(address(zoneGateway), 10e6);
        vm.stopPrank();
        initializePortal();
        vm.prank(admin);
        portal.activateForcedExits();
    }

    function initializePortal() internal {
        portal = new ZonePortal();
        address[] memory sequencers = new address[](1);
        sequencers[0] = sequencer;
        vm.prank(ZONE_FACTORY_ADDRESS);
        portal.initialize(
            1,
            address(pathUSD),
            true,
            true,
            _closedLoopAccounts(),
            _zoneGateways(),
            ZONE_MESSENGER_ADDRESS,
            admin,
            sequencers,
            1,
            ZONE_VERIFIER_ADDRESS,
            ""
        );
        setKey(1);
        vm.prank(alice);
        pathUSD.approve(address(portal), type(uint256).max);
    }

    function setKey(uint256 key) internal {
        Vm.Wallet memory w = vm.createWallet(key);
        bytes32 x = bytes32(w.publicKeyX);
        uint8 parity = w.publicKeyY % 2 == 0 ? 2 : 3;
        (uint8 v, bytes32 r, bytes32 s) =
            vm.sign(key, keccak256(abi.encode(address(portal), x, parity)));
        vm.prank(sequencer);
        portal.setSequencerEncryptionKey(x, parity, v, r, s);
    }

    function payload(uint256 length) internal pure returns (DepositPayload memory) {
        return DepositPayload(G_X, 2, new bytes(length), bytes12(uint96(1)), bytes16(uint128(2)));
    }

    function request(uint256 length) internal returns (uint64, uint64) {
        vm.prank(alice);
        return portal.requestForcedExit(address(pathUSD), 0, payload(length));
    }

    function assertUnchanged(uint256 balance, uint256 adminBalance) internal view {
        assertEq(pathUSD.balanceOf(alice), balance);
        assertEq(pathUSD.balanceOf(admin), adminBalance);
        assertEq(pathUSD.balanceOf(address(portal)), 0);
        assertEq(portal.forcedExitCount(), 0);
        assertEq(portal.depositCount(), 0);
        assertEq(portal.currentDepositQueueHash(), bytes32(0));
    }

    function test_activationDefaultsToZeroAndBlocksAdmission() public {
        initializePortal();
        assertEq(new ZonePortal().forcedExitVersion(), 0);
        assertEq(portal.forcedExitVersion(), 0);
        uint256 balance = pathUSD.balanceOf(alice);
        uint256 adminBalance = pathUSD.balanceOf(admin);
        vm.expectRevert(IZonePortal.ForcedExitsNotActivated.selector);
        request(384);
        assertUnchanged(balance, adminBalance);
        vm.prank(admin);
        vm.expectEmit(address(portal));
        emit IZonePortal.ForcedExitsActivated(1);
        portal.activateForcedExits();
        assertEq(portal.forcedExitVersion(), 1);
        (uint64 id, uint64 number) = request(384);
        assertEq(id, 1);
        assertEq(number, 1);
    }

    function test_activationIsAdminOnlyAndOneWay() public {
        initializePortal();
        vm.prank(alice);
        vm.expectRevert(IZonePortal.NotAdmin.selector);
        portal.activateForcedExits();
        vm.prank(sequencer);
        vm.expectRevert(IZonePortal.NotAdmin.selector);
        portal.activateForcedExits();
        assertEq(portal.forcedExitVersion(), 0);
        vm.prank(admin);
        portal.activateForcedExits();
        vm.prank(admin);
        vm.expectRevert(IZonePortal.ForcedExitsAlreadyActivated.selector);
        portal.activateForcedExits();
        assertEq(portal.forcedExitVersion(), 1);
    }

    function test_feeIdentityQueueAndReconstructibleEvent() public {
        uint256 balance = pathUSD.balanceOf(alice);
        uint256 adminBalance = pathUSD.balanceOf(admin);
        // An ordinary deposit establishes that request ID differs from global queue position.
        vm.prank(alice);
        portal.depositEncrypted(address(pathUSD), 1e6, 0, _depositPayload(alice, 0), alice);
        bytes32 previous = portal.currentDepositQueueHash();
        vm.recordLogs();
        (uint64 id, uint64 number) = request(384);
        assertEq(id, 1);
        assertEq(number, 2);
        ForcedExit memory entry = ForcedExit(
            id,
            address(pathUSD),
            0,
            payload(384),
            alice,
            uint64(block.number),
            uint64(block.timestamp)
        );
        assertEq(
            portal.currentDepositQueueHash(),
            keccak256(abi.encode(DepositType.ForcedExit, entry, previous))
        );
        assertEq(pathUSD.balanceOf(alice), balance - 1e6 - FEE);
        assertEq(pathUSD.balanceOf(admin), adminBalance + FEE);
        assertEq(pathUSD.balanceOf(address(portal)), 1e6);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        Vm.Log memory last = logs[logs.length - 1];
        assertEq(last.emitter, address(portal));
        assertEq(last.topics[0], IZonePortal.ForcedExitRequested.selector);
        assertEq(last.topics[1], bytes32(uint256(number)));
        assertEq(last.data, abi.encode(entry));
        // Ciphertext is deliberately invalid. L1 cannot reject or deduplicate hidden authorization.
        (id, number) = request(384);
        assertEq(id, 2);
        assertEq(number, 3);
    }

    function testFuzz_ciphertextBounds(uint16 rawLength) public {
        uint256 length = bound(uint256(rawLength), 0, 2500);
        if (length < 384 || length > 2368 || length % 32 != 0) {
            vm.expectRevert(
                abi.encodeWithSelector(
                    IZonePortal.InvalidForcedExitCiphertextLength.selector, length
                )
            );
            request(length);
            assertEq(portal.depositCount(), 0);
        } else {
            request(length);
            assertEq(portal.depositCount(), 1);
        }
    }

    function test_lengthEndpointsAndLegacyDepositRule() public {
        request(384);
        request(2368);
        vm.expectRevert(
            abi.encodeWithSelector(IZonePortal.InvalidCiphertextLength.selector, 384, 64)
        );
        vm.prank(alice);
        portal.depositEncrypted(address(pathUSD), 1e6, 0, payload(384), alice);
    }

    function test_pausedPortalAndPausedDeposits() public {
        vm.prank(admin);
        portal.pauseDeposits(address(pathUSD));
        request(384);
        vm.prank(admin);
        portal.pause();
        uint256 balance = pathUSD.balanceOf(alice);
        vm.expectRevert(IZonePortal.PortalIsPaused.selector);
        request(384);
        assertEq(pathUSD.balanceOf(alice), balance);
        assertEq(portal.forcedExitCount(), 1);
    }

    function test_feePayerAccessAndGatewayException() public {
        vm.prank(admin);
        portal.setAllowedAccount(alice, false);
        vm.expectRevert(abi.encodeWithSelector(IZonePortal.AccountNotAllowed.selector, alice));
        request(384);
        vm.startPrank(address(zoneGateway));
        pathUSD.approve(address(portal), FEE);
        portal.requestForcedExit(address(pathUSD), 0, payload(384));
        vm.stopPrank();
        assertEq(portal.forcedExitCount(), 1);
    }

    function test_tokenPointAndKeyValidation() public {
        vm.expectRevert(IZonePortal.TokenNotEnabled.selector);
        vm.prank(alice);
        portal.requestForcedExit(address(token1), 0, payload(384));
        DepositPayload memory p = payload(384);
        p.ephemeralPubkeyYParity = 0;
        vm.expectRevert(IZonePortal.InvalidEphemeralPubkey.selector);
        vm.prank(alice);
        portal.requestForcedExit(address(pathUSD), 0, p);
        p = payload(384);
        p.ephemeralPubkeyX = bytes32(0);
        vm.expectRevert(IZonePortal.InvalidEphemeralPubkey.selector);
        vm.prank(alice);
        portal.requestForcedExit(address(pathUSD), 0, p);
        vm.expectRevert(abi.encodeWithSelector(IZonePortal.InvalidEncryptionKeyIndex.selector, 1));
        vm.prank(alice);
        portal.requestForcedExit(address(pathUSD), 1, payload(384));
        uint64 firstBlock = uint64(block.number);
        uint64 rotatedAt = firstBlock + 1;
        vm.roll(rotatedAt);
        setKey(2);
        vm.roll(uint256(rotatedAt) + ENCRYPTION_KEY_GRACE_PERIOD - 1);
        request(384);
        vm.roll(uint256(rotatedAt) + ENCRYPTION_KEY_GRACE_PERIOD);
        vm.expectRevert(
            abi.encodeWithSelector(
                IZonePortal.EncryptionKeyExpired.selector, 0, firstBlock, rotatedAt
            )
        );
        request(384);
    }

    function test_firstFeeTransferFailureIsAtomic() public {
        vm.prank(alice);
        pathUSD.approve(address(portal), 0);
        uint256 balance = pathUSD.balanceOf(alice);
        uint256 adminBalance = pathUSD.balanceOf(admin);
        vm.expectRevert();
        request(384);
        assertUnchanged(balance, adminBalance);
        vm.prank(alice);
        pathUSD.approve(address(portal), FEE);
        (uint64 id, uint64 number) = request(384);
        assertEq(id, 1);
        assertEq(number, 1);
    }

    function setAdminReceives(bool receives) internal {
        vm.prank(admin);
        registry.setReceivePolicy(
            receives ? ALLOW_ALL_POLICY_ID : REJECT_ALL_POLICY_ID, ALLOW_ALL_POLICY_ID, address(0)
        );
    }

    /// Admission succeeds with the fee parked for the admin to claim later.
    /// Returns the admin's balance, which parking leaves unchanged.
    function assertFeeParked() internal returns (uint256 adminBalance) {
        uint256 balance = pathUSD.balanceOf(alice);
        adminBalance = pathUSD.balanceOf(admin);
        vm.expectEmit(true, true, false, true, address(portal));
        emit IZonePortal.ForcedExitFeePending(admin, address(pathUSD), FEE);
        (uint64 id, uint64 number) = request(384);
        assertEq(id, 1);
        assertEq(number, 1);
        assertEq(pathUSD.balanceOf(alice), balance - FEE);
        assertEq(pathUSD.balanceOf(admin), adminBalance);
        assertEq(pathUSD.balanceOf(address(portal)), FEE);
        assertEq(portal.pendingForcedExitFees(address(pathUSD), admin), FEE);
        // Parked fees are kept apart from user refunds.
        assertEq(portal.refunds(address(pathUSD), admin), 0);
    }

    function claimParkedFee(uint256 adminBalance) internal {
        vm.expectEmit(true, true, false, true, address(portal));
        emit IZonePortal.ForcedExitFeesClaimed(admin, address(pathUSD), FEE);
        vm.prank(admin);
        assertEq(portal.claimForcedExitFees(address(pathUSD)), FEE);
        assertEq(pathUSD.balanceOf(admin), adminBalance + FEE);
        assertEq(pathUSD.balanceOf(address(portal)), 0);
        assertEq(portal.pendingForcedExitFees(address(pathUSD), admin), 0);
    }

    function test_blockedAdminParksFee() public {
        address[] memory blocked = new address[](1);
        blocked[0] = admin;
        uint64 policy = registry.createPolicyWithAccounts(
            address(this), ITIP403Registry.PolicyType.BLACKLIST, blocked
        );
        vm.prank(pathUSDAdmin);
        pathUSD.changeTransferPolicyId(policy);
        uint256 adminBalance = assertFeeParked();

        // The blocked admin cannot pull the parked fee out either.
        vm.prank(admin);
        vm.expectRevert(IZonePortal.CallbackRejected.selector);
        portal.claimForcedExitFees(address(pathUSD));
        assertEq(portal.pendingForcedExitFees(address(pathUSD), admin), FEE);
        assertEq(pathUSD.balanceOf(admin), adminBalance);

        registry.modifyPolicyBlacklist(policy, admin, false);
        claimParkedFee(adminBalance);
    }

    function test_parkedFeeAccumulatesAcrossRequests() public {
        setAdminReceives(false);
        request(384);
        request(384);
        assertEq(portal.pendingForcedExitFees(address(pathUSD), admin), 2 * FEE);
        assertEq(portal.refunds(address(pathUSD), admin), 0);
        assertEq(pathUSD.balanceOf(address(portal)), 2 * FEE);

        // Once the admin accepts transfers again, new fees are paid directly.
        setAdminReceives(true);
        uint256 adminBalance = pathUSD.balanceOf(admin);
        request(384);
        assertEq(pathUSD.balanceOf(admin), adminBalance + FEE);
        assertEq(portal.pendingForcedExitFees(address(pathUSD), admin), 2 * FEE);
        vm.prank(admin);
        assertEq(portal.claimForcedExitFees(address(pathUSD)), 2 * FEE);
        assertEq(pathUSD.balanceOf(address(portal)), 0);
    }

    function test_parkedFeeClaimableWithoutAccountRoleAfterAbdication() public {
        vm.startPrank(admin);
        portal.setAllowedAccount(admin, false);
        portal.abdicate(Capability.AccessPolicy);
        vm.stopPrank();
        setAdminReceives(false);
        uint256 adminBalance = assertFeeParked();

        // After abdication the admin can never regain Role.Account, so claimRefund stays closed.
        vm.warp(block.timestamp + portal.ABDICATION_DELAY());
        vm.startPrank(admin);
        vm.expectRevert(
            abi.encodeWithSelector(
                IZonePortal.CapabilityAbdicated.selector, Capability.AccessPolicy
            )
        );
        portal.setAllowedAccount(admin, true);
        vm.expectRevert(abi.encodeWithSelector(IZonePortal.AccountNotAllowed.selector, admin));
        portal.claimRefund(address(pathUSD));
        vm.stopPrank();
        setAdminReceives(true);

        claimParkedFee(adminBalance);
    }

    function test_formerAdminClaimsFeesParkedUnderIt() public {
        setAdminReceives(false);
        uint256 adminBalance = assertFeeParked();

        vm.prank(admin);
        portal.transferAdmin(bob);
        vm.prank(bob);
        portal.acceptAdmin();

        // The new admin inherits none of the fees parked before it took over.
        uint256 bobBalance = pathUSD.balanceOf(bob);
        vm.expectEmit(true, true, false, true, address(portal));
        emit IZonePortal.ForcedExitFeesClaimed(bob, address(pathUSD), 0);
        vm.prank(bob);
        assertEq(portal.claimForcedExitFees(address(pathUSD)), 0);
        assertEq(pathUSD.balanceOf(bob), bobBalance);
        assertEq(portal.pendingForcedExitFees(address(pathUSD), admin), FEE);

        setAdminReceives(true);
        claimParkedFee(adminBalance);
    }

    function test_portalReceivePolicyBlockedPreservesExistingBacking() public {
        // Seed backing through an ordinary deposit before blocking incoming fees.
        vm.prank(alice);
        portal.depositEncrypted(address(pathUSD), 10e6, 0, _depositPayload(alice, 0), alice);
        uint256 backing = pathUSD.balanceOf(address(portal));
        assertGe(backing, FEE);
        bytes32 queueHash = portal.currentDepositQueueHash();
        uint64 depositCount = portal.depositCount();
        uint256 balance = pathUSD.balanceOf(alice);
        uint256 adminBalance = pathUSD.balanceOf(admin);
        uint256 guardBalance = pathUSD.balanceOf(StdPrecompiles.RECEIVE_POLICY_GUARD_ADDRESS);

        // Model the blocked-recipient state, independent of how it was configured.
        vm.prank(address(portal));
        registry.setReceivePolicy(REJECT_ALL_POLICY_ID, ALLOW_ALL_POLICY_ID, address(0));
        vm.expectRevert(IZonePortal.ForcedExitFeeRejected.selector);
        request(384);
        assertEq(pathUSD.balanceOf(alice), balance);
        assertEq(pathUSD.balanceOf(admin), adminBalance);
        assertEq(pathUSD.balanceOf(address(portal)), backing);
        assertEq(pathUSD.balanceOf(StdPrecompiles.RECEIVE_POLICY_GUARD_ADDRESS), guardBalance);
        assertEq(portal.depositCount(), depositCount);
        assertEq(portal.currentDepositQueueHash(), queueHash);
        assertEq(portal.forcedExitCount(), 0);

        vm.prank(address(portal));
        registry.setReceivePolicy(ALLOW_ALL_POLICY_ID, ALLOW_ALL_POLICY_ID, address(0));
        (uint64 id, uint64 admittedNumber) = request(384);
        assertEq(id, 1);
        assertEq(admittedNumber, depositCount + 1);
        assertEq(pathUSD.balanceOf(alice), balance - FEE);
        assertEq(pathUSD.balanceOf(admin), adminBalance + FEE);
        assertEq(pathUSD.balanceOf(address(portal)), backing);
    }

    function test_adminReceivePolicyBlockedParksFee() public {
        setAdminReceives(false);

        uint256 guardBalance = pathUSD.balanceOf(StdPrecompiles.RECEIVE_POLICY_GUARD_ADDRESS);
        uint256 adminBalance = assertFeeParked();
        // The payout is skipped rather than diverted to the receive-policy guard.
        assertEq(pathUSD.balanceOf(StdPrecompiles.RECEIVE_POLICY_GUARD_ADDRESS), guardBalance);

        setAdminReceives(true);
        claimParkedFee(adminBalance);
    }

    function test_pausedTokenRollsBackAdmission() public {
        vm.startPrank(pathUSDAdmin);
        pathUSD.grantRole(_PAUSE_ROLE, pathUSDAdmin);
        pathUSD.pause();
        vm.stopPrank();
        uint256 balance = pathUSD.balanceOf(alice);
        uint256 adminBalance = pathUSD.balanceOf(admin);
        vm.expectRevert(ITIP20.ContractPaused.selector);
        request(384);
        assertUnchanged(balance, adminBalance);
    }

    function test_packedActivationAndRequestsPreserveProverFields() public {
        initializePortal();
        // Token cursor, cursor flag and transfer opt-in, all packed ahead of the forced-exit fields.
        uint256 cursor = uint256(7) | (uint256(1) << 64) | (uint256(1) << 72);
        vm.store(address(portal), bytes32(uint256(28)), bytes32(cursor));
        vm.prank(admin);
        portal.activateForcedExits();
        request(384);
        assertEq(portal.lastProcessedEnabledTokenCount(), 7);
        assertTrue(portal.tokenEnablementCursorInitialized());
        assertEq(portal.forcedExitVersion(), 1);
        assertEq(portal.forcedExitCount(), 1);
        assertEq(uint256(vm.load(address(portal), bytes32(uint256(28)))), cursor);
    }

    function test_forcedExitsShareUnboundedCheckpointQueue() public {
        uint64 count = portal.DEPOSITS_PER_BUCKET();
        for (uint64 i; i < count; ++i) {
            request(384);
        }
        bytes32 checkpoint = portal.currentDepositQueueHash();
        (uint64 id, uint64 number) = request(384);
        assertEq(number, count + 1);
        assertEq(id, number);
        assertEq(portal.depositBuckets(1), checkpoint);
        assertEq(portal.lastProcessedDepositNumber(), 0);
    }

}
