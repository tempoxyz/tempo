// SPDX-License-Identifier: MIT
pragma solidity ^0.8.13;

import {
    BlockTransition,
    DepositQueueTransition,
    DepositType,
    Distribution,
    ForcedWithdrawal,
    IWithdrawalReceiver,
    IZonePortal,
    QueuedWithdrawal,
    Role,
    SymmetricPayload,
    Withdrawal
} from "../../src/runtime/interfaces/IZone.sol";
import { ZonePortal } from "../../src/runtime/tempo/ZonePortal.sol";
import { BaseTest } from "../BaseTest.t.sol";
import { WithdrawalHasher } from "../mocks/WithdrawalHasher.sol";
import { Vm } from "forge-std/Vm.sol";
import { StdPrecompiles } from "tempo-std/StdPrecompiles.sol";
import { IStorageCredits } from "tempo-std/interfaces/IStorageCredits.sol";
import { ITIP20, ITIP20Token } from "tempo-std/interfaces/ITIP20.sol";
import { ITIP20RolesAuthErr } from "tempo-std/interfaces/ITIP20RolesAuth.sol";
import { ITIP403Registry } from "tempo-std/interfaces/ITIP403Registry.sol";

/// @notice Callback receiver that makes the portal calls in its callback data one after the other.
///         Only the last one must fail, and the receiver keeps its revert.
contract PortalCallingReceiver is IWithdrawalReceiver {

    bytes public revertData;

    function onWithdrawalReceived(
        uint32,
        address portal,
        bytes32,
        address,
        uint128,
        bytes calldata callbackData
    )
        external
        returns (bytes4)
    {
        bytes[] memory calls = abi.decode(callbackData, (bytes[]));
        for (uint256 i; i < calls.length; ++i) {
            bool accepted;
            (accepted, revertData) = portal.call(calls[i]);
            require(accepted == (i + 1 < calls.length), "unexpected answer of the portal");
        }
        return IWithdrawalReceiver.onWithdrawalReceived.selector;
    }

}

/// @notice Issuer contract that returns the portal's storage credit mode after its call. Foundry runs
///         each call of a test as its own transaction, and the mode is reset when that ends.
contract ModeReadingIssuer {

    function call(address portal, bytes calldata data) external returns (IStorageCredits.Mode) {
        (bool accepted,) = portal.call(data);
        require(accepted, "portal refused the call");
        return StdPrecompiles.STORAGE_CREDITS.modeOf(portal);
    }

}

/// @notice A closed zone with two enabled tokens. The issuer holds the TIP-1126 roles of the first
///         one and can pay in the second.
abstract contract IssuerActionsTestBase is BaseTest {

    bytes32 internal constant CORPORATE_ACTION_ROLE = keccak256("CORPORATE_ACTION_ROLE");
    bytes32 internal constant FORCED_TRANSFER_ROLE = keccak256("FORCED_TRANSFER_ROLE");
    bytes32 internal constant BURN_AT_ROLE = keccak256("BURN_AT_ROLE");
    uint256 internal constant ISSUER_PAYEES_SLOT = 34;

    /// @dev What the portal holds of the asset, and a 5% payout on it.
    uint128 internal constant HELD = 1000e6;
    uint256 internal constant RATE = 0.05e18;
    uint256 internal constant FUNDING = 50e6;
    uint128 internal constant MAX = 1000e6;
    uint64 internal constant PERIOD = 1000; // refills 1e6 units per second

    ZonePortal internal portal;
    WithdrawalHasher internal hasher = new WithdrawalHasher();
    address internal asset;
    address internal cash;
    /// @dev Neither has a role in the closed zone.
    address internal issuer = address(0x1551);
    address internal treasury = address(0x7EA5);
    address internal anyone = address(0xBEEF);

    function setUp() public virtual override {
        super.setUp();
        asset = address(token1);
        cash = address(token2);

        address[] memory sequencers = new address[](1);
        sequencers[0] = sequencer;
        portal = _createZonePortal(1, address(pathUSD), admin, sequencers, 1, "https://rpc.example");
        // Authenticate the enabled-token cursor so more tokens can be enabled.
        vm.store(address(portal), bytes32(uint256(28)), bytes32(uint256(1) | (uint256(1) << 64)));
        _enable(asset);
        _enable(cash);

        token1.grantRole(CORPORATE_ACTION_ROLE, issuer);
        token1.grantRole(FORCED_TRANSFER_ROLE, issuer);
        token1.grantRole(BURN_AT_ROLE, issuer);
        token1.grantRole(_ISSUER_ROLE, address(this));
        token1.mint(address(portal), HELD);
        _fundIssuer(token2);
    }

    /*//////////////////////////////////////////////////////////////
                                HELPERS
    //////////////////////////////////////////////////////////////*/

    function _enable(address token) internal {
        _mockTokenPolicyMigration(token, true);
        vm.prank(admin);
        portal.enableToken(token);
    }

    /// @dev Gives the issuer payout tokens and approves the portal for them.
    function _fundIssuer(ITIP20Token token) internal {
        token.grantRole(_ISSUER_ROLE, address(this));
        token.mint(issuer, 1_000_000e6);
        vm.prank(issuer);
        token.approve(address(portal), type(uint256).max);
    }

    function _newPayoutToken(bytes32 salt) internal returns (address token) {
        token = factory.createToken("PAYOUT", "PAY", "USD", ITIP20(_PATH_USD), sequencer, salt);
        _fundIssuer(ITIP20Token(token));
        _enable(token);
    }

    function _distribute(
        address payoutToken,
        uint256 rate,
        bool cancelAsset,
        address refundRecipient
    )
        internal
        returns (uint256)
    {
        vm.prank(issuer);
        return portal.distribute(asset, payoutToken, rate, cancelAsset, refundRecipient);
    }

    function _forceWithdraw(address account, uint256 amount, address to)
        internal
        returns (uint256)
    {
        vm.prank(issuer);
        return portal.forceWithdraw(asset, account, amount, to);
    }

    /// @dev Retires the asset without a payout.
    function _cancel() internal {
        _distribute(address(0), 0, true, treasury);
    }

    function _expectDistributeRevert(
        bytes4 selector,
        address payoutToken,
        uint256 rate,
        bool cancelAsset,
        address refundRecipient
    )
        internal
    {
        vm.expectRevert(selector);
        _distribute(payoutToken, rate, cancelAsset, refundRecipient);
    }

    /// @dev A system withdrawal: a deposit refund, or with a memo what issuer action `id` sends.
    function _payout(
        address token,
        address to,
        uint128 amount,
        uint256 id
    )
        internal
        pure
        returns (Withdrawal memory)
    {
        return Withdrawal({
            token: token,
            senderTag: bytes32(0),
            to: to,
            amount: amount,
            memo: bytes32(id),
            gasLimit: 0,
            fallbackNonce: 0,
            callbackData: "",
            encryptedSender: "",
            senderOrg: 0
        });
    }

    /// @dev A withdrawal by alice in the zone.
    function _userWithdrawal(
        address token,
        address to,
        uint128 amount
    )
        internal
        view
        returns (Withdrawal memory w)
    {
        w = _payout(token, to, amount, 0);
        w.fallbackNonce = uint64(uint160(alice));
    }

    function _one(Withdrawal memory w) internal pure returns (Withdrawal[] memory ws) {
        ws = new Withdrawal[](1);
        ws[0] = w;
    }

    /// @dev Settles one batch carrying ws into the main withdrawal queue.
    function _settle(Withdrawal[] memory ws) internal {
        bytes32 queueHash;
        for (uint256 i = ws.length; i > 0; --i) {
            queueHash = hasher.hashWithTail(ws[i - 1], queueHash);
        }
        vm.roll(block.number + 1);
        uint64 processed = portal.lastProcessedDepositNumber();
        _submitBatch(
            portal,
            uint64(block.number - 1),
            0,
            BlockTransition({
                prevBlockHash: portal.blockHash(),
                nextBlockHash: keccak256(abi.encode("issuer-batch", block.number))
            }),
            DepositQueueTransition({
                prevProcessedHash: bytes32(0),
                nextProcessedHash: portal.currentDepositQueueHash(),
                prevDepositNumber: processed,
                nextDepositNumber: processed
            }),
            queueHash,
            "",
            ""
        );
    }

    function _withdraw(Withdrawal memory w) internal {
        _settle(_one(w));
        portal.processWithdrawals(_one(w), bytes32(0));
    }

    function _setLimit(address token, uint128 maxAmount, uint64 period) internal {
        vm.prank(admin);
        portal.setWithdrawalLimit(token, maxAmount, period);
    }

    function _available(address token) internal view returns (uint128 available) {
        (,, available) = portal.withdrawalLimit(token);
    }

    /// @dev Advances time from the current block timestamp, which forge does not cache.
    function _skip(uint256 seconds_) internal {
        vm.warp(vm.getBlockTimestamp() + seconds_);
    }

    /// @dev Makes a deposit bounce-back cost 10e6.
    function _setBouncebackFee() internal {
        vm.prank(admin);
        portal.setBouncebackGas(100_000);
        vm.fee(1e12 * 100);
        assertEq(portal.calculateBouncebackFee(), 10e6);
    }

    function _claim(address token) internal returns (uint128) {
        vm.prank(anyone);
        return portal.claimIssuerPayout(token, treasury);
    }

    function _drain(address token) internal returns (uint256) {
        vm.prank(anyone);
        return portal.processQueuedWithdrawals(token, 10);
    }

    function _balance(address token, address account) internal view returns (uint256) {
        return ITIP20(token).balanceOf(account);
    }

    function _word(bytes32 slot) internal view returns (uint256) {
        return uint256(vm.load(address(portal), slot));
    }

    function _payeeSlot(address token, address payee) internal pure returns (bytes32) {
        return keccak256(abi.encode(payee, keccak256(abi.encode(token, ISSUER_PAYEES_SLOT))));
    }

    /// @dev What issuer actions can still send to `to`, the lower half of its slot.
    function _expected(address token, address to) internal view returns (uint128) {
        return uint128(_word(_payeeSlot(token, to)));
    }

    function _assertExpected(uint256 assetAmount, uint256 cashAmount) internal view {
        assertEq(_expected(asset, treasury), assetAmount, "expected asset");
        assertEq(_expected(cash, treasury), cashAmount, "expected cash");
    }

    function _queue(address token) internal view returns (uint64 head, uint64 tail) {
        return portal.queuedWithdrawals(token);
    }

    /// @dev Replaces the token's transfer policy with one that refuses only `account`.
    function _block(ITIP20Token token, address account) internal {
        address[] memory accounts = new address[](1);
        accounts[0] = account;
        token.changeTransferPolicyId(
            registry.createPolicyWithAccounts(
                address(this), ITIP403Registry.PolicyType.BLACKLIST, accounts
            )
        );
    }

    function _pauseToken(ITIP20Token token) internal {
        token.grantRole(_PAUSE_ROLE, address(this));
        token.pause();
    }

    function _unpauseToken(ITIP20Token token) internal {
        token.grantRole(_UNPAUSE_ROLE, address(this));
        token.unpause();
    }

    function _zoneDepositAddress(uint32 zone) internal pure returns (address) {
        return address(
            bytes20(
                abi.encodePacked(
                    bytes4(zone), bytes9(0xfcfcfcfcfcfcfcfcfc), uint8(1), bytes6(uint48(1))
                )
            )
        );
    }

}

/// @notice TIP-1126 issuer actions: distributions, forced withdrawals, cancelled assets, and what
///         the zone pays out for them.
contract ZonePortalIssuerActionsTest is IssuerActionsTestBase {

    uint256 internal constant ISSUER_ACTIONS_SLOT = 33;

    /*//////////////////////////////////////////////////////////////
                               DISTRIBUTE
    //////////////////////////////////////////////////////////////*/

    function test_distribute_pullsFundingAndQueuesEntry() public {
        // Neither the deposit fee nor the depositor access list applies to an issuer.
        vm.prank(admin);
        portal.setZoneGasRate(1);
        uint256 number = portal.depositCount() + 1;
        uint256 issuerBefore = _balance(cash, issuer);
        bytes32 expectedHash = keccak256(
            abi.encode(
                DepositType.Distribution,
                Distribution({
                    asset: asset,
                    payoutToken: cash,
                    rate: RATE,
                    funding: FUNDING,
                    cancelAsset: false,
                    refundRecipient: treasury
                }),
                portal.currentDepositQueueHash()
            )
        );

        vm.expectEmit(address(portal));
        emit IZonePortal.DistributionQueued(
            number, asset, cash, issuer, RATE, FUNDING, false, treasury
        );
        assertEq(_distribute(cash, RATE, false, treasury), number);

        assertEq(portal.depositCount(), number);
        assertEq(portal.currentDepositQueueHash(), expectedHash);
        assertEq(_balance(cash, issuer), issuerBefore - FUNDING);
        assertEq(_balance(cash, address(portal)), FUNDING);
        assertEq(_balance(cash, admin), 0);
        assertFalse(portal.isAssetCancelled(asset));
        assertTrue(portal.areDepositsActive(asset));
        _assertExpected(0, FUNDING);
    }

    function test_distribute_cancelsAsset() public {
        uint256 number = portal.depositCount() + 1;
        bytes32 expectedHash = keccak256(
            abi.encode(
                DepositType.Distribution,
                Distribution({
                    asset: asset,
                    payoutToken: cash,
                    rate: 2e18,
                    funding: 2 * HELD,
                    cancelAsset: true,
                    refundRecipient: treasury
                }),
                portal.currentDepositQueueHash()
            )
        );

        vm.expectEmit(address(portal));
        emit IZonePortal.DistributionQueued(
            number, asset, cash, issuer, 2e18, 2 * HELD, true, treasury
        );
        assertEq(_distribute(cash, 2e18, true, treasury), number);

        assertEq(portal.currentDepositQueueHash(), expectedHash);
        assertTrue(portal.isAssetCancelled(asset));
        assertFalse(portal.isAssetCancelled(cash));
        assertEq(_balance(asset, address(portal)), HELD, "the zone returns the asset later");
        _assertExpected(HELD, 2 * HELD);
    }

    function test_distribute_cancelsWithoutPayout() public {
        uint256 issuerBefore = _balance(cash, issuer);
        vm.expectEmit(address(portal));
        emit IZonePortal.DistributionQueued(
            portal.depositCount() + 1, asset, address(0), issuer, 0, 0, true, treasury
        );
        _distribute(address(0), 0, true, treasury);

        assertTrue(portal.isAssetCancelled(asset));
        assertEq(_balance(cash, issuer), issuerBefore);
        _assertExpected(HELD, 0);
        assertEq(_expected(address(0), treasury), 0);
    }

    function test_distribute_zeroRateNeedsCancelAndNoPayoutToken() public {
        bytes4 invalid = IZonePortal.InvalidDistribution.selector;
        _expectDistributeRevert(invalid, address(0), 0, false, treasury);
        _expectDistributeRevert(invalid, cash, 0, false, treasury);
        _expectDistributeRevert(invalid, cash, 0, true, treasury);
        assertFalse(portal.isAssetCancelled(asset));
    }

    /// @notice Interest on a tokenized deposit is paid in the deposit itself.
    function test_distribute_paysAssetInItself() public {
        _fundIssuer(token1);
        vm.expectEmit(address(portal));
        emit IZonePortal.DistributionQueued(
            portal.depositCount() + 1, asset, asset, issuer, RATE, FUNDING, false, treasury
        );
        _distribute(asset, RATE, false, treasury);
        assertEq(_balance(asset, address(portal)), HELD + FUNDING);
        _assertExpected(FUNDING, 0);

        // Holders could never claim a payout in an asset that the same distribution retires.
        _expectDistributeRevert(
            IZonePortal.InvalidDistribution.selector, asset, RATE, true, treasury
        );
    }

    /// @notice Funding is the payout on everything the portal holds, rounded up.
    function testFuzz_distribute_roundsFundingUp(uint256 rate, uint256 extra) public {
        rate = bound(rate, 1, 1e24);
        extra = bound(extra, 0, 1e30);
        if (extra != 0) token1.mint(address(portal), extra);
        uint256 product = rate * (HELD + extra);
        uint256 funding = product / 1e18 + (product % 1e18 == 0 ? 0 : 1);
        token2.mint(issuer, funding);
        uint256 issuerBefore = _balance(cash, issuer);

        vm.expectEmit(address(portal));
        emit IZonePortal.DistributionQueued(
            portal.depositCount() + 1, asset, cash, issuer, rate, funding, false, treasury
        );
        _distribute(cash, rate, false, treasury);

        assertGt(funding, 0);
        _assertExpected(0, funding);
        assertEq(issuerBefore - _balance(cash, issuer), funding);
        assertEq(_balance(cash, address(portal)), funding);
    }

    function test_distribute_boundsRateAndFunding() public {
        _expectDistributeRevert(
            IZonePortal.InvalidDistribution.selector,
            cash,
            uint256(type(uint128).max) + 1,
            false,
            treasury
        );

        // The largest rate on 1e18 units needs exactly type(uint128).max, which the issuer lacks.
        token1.mint(address(portal), 1e18 - HELD);
        vm.expectRevert(
            abi.encodeWithSelector(
                ITIP20.InsufficientBalance.selector,
                _balance(cash, issuer),
                uint256(type(uint128).max),
                cash
            )
        );
        _distribute(cash, type(uint128).max, false, treasury);

        // One unit more no longer fits the queue entry.
        token1.mint(address(portal), 1);
        _expectDistributeRevert(
            IZonePortal.InvalidDistribution.selector, cash, type(uint128).max, false, treasury
        );
    }

    /// @notice A payout to nobody is refused, but an asset nobody holds here can be cancelled.
    function test_distribute_withoutHoldings() public {
        _withdraw(_userWithdrawal(asset, bob, HELD));
        assertEq(_balance(asset, address(portal)), 0);

        _expectDistributeRevert(
            IZonePortal.InvalidDistribution.selector, cash, RATE, false, treasury
        );

        // Nothing is pulled, so this needs no approval.
        vm.prank(issuer);
        token2.approve(address(portal), 0);
        vm.expectEmit(address(portal));
        emit IZonePortal.DistributionQueued(
            portal.depositCount() + 1, asset, cash, issuer, RATE, 0, true, treasury
        );
        _distribute(cash, RATE, true, treasury);
        assertTrue(portal.isAssetCancelled(asset));
    }

    function test_distribute_atMostFourPayoutTokens() public {
        _distribute(cash, RATE, false, treasury);
        for (uint256 i = 1; i < 4; ++i) {
            _distribute(_newPayoutToken(bytes32(i)), RATE, false, treasury);
        }
        address fifth = _newPayoutToken("fifth");
        _expectDistributeRevert(
            IZonePortal.TooManyPayoutTokens.selector, fifth, RATE, false, treasury
        );
        _distribute(cash, RATE, false, treasury);

        // The limit is per asset.
        token2.grantRole(CORPORATE_ACTION_ROLE, issuer);
        vm.prank(issuer);
        portal.distribute(cash, fifth, RATE, false, treasury);

        // An asset that paid in four tokens can still be merged into a fifth.
        _distribute(fifth, RATE, true, treasury);
        assertTrue(portal.isAssetCancelled(asset));
    }

    function test_distribute_needsEnabledTokens() public {
        // An address without code shows that the portal calls no token it does not know.
        vm.expectRevert(IZonePortal.TokenNotEnabled.selector);
        vm.prank(issuer);
        portal.distribute(anyone, cash, RATE, false, treasury);

        _expectDistributeRevert(
            IZonePortal.TokenNotEnabled.selector, address(0), RATE, false, treasury
        );
        address unknown =
            factory.createToken("OTHER", "OTH", "USD", ITIP20(_PATH_USD), sequencer, "other");
        _expectDistributeRevert(IZonePortal.TokenNotEnabled.selector, unknown, RATE, true, treasury);
    }

    function test_distribute_needsRoles() public {
        bytes4 unauthorized = ITIP20RolesAuthErr.Unauthorized.selector;
        token1.revokeRole(BURN_AT_ROLE, issuer);
        _expectDistributeRevert(unauthorized, cash, RATE, true, treasury);
        _distribute(cash, RATE, false, treasury);

        token1.grantRole(BURN_AT_ROLE, issuer);
        token1.revokeRole(CORPORATE_ACTION_ROLE, issuer);
        _expectDistributeRevert(unauthorized, cash, RATE, true, treasury);
        _expectDistributeRevert(unauthorized, cash, RATE, false, treasury);

        // The role is read on the asset, not on the payout token, and the zone's admin has none.
        token2.grantRole(CORPORATE_ACTION_ROLE, issuer);
        _expectDistributeRevert(unauthorized, cash, RATE, false, treasury);
        vm.expectRevert(unauthorized);
        vm.prank(admin);
        portal.distribute(asset, cash, RATE, false, treasury);
    }

    function test_distribute_needsAllowanceAndRevertsWhole() public {
        vm.prank(issuer);
        token2.approve(address(portal), FUNDING - 1);
        bytes32 hashBefore = portal.currentDepositQueueHash();

        _expectDistributeRevert(ITIP20.InsufficientAllowance.selector, cash, RATE, true, treasury);

        assertEq(portal.currentDepositQueueHash(), hashBefore);
        assertFalse(portal.isAssetCancelled(asset));
        assertEq(_word(_actionsSlot(asset)), 0);
        _assertExpected(0, 0);
    }

    function test_distribute_ignoresAssetPauseAndDepositSwitches() public {
        _pauseToken(token1);
        vm.startPrank(admin);
        portal.pauseDeposits(asset);
        portal.pauseDeposits(cash);
        vm.stopPrank();
        _distribute(cash, RATE, false, treasury);
        assertEq(_balance(cash, address(portal)), FUNDING);

        _pauseToken(token2);
        _expectDistributeRevert(ITIP20.ContractPaused.selector, cash, RATE, false, treasury);
    }

    /// @notice The first failure in the documented order wins over every later one.
    function test_distribute_checkOrder() public {
        address outsider = address(0xD00D);

        vm.prank(admin);
        portal.pause();
        vm.expectRevert(IZonePortal.PortalIsPaused.selector);
        vm.prank(outsider);
        portal.distribute(anyone, anyone, 0, false, address(0));
        vm.prank(admin);
        portal.resume();

        vm.expectRevert(IZonePortal.TokenNotEnabled.selector);
        vm.prank(outsider);
        portal.distribute(anyone, anyone, 0, false, address(0));

        bytes4 invalid = IZonePortal.InvalidDistribution.selector;
        uint256 tooHigh = uint256(type(uint128).max) + 1;
        _expectDistributeRevert(invalid, anyone, tooHigh, false, address(0));
        _expectDistributeRevert(
            IZonePortal.TokenNotEnabled.selector, anyone, RATE, true, address(0)
        );
        _expectDistributeRevert(invalid, asset, RATE, true, address(0));
        _expectDistributeRevert(invalid, address(0), 0, false, address(0));

        for (uint256 i; i < 4; ++i) {
            _distribute(_newPayoutToken(bytes32(i)), RATE, false, treasury);
        }
        _expectDistributeRevert(
            IZonePortal.TooManyPayoutTokens.selector, cash, RATE, false, address(0)
        );

        // The recipient comes before the amount: the portal holds none of this token.
        address unheld = _newPayoutToken("unheld");
        ITIP20Token(unheld).grantRole(CORPORATE_ACTION_ROLE, issuer);
        vm.expectRevert(ITIP20.InvalidRecipient.selector);
        vm.prank(issuer);
        portal.distribute(unheld, cash, RATE, false, address(0));

        // The caller's role comes before the state of the asset, which comes before the inputs.
        _cancel();
        vm.expectRevert(ITIP20RolesAuthErr.Unauthorized.selector);
        vm.prank(outsider);
        portal.distribute(asset, cash, RATE, false, treasury);
        _expectDistributeRevert(
            IZonePortal.AssetCancelled.selector, anyone, tooHigh, false, address(0)
        );
        token1.revokeRole(BURN_AT_ROLE, issuer);
        _expectDistributeRevert(
            ITIP20RolesAuthErr.Unauthorized.selector, anyone, tooHigh, true, address(0)
        );
        // A cancelled payout token comes before the recipient.
        token2.grantRole(CORPORATE_ACTION_ROLE, issuer);
        vm.expectRevert(IZonePortal.AssetCancelled.selector);
        vm.prank(issuer);
        portal.distribute(cash, asset, RATE, false, address(0));
    }

    /*//////////////////////////////////////////////////////////////
                             FORCE WITHDRAW
    //////////////////////////////////////////////////////////////*/

    function test_forceWithdraw_queuesEntry() public {
        vm.prank(admin);
        portal.setZoneGasRate(1);
        uint256 number = portal.depositCount() + 1;
        bytes32 expectedHash = keccak256(
            abi.encode(
                DepositType.ForcedWithdrawal,
                ForcedWithdrawal({ asset: asset, account: alice, amount: 7e6, to: treasury }),
                portal.currentDepositQueueHash()
            )
        );

        vm.expectEmit(address(portal));
        emit IZonePortal.ForcedWithdrawalQueued(number, asset, alice, 7e6, treasury);
        assertEq(_forceWithdraw(alice, 7e6, treasury), number);

        assertEq(portal.depositCount(), number);
        assertEq(portal.currentDepositQueueHash(), expectedHash);
        assertEq(_balance(asset, address(portal)), HELD, "nothing moves until the zone answers");
        _assertExpected(7e6, 0);
    }

    /// @notice The zone takes what the account holds, so the portal passes both values on as they are.
    ///         It expects no more than it holds itself.
    function test_forceWithdraw_takesAnyAccountAndAmount() public {
        bytes32 expectedHash = keccak256(
            abi.encode(
                DepositType.ForcedWithdrawal,
                ForcedWithdrawal({
                    asset: asset, account: address(0), amount: type(uint256).max, to: treasury
                }),
                portal.currentDepositQueueHash()
            )
        );
        vm.expectEmit(address(portal));
        emit IZonePortal.ForcedWithdrawalQueued(
            portal.depositCount() + 1, asset, address(0), type(uint256).max, treasury
        );
        _forceWithdraw(address(0), type(uint256).max, treasury);
        assertEq(portal.currentDepositQueueHash(), expectedHash);
        _assertExpected(HELD, 0);

        vm.expectEmit(address(portal));
        emit IZonePortal.ForcedWithdrawalQueued(
            portal.depositCount() + 1, asset, treasury, 0, treasury
        );
        _forceWithdraw(treasury, 0, treasury);
        _forceWithdraw(alice, HELD + 1, treasury);
        _forceWithdraw(alice, HELD - 1, treasury);
        _assertExpected(3 * uint256(HELD) - 1, 0);
    }

    function test_forceWithdraw_expectedAmountSaturates() public {
        token1.mint(address(portal), type(uint128).max - HELD - 1);
        _forceWithdraw(alice, type(uint256).max, treasury);
        _assertExpected(type(uint128).max - 1, 0);
        _forceWithdraw(alice, type(uint256).max, treasury);
        _assertExpected(type(uint128).max, 0);
    }

    function test_forceWithdraw_worksWhileAssetIsPaused() public {
        _pauseToken(token1);
        vm.prank(admin);
        portal.pauseDeposits(asset);
        _forceWithdraw(alice, 1, treasury);
    }

    function test_forceWithdraw_checkOrder() public {
        address outsider = address(0xD00D);

        vm.prank(admin);
        portal.pause();
        vm.expectRevert(IZonePortal.PortalIsPaused.selector);
        vm.prank(outsider);
        portal.forceWithdraw(anyone, alice, 1, address(0));
        vm.prank(admin);
        portal.resume();

        vm.expectRevert(IZonePortal.TokenNotEnabled.selector);
        vm.prank(outsider);
        portal.forceWithdraw(anyone, alice, 1, address(0));

        vm.expectRevert(ITIP20RolesAuthErr.Unauthorized.selector);
        vm.prank(outsider);
        portal.forceWithdraw(asset, alice, 1, address(0));

        vm.expectRevert(ITIP20.InvalidRecipient.selector);
        _forceWithdraw(alice, 1, address(0));
    }

    /// @notice After a merger a holder's proceeds wait at the zone's ledger. The entry credits them to
    ///         the holder, where the issuer of the paid token can take them.
    function test_forceWithdraw_acceptsCancelledAsset() public {
        _distribute(cash, RATE, true, treasury);
        _assertExpected(HELD, FUNDING);

        uint256 number = portal.depositCount() + 1;
        vm.expectEmit(address(portal));
        emit IZonePortal.ForcedWithdrawalQueued(number, asset, alice, type(uint256).max, treasury);
        assertEq(_forceWithdraw(alice, type(uint256).max, treasury), number);
        _assertExpected(2 * uint256(HELD), FUNDING);

        token1.revokeRole(FORCED_TRANSFER_ROLE, issuer);
        vm.expectRevert(ITIP20RolesAuthErr.Unauthorized.selector);
        _forceWithdraw(alice, 1, treasury);
    }

    /// @notice If the cancelling entry fails in the zone, the asset lives on there. A forced
    ///         withdrawal then sends tokens, which must not pass for a failed deposit.
    function test_forceWithdraw_paysAfterFailedCancellation() public {
        _setBouncebackFee();
        _cancel();
        uint256 id = _forceWithdraw(alice, 100e6, anyone);

        Withdrawal memory w = _payout(asset, anyone, 100e6, id);
        _settle(_one(w));
        vm.expectEmit(address(portal));
        emit IZonePortal.IssuerPayout(id, asset, anyone, 100e6, true);
        portal.processWithdrawals(_one(w), bytes32(0));
        assertEq(_balance(asset, anyone), 100e6, "without a fee or a role");
    }

    /// @notice A retired token's policy often refuses everybody. The call must still find a
    ///         recipient, and what the zone sends it waits until the policies allow it.
    function test_forceWithdraw_ignoresPoliciesOfCancelledAsset() public {
        _cancel();
        token1.changeTransferPolicyId(0);
        vm.prank(bob);
        registry.setReceivePolicy(0, 1, address(0));

        uint256 id = _forceWithdraw(alice, 100e6, bob);
        _withdraw(_payout(asset, bob, 100e6, id));
        assertEq(portal.issuerPayouts(asset, bob), 100e6);
        assertEq(portal.refunds(asset, bob), 0);
    }

    function test_forceWithdraw_needsItsOwnRole() public {
        token1.revokeRole(FORCED_TRANSFER_ROLE, issuer);
        vm.expectRevert(ITIP20RolesAuthErr.Unauthorized.selector);
        _forceWithdraw(alice, 1, treasury);
        _distribute(cash, RATE, true, treasury);
    }

    /*//////////////////////////////////////////////////////////////
                        GAS FLOOR AND CALLBACKS
    //////////////////////////////////////////////////////////////*/

    function test_issuerActions_consumeGasFloor() public {
        // The first append bootstraps checkpoints, and the first call names the payee.
        _distribute(cash, RATE, false, treasury);
        _forceWithdraw(alice, 1, treasury);
        uint256 floor = portal.DEPOSIT_GAS_FLOOR();

        vm.startPrank(issuer);
        uint256 used = gasleft();
        portal.distribute(asset, cash, RATE, false, treasury);
        used -= gasleft();
        assertGe(used, floor);
        assertLt(used, floor + 50_000);

        used = gasleft();
        portal.forceWithdraw(asset, alice, 1, treasury);
        used -= gasleft();
        assertGe(used, floor);
        assertLt(used, floor + 50_000);

        uint64 countBefore = portal.depositCount();
        vm.expectRevert(IZonePortal.DepositGasFloorNotMet.selector);
        portal.distribute{ gas: 600_000 }(asset, cash, RATE, false, treasury);
        vm.expectRevert(IZonePortal.DepositGasFloorNotMet.selector);
        portal.forceWithdraw{ gas: 600_000 }(asset, alice, 1, treasury);
        vm.stopPrank();
        assertEq(portal.depositCount(), countBefore);
    }

    /// @notice The portal's storage credits do not pay for the slots that an issuer action creates:
    ///         they would refund them after the gas floor has counted them. What the portal creates
    ///         later in the same transaction can be refunded again.
    /// @dev What the transaction pays is checked in tempo-evm by
    ///      `t17_portal_issuer_actions_pay_the_deposit_gas_floor`.
    function test_issuerActions_payForTheirSlots() public {
        // The first append restores the mode on its own, after its bootstrap writes.
        _forceWithdraw(alice, 1, treasury);
        vm.etch(issuer, type(ModeReadingIssuer).runtimeCode);
        bytes[2] memory calls = [
            abi.encodeCall(portal.distribute, (asset, cash, RATE, false, treasury)),
            abi.encodeCall(portal.forceWithdraw, (asset, alice, 1, bob))
        ];

        IStorageCredits credits = StdPrecompiles.STORAGE_CREDITS;
        vm.expectCall(
            address(credits), abi.encodeCall(credits.setMode, (IStorageCredits.Mode.Preserve)), 2
        );
        for (uint256 i; i < calls.length; ++i) {
            assertEq(
                uint8(ModeReadingIssuer(issuer).call(address(portal), calls[i])),
                uint8(IStorageCredits.Mode.Refund)
            );
        }
    }

    /// @notice An issuer action inside a callback would change the deposit queue hash, which is what
    ///         proves that a closed zone got its tokens back. This is checked before anything else,
    ///         and also after the callback made the deposit that it may return.
    function test_issuerActions_revertDuringWithdrawalCallback() public {
        vm.startPrank(admin);
        portal.setAccessMode(false);
        portal.setGatewayMode(false);
        vm.stopPrank();
        PortalCallingReceiver receiver = new PortalCallingReceiver();
        token1.grantRole(CORPORATE_ACTION_ROLE, address(receiver));
        token1.grantRole(FORCED_TRANSFER_ROLE, address(receiver));
        uint64 countBefore = portal.depositCount();

        // The last two name a token that is not enabled, and one where the caller has no role.
        bytes[4] memory calls = [
            abi.encodeCall(portal.distribute, (asset, cash, RATE, false, treasury)),
            abi.encodeCall(portal.forceWithdraw, (asset, alice, 1, treasury)),
            abi.encodeCall(portal.distribute, (anyone, cash, RATE, false, treasury)),
            abi.encodeCall(portal.forceWithdraw, (cash, alice, 1, treasury))
        ];
        for (uint256 i; i < calls.length; ++i) {
            bytes[] memory alone = new bytes[](1);
            alone[0] = calls[i];
            _withdrawToCaller(receiver, alone);
            assertEq(_balance(asset, address(receiver)), (i + 1) * 1e6, "delivered");
        }
        assertEq(portal.depositCount(), countBefore);

        vm.prank(address(receiver));
        token1.approve(address(portal), type(uint256).max);
        for (uint256 i; i < calls.length; ++i) {
            bytes[] memory afterDeposit = new bytes[](2);
            afterDeposit[0] = abi.encodeCall(
                portal.depositSymmetric, (asset, 1e6, SymmetricPayload("c0", "c1", "tag"), alice)
            );
            afterDeposit[1] = calls[i];
            _withdrawToCaller(receiver, afterDeposit);
            assertEq(portal.depositCount(), countBefore + i + 1, "only the deposit");
        }
    }

    /// @dev Withdraws 1e6 to the receiver, whose last call must fail as reentrant.
    function _withdrawToCaller(PortalCallingReceiver receiver, bytes[] memory calls) internal {
        Withdrawal memory w = _userWithdrawal(asset, address(receiver), 1e6);
        w.gasLimit = 3_000_000;
        w.callbackData = abi.encode(calls);
        _withdraw(w);
        assertEq(
            receiver.revertData(), abi.encodeWithSelector(IZonePortal.ReentrantWithdrawal.selector)
        );
    }

    /*//////////////////////////////////////////////////////////////
                               RECIPIENTS
    //////////////////////////////////////////////////////////////*/

    function test_issuerActions_rejectReservedRecipients() public {
        // A transfer to this virtual address would succeed and credit its registered master.
        address master = 0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266;
        vm.prank(master);
        bytes4 masterId =
            StdPrecompiles.ADDRESS_REGISTRY.registerVirtualMaster(bytes32(uint256(0xabf52baf)));
        address virtualAddress = address(
            bytes20(abi.encodePacked(masterId, bytes10(0xfdfdfdfdfdfdfdfdfdfd), bytes6(uint48(1))))
        );
        assertEq(StdPrecompiles.ADDRESS_REGISTRY.resolveRecipient(virtualAddress), master);
        address[11] memory recipients = [
            address(0),
            asset,
            0x20C0000000000000000000000000000000ABcDef, // the prefix of an unused token address
            StdPrecompiles.RECEIVE_POLICY_GUARD_ADDRESS,
            StdPrecompiles.TIP_FEE_MANAGER_ADDRESS,
            StdPrecompiles.STABLECOIN_DEX_ADDRESS,
            0x4d50500000000000000000000000000000000000, // TIP-1034 channel reserve
            address(portal),
            0x5ad0000000000000000000000000000000000063, // another zone's portal
            virtualAddress,
            _zoneDepositAddress(1)
        ];

        for (uint256 i; i < recipients.length; ++i) {
            _expectDistributeRevert(
                ITIP20.InvalidRecipient.selector, cash, RATE, false, recipients[i]
            );
            _expectDistributeRevert(
                ITIP20.InvalidRecipient.selector, address(0), 0, true, recipients[i]
            );
            vm.expectRevert(ITIP20.InvalidRecipient.selector);
            _forceWithdraw(alice, 1, recipients[i]);
        }
        assertEq(portal.depositCount(), 0);

        // No policy is needed to refuse them, so a cancelled asset refuses them too.
        _cancel();
        for (uint256 i; i < recipients.length; ++i) {
            vm.expectRevert(ITIP20.InvalidRecipient.selector);
            _forceWithdraw(alice, 1, recipients[i]);
        }
        assertEq(portal.depositCount(), 1);
    }

    /// @notice The recipient must be able to take every token the action can send it.
    function test_issuerActions_checkRecipientPolicies() public {
        bytes4 invalid = ITIP20.InvalidRecipient.selector;

        _block(token1, treasury);
        vm.expectRevert(invalid);
        _forceWithdraw(alice, 1, treasury);
        _expectDistributeRevert(invalid, address(0), 0, true, treasury);
        _expectDistributeRevert(invalid, cash, RATE, true, treasury);
        // Without a cancellation the asset never goes to the recipient.
        _distribute(cash, RATE, false, treasury);

        _block(token2, treasury);
        _expectDistributeRevert(invalid, cash, RATE, false, treasury);

        // The recipient's own receive policy counts too: it refuses every sender.
        vm.prank(bob);
        registry.setReceivePolicy(0, 1, address(0));
        vm.expectRevert(invalid);
        _forceWithdraw(alice, 1, bob);
        _expectDistributeRevert(invalid, cash, RATE, false, bob);
    }

    /*//////////////////////////////////////////////////////////////
                            CANCELLED ASSET
    //////////////////////////////////////////////////////////////*/

    function test_cancel_rejectsEveryDeposit() public {
        token1.mint(alice, 100e6);
        vm.prank(alice);
        token1.approve(address(portal), 100e6);
        assertTrue(portal.areDepositsActive(asset));
        _cancel();

        _assertDepositsCancelled();
        // The admin's switch neither hides the cancellation nor undoes it.
        vm.prank(admin);
        portal.pauseDeposits(asset);
        _assertDepositsCancelled();
        vm.prank(admin);
        portal.resumeDeposits(asset);
        _assertDepositsCancelled();

        assertEq(_balance(asset, alice), 100e6);
        assertTrue(portal.areDepositsActive(cash), "other tokens stay open");
    }

    function _assertDepositsCancelled() internal {
        assertFalse(portal.areDepositsActive(asset));
        bytes4 cancelled = IZonePortal.AssetCancelled.selector;

        vm.startPrank(alice);
        vm.expectRevert(cancelled);
        portal.deposit(asset, 10e6, 0, _depositPayload(alice, ""), alice);
        vm.expectRevert(cancelled);
        portal.depositEncrypted(asset, 10e6, 0, _depositPayload(alice, ""), alice);
        vm.expectRevert(cancelled);
        portal.depositSymmetric(asset, 10e6, SymmetricPayload("c0", "c1", "tag"), alice);
        vm.stopPrank();

        // TIP-1094: the token calls the portal after it moved the tokens.
        vm.prank(asset);
        vm.expectRevert(cancelled);
        portal.depositVirtual(alice, 10e6, _zoneDepositAddress(1), false, bytes32(0));
    }

    function test_cancel_refusesFurtherDistributions() public {
        _cancel();
        _expectDistributeRevert(IZonePortal.AssetCancelled.selector, cash, RATE, false, treasury);
        _expectDistributeRevert(IZonePortal.AssetCancelled.selector, address(0), 0, true, treasury);
    }

    /// @notice What already left the zone, and what the cancellation returns, still pays.
    function test_cancel_keepsPaying() public {
        vm.prank(admin);
        portal.setAllowedAccount(charlie, false);
        _withdraw(_payout(asset, charlie, 30e6, 0));
        assertEq(portal.refunds(asset, charlie), 30e6);
        _cancel();
        uint256 id = portal.depositCount();

        _withdraw(_userWithdrawal(asset, bob, 20e6));
        assertEq(_balance(asset, bob), 20e6);

        vm.prank(admin);
        portal.setAllowedAccount(charlie, true);
        vm.prank(charlie);
        assertEq(portal.claimRefund(asset), 30e6);
        assertEq(_balance(asset, charlie), 30e6);

        _withdraw(_payout(asset, treasury, HELD - 50e6, id));
        assertEq(_balance(asset, treasury), HELD - 50e6);
        assertEq(_balance(asset, address(portal)), 0);
    }

    /*//////////////////////////////////////////////////////////////
                             ISSUER PAYOUTS
    //////////////////////////////////////////////////////////////*/

    function _expectIssuerPayout(uint256 id, address token, uint128 amount, bool paid) internal {
        vm.expectEmit(address(portal));
        emit IZonePortal.IssuerPayout(id, token, treasury, amount, paid);
    }

    function _expectQueuedPaid(address token, uint256 index, uint128 paid, uint128 left) internal {
        vm.expectEmit(address(portal));
        emit IZonePortal.QueuedWithdrawalPaid(token, index, paid, left);
    }

    /// @dev Processes w and checks that no part of it counts as an issuer payout.
    function _withdrawWithoutIssuerPayout(Withdrawal memory w) internal {
        _settle(_one(w));
        vm.recordLogs();
        portal.processWithdrawals(_one(w), bytes32(0));
        Vm.Log[] memory logs = vm.getRecordedLogs();
        for (uint256 i; i < logs.length; ++i) {
            assertNotEq(logs[i].topics[0], IZonePortal.IssuerPayout.selector);
        }
        assertEq(portal.issuerPayouts(w.token, w.to), 0);
    }

    /// @notice A payout reaches an address without a zone role, in full, with the entry's number.
    function test_issuerPayout_paysExpectedAmount() public {
        _setBouncebackFee();
        uint256 id = _forceWithdraw(alice, 100e6, treasury);

        Withdrawal memory w = _payout(asset, treasury, 60e6, id);
        _settle(_one(w));
        vm.expectEmit(asset);
        emit ITIP20.TransferWithMemo(address(portal), treasury, 60e6, bytes32(id));
        _expectIssuerPayout(id, asset, 60e6, true);
        portal.processWithdrawals(_one(w), bytes32(0));
        assertEq(_expected(asset, treasury), 40e6);

        _withdraw(_payout(asset, treasury, 40e6, id));
        assertEq(_expected(asset, treasury), 0);
        assertEq(_balance(asset, treasury), 100e6);
        assertEq(_balance(asset, admin), 0, "no bounce-back fee");
        assertEq(portal.issuerPayouts(asset, treasury), 0);
        assertEq(portal.depositCount(), id, "nothing goes back to the zone");
    }

    /// @notice What issuer actions cannot send is an ordinary deposit refund: it costs the fee, and
    ///         a closed zone parks it for an account that has no role there.
    function test_issuerPayout_aboveExpectedIsDepositRefund() public {
        _setBouncebackFee();
        uint256 id = _forceWithdraw(alice, 100e6, treasury);

        _withdrawWithoutIssuerPayout(_payout(asset, treasury, 100e6 + 1, id));
        assertEq(portal.refunds(asset, treasury), 90e6 + 1);
        assertEq(_balance(asset, admin), 10e6);
        assertEq(_balance(asset, treasury), 0);
        assertEq(_expected(asset, treasury), 100e6, "only an issuer payout uses it up");

        // The amount is expected for one token and one recipient.
        token2.mint(address(portal), 100e6);
        _withdrawWithoutIssuerPayout(_payout(cash, treasury, 100e6, id));
        assertEq(portal.refunds(cash, treasury), 90e6);
        _withdrawWithoutIssuerPayout(_payout(asset, anyone, 100e6, id));
        assertEq(portal.refunds(asset, anyone), 90e6);

        // An account with a role gets the refund, without the memo.
        Withdrawal memory w = _payout(asset, bob, 100e6, id);
        _settle(_one(w));
        vm.expectEmit(address(portal));
        emit IZonePortal.DepositBounceBack(bob, asset, 90e6, 10e6);
        portal.processWithdrawals(_one(w), bytes32(0));
        assertEq(_balance(asset, bob), 90e6);
    }

    /// @notice Nor does a withdrawal limit let it through, also while the token cannot move at all.
    function test_issuerPayout_aboveExpectedUnderLimitIsDepositRefund() public {
        token1.mint(address(portal), HELD);
        _setLimit(asset, MAX, PERIOD);
        uint256 id = _forceWithdraw(alice, 100e6, treasury);
        _withdrawWithoutIssuerPayout(_payout(asset, treasury, 100e6 + 1, id));
        assertEq(portal.refunds(asset, treasury), 100e6 + 1);

        _pauseToken(token1);
        _withdrawWithoutIssuerPayout(_payout(asset, treasury, MAX + 1, id));
        assertEq(portal.refunds(asset, treasury), 1100e6 + 2);
        assertEq(_expected(asset, treasury), 100e6);
        (uint64 head, uint64 tail) = _queue(asset);
        assertEq(head, tail, "not queued");
    }

    /// @notice One base unit named for a payout opens no way out for anything else of that token.
    function test_issuerPayout_dustDistributionOpensNothing() public {
        // The issuer of cash distributes one unit of the asset, which it does not issue.
        token2.grantRole(CORPORATE_ACTION_ROLE, issuer);
        token2.mint(address(portal), 1);
        _fundIssuer(token1);
        vm.prank(issuer);
        uint256 id = portal.distribute(cash, asset, 1, false, treasury);
        assertEq(_expected(asset, treasury), 1);

        _withdrawWithoutIssuerPayout(_payout(asset, treasury, 2, id));
        assertEq(portal.refunds(asset, treasury), 2);
        assertEq(_balance(asset, treasury), 0);
    }

    /// @notice A recipient's own deposits and withdrawals are not issuer payouts.
    function test_issuerPayout_needsMemoAndNoSender() public {
        _setBouncebackFee();
        _forceWithdraw(alice, 200e6, bob);

        // A refund of bob's failed deposit carries no memo.
        _withdrawWithoutIssuerPayout(_payout(asset, bob, 100e6, 0));
        assertEq(_balance(asset, bob), 90e6);

        // A user's withdrawal to bob has a sender, whatever memo it carries.
        Withdrawal memory w = _userWithdrawal(asset, bob, 5e6);
        w.memo = bytes32(uint256(1));
        _withdrawWithoutIssuerPayout(w);
        assertEq(_balance(asset, bob), 95e6);
        assertEq(_expected(asset, bob), 200e6);
    }

    /// @notice A payout above the limit is sent in installments, each with the memo and no fee.
    function test_issuerPayout_overLimitIsPaidInInstallments() public {
        _setBouncebackFee();
        token1.mint(address(portal), 2000e6);
        _setLimit(asset, MAX, PERIOD);
        uint256 id = _forceWithdraw(alice, 3000e6, treasury);

        // Within the capacity it is paid at once and charged.
        _withdraw(_payout(asset, treasury, 400e6, id));
        assertEq(_available(asset), 600e6);

        Withdrawal memory w = _payout(asset, treasury, 1700e6, id);
        _settle(_one(w));
        vm.expectEmit(address(portal));
        emit IZonePortal.WithdrawalQueued(asset, 0, treasury, 1700e6, 0, 0);
        portal.processWithdrawals(_one(w), bytes32(0));
        assertEq(_expected(asset, treasury), 900e6, "charged once, when it was classified");
        assertEq(_available(asset), 600e6);
        QueuedWithdrawal memory record = portal.queuedWithdrawalAt(asset, 0);
        assertEq(record.to, treasury);
        assertEq(record.fallbackNonce, 0);
        assertEq(record.senderTag, 0);
        assertEq(record.remaining, 1700e6);
        assertEq(record.memo, bytes32(id));
        assertEq(_drain(asset), 0, "waits for a full installment");

        _skip(PERIOD);
        vm.expectEmit(asset);
        emit ITIP20.TransferWithMemo(address(portal), treasury, MAX, bytes32(id));
        _expectIssuerPayout(id, asset, MAX, true);
        _expectQueuedPaid(asset, 0, MAX, 700e6);
        assertEq(_drain(asset), 0);

        _skip(PERIOD);
        _expectIssuerPayout(id, asset, 700e6, true);
        _expectQueuedPaid(asset, 0, 700e6, 0);
        assertEq(_drain(asset), 1);

        assertEq(_balance(asset, treasury), 2100e6);
        assertEq(_balance(asset, admin), 0);
        assertEq(_available(asset), 300e6);
        assertEq(_expected(asset, treasury), 900e6);
        assertEq(portal.issuerPayouts(asset, treasury), 0);
        assertEq(portal.depositCount(), id);
    }

    /// @notice Issuer payouts and user withdrawals are paid in the order the zone sent them.
    function test_issuerPayout_keepsItsPlaceInQueue() public {
        token1.mint(address(portal), 2000e6);
        _setLimit(asset, MAX, PERIOD);
        uint256 id = _forceWithdraw(alice, 5e6, treasury);

        Withdrawal[] memory ws = new Withdrawal[](3);
        ws[0] = _userWithdrawal(asset, bob, 1500e6);
        ws[1] = _payout(asset, treasury, 5e6, id);
        ws[2] = _userWithdrawal(asset, charlie, 1000e6);
        _settle(ws);
        portal.processWithdrawals(ws, bytes32(0));
        // The capacity would cover the payout, but it does not overtake.
        assertEq(_available(asset), MAX);
        (uint64 head, uint64 tail) = _queue(asset);
        assertEq(tail - head, 3);

        assertEq(_drain(asset), 0);
        _skip(PERIOD);
        assertEq(_drain(asset), 2);
        assertEq(_balance(asset, bob), 1500e6);
        assertEq(_balance(asset, treasury), 5e6);
        assertEq(_balance(asset, charlie), 0, "behind the payout");
        assertEq(portal.issuerPayouts(asset, treasury), 0, "only a failed payout is owed");
    }

    /// @notice In the queue as well, only an expected payout keeps its memo.
    function test_issuerPayout_aboveExpectedIsQueuedAsDepositRefund() public {
        _setBouncebackFee();
        token1.mint(address(portal), 2000e6);
        _setLimit(asset, MAX, PERIOD);
        uint256 id = _forceWithdraw(alice, 1200e6 - 1, treasury);

        _withdraw(_payout(asset, treasury, 1200e6, id));
        assertEq(portal.queuedWithdrawalAt(asset, 0).memo, 0);
        assertEq(_drain(asset), 1);
        assertEq(portal.refunds(asset, treasury), 1190e6);
        assertEq(_balance(asset, admin), 10e6);
        assertEq(_expected(asset, treasury), 1200e6 - 1);
        assertEq(portal.issuerPayouts(asset, treasury), 0);
    }

    /// @notice A zone cannot get a forged payout past its access rules by sending more than the
    ///         limit, so that it is paid from the queue.
    function test_issuerPayout_forgedOverLimitIsNotPaidFromQueue() public {
        _setLimit(asset, 100e6, 1e6);
        assertFalse(portal.hasRole(anyone, Role.Account));

        _withdraw(_payout(asset, anyone, 101e6, 1));
        assertEq(portal.queuedWithdrawalAt(asset, 0).memo, 0);
        _drain(asset);
        _skip(1e6);
        _drain(asset);

        assertEq(portal.refunds(asset, anyone), 101e6);
        assertEq(portal.issuerPayouts(asset, anyone), 0);
        assertEq(_balance(asset, anyone), 0);
        assertEq(_balance(asset, address(portal)), HELD);
        (uint64 head, uint64 tail) = _queue(asset);
        assertEq(head, tail);
    }

    /// @notice A payout that fails on Tempo waits without blocking the withdrawals behind it.
    function test_issuerPayout_failureNeverBlocksBatch() public {
        _setLimit(asset, MAX, PERIOD);
        uint256 id = _distribute(cash, RATE, true, treasury);
        _block(token1, treasury);

        Withdrawal[] memory ws = new Withdrawal[](3);
        ws[0] = _payout(asset, treasury, 100e6, id);
        ws[1] = _payout(cash, treasury, 20e6, id);
        ws[2] = _userWithdrawal(asset, bob, 10e6);
        _settle(ws);
        _expectIssuerPayout(id, asset, 100e6, false);
        _expectIssuerPayout(id, cash, 20e6, true);
        portal.processWithdrawals(ws, bytes32(0));

        assertEq(portal.issuerPayouts(asset, treasury), 100e6);
        assertEq(portal.refunds(asset, treasury), 0);
        assertEq(_balance(cash, treasury), 20e6);
        assertEq(_balance(asset, bob), 10e6);
        assertEq(_available(asset), MAX - 10e6, "a failed payout takes no capacity");
        assertEq(portal.depositCount(), id, "nothing goes back to the zone");
        _assertExpected(HELD - 100e6, FUNDING - 20e6);

        // The claim fails while the policy refuses the recipient, and keeps the debt.
        vm.expectRevert(IZonePortal.CallbackRejected.selector);
        _claim(asset);
        assertEq(portal.issuerPayouts(asset, treasury), 100e6);
        assertEq(_available(asset), MAX - 10e6);

        token1.changeTransferPolicyId(1);
        assertEq(_claim(asset), 100e6);
        assertEq(_balance(asset, treasury), 100e6);
    }

    /// @notice An installment that fails parks the rest, and the amounts still add up.
    function test_issuerPayout_failedInstallmentParksRest() public {
        token1.mint(address(portal), 2000e6);
        _setLimit(asset, MAX, PERIOD);
        uint256 id = _forceWithdraw(alice, 2700e6, treasury);
        _withdraw(_payout(asset, treasury, 2700e6, id));
        assertEq(_drain(asset), 0);
        assertEq(_balance(asset, treasury), MAX);

        _block(token1, treasury);
        assertEq(_drain(asset), 0, "a refused recipient waits for its turn too");
        _skip(PERIOD);
        _expectIssuerPayout(id, asset, 1700e6, false);
        _expectQueuedPaid(asset, 0, 0, 0);
        assertEq(_drain(asset), 1);
        assertEq(portal.issuerPayouts(asset, treasury), 1700e6);
        assertEq(_available(asset), MAX, "a failed payout takes no capacity");
        assertEq(portal.depositCount(), id, "nothing goes back to the zone");
    }

    /// @notice While no transfer of the token can succeed, payouts are parked without waiting.
    function test_issuerPayout_pausedTokenParks() public {
        token1.mint(address(portal), 2000e6);
        _setLimit(asset, MAX, PERIOD);
        uint256 id = _forceWithdraw(alice, 3000e6, treasury);
        _withdraw(_payout(asset, treasury, 1500e6, id));
        _pauseToken(token1);

        _expectIssuerPayout(id, asset, 1500e6, false);
        _expectQueuedPaid(asset, 0, 0, 0);
        assertEq(_drain(asset), 1);

        // Neither the limit nor the pause makes a new payout wait in the queue.
        Withdrawal memory w = _payout(asset, treasury, 1100e6, id);
        _settle(_one(w));
        _expectIssuerPayout(id, asset, 1100e6, false);
        portal.processWithdrawals(_one(w), bytes32(0));
        (uint64 head, uint64 tail) = _queue(asset);
        assertEq(head, tail);
        assertEq(portal.issuerPayouts(asset, treasury), 2600e6);
        assertEq(_available(asset), MAX);
        vm.expectRevert(IZonePortal.CallbackRejected.selector);
        _claim(asset);
        _unpauseToken(token1);

        // A claim pays what the limit allows and leaves the rest owed.
        vm.expectEmit(address(portal));
        emit IZonePortal.IssuerPayoutClaimed(asset, treasury, MAX);
        assertEq(_claim(asset), MAX);
        assertEq(_claim(asset), 0, "no capacity left");
        assertEq(portal.issuerPayouts(asset, treasury), 1600e6);
        _skip(PERIOD / 2);
        assertEq(_claim(asset), 500e6);
        assertEq(_available(asset), 0);

        // Queued records come first.
        _withdraw(_userWithdrawal(asset, bob, 100e6));
        _skip(PERIOD);
        assertEq(_claim(asset), 0);
        assertEq(_drain(asset), 1);
        assertEq(_claim(asset), 900e6);

        _setLimit(asset, 0, 0);
        assertEq(_claim(asset), 200e6);
        assertEq(portal.issuerPayouts(asset, treasury), 0);
        assertEq(_balance(asset, treasury), 2600e6);
        assertEq(_balance(asset, anyone), 0, "the caller gets nothing");
    }

    function test_claimIssuerPayout_withoutDebt() public {
        vm.expectEmit(address(portal));
        emit IZonePortal.IssuerPayoutClaimed(asset, treasury, 0);
        assertEq(_claim(asset), 0);
    }

    function test_claimIssuerPayout_revertsWhilePortalIsPaused() public {
        vm.prank(admin);
        portal.pause();
        vm.expectRevert(IZonePortal.PortalIsPaused.selector);
        _claim(asset);
    }

    /*//////////////////////////////////////////////////////////////
                                STORAGE
    //////////////////////////////////////////////////////////////*/

    function _actionsSlot(address token) internal pure returns (bytes32) {
        return keccak256(abi.encode(token, ISSUER_ACTIONS_SLOT));
    }

    /// @notice Other clients read these slots, and a later runtime inherits them.
    function test_storage_issuerActionSlots() public {
        address other = _newPayoutToken("other");
        _distribute(cash, RATE, false, treasury);
        _distribute(other, RATE, false, treasury);
        bytes32 actions = _actionsSlot(asset);
        assertEq(_word(actions), 2 << 8, "count");
        for (uint256 i; i < 2; ++i) {
            bytes32 slot = keccak256(abi.encode(i == 0 ? cash : other, uint256(actions) + 1));
            assertEq(_word(slot), 1, "payout token");
        }

        // The token that an asset is cancelled for is not counted.
        address last = _newPayoutToken("last");
        uint256 id = _distribute(last, RATE, true, treasury);
        assertEq(_word(actions), 1 | (2 << 8), "cancelled, count");
        assertEq(_word(keccak256(abi.encode(last, uint256(actions) + 1))), 0);

        _pauseToken(token1);
        _withdraw(_payout(asset, treasury, 5e6, id));
        assertEq(
            _word(_payeeSlot(asset, treasury)),
            (HELD - 5e6) | (uint256(5e6) << 128),
            "expected, owed"
        );
        assertEq(_word(_payeeSlot(cash, treasury)), FUNDING);
    }

}
