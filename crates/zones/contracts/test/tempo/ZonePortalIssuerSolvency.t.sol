// SPDX-License-Identifier: MIT
pragma solidity ^0.8.13;

import { DepositType, IZonePortal, Withdrawal } from "../../src/runtime/interfaces/IZone.sol";
import { IssuerActionsTestBase } from "./ZonePortalIssuerActions.t.sol";
import { Vm } from "forge-std/Vm.sol";
import { ITIP20Token } from "tempo-std/interfaces/ITIP20.sol";

/// @notice Random sequences of everything that moves tokens into or out of a portal with TIP-1126
///         issuer actions, next to a model of what its zone owes. After every step the portal holds
///         exactly what is owed, and what an honest zone sends for an issuer action always counts as
///         an issuer payout.
contract ZonePortalIssuerSolvencyTest is IssuerActionsTestBase {

    uint256 internal constant STEPS = 160;

    /// @dev What a random run must reach to mean something.
    enum Path {
        Distributed,
        Cancelled,
        Forced,
        Paid,
        Queued,
        Parked,
        Claimed
    }

    /// @dev A deposit queue entry the zone has not applied yet. Fields its kind does not use are 0.
    struct Entry {
        DepositType kind;
        uint256 id;
        address token;
        address to;
        uint256 amount;
        address payoutToken;
        uint256 rate;
        uint256 funding;
        bool cancelAsset;
    }

    /// @dev Where the zone side owes a token.
    struct ZoneDebt {
        uint256 queued; // in entries
        uint256 supply;
        uint256 parked; // returned withdrawals it could not mint again
        uint256 sent; // in withdrawals the portal has not processed
    }

    address[3] internal tokens;
    address[4] internal payees;
    uint256 internal random;

    Entry[] internal entries;
    uint256 internal applied;
    Withdrawal[] internal withdrawals;
    uint256 internal processed;

    mapping(address token => ZoneDebt) internal zoneDebts;
    mapping(address token => bool) internal cancelledInZone;
    mapping(address token => bool) internal pausedTokens;
    mapping(address token => mapping(address payee => uint256)) internal issuerExpected;
    mapping(Path => uint256 count) internal reached;

    function setUp() public override {
        super.setUp();
        tokens = [asset, cash, _newPayoutToken("third")];
        payees = [treasury, address(0x7EA6), anyone, bob];
        for (uint256 i; i < tokens.length; ++i) {
            ITIP20Token token = ITIP20Token(tokens[i]);
            token.grantRole(CORPORATE_ACTION_ROLE, issuer);
            token.grantRole(FORCED_TRANSFER_ROLE, issuer);
            token.grantRole(BURN_AT_ROLE, issuer);
            token.grantRole(_PAUSE_ROLE, address(this));
            token.grantRole(_UNPAUSE_ROLE, address(this));
        }
        _fundIssuer(token1);
        zoneDebts[asset].supply = HELD;
        _setBouncebackFee();
    }

    function testFuzz_portalHoldsWhatIsOwed(uint256 seed) public {
        _run(seed);
    }

    /// @notice The random steps reach every path, so the runs above show something.
    function test_portalHoldsWhatIsOwed_reachesEveryPath() public {
        uint256 start = vm.snapshotState();
        uint256[] memory total = new uint256[](uint256(type(Path).max) + 1);
        for (uint256 seed; seed < 3; ++seed) {
            _run(seed);
            for (uint256 i; i < total.length; ++i) {
                total[i] += reached[Path(i)];
            }
            vm.revertToState(start);
        }
        for (uint256 i; i < total.length; ++i) {
            assertGt(total[i], 0, vm.toString(i));
        }
    }

    /// @notice A zone may send whatever it likes. While the zone is closed, an account without a role
    ///         gets nothing unless an issuer named it, and then no more than was named.
    function testFuzz_forgedPayoutsStayWithinNamedAmount(uint256 seed, bool limited) public {
        random = seed;
        address attacker = address(0xA77AC);
        token1.mint(address(portal), 50_000e6);
        token2.mint(address(portal), 50_000e6);
        if (limited) {
            _setLimit(asset, 100e6, PERIOD);
            _setLimit(cash, 100e6, PERIOD);
        }

        uint256 named;
        for (uint256 i; i < 60; ++i) {
            uint256 action = _random(6);
            if (action == 0) {
                uint256 amount = _random(300e6) + 1;
                _forceWithdraw(alice, amount, treasury);
                named += amount;
            } else if (action == 1) {
                _skip(_random(2500));
                _drain(asset);
                _drain(cash);
            } else {
                address token = _random(2) == 0 ? asset : cash;
                address to = _random(2) == 0 ? attacker : treasury;
                _withdraw(_payout(token, to, uint128(_random(400e6)), _random(3)));
            }

            vm.expectRevert(
                abi.encodeWithSelector(IZonePortal.AccountNotAllowed.selector, attacker)
            );
            vm.prank(attacker);
            portal.claimRefund(asset);
            portal.claimIssuerPayout(asset, attacker);
            portal.claimIssuerPayout(cash, attacker);
            portal.claimIssuerPayout(asset, treasury);
            assertEq(_balance(asset, attacker), 0);
            assertEq(_balance(cash, attacker), 0);
            assertEq(_balance(cash, treasury), 0);
            assertLe(_balance(asset, treasury), named);
        }
    }

    /*//////////////////////////////////////////////////////////////
                                  RUN
    //////////////////////////////////////////////////////////////*/

    function _random(uint256 bound_) internal returns (uint256) {
        random = uint256(keccak256(abi.encode(random)));
        return random % bound_;
    }

    function _run(uint256 seed) internal {
        random = seed;
        for (uint256 i; i < STEPS; ++i) {
            _step();
            _check();
        }
        _finish();
    }

    function _step() internal {
        address token = tokens[_random(tokens.length)];
        address to = payees[_random(payees.length)];
        uint256 action = _random(16);
        if (action < 2) {
            _depositTo(token);
        } else if (action < 4) {
            _distributeAny(token, to);
        } else if (action < 5) {
            _forceWithdrawAny(token, to);
        } else if (action < 7) {
            _withdrawFromZone(token, to);
        } else if (action < 8) {
            _refundInZone(token, to);
        } else if (action < 10) {
            for (uint256 n = _random(4); n != 0 && applied < entries.length; --n) {
                _applyEntry();
            }
        } else if (action < 12) {
            _process();
        } else if (action < 13) {
            _skip(_random(1500));
            for (uint256 i; i < tokens.length; ++i) {
                _drainAndRead(tokens[i]);
            }
        } else if (action < 14) {
            _claimBoth(token, to);
        } else if (action < 15) {
            uint128 maxAmount = [uint128(0), 100e6, 1000e6][_random(3)];
            _setLimit(token, maxAmount, maxAmount == 0 ? 0 : PERIOD);
        } else {
            _changeToken(ITIP20Token(token), to);
        }
    }

    function _check() internal view {
        for (uint256 i; i < tokens.length; ++i) {
            address token = tokens[i];
            ZoneDebt memory debt = zoneDebts[token];
            uint256 owed = debt.queued + debt.supply + debt.parked + debt.sent;
            (uint64 head, uint64 tail) = _queue(token);
            for (uint64 index = head; index < tail; ++index) {
                owed += portal.queuedWithdrawalAt(token, index).remaining;
            }
            for (uint256 k; k < payees.length; ++k) {
                owed += portal.refunds(token, payees[k]) + portal.issuerPayouts(token, payees[k]);
                assertEq(_expected(token, payees[k]), issuerExpected[token][payees[k]], "expected");
            }
            assertEq(_balance(token, address(portal)), owed, "owed");
        }
    }

    /// @dev Once every token moves freely again, no payout stays behind.
    function _finish() internal {
        for (uint256 i; i < tokens.length; ++i) {
            if (pausedTokens[tokens[i]]) ITIP20Token(tokens[i]).unpause();
            ITIP20Token(tokens[i]).changeTransferPolicyId(1);
            _setLimit(tokens[i], 0, 0);
        }
        while (applied < entries.length || processed < withdrawals.length) {
            while (applied < entries.length) {
                _applyEntry();
            }
            _process();
            _check();
        }
        for (uint256 i; i < tokens.length; ++i) {
            address token = tokens[i];
            (uint64 head, uint64 tail) = _queue(token);
            while (head != tail) {
                _drainAndRead(token);
                (head, tail) = _queue(token);
            }
            for (uint256 k; k < payees.length; ++k) {
                if (portal.claimIssuerPayout(token, payees[k]) != 0) ++reached[Path.Claimed];
                assertEq(portal.issuerPayouts(token, payees[k]), 0, "still owed");
            }
        }
        _check();
    }

    /*//////////////////////////////////////////////////////////////
                                 TEMPO
    //////////////////////////////////////////////////////////////*/

    /// @dev Reduced to the tokens a deposit brings and the entry it leaves.
    function _depositTo(address token) internal {
        if (portal.isAssetCancelled(token) || pausedTokens[token]) return;
        uint256 amount = _random(2000e6) + 1;
        try ITIP20Token(token).mint(address(portal), amount) {
            _queueTokens(DepositType.Deposit, token, amount);
        } catch { }
    }

    /// @dev Reverts, among others, for a cancelled asset, a blocked recipient and a paused payout
    ///      token.
    function _distributeAny(address token, address to) internal {
        address payoutToken = tokens[_random(tokens.length)];
        uint256 rate = [uint256(1), 0.05e18, uint256(1e18) / 7, 1e18, 3e18 + 1][_random(5)];
        bool cancelAsset = _random(9) == 0;
        if (cancelAsset && _random(3) == 0) {
            rate = 0;
            payoutToken = address(0);
        }
        uint256 held = _balance(token, address(portal));
        uint256 funding = rate == 0 ? 0 : _balance(payoutToken, address(portal));

        vm.prank(issuer);
        try portal.distribute(token, payoutToken, rate, cancelAsset, to) returns (uint256 id) {
            if (rate != 0) funding = _balance(payoutToken, address(portal)) - funding;
            zoneDebts[payoutToken].queued += funding;
            issuerExpected[payoutToken][to] += funding;
            if (cancelAsset) issuerExpected[token][to] += held;
            Entry memory entry;
            entry.kind = DepositType.Distribution;
            entry.id = id;
            entry.token = token;
            entry.to = to;
            entry.payoutToken = payoutToken;
            entry.rate = rate;
            entry.funding = funding;
            entry.cancelAsset = cancelAsset;
            entries.push(entry);
            ++reached[cancelAsset ? Path.Cancelled : Path.Distributed];
        } catch { }
    }

    function _forceWithdrawAny(address token, address to) internal {
        uint256 amount = [uint256(1), 50e6, 3000e6, type(uint256).max][_random(4)];
        uint256 held = _balance(token, address(portal));

        vm.prank(issuer);
        try portal.forceWithdraw(token, alice, amount, to) returns (uint256 id) {
            issuerExpected[token][to] += amount < held ? amount : held;
            Entry memory entry;
            entry.kind = DepositType.ForcedWithdrawal;
            entry.id = id;
            entry.token = token;
            entry.to = to;
            entry.amount = amount;
            entries.push(entry);
            ++reached[Path.Forced];
        } catch { }
    }

    /// @dev Settles up to six of the withdrawals that the zone sent.
    function _process() internal {
        uint256 count = withdrawals.length - processed;
        if (count == 0) return;
        if (count > 6) count = 6;
        Withdrawal[] memory ws = new Withdrawal[](count);
        for (uint256 i; i < count; ++i) {
            Withdrawal memory w = withdrawals[processed++];
            zoneDebts[w.token].sent -= w.amount;
            if (w.fallbackNonce == 0 && w.memo != 0) {
                assertLe(w.amount, issuerExpected[w.token][w.to], "an honest payout fits");
                issuerExpected[w.token][w.to] -= w.amount;
            }
            ws[i] = w;
        }
        _settle(ws);
        vm.recordLogs();
        portal.processWithdrawals(ws, bytes32(0));
        _readLogs();
    }

    function _drainAndRead(address token) internal {
        vm.recordLogs();
        _drain(token);
        _readLogs();
    }

    /// @dev Takes over the withdrawals that go back to the zone.
    function _readLogs() internal {
        Vm.Log[] memory logs = vm.getRecordedLogs();
        for (uint256 i; i < logs.length; ++i) {
            bytes32 topic = logs[i].topics[0];
            if (topic == IZonePortal.WithdrawalBounceBack.selector) {
                (address token, uint128 amount,) =
                    abi.decode(logs[i].data, (address, uint128, uint64));
                _queueTokens(DepositType.WithdrawalBounceBack, token, amount);
            } else if (topic == IZonePortal.WithdrawalQueued.selector) {
                ++reached[Path.Queued];
            } else if (topic == IZonePortal.IssuerPayout.selector) {
                (, bool paid) = abi.decode(logs[i].data, (uint128, bool));
                ++reached[paid ? Path.Paid : Path.Parked];
            }
        }
    }

    function _queueTokens(DepositType kind, address token, uint256 amount) internal {
        zoneDebts[token].queued += amount;
        Entry memory entry;
        entry.kind = kind;
        entry.token = token;
        entry.amount = amount;
        entries.push(entry);
    }

    /// @dev Reverts while `to` cannot receive token, and for a refund without a role in the zone.
    function _claimBoth(address token, address to) internal {
        try portal.claimIssuerPayout(token, to) returns (uint128 amount) {
            if (amount != 0) ++reached[Path.Claimed];
        } catch { }
        vm.prank(to);
        try portal.claimRefund(token) { } catch { }
    }

    /// @dev Pauses token, or changes whom its transfer policy refuses: the recipient, the portal or
    ///      nobody.
    function _changeToken(ITIP20Token token, address to) internal {
        uint256 change = _random(5);
        if (change == 0) {
            bool paused = pausedTokens[address(token)];
            if (paused) token.unpause();
            else token.pause();
            pausedTokens[address(token)] = !paused;
        } else if (change == 1) {
            _block(token, to);
        } else if (change == 2 && _random(3) == 0) {
            _block(token, address(portal));
        } else {
            token.changeTransferPolicyId(1);
        }
    }

    /*//////////////////////////////////////////////////////////////
                                  ZONE
    //////////////////////////////////////////////////////////////*/

    function _applyEntry() internal {
        Entry memory entry = entries[applied++];
        ZoneDebt storage debt = zoneDebts[entry.token];
        if (entry.kind == DepositType.Distribution) {
            _applyDistribution(entry);
        } else if (entry.kind == DepositType.ForcedWithdrawal) {
            _applyForcedWithdrawal(entry);
        } else {
            debt.queued -= entry.amount;
            if (entry.kind == DepositType.Deposit) {
                assertFalse(cancelledInZone[entry.token], "deposit behind a cancellation");
                debt.supply += entry.amount;
            } else if (cancelledInZone[entry.token] || _random(4) == 0) {
                debt.parked += entry.amount;
            } else {
                debt.supply += entry.amount;
            }
        }
    }

    function _applyDistribution(Entry memory entry) internal {
        ZoneDebt storage debt = zoneDebts[entry.token];
        zoneDebts[entry.payoutToken].queued -= entry.funding;
        // A failed entry returns all of its funding, and leaves an asset it should cancel alive.
        if (_random(10) == 0) {
            _send(entry.payoutToken, entry.to, entry.funding, entry.id);
            return;
        }
        uint256 paid = (entry.rate * debt.supply + 1e18 - 1) / 1e18;
        assertLe(paid, entry.funding, "the funding covers the supply");
        zoneDebts[entry.payoutToken].supply += paid;
        _send(entry.payoutToken, entry.to, entry.funding - paid, entry.id);
        if (entry.cancelAsset) {
            _send(entry.token, entry.to, debt.supply, entry.id);
            debt.supply = 0;
            cancelledInZone[entry.token] = true;
        }
    }

    function _applyForcedWithdrawal(Entry memory entry) internal {
        if (cancelledInZone[entry.token]) return;
        ZoneDebt storage debt = zoneDebts[entry.token];
        // The account holds the whole supply or a part of it.
        uint256 burned = debt.supply;
        if (burned != 0 && _random(2) == 0) burned = _random(burned) + 1;
        if (burned > entry.amount) burned = entry.amount;
        uint256 unparked = entry.amount - burned;
        if (unparked > debt.parked) unparked = debt.parked;
        debt.supply -= burned;
        debt.parked -= unparked;
        _send(entry.token, entry.to, burned + unparked, entry.id);
    }

    /// @dev A user's withdrawal, sometimes with a memo that looks like an action's number.
    function _withdrawFromZone(address token, address to) internal {
        ZoneDebt storage debt = zoneDebts[token];
        if (debt.supply == 0) return;
        uint256 amount = _random(debt.supply) + 1;
        debt.supply -= amount;
        debt.sent += amount;
        Withdrawal memory w = _userWithdrawal(token, to, uint128(amount));
        if (_random(2) == 0) w.memo = bytes32(_random(5));
        withdrawals.push(w);
    }

    /// @dev A deposit that fails in the zone, or a parked amount claimed after a cancellation.
    function _refundInZone(address token, address to) internal {
        ZoneDebt storage debt = zoneDebts[token];
        uint256 available = cancelledInZone[token] ? debt.parked : debt.supply;
        if (available == 0) return;
        uint256 amount = _random(available) + 1;
        if (cancelledInZone[token]) debt.parked -= amount;
        else debt.supply -= amount;
        _send(token, to, amount, 0);
    }

    /// @dev A withdrawal by the zone itself: for issuer action `id`, or with 0 a refund.
    function _send(address token, address to, uint256 amount, uint256 id) internal {
        if (amount == 0) return;
        zoneDebts[token].sent += amount;
        withdrawals.push(_payout(token, to, uint128(amount), id));
    }

}
