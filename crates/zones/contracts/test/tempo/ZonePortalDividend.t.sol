// SPDX-License-Identifier: MIT
pragma solidity ^0.8.13;

import { Withdrawal } from "../../src/runtime/interfaces/IZone.sol";
import { IssuerActionsTestBase } from "./ZonePortalIssuerActions.t.sol";

/// @notice The dividend procedure of TIP-1126 pays for every unit of the asset exactly once, wherever
///         it is at the end of the block of `distribute`: on Tempo, in the zone, or in motion between
///         them. The zone and the bookkeeping of the issuer are models, the portal and the tokens are
///         real.
contract ZonePortalDividendTest is IssuerActionsTestBase {

    enum Kind {
        Deposit,
        Return,
        ForcedWithdrawal,
        Distribution
    }

    /// @dev A deposit queue entry that the zone has not applied yet.
    struct Entry {
        Kind kind;
        uint256 holder;
        uint256 amount;
        /// @dev Who gets what a forced withdrawal takes.
        uint256 to;
        /// @dev The number of an issuer's entry in the portal.
        uint256 id;
    }

    /// @dev A withdrawal of the asset, the refund of a deposit that the zone refused, or what a
    ///      forced withdrawal took. `from` owns what the portal returns to the zone.
    struct Sent {
        uint256 from;
        uint256 to;
        uint256 unpaid;
        /// @dev What the issuer pays `to` for from the refund of the distribution.
        uint256 inMotion;
        /// @dev What it pays `from` for, because it came back after the distribution.
        uint256 returned;
    }

    address[3] internal holders;
    uint256[3] internal owned;
    uint256[3] internal inZone;
    /// @dev Returned withdrawals that the zone could not credit.
    uint256[3] internal parked;
    /// @dev What the procedure pays each holder, at one unit of cash for each unit of the asset, and
    ///      how much of that comes from the refund.
    uint256[3] internal dividend;
    uint256 internal paidFromRefund;
    /// @dev Units in the portal that belong to no holder: withdrawal fees and direct transfers.
    uint256 internal unowned = 7e6;

    Entry[] internal entries;
    uint256 internal applied;
    /// @dev What the zone sent, in order. The refund of the distribution is one of them.
    Withdrawal[] internal withdrawals;
    Sent[] internal sent;
    uint256 internal settled;
    uint256 internal processed;
    /// @dev Indices of the withdrawals in the asset's own queue.
    uint256[] internal queued;
    uint256 internal queuedHead;

    bool internal paused;
    bool internal distributed;
    bool internal blockEnded;
    bool internal recorded;
    uint256 internal refundIndex;
    uint256 internal random;

    function setUp() public override {
        super.setUp();
        holders = [alice, bob, charlie];
        inZone = [uint256(500e6), 300e6, 200e6];
        for (uint256 h; h < holders.length; ++h) {
            token1.mint(holders[h], 100e6);
            owned[h] = inZone[h] + 100e6;
        }
        token1.mint(address(portal), unowned);
        token1.grantRole(_PAUSE_ROLE, address(this));
        _setLimit(asset, 100e6, PERIOD);
    }

    function testFuzz_dividend_paysForEveryUnitOnce(uint256 seed) public {
        random = seed;
        for (uint256 i; i < 80; ++i) {
            _step();
        }

        // The block of the distribution.
        for (uint256 i; i < 6; ++i) {
            _stepOnTempo();
        }
        uint256 held = _balance(asset, address(portal));
        uint256 id = _distribute(cash, 1e18, false, treasury);
        entries.push(Entry(Kind.Distribution, 0, held, 0, id));
        distributed = true;
        for (uint256 i; i < 6; ++i) {
            _stepOnTempo();
        }
        for (uint256 h; h < holders.length; ++h) {
            uint256 unclaimed =
                portal.refunds(asset, holders[h]) + portal.issuerPayouts(asset, holders[h]);
            dividend[h] = _balance(asset, holders[h]) + unclaimed;
            paidFromRefund += unclaimed;
        }
        blockEnded = true;

        for (uint256 i; i < 40; ++i) {
            _step();
        }
        while (!recorded) {
            _applyEntry();
        }
        while (settled <= refundIndex) {
            _settleNext();
        }
        while (processed <= refundIndex) {
            _processNext();
        }

        for (uint256 i; i < refundIndex; ++i) {
            dividend[sent[i].to] += sent[i].inMotion;
            dividend[sent[i].from] += sent[i].returned;
            paidFromRefund += sent[i].inMotion + sent[i].returned;
        }
        for (uint256 h; h < holders.length; ++h) {
            assertEq(dividend[h], owned[h]);
        }
        // The refund covers its part, and what belongs to nobody stays with the issuer.
        assertGe(_balance(cash, treasury), paidFromRefund + unowned);
    }

    function _random(uint256 bound_) internal returns (uint256) {
        random = uint256(keccak256(abi.encode(random)));
        return random % bound_;
    }

    function _step() internal {
        uint256 action = _random(12);
        if (action < 5) {
            _stepOnTempo();
        } else if (action < 7) {
            _withdrawFromZone(_random(holders.length));
        } else if (action < 9) {
            _applyEntry();
        } else if (action < 11) {
            _settleNext();
        } else {
            _skip(_random(PERIOD));
        }
    }

    /// @dev Everything that can happen inside the block of the distribution.
    function _stepOnTempo() internal {
        uint256 action = _random(20);
        uint256 h = _random(holders.length);
        if (action == 0 && !paused && !distributed) {
            // Lock with a pause. Without one, portals go on paying as they do under a policy.
            token1.pause();
            paused = true;
        } else if (action < 5) {
            _deposit(h);
        } else if (action < 13) {
            _processNext();
        } else if (action < 17) {
            _drainNext();
        } else if (action < 18) {
            uint256 amount = _random(300e6);
            uint256 to = _random(holders.length);
            uint256 id = _forceWithdraw(holders[h], amount, holders[to]);
            entries.push(Entry(Kind.ForcedWithdrawal, h, amount, to, id));
        } else if (!paused) {
            vm.prank(holders[h]);
            portal.claimRefund(asset);
            portal.claimIssuerPayout(asset, holders[h]);
        }
    }

    /*//////////////////////////////////////////////////////////////
                                 TEMPO
    //////////////////////////////////////////////////////////////*/

    /// @dev Reduced to the tokens that a deposit brings. The lock ends after the block of the
    ///      distribution at the earliest.
    function _deposit(uint256 h) internal {
        if (paused || (distributed && !blockEnded)) return;
        uint256 amount = _random(_balance(asset, holders[h]) + 1);
        vm.prank(holders[h]);
        token1.transfer(address(portal), amount);
        entries.push(Entry(Kind.Deposit, h, amount, 0, 0));
    }

    function _settleNext() internal {
        if (settled < withdrawals.length) _settle(_one(withdrawals[settled++]));
    }

    function _processNext() internal {
        if (processed == settled) return;
        uint256 i = processed++;
        (uint256 balance, uint64 deposits) = _before(i);
        (, uint64 tail) = _queue(asset);
        portal.processWithdrawals(_one(withdrawals[i]), bytes32(0));
        (, uint64 newTail) = _queue(asset);
        if (newTail != tail) queued.push(i);
        else _record(i, balance, deposits, true);
    }

    function _drainNext() internal {
        if (queuedHead == queued.length) return;
        uint256 i = queued[queuedHead];
        (uint256 balance, uint64 deposits) = _before(i);
        bool completed = portal.processQueuedWithdrawals(asset, 1) == 1;
        if (completed) ++queuedHead;
        _record(i, balance, deposits, completed);
    }

    function _before(uint256 i) internal view returns (uint256, uint64) {
        return (_balance(asset, holders[sent[i].to]), portal.depositCount());
    }

    /// @dev Books what the portal did with a withdrawal.
    function _record(uint256 i, uint256 balance, uint64 deposits, bool completed) internal {
        Sent storage withdrawal = sent[i];
        uint256 paid = _balance(asset, holders[withdrawal.to]) - balance;
        withdrawal.unpaid -= paid;
        // Paid before the snapshot.
        if (!blockEnded) withdrawal.inMotion -= paid;
        if (!completed) return;

        if (portal.depositCount() != deposits) {
            uint256 unpaid = withdrawal.unpaid;
            entries.push(Entry(Kind.Return, withdrawal.from, unpaid, 0, 0));
            withdrawal.inMotion -= unpaid;
            // Otherwise it is back in the zone before the record point.
            if (distributed) withdrawal.returned = unpaid;
            if (!recorded || i < refundIndex) _changeOwner(withdrawal.to, withdrawal.from, unpaid);
        } else if (!blockEnded) {
            // The rest is in `refunds` or `issuerPayouts`, which the issuer reads itself.
            withdrawal.inMotion = 0;
        }
    }

    /*//////////////////////////////////////////////////////////////
                                  ZONE
    //////////////////////////////////////////////////////////////*/

    function _applyEntry() internal {
        if (applied == entries.length) return;
        Entry memory entry = entries[applied++];
        if (entry.kind == Kind.Distribution) {
            uint256 supply;
            for (uint256 h; h < holders.length; ++h) {
                supply += inZone[h];
                dividend[h] += inZone[h] + parked[h];
                paidFromRefund += parked[h];
            }
            recorded = true;
            refundIndex = withdrawals.length;
            _send(_payout(cash, treasury, uint128(entry.amount - supply), entry.id), 0, 0);
        } else if (entry.kind == Kind.ForcedWithdrawal) {
            uint256 h = entry.holder;
            uint256 burned = entry.amount < inZone[h] ? entry.amount : inZone[h];
            uint256 rest = entry.amount - burned;
            uint256 unparked = rest < parked[h] ? rest : parked[h];
            inZone[h] -= burned;
            parked[h] -= unparked;
            uint256 debited = burned + unparked;
            if (debited == 0) return;
            if (!recorded) _changeOwner(h, entry.to, debited);
            _send(_payout(asset, holders[entry.to], uint128(debited), entry.id), h, entry.to);
        } else if (_random(4) != 0) {
            inZone[entry.holder] += entry.amount;
        } else if (entry.kind == Kind.Return) {
            parked[entry.holder] += entry.amount;
        } else if (entry.amount != 0) {
            uint256 h = entry.holder;
            _send(_payout(asset, holders[h], uint128(entry.amount), 0), h, h);
        }
    }

    function _withdrawFromZone(uint256 h) internal {
        if (inZone[h] == 0) return;
        uint256 amount = _random(inZone[h]) + 1;
        uint256 fee = _random(inZone[h] - amount + 1) / 10;
        uint256 to = _random(holders.length);
        inZone[h] -= amount + fee;
        if (!recorded) {
            owned[h] -= fee;
            unowned += fee;
            _changeOwner(h, to, amount);
        }
        _send(_userWithdrawal(asset, holders[to], uint128(amount)), h, to);
    }

    function _send(Withdrawal memory withdrawal, uint256 from, uint256 to) internal {
        withdrawals.push(withdrawal);
        sent.push(Sent(from, to, withdrawal.amount, withdrawal.amount, 0));
    }

    function _changeOwner(uint256 from, uint256 to, uint256 amount) internal {
        owned[from] -= amount;
        owned[to] += amount;
    }

}
