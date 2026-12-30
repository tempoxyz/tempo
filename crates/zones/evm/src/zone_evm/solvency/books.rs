//! What everybody owns, computed from the steps without the contracts.

use super::*;

/// An amount with 72 decimals. One rate and up to three conversions keep it exact.
type Exact = Uint<1024, 16>;

/// What a holder earned from an asset in one payout token and has not claimed.
#[derive(Debug, Default)]
struct Claim {
    /// The token it is paid in now, or `None` if that ended without a payout.
    token: Option<usize>,
    exact: Exact,
    /// How much less the ledger may pay. It rounds down when it settles and when it converts.
    rounding: Exact,
    /// Whether it grew since the holder was last settled.
    unsettled: bool,
}

/// Balances by token and account.
pub(super) type Balances = BTreeMap<(usize, Address), u128>;

#[derive(Debug, Default)]
pub(super) struct Books {
    pub(super) tokens: [Address; TOKENS],
    pub(super) cancelled: [bool; TOKENS],
    /// What accounts have on Tempo.
    pub(super) tempo: Balances,
    /// What the holders have in the zone. For a cancelled token, what they had at its end.
    pub(super) zone: Balances,
    /// What the ledger has in the zone.
    pub(super) ledger: [u128; TOKENS],
    /// Payout tokens of each asset in the order of their first use.
    payout_tokens: [Vec<usize>; TOKENS],
    /// By asset, holder and position in `payout_tokens`.
    claims: BTreeMap<(usize, Address, usize), Claim>,
    /// Fees of withdrawals. The zone burns them, so they stay in the portal.
    pub(super) fees: [u128; TOKENS],
    /// Returned withdrawals that wait in the zone for their owner.
    pub(super) zone_refunds: Balances,
    /// Failed deposits that wait in the portal for their owner.
    pub(super) refunds: Balances,
    /// Issuer payouts that wait in the portal.
    pub(super) issuer_payouts: Balances,
    /// Entries of the deposit queue that the zone has not imported.
    pub(super) entries: VecDeque<L1Deposit>,
    /// Withdrawals of the zone blocks that are not submitted.
    pub(super) finalized: VecDeque<Vec<Withdrawal>>,
    /// Withdrawals of the submitted blocks that are not processed. No batch is empty.
    pub(super) submitted: VecDeque<Vec<Withdrawal>>,
    /// Withdrawals that wait for the limit of their token, with what is left of them.
    pub(super) queued: [VecDeque<Withdrawal>; TOKENS],
    /// Who gets a withdrawal back in the zone, by its nonce.
    fallbacks: BTreeMap<u64, Address>,
}

impl Books {
    /// Starts with what everybody has on Tempo.
    pub(super) fn new(tokens: [Address; TOKENS], tempo: Balances) -> Self {
        Self {
            tokens,
            tempo,
            ..Default::default()
        }
    }

    pub(super) fn index(&self, token: Address) -> usize {
        self.tokens.iter().position(|t| *t == token).unwrap()
    }

    pub(super) fn zone_balance(&self, token: usize, holder: Address) -> u128 {
        self.zone.get(&(token, holder)).copied().unwrap_or_default()
    }

    /// The supply that the zone has to report for `token`.
    pub(super) fn zone_supply(&self, token: usize) -> u128 {
        if self.cancelled[token] {
            return 0;
        }
        self.ledger[token] + sum(&self.zone, token)
    }

    /// What the portal holds of `token` according to the books.
    pub(super) fn portal_balance(&self, token: usize) -> u128 {
        let address = self.tokens[token];
        let entries = self.entries.iter().map(|entry| {
            let (token, amount) = match entry {
                L1Deposit::WithdrawalBounceBack(deposit) => (deposit.token, deposit.amount),
                L1Deposit::ZoneVirtual(deposit) => (deposit.token, deposit.amount),
                L1Deposit::Symmetric(deposit) => (deposit.token, deposit.amount),
                L1Deposit::Distribution(payout) => (payout.payoutToken, payout.funding.to()),
                L1Deposit::ForcedWithdrawal(withdrawal) => (withdrawal.asset, 0),
                L1Deposit::Deposit(_) => unreachable!("nobody encrypts to the sequencer's key"),
            };
            if token == address { amount } else { 0 }
        });
        let withdrawals = self.finalized.iter().chain(&self.submitted).flatten();
        self.zone_supply(token)
            + self.fees[token]
            + [&self.zone_refunds, &self.refunds, &self.issuer_payouts]
                .map(|balances| sum(balances, token))
                .iter()
                .sum::<u128>()
            + entries.sum::<u128>()
            + withdrawals
                .chain(&self.queued[token])
                .filter(|withdrawal| withdrawal.token == address)
                .map(|withdrawal| withdrawal.amount)
                .sum::<u128>()
    }

    /// Issuer payouts that the zone sent and the portal has not taken yet, by token and recipient.
    pub(super) fn issuer_payouts_in_flight(&self) -> Balances {
        let mut payouts = Balances::new();
        for withdrawal in self.finalized.iter().chain(&self.submitted).flatten() {
            if withdrawal.fallbackNonce == 0 && !withdrawal.memo.is_zero() {
                let key = (self.index(withdrawal.token), withdrawal.to);
                *payouts.entry(key).or_default() += withdrawal.amount;
            }
        }
        payouts
    }

    /// Checks what the ledger would pay `holder` of `asset` in `token`.
    pub(super) fn check_pending(&self, asset: usize, token: usize, holder: Address, pending: U256) {
        let mut exact = Exact::ZERO;
        let mut rounding = Exact::ZERO;
        for (_, claim) in self.claims.range(claims_of(asset, holder)) {
            if claim.token == Some(token) {
                exact += claim.exact;
                rounding += claim.rounding + Exact::from(claim.unsettled) * *UNIT;
            }
        }
        check_rounded(pending, exact, rounding);
    }

    /// What the holders have earned in `token` and not claimed, in base units, rounded up.
    pub(super) fn unclaimed(&self, token: usize) -> u128 {
        self.claims
            .values()
            .filter(|claim| claim.token == Some(token))
            .map(|claim| claim.exact)
            .sum::<Exact>()
            .div_ceil(*UNIT)
            .to()
    }

    /// Follows the events of one call on Tempo. `processed` are the withdrawals that the call takes
    /// from the main queue.
    pub(super) fn on_tempo(&mut self, logs: &[Log], processed: Vec<Withdrawal>) {
        let mut processed = processed.into_iter();
        for log in logs {
            match ZonePortalEvent::decode_log(log).unwrap().data {
                ZonePortalEvent::SymmetricDepositMade(deposit) => {
                    self.pay_portal(
                        deposit.token,
                        deposit.sender,
                        deposit.netAmount + deposit.fee,
                    );
                    self.credit(deposit.token, ADMIN, deposit.fee);
                    let deposit = SymmetricDeposit::from_event(deposit);
                    self.entries.push_back(L1Deposit::Symmetric(deposit));
                }
                ZonePortalEvent::VirtualDepositMade(deposit) => {
                    let gross = deposit.netAmount + deposit.fee;
                    self.pay_portal(deposit.token, deposit.originator, gross);
                    self.credit(deposit.token, ADMIN, deposit.fee);
                    let deposit = VirtualDeposit::from_event(deposit);
                    self.entries.push_back(L1Deposit::ZoneVirtual(deposit));
                }
                ZonePortalEvent::DistributionQueued(payout) => {
                    if !payout.funding.is_zero() {
                        let funding = payout.funding.to();
                        self.pay_portal(payout.payoutToken, payout.distributor, funding);
                    }
                    self.entries
                        .push_back(L1Deposit::Distribution(Distribution {
                            asset: payout.asset,
                            payoutToken: payout.payoutToken,
                            rate: payout.rate,
                            funding: payout.funding,
                            cancelAsset: payout.cancelAsset,
                            refundRecipient: payout.refundRecipient,
                        }));
                }
                ZonePortalEvent::ForcedWithdrawalQueued(withdrawal) => {
                    self.entries
                        .push_back(L1Deposit::ForcedWithdrawal(ForcedWithdrawal {
                            asset: withdrawal.asset,
                            account: withdrawal.account,
                            amount: withdrawal.amount,
                            to: withdrawal.to,
                        }));
                }
                ZonePortalEvent::RefundClaimed(claim) => {
                    let token = self.index(claim.token);
                    take(&mut self.refunds, (token, claim.recipient), claim.amount);
                    self.credit(claim.token, claim.recipient, claim.amount);
                }
                ZonePortalEvent::IssuerPayoutClaimed(claim) => {
                    let token = self.index(claim.token);
                    take(&mut self.issuer_payouts, (token, claim.to), claim.amount);
                    self.credit(claim.token, claim.to, claim.amount);
                }
                // Each payment of a queued withdrawal ends with this event.
                ZonePortalEvent::QueuedWithdrawalPaid(payment) => {
                    let queue = &mut self.queued[self.index(payment.token)];
                    assert_eq!(queue[0].amount, payment.remaining);
                    if payment.remaining == 0 {
                        queue.pop_front();
                    }
                }
                event => self.on_withdrawal(event, &mut processed),
            }
        }
        assert_eq!(processed.next(), None, "a withdrawal had no effect");
    }

    /// Follows an event about a withdrawal: the next one of `processed`, or the first one that waits
    /// for the limit of its token.
    fn on_withdrawal(
        &mut self,
        event: ZonePortalEvent,
        processed: &mut impl Iterator<Item = Withdrawal>,
    ) {
        let token = match &event {
            ZonePortalEvent::WithdrawalProcessed(event) if event.callbackSuccess => event.token,
            ZonePortalEvent::WithdrawalBounceBack(event) => event.token,
            ZonePortalEvent::WithdrawalQueued(event) => event.token,
            ZonePortalEvent::DepositBounceBack(event) => event.token,
            ZonePortalEvent::DepositBounceBackPending(event) => event.token,
            ZonePortalEvent::IssuerPayout(event) => event.token,
            _ => return,
        };
        let index = self.index(token);
        let next = processed.next();
        let withdrawal = next.as_ref().unwrap_or_else(|| &self.queued[index][0]);
        let Withdrawal {
            to,
            amount: owed,
            memo,
            fallbackNonce: nonce,
            ..
        } = *withdrawal;
        assert_eq!(withdrawal.token, token);

        // Whom the withdrawal belongs to, and how much of it the event settles.
        let settled = match event {
            ZonePortalEvent::WithdrawalProcessed(event) => {
                assert_ne!(nonce, 0);
                assert_eq!(event.to, to);
                self.credit(token, to, event.amount);
                event.amount
            }
            ZonePortalEvent::WithdrawalBounceBack(event) => {
                assert_ne!(nonce, 0);
                assert_eq!((event.fallbackNonce, event.amount), (nonce, owed));
                let deposit = WithdrawalBounceBackDeposit::from_bounce_back(event);
                self.entries
                    .push_back(L1Deposit::WithdrawalBounceBack(deposit));
                owed
            }
            ZonePortalEvent::WithdrawalQueued(event) => {
                assert_eq!((event.to, event.amount), (to, owed));
                self.queued[index].push_back(next.unwrap());
                return;
            }
            ZonePortalEvent::DepositBounceBack(event) => {
                assert_eq!((nonce, memo), (0, B256::ZERO), "expected fell short");
                assert_eq!(event.tempoRefundRecipient, to);
                self.credit(token, to, event.amount);
                self.credit(token, ADMIN, event.bouncebackFee);
                event.amount + event.bouncebackFee
            }
            ZonePortalEvent::DepositBounceBackPending(event) => {
                assert_eq!((nonce, memo), (0, B256::ZERO), "expected fell short");
                assert_eq!(event.tempoRefundRecipient, to);
                assert_eq!(event.amount + event.bouncebackFee, owed);
                *self.refunds.entry((index, to)).or_default() += event.amount;
                self.credit(token, ADMIN, event.bouncebackFee);
                owed
            }
            ZonePortalEvent::IssuerPayout(event) => {
                assert_eq!((event.to, B256::from(event.id)), (to, memo));
                if event.paid {
                    self.credit(token, to, event.amount);
                } else {
                    assert_eq!(event.amount, owed);
                    *self.issuer_payouts.entry((index, to)).or_default() += owed;
                }
                event.amount
            }
            _ => unreachable!(),
        };
        if next.is_some() {
            assert_eq!(settled, owed);
        } else {
            self.queued[index][0].amount -= settled;
        }
    }

    /// Follows the import of `count` entries of the deposit queue, the first one with number `id`.
    pub(super) fn on_import(&mut self, count: usize, id: u64, logs: &[Log]) {
        let mut batch = Vec::new();
        let mut events = logs.iter().filter_map(ZoneEvent::decode);
        let imported: Vec<_> = self.entries.drain(..count).collect();
        for (entry, id) in imported.into_iter().zip(id..) {
            match entry {
                L1Deposit::Symmetric(deposit) => {
                    let refund = system_withdrawal(
                        deposit.token,
                        deposit.tempo_refund_recipient,
                        deposit.amount,
                        0,
                    );
                    let event = events.next().unwrap();
                    if let ZoneEvent::Inbox(ZoneInboxEvent::DepositProcessed(event)) = event {
                        self.credit_zone(deposit.token, event.to, deposit.amount);
                    } else {
                        batch.push(event.check(refund));
                    }
                }
                L1Deposit::ZoneVirtual(deposit) => {
                    // Nobody registered the deposit address.
                    let refund =
                        system_withdrawal(deposit.token, deposit.originator, deposit.amount, 0);
                    batch.push(events.next().unwrap().check(refund));
                }
                L1Deposit::WithdrawalBounceBack(deposit) => {
                    let nonce = u64::from_be_bytes(deposit.to[12..].try_into().unwrap());
                    let to = self.fallbacks.remove(&nonce).unwrap();
                    match events.next().unwrap() {
                        ZoneEvent::Inbox(ZoneInboxEvent::WithdrawalBounceBackProcessed_1(_)) => {
                            self.credit_zone(deposit.token, to, deposit.amount);
                        }
                        ZoneEvent::Inbox(ZoneInboxEvent::WithdrawalBounceBackPending(_)) => {
                            let key = (self.index(deposit.token), to);
                            *self.zone_refunds.entry(key).or_default() += deposit.amount;
                        }
                        event => panic!("{event:?}"),
                    }
                }
                L1Deposit::Distribution(distribution) => {
                    let (payouts, applied) = self.distribute(id, &distribution);
                    for payout in payouts {
                        batch.push(events.next().unwrap().check(payout));
                    }
                    assert_eq!(
                        events.next().unwrap(),
                        ZoneEvent::Ledger(ZoneIssuerActionsEvent::DistributionApplied(applied))
                    );
                }
                L1Deposit::ForcedWithdrawal(withdrawal) => {
                    let asset = self.index(withdrawal.asset);
                    let account = withdrawal.account;
                    let mut event = events.next().unwrap();
                    let mut paid = BTreeMap::new();
                    while let ZoneEvent::Ledger(ZoneIssuerActionsEvent::DistributionClaimed(
                        claim,
                    )) = &event
                    {
                        self.add_payment(&mut paid, asset, account, claim);
                        event = events.next().unwrap();
                    }
                    self.claim(asset, account, paid);

                    let debited = self.force_debit(asset, account, withdrawal.amount.to());
                    if debited != 0 {
                        let payout =
                            system_withdrawal(withdrawal.asset, withdrawal.to, debited, id);
                        batch.push(event.check(payout));
                        event = events.next().unwrap();
                    }
                    let applied = IZoneIssuerActions::ForcedWithdrawalApplied {
                        account,
                        asset: withdrawal.asset,
                        id: U256::from(id),
                        debited: U256::from(debited),
                    };
                    let applied = ZoneIssuerActionsEvent::ForcedWithdrawalApplied(applied);
                    assert_eq!(event, ZoneEvent::Ledger(applied));
                }
                L1Deposit::Deposit(_) => unreachable!("nobody encrypts to the sequencer's key"),
            }
        }
        assert_eq!(events.next(), None);
        self.finalized.push_back(batch);
    }

    /// Follows a withdrawal that `event` requested. It returns to `fallback` if it fails.
    pub(super) fn on_withdrawal_request(
        &mut self,
        event: &IZoneOutbox::WithdrawalRequested,
        tx_hash: B256,
        fallback: Address,
    ) {
        let token = self.index(event.token);
        self.debit_zone(token, event.sender, event.amount + event.fee);
        self.fees[token] += event.fee;
        assert_eq!(self.fallbacks.insert(event.fallbackNonce, fallback), None);
        self.finalized
            .back_mut()
            .unwrap()
            .push(Withdrawal::from_requested_event(
                event,
                tx_hash,
                Bytes::new(),
                0,
            ));
    }

    /// Follows `holder` claiming its returned withdrawals of `token` in the zone.
    pub(super) fn on_zone_refund(&mut self, token: usize, holder: Address) {
        let amount = self.zone_refunds.remove(&(token, holder)).unwrap();
        let address = self.tokens[token];
        if self.cancelled[token] {
            // It can't be minted any more.
            let refund = system_withdrawal(address, holder, amount, 0);
            self.finalized.back_mut().unwrap().push(refund);
        } else {
            self.credit_zone(address, holder, amount);
        }
    }

    pub(super) fn on_transfer(&mut self, token: usize, from: Address, to: Address, amount: u128) {
        self.debit_zone(token, from, amount);
        self.credit_zone(self.tokens[token], to, amount);
    }

    /// Follows a claim of `holder`.
    pub(super) fn on_claim(&mut self, asset: usize, holder: Address, logs: &[Log]) {
        let mut paid = BTreeMap::new();
        for event in logs.iter().filter_map(ZoneEvent::decode) {
            let ZoneEvent::Ledger(ZoneIssuerActionsEvent::DistributionClaimed(claim)) = event
            else {
                panic!("{event:?}");
            };
            self.add_payment(&mut paid, asset, holder, &claim);
        }
        self.claim(asset, holder, paid);
    }

    fn add_payment(
        &self,
        paid: &mut BTreeMap<usize, u128>,
        asset: usize,
        holder: Address,
        claim: &IZoneIssuerActions::DistributionClaimed,
    ) {
        assert_eq!((claim.account, claim.asset), (holder, self.tokens[asset]));
        *paid.entry(self.index(claim.payoutToken)).or_default() += claim.amount.to::<u128>();
    }

    /// Moves what the ledger `paid` to `holder` of `asset`, by token.
    fn claim(&mut self, asset: usize, holder: Address, paid: BTreeMap<usize, u128>) {
        self.settle(asset, holder);
        for (_, claim) in self.claims.range_mut(claims_of(asset, holder)) {
            // The ledger drops a claim that is worth less than one base unit.
            if claim.exact < claim.rounding + *UNIT {
                claim.rounding = claim.rounding.max(claim.exact);
            }
        }
        for (token, amount) in paid {
            let mut exact = Exact::ZERO;
            let mut rounding = Exact::ZERO;
            for (_, claim) in self.claims.range_mut(claims_of(asset, holder)) {
                if claim.token == Some(token) {
                    exact += core::mem::take(&mut claim.exact);
                    rounding += core::mem::take(&mut claim.rounding);
                }
            }
            check_rounded(U256::from(amount), exact, rounding);
            self.ledger[token] -= amount;
            self.credit_zone(self.tokens[token], holder, amount);
        }
    }

    /// Pays the holders of an asset, or ends it. Returns what goes back to the issuer.
    fn distribute(
        &mut self,
        id: u64,
        distribution: &Distribution,
    ) -> (Vec<Withdrawal>, IZoneIssuerActions::DistributionApplied) {
        let &Distribution {
            asset,
            payoutToken: payout_token,
            rate,
            funding,
            cancelAsset: cancel,
            refundRecipient: issuer,
        } = distribution;
        let a = self.index(asset);
        let p = (!rate.is_zero()).then(|| self.index(payout_token));
        let mut supply_at_record = 0;
        let mut kept = 0;
        let mut returned = 0;
        // A token can end while the entry is in the queue.
        if !self.cancelled[a] && !p.is_some_and(|p| self.cancelled[p]) {
            let supply = self.zone_supply(a);
            supply_at_record = supply - if cancel { 0 } else { self.ledger[a] };
            if let Some(p) = p {
                kept = (rate * U256::from(supply_at_record))
                    .div_ceil(RATE_SCALE)
                    .to();
                if kept != 0 {
                    self.earn(a, p, rate.to());
                    self.ledger[p] += kept;
                }
            }
            if cancel {
                self.convert(a, p, rate.to());
                self.cancelled[a] = true;
                self.ledger[a] = 0;
                returned = supply;
            }
        }
        let refund = funding - U256::from(kept);
        let payouts = [(payout_token, refund.to()), (asset, returned)]
            .into_iter()
            .filter(|(_, amount)| *amount != 0)
            .map(|(token, amount)| system_withdrawal(token, issuer, amount, id))
            .collect();
        let applied = IZoneIssuerActions::DistributionApplied {
            id: U256::from(id),
            asset,
            payoutToken: payout_token,
            rate,
            supplyAtRecord: U256::from(supply_at_record),
            refund,
        };
        (payouts, applied)
    }

    /// Credits every holder of `asset` with `rate` of `payout_token` per unit.
    fn earn(&mut self, asset: usize, payout_token: usize, rate: u128) {
        let tokens = &mut self.payout_tokens[asset];
        let position = tokens
            .iter()
            .position(|token| *token == payout_token)
            .unwrap_or_else(|| {
                tokens.push(payout_token);
                tokens.len() - 1
            });
        for (&(token, holder), &balance) in &self.zone {
            if token == asset && balance != 0 {
                let claim = self
                    .claims
                    .entry((asset, holder, position))
                    .or_insert_with(|| Claim {
                        token: Some(payout_token),
                        ..Default::default()
                    });
                claim.exact +=
                    Exact::from(balance) * Exact::from(rate) * *UNIT / Exact::from(RATE_SCALE);
                claim.unsettled = true;
            }
        }
    }

    /// Turns every claim for the ending `token` into one for `payout_token`, or into nothing.
    fn convert(&mut self, token: usize, payout_token: Option<usize>, rate: u128) {
        for claim in self.claims.values_mut() {
            if claim.token != Some(token) {
                continue;
            }
            let rounding = claim.rounding + Exact::from(claim.unsettled) * *UNIT;
            let convert = |amount: Exact| amount * Exact::from(rate) / Exact::from(RATE_SCALE);
            *claim = Claim {
                token: payout_token,
                exact: convert(claim.exact),
                rounding: convert(rounding) + *UNIT,
                unsettled: false,
            };
        }
    }

    /// Takes up to `amount` from what `account` has in the zone and then from its refunds there.
    fn force_debit(&mut self, asset: usize, account: Address, amount: u128) -> u128 {
        if self.cancelled[asset] {
            return 0;
        }
        let burned = self.zone_balance(asset, account).min(amount);
        self.debit_zone(asset, account, burned);
        let refund = self.zone_refunds.entry((asset, account)).or_default();
        let taken = (*refund).min(amount - burned);
        *refund -= taken;
        burned + taken
    }

    fn settle(&mut self, asset: usize, holder: Address) {
        for (_, claim) in self.claims.range_mut(claims_of(asset, holder)) {
            if core::mem::take(&mut claim.unsettled) {
                claim.rounding += *UNIT;
            }
        }
    }

    fn credit_zone(&mut self, token: Address, holder: Address, amount: u128) {
        let token = self.index(token);
        self.settle(token, holder);
        *self.zone.entry((token, holder)).or_default() += amount;
    }

    fn debit_zone(&mut self, token: usize, holder: Address, amount: u128) {
        self.settle(token, holder);
        take(&mut self.zone, (token, holder), amount);
    }

    fn credit(&mut self, token: Address, account: Address, amount: u128) {
        let token = self.index(token);
        *self.tempo.entry((token, account)).or_default() += amount;
    }

    fn pay_portal(&mut self, token: Address, account: Address, amount: u128) {
        let token = self.index(token);
        take(&mut self.tempo, (token, account), amount);
    }
}

/// One base unit as an [`Exact`] amount.
static UNIT: LazyLock<Exact> = LazyLock::new(|| Exact::from(10).pow(Exact::from(72)));

/// The keys of what `holder` earned from `asset`.
fn claims_of(asset: usize, holder: Address) -> RangeInclusive<(usize, Address, usize)> {
    (asset, holder, 0)..=(asset, holder, usize::MAX)
}

/// Checks that `amount` is `exact`, or less by at most `rounding`.
fn check_rounded(amount: U256, exact: Exact, rounding: Exact) {
    let amount = Exact::from(amount) * *UNIT;
    assert!(
        amount <= exact && exact <= amount + rounding,
        "{amount} is not {exact} rounded down by up to {rounding}"
    );
}

pub(super) fn sum(balances: &Balances, token: usize) -> u128 {
    let tokens = (token, Address::ZERO)..=(token, Address::repeat_byte(0xff));
    balances.range(tokens).map(|(_, amount)| amount).sum()
}

fn take(balances: &mut Balances, key: (usize, Address), amount: u128) {
    let balance = balances.entry(key).or_default();
    *balance = balance.checked_sub(amount).unwrap();
}

/// A withdrawal that the zone sends without a request: a refund, or the payout of issuer action `id`.
fn system_withdrawal(token: Address, to: Address, amount: u128, id: u64) -> Withdrawal {
    Withdrawal {
        token,
        senderTag: Withdrawal::sender_tag(Address::ZERO, B256::ZERO, 0),
        to,
        amount,
        memo: U256::from(id).into(),
        gasLimit: 0,
        fallbackNonce: 0,
        callbackData: Bytes::new(),
        encryptedSender: Bytes::new(),
        senderOrg: 0,
    }
}
