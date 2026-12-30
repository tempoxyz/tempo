//! A random test in which the real portal and a real zone pass money to each other.
//!
//! Tempo runs the T17 portal in one EVM. The zone runs whole blocks in another one: it imports the
//! blocks of Tempo in order, reads Tempo's storage at the last one, and sends its withdrawals back in
//! signed batches. Both can lag behind. Left out are the proof of a batch, which the zone verifier
//! accepts to be missing, deposits that are encrypted to the key of a sequencer, and gateways.
//!
//! [`Books`] follows every step on its own. After each step both sides have to agree with it to the
//! last base unit, and the portal has to hold exactly what the zone owes plus what is on its way.

mod books;
mod tempo;
mod zone;

use self::{
    books::{Balances, Books, sum},
    tempo::{Batch, History, Tempo},
    zone::{Zone, ZoneEvent, deposit_payload},
};
use super::tests::{config, fee_free_env};
use crate::{ZoneBlockExecutor, ZoneEvmConfig, advance_tempo_tx, system_tx};
use alloy_consensus::{Header, Sealable as _};
use alloy_eips::eip2935::{HISTORY_STORAGE_ADDRESS, HISTORY_STORAGE_CODE};
use alloy_primitives::{
    Address, B256, Bytes, Log, U256, Uint, address, keccak256, map::AddressMap,
};
use alloy_signer::SignerSync;
use alloy_signer_local::PrivateKeySigner;
use alloy_sol_types::{
    Panic, SolCall, SolError, SolEvent, SolEventInterface, SolStruct, SolValue, eip712_domain, sol,
};
use evm2::{
    EvmFeatures,
    bytecode::Bytecode,
    evm::{AccountInfo, AccountStorageCache, InMemoryDB, SystemTx},
    interpreter::InstrStop,
};
use itertools::Itertools as _;
use proptest::prelude::*;
use reth_evm::{BlockExecutor, BlockExecutorFactory, ConfigureEvm};
use reth_execution_types::BundleSource;
use reth_primitives_traits::{Recovered, transaction::TxHashRef as _};
use std::{
    collections::{BTreeMap, VecDeque},
    ops::RangeInclusive,
    sync::{Arc, LazyLock, Mutex},
};
use tempo_chainspec::hardfork::TempoHardfork;
use tempo_contracts::{
    precompiles::{
        ITIP403Registry, IZoneFactory, NO_PROOF_FALLBACK_VERIFIER, ZONE_FACTORY_ADDRESS,
        ZONE_MESSENGER_ADDRESS, ZONE_PORTAL_IMPL_ADDRESS, ZONE_VERIFIER_ADDRESS, ZonePortalEvent,
    },
    zones::{
        BlockTransition, DepositQueueTransition, Distribution, ForcedWithdrawal, IZoneIdentity,
        IZoneInbox, IZoneIssuerActions, IZoneOutbox, SymmetricPayload, T17_ZONE_PORTAL_RUNTIME,
        TokenEnablementTransition, Withdrawal, ZONE_ISSUER_ACTIONS_ADDRESS, ZONE_MESSENGER_RUNTIME,
        ZoneDepositAddress, ZoneInboxEvent, ZoneIssuerActionsEvent, ZonePortal, submitBatchCall,
    },
};
use tempo_evm::{TempoBlockEnv, TempoEvm, TempoEvmConfig, TempoEvmEnv};
use tempo_precompiles::{
    PATH_USD_ADDRESS, STORAGE_CREDITS_ADDRESS, TIP403_REGISTRY_ADDRESS,
    storage::{ContractStorage, StorageCtx, StorageKey},
    test_util::TIP20Setup,
    tip20::{BURN_AT_ROLE, ITIP20, PAUSE_ROLE, UNPAUSE_ROLE, tip20_slots},
    tip403_registry::REJECT_ALL_POLICY_ID,
    zone_factory::{portal_address, zone_portal_slots},
    zone_issuer_actions::ZoneIssuerActions,
};
use tempo_primitives::{
    TempoHeader, TempoTxEnvelope,
    transaction::{TempoSignature, TempoTransaction},
};
use zone_l1::{
    EnabledToken, L1Deposit, L1PortalEvents, SymmetricDeposit, VirtualDeposit,
    WithdrawalBounceBackDeposit,
};
use zone_precompiles::{
    L1StateError, L1StorageReader, ZONE_FEE_MANAGER_ADDRESS,
    inbox::slots as inbox_slots,
    outbox::slots as outbox_slots,
    symmetric_deposit::{self, SymmetricDepositKey},
    tempo_state::slots::TEMPO_BLOCK_HASH,
    test_utils::MockL1Reader,
    zone_fee_manager,
};
use zone_primitives::constants::{
    TEMPO_STATE_ADDRESS, ZONE_IDENTITY_ADDRESS, ZONE_INBOX_ADDRESS, ZONE_OUTBOX_ADDRESS,
};

const TOKENS: usize = 3;
/// Base units of one token. Payouts go from many decimals to few and back.
const ONE_TOKEN: [u128; TOKENS] = [10u128.pow(18), 10u128.pow(6), 10u128.pow(18)];
/// The unit of a distribution's rate.
const RATE_SCALE: U256 = U256::from_limbs([1_000_000_000_000_000_000, 0, 0, 0]);
const ZONE_ID: u32 = 1;
const GAS_LIMIT: u64 = 10_000_000;
const GAS_PRICE: u128 = 10_000_000_000;
/// What a transaction in the zone holds back for its gas, in base units.
const MAX_FEE: u128 = GAS_LIMIT as u128 * GAS_PRICE / 10u128.pow(12);

/// The members of the zone's only organisation.
const HOLDERS: [Address; 3] = [
    Address::repeat_byte(0xa1),
    Address::repeat_byte(0xb0),
    Address::repeat_byte(0xca),
];
/// In no organisation of the zone, which returns deposits to it.
const OUTSIDER: Address = Address::repeat_byte(0x0e);
/// Receives what goes back to the issuer.
const TREASURY: Address = Address::repeat_byte(0x7e);
/// Runs the portal and the tokens, and collects the portal's fees.
const ADMIN: Address = Address::repeat_byte(0xad);
/// Does the issuer actions.
const ISSUER: Address = Address::repeat_byte(0x15);
const TEMPO_ACCOUNTS: [Address; 7] = [
    HOLDERS[0], HOLDERS[1], HOLDERS[2], OUTSIDER, TREASURY, ADMIN, ISSUER,
];
/// Accounts that a policy can block. The portal has the address of the first zone's.
const BLOCKABLE: [Address; 6] = [
    HOLDERS[0],
    HOLDERS[1],
    HOLDERS[2],
    TREASURY,
    address!("0x5AD0000000000000000000000000000000000001"),
    ZONE_ISSUER_ACTIONS_ADDRESS,
];

/// Persistent storage by account.
type Storage = AddressMap<AccountStorageCache>;

/// One event in a random life of a zone. Tokens and accounts are indices.
#[derive(Debug, Clone)]
enum Step {
    /// A deposit from and to one of the holders or the outsider. The sequencer can't open one that
    /// is not `readable`.
    Deposit {
        token: usize,
        from: usize,
        to: usize,
        amount: Amount,
        readable: bool,
    },
    /// A transfer to a deposit address that nobody registered.
    TransferToZone {
        token: usize,
        from: usize,
        amount: Amount,
    },
    /// Pays `value` for one token of the asset. Ends it if `cancel`, and without a payout if the
    /// value is zero.
    Distribute {
        asset: usize,
        payout_token: usize,
        value: Amount,
        cancel: bool,
        to_holder: bool,
    },
    /// One past the last holder is the ledger.
    ForceWithdraw {
        asset: usize,
        account: usize,
        amount: Amount,
        to_holder: bool,
    },
    /// Takes everything from one of the holders whose returned withdrawals wait in the zone.
    ForceRefund(usize),
    Block {
        token: usize,
        account: usize,
        receive: bool,
        blocked: bool,
    },
    RefuseEverybody {
        token: usize,
        refuse: bool,
    },
    PauseToken {
        token: usize,
        paused: bool,
    },
    PausePortal {
        paused: bool,
    },
    /// Lets a holder of a closed zone in or out.
    Admit {
        holder: usize,
        admitted: bool,
    },
    /// Up to `amount` in a `period` of seconds. Zero for both ends the limit.
    LimitWithdrawals {
        token: usize,
        amount: Amount,
        period: u64,
    },
    Fees {
        deposit: u8,
        refund: u32,
        withdrawal: u8,
    },
    /// Claims one of the failed deposits that wait in the portal.
    ClaimRefund(usize),
    ClaimIssuerPayout {
        token: usize,
        to_holder: bool,
    },
    LiftRestrictions,
    /// Ends the open block of Tempo.
    Seal {
        wait: u64,
    },
    /// Lets the zone import the next block of Tempo.
    ZoneBlock {
        txs: Vec<Transaction>,
    },
    SubmitBatch,
    ProcessWithdrawals {
        count: usize,
    },
    ProcessQueued {
        token: usize,
        count: u8,
    },
}

/// A transaction in the zone. It is free without a `fee_token`.
#[derive(Debug, Clone)]
struct Transaction {
    call: Call,
    fee_token: Option<usize>,
}

/// What a transaction in the zone does.
#[derive(Debug, Clone)]
enum Call {
    /// Sends `part` of 255 of the balance to an account on Tempo. With `callback` it has to call a
    /// contract there, which fails.
    Withdraw {
        token: usize,
        from: usize,
        to: usize,
        fallback: usize,
        part: u8,
        callback: bool,
    },
    Transfer {
        token: usize,
        from: usize,
        to: usize,
        part: u8,
    },
    Claim {
        asset: usize,
        holder: usize,
    },
    /// Claims one of the returned withdrawals that wait in the zone.
    ClaimRefund(usize),
    SetFee(u8),
    /// Prepares the zone.
    Setup {
        caller: Address,
        target: Address,
        input: Vec<u8>,
    },
}

/// Thousandths of a token and some base units.
#[derive(Debug, Clone, Copy)]
struct Amount(u32, u16);

impl Amount {
    fn of(self, token: usize) -> u128 {
        u128::from(self.0) * ONE_TOKEN[token] / 1_000 + u128::from(self.1)
    }
}

impl Call {
    /// The caller, the target and the input, or nothing if the caller has nothing to send. It keeps
    /// what the transaction can cost.
    fn encode(
        &self,
        books: &Books,
        fee_token: Option<usize>,
    ) -> Option<(Address, Address, Vec<u8>)> {
        let share = |token, holder: usize, part: u8| {
            let fee = if fee_token == Some(token) { MAX_FEE } else { 0 };
            let balance = books
                .zone_balance(token, HOLDERS[holder])
                .saturating_sub(fee);
            let amount = balance / 255 * u128::from(part) + balance % 255 * u128::from(part) / 255;
            (amount != 0).then_some(amount)
        };
        Some(match *self {
            Self::Withdraw {
                token,
                from,
                to,
                fallback,
                part,
                callback,
            } => {
                let call = IZoneOutbox::requestWithdrawal_0Call {
                    token: books.tokens[token],
                    to: TEMPO_ACCOUNTS[to],
                    amount: share(token, from, part)?,
                    memo: B256::repeat_byte(part),
                    gasLimit: u64::from(callback) * 100_000,
                    zoneFallbackRecipient: HOLDERS[fallback],
                    data: Bytes::new(),
                    revealTo: Bytes::new(),
                };
                (HOLDERS[from], ZONE_OUTBOX_ADDRESS, call.abi_encode())
            }
            Self::Transfer {
                token,
                from,
                to,
                part,
            } => {
                let call = ITIP20::transferCall {
                    to: HOLDERS[to],
                    amount: U256::from(share(token, from, part)?),
                };
                (HOLDERS[from], books.tokens[token], call.abi_encode())
            }
            Self::Claim { asset, holder } => {
                let call = IZoneIssuerActions::claimDistributionsCall {
                    asset: books.tokens[asset],
                };
                (
                    HOLDERS[holder],
                    ZONE_ISSUER_ACTIONS_ADDRESS,
                    call.abi_encode(),
                )
            }
            Self::ClaimRefund(n) => {
                let (token, holder) = waiting(&books.zone_refunds, n)?;
                let call = IZoneInbox::claimRefundCall {
                    token: books.tokens[token],
                };
                (holder, ZONE_INBOX_ADDRESS, call.abi_encode())
            }
            Self::SetFee(rate) => {
                let call = IZoneOutbox::setTempoGasRateCall {
                    _tempoGasRate: rate.into(),
                };
                (
                    sequencer().address(),
                    ZONE_OUTBOX_ADDRESS,
                    call.abi_encode(),
                )
            }
            Self::Setup {
                caller,
                target,
                ref input,
            } => (caller, target, input.clone()),
        })
    }

    /// Enters what a call did that did not revert.
    fn record(&self, books: &mut Books, logs: &[Log], tx_hash: B256) {
        match *self {
            Self::Withdraw { fallback, .. } => {
                let events: Vec<_> = logs.iter().filter_map(ZoneEvent::decode).collect();
                let [ZoneEvent::Withdrawal(event)] = &events[..] else {
                    panic!("{events:?}");
                };
                books.on_withdrawal_request(event, tx_hash, HOLDERS[fallback]);
            }
            Self::Transfer {
                token, from, to, ..
            } => {
                let transfer = ITIP20::Transfer::decode_log(&logs[0]).unwrap();
                let amount = transfer.amount.to();
                books.on_transfer(token, HOLDERS[from], HOLDERS[to], amount);
            }
            Self::Claim { asset, holder } => books.on_claim(asset, HOLDERS[holder], logs),
            Self::ClaimRefund(n) => {
                let (token, holder) = waiting(&books.zone_refunds, n).unwrap();
                books.on_zone_refund(token, holder);
            }
            Self::SetFee(_) | Self::Setup { .. } => {}
        }
    }
}

struct World {
    tempo: Tempo,
    zone: Zone,
    books: Books,
    /// Blocks of Tempo that the zone has not imported.
    sealed: VecDeque<(TempoHeader, L1PortalEvents)>,
    /// Zone blocks that are not submitted.
    batches: VecDeque<Batch>,
}

impl World {
    /// Starts a zone in which every holder has a thousand of each token.
    fn new(closed: bool) -> Self {
        let tempo = Tempo::new(closed);
        let zone = Zone::new(tempo.history.clone(), tempo.portal, &TempoHeader::default());
        let balances = (0..TOKENS)
            .cartesian_product(TEMPO_ACCOUNTS)
            .map(|(i, account)| {
                let balance = tempo.word(tempo.tokens[i], balance_slot(account));
                ((i, account), balance.to())
            })
            .collect();
        let mut world = Self {
            books: Books::new(tempo.tokens, balances),
            tempo,
            zone,
            sealed: VecDeque::new(),
            batches: VecDeque::new(),
        };

        let tokens = world.tempo.tokens;
        let mut calls: Vec<_> = [
            IZoneIdentity::createOrgCall { admin: ADMIN }.abi_encode(),
            IZoneIdentity::addMembersCall {
                orgId: 1,
                accounts: HOLDERS.to_vec(),
            }
            .abi_encode(),
            IZoneIdentity::setEdgeCall {
                fromOrg: 1,
                toOrg: 1,
                tokens: tokens.to_vec(),
                allowed: true,
            }
            .abi_encode(),
            IZoneIdentity::setL1PolicyCall {
                orgId: 1,
                tokens: tokens.to_vec(),
                policy: IZoneIdentity::L1Policy {
                    openDeposit: true,
                    openWithdrawal: true,
                },
            }
            .abi_encode(),
        ]
        .map(|input| Call::Setup {
            caller: ADMIN,
            target: ZONE_IDENTITY_ADDRESS,
            input,
        })
        .into();
        for (caller, target) in HOLDERS.into_iter().cartesian_product(tokens) {
            let approve = ITIP20::approveCall {
                spender: ZONE_OUTBOX_ADDRESS,
                amount: U256::MAX,
            };
            calls.push(Call::Setup {
                caller,
                target,
                input: approve.abi_encode(),
            });
        }
        world.apply(Step::ZoneBlock { txs: free(calls) });

        for (token, holder) in (0..TOKENS).cartesian_product(0..HOLDERS.len()) {
            world.apply(Step::Deposit {
                token,
                from: holder,
                to: holder,
                amount: Amount(1_000_000, 0),
                readable: true,
            });
        }
        world.apply(Step::ZoneBlock { txs: Vec::new() });
        world
    }

    fn apply(&mut self, step: Step) {
        let tokens = self.tempo.tokens;
        let depositor = |i: usize| HOLDERS.get(i).copied().unwrap_or(OUTSIDER);
        let payee = |to_holder| if to_holder { HOLDERS[0] } else { TREASURY };
        let logs = match step {
            Step::Deposit {
                token,
                from,
                to,
                amount,
                readable,
            } => {
                let mut payload = deposit_payload(depositor(to));
                if !readable {
                    payload.c1 = !payload.c1;
                }
                let deposit = ZonePortal::depositSymmetricCall {
                    token: tokens[token],
                    amount: amount.of(token),
                    payload: ZonePortal::SymmetricPayload {
                        c0: payload.c0,
                        c1: payload.c1,
                        tag: payload.tag,
                    },
                    tempoRefundRecipient: depositor(from),
                };
                self.tempo.portal(depositor(from), deposit)
            }
            Step::TransferToZone {
                token,
                from,
                amount,
            } => {
                let address = ZoneDepositAddress {
                    zone_id: ZONE_ID,
                    version: 1,
                    ciphertext: [7; 6].into(),
                };
                let transfer = ITIP20::transferCall {
                    to: address.encode(),
                    amount: U256::from(amount.of(token)),
                };
                self.tempo.call(depositor(from), tokens[token], transfer)
            }
            Step::Distribute {
                asset,
                payout_token,
                value,
                cancel,
                to_holder,
            } => {
                let value = U256::from(value.of(payout_token));
                let rate = value * RATE_SCALE / U256::from(ONE_TOKEN[asset]);
                let distribute = ZonePortal::distributeCall {
                    asset: tokens[asset],
                    payoutToken: if rate.is_zero() {
                        Address::ZERO
                    } else {
                        tokens[payout_token]
                    },
                    rate,
                    cancelAsset: cancel,
                    refundRecipient: payee(to_holder),
                };
                self.tempo.portal(ISSUER, distribute)
            }
            Step::ForceWithdraw {
                asset,
                account,
                amount,
                to_holder,
            } => {
                let account = HOLDERS.get(account).copied();
                let withdraw = ZonePortal::forceWithdrawCall {
                    asset: tokens[asset],
                    account: account.unwrap_or(ZONE_ISSUER_ACTIONS_ADDRESS),
                    amount: U256::from(amount.of(asset)),
                    to: payee(to_holder),
                };
                self.tempo.portal(ISSUER, withdraw)
            }
            Step::ForceRefund(n) => {
                let Some((token, account)) = waiting(&self.books.zone_refunds, n) else {
                    return;
                };
                let withdraw = ZonePortal::forceWithdrawCall {
                    asset: tokens[token],
                    account,
                    amount: U256::from(u128::MAX),
                    to: TREASURY,
                };
                self.tempo.portal(ISSUER, withdraw)
            }
            Step::Block {
                token,
                account,
                receive,
                blocked,
            } => {
                let account = BLOCKABLE[account];
                return self.tempo.block(token, account, receive, blocked);
            }
            Step::RefuseEverybody { token, refuse } => {
                return self.tempo.refuse_everybody(token, refuse);
            }
            Step::PauseToken { token, paused } => return self.tempo.pause(token, paused),
            Step::PausePortal { paused: true } => {
                self.tempo.portal(ADMIN, ZonePortal::pauseCall {})
            }
            Step::PausePortal { paused: false } => {
                self.tempo.portal(ADMIN, ZonePortal::resumeCall {})
            }
            Step::Admit { holder, admitted } => {
                let set = ZonePortal::setAllowedAccountCall {
                    account: HOLDERS[holder],
                    allowed: admitted,
                };
                self.tempo.portal(ADMIN, set)
            }
            Step::LimitWithdrawals {
                token,
                amount,
                period,
            } => {
                let limit = ZonePortal::setWithdrawalLimitCall {
                    token: tokens[token],
                    maxAmount: amount.of(token).next_multiple_of(u128::from(period.max(1))),
                    period,
                };
                self.tempo.portal(ADMIN, limit)
            }
            Step::Fees {
                deposit,
                refund,
                withdrawal,
            } => {
                for call in [
                    ZonePortal::setZoneGasRateCall {
                        newZoneGasRate: deposit.into(),
                    }
                    .abi_encode(),
                    ZonePortal::setBouncebackGasCall {
                        newBouncebackGas: refund.into(),
                    }
                    .abi_encode(),
                    ZonePortal::setMaxTempoGasRateCall {
                        newMaxTempoGasRate: withdrawal.into(),
                    }
                    .abi_encode(),
                ] {
                    self.tempo.run(ADMIN, self.tempo.portal, call).unwrap();
                }
                return;
            }
            Step::ClaimRefund(n) => {
                let Some((token, depositor)) = waiting(&self.books.refunds, n) else {
                    return;
                };
                let claim = ZonePortal::claimRefundCall {
                    token: tokens[token],
                };
                self.tempo.portal(depositor, claim)
            }
            Step::ClaimIssuerPayout { token, to_holder } => {
                let claim = ZonePortal::claimIssuerPayoutCall {
                    token: tokens[token],
                    to: payee(to_holder),
                };
                self.tempo.portal(OUTSIDER, claim)
            }
            Step::LiftRestrictions => return self.lift_restrictions(),
            Step::Seal { wait } => {
                self.sealed.push_back(self.tempo.seal(wait));
                return;
            }
            Step::ZoneBlock { txs } => {
                let tempo = self
                    .sealed
                    .pop_front()
                    .unwrap_or_else(|| self.tempo.seal(0));
                let batch = self.zone.block(tempo, &txs, &mut self.books);
                self.batches.push_back(batch);
                return self.check_claims();
            }
            Step::SubmitBatch => {
                if let Some(batch) = self.batches.pop_front() {
                    self.tempo.submit(&batch);
                    let withdrawals = self.books.finalized.pop_front().unwrap();
                    if !withdrawals.is_empty() {
                        self.books.submitted.push_back(withdrawals);
                    }
                }
                return;
            }
            Step::ProcessWithdrawals { count } => {
                let Some(mut batch) = self.books.submitted.pop_front() else {
                    return;
                };
                let rest = batch.split_off(count.min(batch.len()));
                let logs = self.tempo.process(batch.clone(), &rest);
                let Some(logs) = logs else {
                    assert!(self.tempo.is_paused());
                    self.books.submitted.push_front([batch, rest].concat());
                    return;
                };
                if !rest.is_empty() {
                    self.books.submitted.push_front(rest);
                }
                return self.books.on_tempo(&logs, batch);
            }
            Step::ProcessQueued { token, count } => {
                let process = ZonePortal::processQueuedWithdrawalsCall {
                    token: tokens[token],
                    maxEntries: U256::from(count),
                };
                let logs = self.tempo.portal(OUTSIDER, process);
                assert!(logs.is_some() || self.tempo.is_paused());
                logs
            }
        };
        if let Some(logs) = logs {
            self.books.on_tempo(&logs, Vec::new());
        }
    }

    /// Checks both sides against the books.
    fn check(&self) {
        let in_flight = self.books.issuer_payouts_in_flight();
        let get = |balances: &Balances, key| balances.get(&key).copied().unwrap_or_default();
        for (i, token) in self.tempo.tokens.into_iter().enumerate() {
            let portal = |slot| self.tempo.word(self.tempo.portal, slot);
            let on_tempo = |account| self.tempo.word(token, balance_slot(account));
            assert_eq!(
                on_tempo(self.tempo.portal),
                U256::from(self.books.portal_balance(i)),
                "the portal's balance of token {i}"
            );
            for account in TEMPO_ACCOUNTS {
                let key = (i, account);
                let owned = get(&self.books.tempo, key);
                assert_eq!(on_tempo(account), U256::from(owned), "{account} on Tempo");

                let refunds = token.mapping_slot(zone_portal_slots::REFUNDS);
                assert_eq!(
                    portal(account.mapping_slot(refunds)),
                    U256::from(get(&self.books.refunds, key))
                );
                let payees = token.mapping_slot(zone_portal_slots::ISSUER_PAYEES);
                let [expected, owed] = halves(portal(account.mapping_slot(payees)));
                assert_eq!(owed, get(&self.books.issuer_payouts, key));
                assert!(
                    expected >= get(&in_flight, key),
                    "the portal expects too little of token {i} for {account}"
                );
            }

            let queue = token.mapping_slot(zone_portal_slots::QUEUED_WITHDRAWALS);
            let ends = portal(queue).into_limbs();
            let queued: Vec<_> = (ends[0]..ends[1])
                .map(|n| portal(U256::from(n).mapping_slot(queue + U256::ONE) + U256::from(2)))
                .collect();
            let expected = self.books.queued[i].iter().map(|w| U256::from(w.amount));
            assert_eq!(queued, expected.collect::<Vec<_>>());

            let supply = self.zone.word(token, tip20_slots::TOTAL_SUPPLY);
            assert_eq!(supply, U256::from(self.books.zone_supply(i)));
            for holder in HOLDERS {
                let balance = self.zone.word(token, balance_slot(holder));
                let owned = self.books.zone_balance(i, holder);
                assert_eq!(balance, U256::from(owned), "{holder} in the zone");

                let refunds = token.mapping_slot(inbox_slots::WITHDRAWAL_BOUNCE_BACKS);
                assert_eq!(
                    self.zone
                        .word(ZONE_INBOX_ADDRESS, holder.mapping_slot(refunds)),
                    U256::from(get(&self.books.zone_refunds, (i, holder)))
                );
            }
        }
    }

    /// Checks that the ledger can pay what it owes, and that it owes the right amounts.
    fn check_claims(&self) {
        let mut owed = [U256::ZERO; TOKENS];
        for ((asset, token, holder), pending) in self.zone.pending(self.tempo.tokens) {
            self.books.check_pending(asset, token, holder, pending);
            owed[token] += pending;
        }
        for (i, token) in self.tempo.tokens.into_iter().enumerate() {
            if self.books.cancelled[i] {
                assert_eq!(owed[i], U256::ZERO);
                continue;
            }
            let ledger = self
                .zone
                .word(token, balance_slot(ZONE_ISSUER_ACTIONS_ADDRESS));
            assert_eq!(ledger, U256::from(self.books.ledger[i]));
            assert!(ledger >= owed[i]);
            assert!(self.books.ledger[i] >= self.books.unclaimed(i));
        }
    }

    /// Lifts everything that keeps money back.
    fn lift_restrictions(&mut self) {
        self.apply(Step::PausePortal { paused: false });
        for holder in 0..HOLDERS.len() {
            self.apply(Step::Admit {
                holder,
                admitted: true,
            });
        }
        for token in 0..TOKENS {
            self.apply(Step::PauseToken {
                token,
                paused: false,
            });
            self.apply(Step::RefuseEverybody {
                token,
                refuse: false,
            });
            self.apply(Step::LimitWithdrawals {
                token,
                amount: Amount(0, 0),
                period: 0,
            });
            for (account, receive) in (0..BLOCKABLE.len()).cartesian_product([false, true]) {
                self.apply(Step::Block {
                    token,
                    account,
                    receive,
                    blocked: false,
                });
            }
        }
    }

    /// Lets everybody leave the zone, and checks that nobody is owed anything after that.
    fn settle(&mut self) {
        self.lift_restrictions();
        self.apply(Step::Fees {
            deposit: 0,
            refund: 0,
            withdrawal: 0,
        });
        while !self.sealed.is_empty() {
            self.apply(Step::ZoneBlock { txs: Vec::new() });
        }

        let holders = 0..HOLDERS.len();
        let everything = (0..TOKENS).cartesian_product(holders);
        let mut calls = vec![Call::SetFee(0)];
        calls.extend(
            everything
                .clone()
                .map(|(asset, holder)| Call::Claim { asset, holder }),
        );
        // Each one takes the first that is left.
        calls.extend(everything.clone().map(|_| Call::ClaimRefund(0)));
        calls.extend(everything.map(|(token, holder)| Call::Withdraw {
            token,
            from: holder,
            to: holder,
            fallback: holder,
            part: u8::MAX,
            callback: false,
        }));
        // The first round imports what already failed on Tempo, and the second one takes it out.
        for _ in 0..3 {
            self.apply(Step::ZoneBlock {
                txs: free(calls.clone()),
            });
            while !self.batches.is_empty() {
                self.apply(Step::SubmitBatch);
            }
            while !self.books.submitted.is_empty() {
                self.apply(Step::ProcessWithdrawals { count: usize::MAX });
            }
            for token in 0..TOKENS {
                self.apply(Step::ProcessQueued {
                    token,
                    count: u8::MAX,
                });
                for to_holder in [false, true] {
                    self.apply(Step::ClaimIssuerPayout { token, to_holder });
                }
            }
            while waiting(&self.books.refunds, 0).is_some() {
                self.apply(Step::ClaimRefund(0));
            }
            self.check();
        }

        for i in 0..TOKENS {
            // The books keep what the holders of an ended token had. It is worth nothing now.
            let in_zone = if self.books.cancelled[i] {
                0
            } else {
                sum(&self.books.zone, i)
            };
            assert_eq!(in_zone, 0, "token {i} is stuck in the zone");
            assert_eq!(
                self.books.portal_balance(i),
                self.books.fees[i] + self.books.ledger[i],
                "token {i} is stuck in the portal"
            );
        }
        for (_, pending) in self.zone.pending(self.tempo.tokens) {
            assert_eq!(pending, U256::ZERO);
        }
    }
}

/// The token and the account of one of the balances that are not empty.
fn waiting(balances: &Balances, n: usize) -> Option<(usize, Address)> {
    let mut waiting = balances
        .iter()
        .filter(|(_, amount)| **amount != 0)
        .map(|(key, _)| *key);
    let count = waiting.clone().count();
    waiting.nth(n.checked_rem(count)?)
}

fn free(calls: Vec<Call>) -> Vec<Transaction> {
    let fee_token = None;
    calls
        .into_iter()
        .map(|call| Transaction { call, fee_token })
        .collect()
}

fn sequencer() -> PrivateKeySigner {
    PrivateKeySigner::from_bytes(&B256::repeat_byte(1)).unwrap()
}

fn word(storage: &Storage, account: Address, slot: U256) -> U256 {
    storage
        .get(&account)
        .and_then(|account| account.slots.get(&slot))
        .copied()
        .unwrap_or_default()
}

/// Where a token keeps the balance of `account`.
fn balance_slot(account: Address) -> U256 {
    account.mapping_slot(tip20_slots::BALANCES)
}

/// The low and the high half of a storage word.
fn halves(word: U256) -> [u128; 2] {
    let limbs = word.into_limbs();
    [[limbs[0], limbs[1]], [limbs[2], limbs[3]]]
        .map(|[low, high]| u128::from(low) | u128::from(high) << 64)
}

fn amount() -> impl Strategy<Value = Amount> {
    let thousandths = prop_oneof![1 => Just(0), 4 => 1..1_000_000u32];
    (thousandths, any::<u16>()).prop_map(|(thousandths, units)| Amount(thousandths, units))
}

/// The value of a payout for one token of the asset.
fn value() -> impl Strategy<Value = Amount> {
    prop_oneof![
        1 => (1..u16::MAX).prop_map(|units| Amount(0, units)),
        4 => (1..2_000u32, any::<u16>()).prop_map(|(thousandths, units)| Amount(thousandths, units)),
    ]
}

fn call() -> impl Strategy<Value = Call> {
    let token = || 0..TOKENS;
    let holder = || 0..HOLDERS.len();
    let part = || prop_oneof![1 => Just(u8::MAX), 2 => 1..=u8::MAX];
    prop_oneof![
        5 => (token(), holder(), 0..TEMPO_ACCOUNTS.len() - 2, holder(), part(), prop::bool::weighted(0.2))
            .prop_map(|(token, from, to, fallback, part, callback)| Call::Withdraw {
                token,
                from,
                to,
                fallback,
                part,
                callback,
            }),
        2 => (token(), holder(), holder(), part())
            .prop_map(|(token, from, to, part)| Call::Transfer { token, from, to, part }),
        3 => (token(), holder()).prop_map(|(asset, holder)| Call::Claim { asset, holder }),
        2 => any::<usize>().prop_map(Call::ClaimRefund),
        1 => (0..4u8).prop_map(Call::SetFee),
    ]
}

fn transaction() -> impl Strategy<Value = Transaction> {
    (call(), prop::option::of(0..TOKENS))
        .prop_map(|(call, fee_token)| Transaction { call, fee_token })
}

fn step() -> impl Strategy<Value = Step> {
    let token = || 0..TOKENS;
    let holder = || 0..HOLDERS.len();
    let depositor = || 0..=HOLDERS.len();
    prop_oneof![
        6 => (token(), depositor(), depositor(), amount(), prop::bool::weighted(0.6))
            .prop_map(|(token, from, to, amount, readable)| Step::Deposit {
                token,
                from,
                to,
                amount,
                readable,
            }),
        1 => (token(), depositor(), amount())
            .prop_map(|(token, from, amount)| Step::TransferToZone { token, from, amount }),
        5 => (token(), token(), value(), prop::bool::weighted(0.15), any::<bool>())
            .prop_map(|(asset, payout_token, value, cancel, to_holder)| Step::Distribute {
                asset,
                payout_token,
                value,
                cancel,
                to_holder,
            }),
        1 => (token(), prop::bool::weighted(0.2), any::<bool>())
            .prop_map(|(asset, cancel, to_holder)| Step::Distribute {
                asset,
                payout_token: 0,
                value: Amount(0, 0),
                cancel,
                to_holder,
            }),
        3 => (token(), depositor(), 0..2_000_000u32, any::<bool>())
            .prop_map(|(asset, account, amount, to_holder)| Step::ForceWithdraw {
                asset,
                account,
                amount: Amount(amount, 1),
                to_holder,
            }),
        1 => any::<usize>().prop_map(Step::ForceRefund),
        4 => (token(), 0..BLOCKABLE.len(), any::<bool>(), prop::bool::weighted(0.7))
            .prop_map(|(token, account, receive, blocked)| Step::Block {
                token,
                account,
                receive,
                blocked,
            }),
        2 => (token(), prop::bool::weighted(0.6))
            .prop_map(|(token, refuse)| Step::RefuseEverybody { token, refuse }),
        1 => (token(), prop::bool::weighted(0.6))
            .prop_map(|(token, paused)| Step::PauseToken { token, paused }),
        1 => prop::bool::weighted(0.4).prop_map(|paused| Step::PausePortal { paused }),
        1 => (holder(), any::<bool>())
            .prop_map(|(holder, admitted)| Step::Admit { holder, admitted }),
        2 => (token(), 1..500_000u32, 1..100_000u64)
            .prop_map(|(token, amount, period)| Step::LimitWithdrawals {
                token,
                amount: Amount(amount, 0),
                period,
            }),
        1 => (0..4u8, any::<u32>(), 0..4u8)
            .prop_map(|(deposit, refund, withdrawal)| Step::Fees { deposit, refund, withdrawal }),
        1 => any::<usize>().prop_map(Step::ClaimRefund),
        1 => (token(), any::<bool>())
            .prop_map(|(token, to_holder)| Step::ClaimIssuerPayout { token, to_holder }),
        3 => Just(Step::LiftRestrictions),
        3 => prop_oneof![0..100u64, 0..10 * 86_400u64]
            .prop_map(|wait| Step::Seal { wait }),
        9 => prop::collection::vec(transaction(), 0..5).prop_map(|txs| Step::ZoneBlock { txs }),
        7 => Just(Step::SubmitBatch),
        7 => prop_oneof![1..4usize, Just(usize::MAX)]
            .prop_map(|count| Step::ProcessWithdrawals { count }),
        3 => (token(), 1..4u8).prop_map(|(token, count)| Step::ProcessQueued { token, count }),
    ]
}

fn steps() -> impl Strategy<Value = Vec<Step>> {
    prop::collection::vec(step(), 1..160)
}

/// Goes through all steps and compares both sides with the books after each one.
fn live(mut world: World, steps: Vec<Step>) {
    world.check();
    for step in steps {
        world.apply(step);
        world.check();
    }
    world.settle();
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn the_portal_always_holds_what_an_open_zone_owes(steps in steps()) {
        live(World::new(false), steps);
    }

    #[test]
    fn the_portal_always_holds_what_a_closed_zone_owes(steps in steps()) {
        live(World::new(true), steps);
    }
}
