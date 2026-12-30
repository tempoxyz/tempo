//! TIP-1126: what the costliest full buckets need of the gas that `advanceTempo` gets.
//!
//! The protocol fixes how many queue entries one block processes (TIP-1171), so a bucket that needs
//! more gas stops the zone for good.

use super::{issuer_actions::*, *};

use tempo_contracts::zones::IZoneIssuerActions::DistributionClaimed;
use tempo_precompiles::test_util::set_empty_receive_policies;
use test_case::test_case;

use crate::zone_identity::L1Policy;

/// The target of TIP-1171. The call gets 250,000,000.
const TARGET: u64 = 225_000_000;

/// A zone at T17 in which each entry of a bucket concerns another account.
struct Crowd {
    env: ZoneEnv,
    accounts: Vec<Address>,
    /// Number of tokens created so far.
    tokens: u64,
}

impl Crowd {
    fn new() -> eyre::Result<Self> {
        Ok(Self {
            env: ZoneSpec {
                hardfork: TempoHardfork::T17,
                ..spec()
            }
            .apply()?,
            accounts: (1..=DEPOSITS_PER_BUCKET as u64)
                .map(|i| Address::repeat_byte(0xcc).create(i))
                .collect(),
            tokens: 0,
        })
    }

    /// Creates a token that `holders` own. It paid them each of `payout_tokens`, which none of them
    /// was settled for yet. With `refuses`, they may neither send nor receive it.
    fn token(
        &mut self,
        holders: &[Address],
        refuses: bool,
        payout_tokens: &[Address],
    ) -> eyre::Result<Address> {
        self.tokens += 1;
        let salt = B256::from(U256::from(self.tokens));
        let refused = if refuses { holders } else { &[] };
        Ok(self.env.with_storage(|| -> tempo_precompiles::Result<_> {
            let list = || {
                TIP403Setup::blacklist(ALICE)
                    .with_members(refused.iter().copied())
                    .apply()
            };
            let policy = TIP403Setup::compound(list()?, list()?, list()?);
            let token = holders
                .iter()
                .fold(
                    bridged("ACME", 0)
                        .with_salt(salt)
                        .with_transfer_policy(policy),
                    |token, &holder| token.with_mint(holder, U256::from(100)),
                )
                .apply()?
                .address();
            for &payout_token in payout_tokens {
                ZoneIssuerActions::new().apply_distribution(&payout(token, payout_token, false))?;
            }
            Ok(token)
        })?)
    }

    /// Creates the four tokens that every other token paid out.
    fn payout_tokens(&mut self) -> eyre::Result<Vec<Address>> {
        (0..4).map(|_| self.token(&[], false, &[])).collect()
    }

    /// Processes `entries` in a block that also enables as many tokens as it can. Returns the gas.
    fn process(
        &mut self,
        entries: Vec<QueuedDeposit>,
        decryptions: Vec<DecryptionData>,
    ) -> eyre::Result<u64> {
        assert_eq!(entries.len(), DEPOSITS_PER_BUCKET);
        let enabled = (1..=MAX_UNPROCESSED_TOKEN_ENABLEMENTS)
            .map(|index| maximum_metadata_token(index as u16))
            .collect::<Vec<_>>();
        for enabled in &enabled {
            self.env.queue_token_enablement(enabled);
        }
        self.start_transaction();

        let output = self.env.advance_tempo(entries, decryptions, enabled)?;

        assert!(output.is_success(), "{output:?}");
        assert!(output.gas_used < TARGET);
        Ok(output.gas_used)
    }

    /// Makes every account and slot cold, which the setup left warm.
    fn start_transaction(&mut self) {
        self.env.ctx.evm().state_mut().commit_transaction();
    }
}

/// Pays one `payout_token` for each unit of `asset`.
fn payout(asset: Address, payout_token: Address, cancel: bool) -> Distribution {
    Distribution {
        payoutToken: payout_token,
        ..distribution(asset, ONE, 1_000_000, cancel)
    }
}

/// The issuer takes a cancelled asset from accounts that never claimed. Each account is owed all
/// five payouts that such an asset can have, may neither send nor receive the five tokens, and is
/// owed four payouts for holding each of them.
#[test_case(1 => 102_327_410; "one asset")]
#[test_case(DEPOSITS_PER_BUCKET => 135_761_410; "an asset for each account")]
fn a_bucket_of_forced_withdrawals_fits(assets: usize) -> u64 {
    let mut crowd = Crowd::new().unwrap();
    let payout_tokens = crowd.payout_tokens().unwrap();
    let mut entries = Vec::new();
    for holders in crowd.accounts.clone().chunks(DEPOSITS_PER_BUCKET / assets) {
        let asset = crowd.token(holders, true, &[]).unwrap();
        for i in 0..5 {
            let payout_token = crowd.token(holders, true, &payout_tokens).unwrap();
            let entry = payout(asset, payout_token, i == 4);
            crowd
                .env
                .with_storage(|| ZoneIssuerActions::new().apply_distribution(&entry))
                .unwrap();
        }
        entries.extend(holders.iter().map(|&holder| {
            queue_forced_withdrawal(&crowd.env, forced_withdrawal(asset, holder, U256::MAX))
        }));
    }

    let gas = crowd.process(entries, Vec::new()).unwrap();

    let logs = crowd.env.ctx.logs().iter();
    let claims = logs.filter_map(|log| DistributionClaimed::decode_log(log).ok());
    assert_eq!(claims.count(), 5 * DEPOSITS_PER_BUCKET);
    gas
}

/// Each recipient has a receive policy with lists of its own, belongs to an org that accepts the
/// deposit, and is owed four payouts for the token it already has.
#[test_case(false => 22_738_500; "credited")]
#[test_case(true => 18_589_610; "refused by the token")]
fn a_bucket_of_deposits_fits(refused: bool) -> u64 {
    let mut crowd = Crowd::new().unwrap();
    let accounts = crowd.accounts.clone();
    let payout_tokens = crowd.payout_tokens().unwrap();
    let token = crowd.token(&accounts, refused, &payout_tokens).unwrap();
    let block = crowd.env.child_header.inner.number;
    crowd
        .env
        .write_portal(block, |portal| portal.identity_enforced.write(true));
    crowd
        .env
        .with_storage(|| -> ZoneResult<()> {
            for &account in &accounts {
                set_empty_receive_policies(ALICE, &[account])?;
            }
            let mut identity = ZoneIdentity::new();
            let org = identity.create_org(ALICE, ALICE, ALICE)?;
            identity.add_members(ALICE, org, &accounts)?;
            let policy = L1Policy {
                open_deposit: true,
                open_withdrawal: false,
            };
            identity.set_l1_policy(ALICE, org, &[token], policy)
        })
        .unwrap();
    let fixture = EncryptedDepositFixture::new();
    seed_encryption_key(&crowd.env, &fixture);
    let (entries, decryptions) = accounts
        .iter()
        .map(|&account| {
            let (deposit, decryption) = encrypted_deposit(&fixture, account, 1);
            let deposit = Deposit { token, ..deposit };
            let entry = crowd.env.queue_deposit(DepositType::Deposit, deposit);
            (entry, decryption)
        })
        .unzip();

    let gas = crowd.process(entries, decryptions).unwrap();

    let refunds = crowd.env.pending_withdrawals().len();
    assert_eq!(refunds, if refused { DEPOSITS_PER_BUCKET } else { 0 });
    gas
}

/// Withdrawals that failed on Tempo come back to accounts like those of the deposits above.
#[test]
fn a_bucket_of_bounced_withdrawals_fits() -> eyre::Result<()> {
    let mut crowd = Crowd::new()?;
    let accounts = crowd.accounts.clone();
    let payout_tokens = crowd.payout_tokens()?;
    let token = crowd.token(&accounts, false, &payout_tokens)?;
    let mut entries = Vec::new();
    for (nonce, &account) in (1..).zip(&accounts) {
        crowd
            .env
            .with_storage(|| set_empty_receive_policies(ALICE, &[account]))?;
        entries.push(queue_bounce_back(&mut crowd.env, token, account, 1, nonce)?);
    }

    assert_eq!(crowd.process(entries, Vec::new())?, 19_971_020);

    assert_eq!(crowd.env.balance(token, accounts[0]), U256::from(101));
    Ok(())
}

/// Each entry cancels another asset that already paid out four tokens, with a fifth one of its own.
/// The rest of the funding and the supply of the asset both go back to Tempo.
#[test]
fn a_bucket_of_distributions_fits() -> eyre::Result<()> {
    let mut crowd = Crowd::new()?;
    let payout_tokens = crowd.payout_tokens()?;
    let mut entries = Vec::new();
    for holder in crowd.accounts.clone() {
        let asset = crowd.token(&[holder], false, &payout_tokens)?;
        let payout_token = crowd.token(&[], false, &[])?;
        entries.push(queue_distribution(
            &crowd.env,
            payout(asset, payout_token, true),
        ));
    }

    assert_eq!(crowd.process(entries, Vec::new())?, 38_838_920);

    // The batch of that block has to end all of them.
    let withdrawals = crowd.env.pending_withdrawals().len();
    assert_eq!(withdrawals, 2 * DEPOSITS_PER_BUCKET);
    crowd.start_transaction();
    let output = crowd.env.finalize_batch(withdrawals)?;
    assert!(output.is_success(), "{output:?}");
    assert_eq!(output.gas_used, 15_080_031);
    Ok(())
}
