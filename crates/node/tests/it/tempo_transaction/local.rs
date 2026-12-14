//! Local (single-node) test environment and localnet-only integration tests.
//!
//! Contains the [`Localnet`] [`TestEnv`](super::types::TestEnv) implementation
//! which spins up an in-process node with direct pool/block access, plus tests
//! that require pool introspection or controlled block mining.

use super::types::{FillTestCase, KeyType, NonceMode, TestEnv};
use crate::utils::{ForkSchedule, SingleNodeSetup, TestNodeBuilder, make_genesis_at};
use alloy::{
    consensus::{BlockHeader, Transaction},
    network::{EthereumWallet, ReceiptResponse},
    primitives::{Address, B256, Bytes, Signature, U256},
    providers::{Provider, ProviderBuilder},
    signers::{SignerSync, local::PrivateKeySigner},
    sol_types::SolCall,
};
use alloy_eips::Encodable2718;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use eyre::{OptionExt, WrapErr};
use p256::ecdsa::signature::Signer;
use reth_e2e_test_utils::wallet::test_signer;
use reth_ethereum::network::{NetworkSyncUpdater, SyncState};
use reth_node_api::BuiltPayload;
use reth_primitives_traits::transaction::TxHashRef;
use reth_transaction_pool::TransactionPool;
use sha2::{Digest, Sha256};
use tempo_alloy::{TempoNetwork, provider::TempoProviderBuilderExt, rpc::TempoTransactionReceipt};
use tempo_chainspec::{hardfork::TempoHardfork, spec::TEMPO_T1_BASE_FEE};
use tempo_contracts::precompiles::{
    DEFAULT_FEE_TOKEN,
    account_keychain::IAccountKeychain::{
        IAccountKeychainInstance, authorizeAdminKeyCall, burnKeyAuthorizationWitnessCall,
        revokeKeyCall,
    },
};
use tempo_node::{evm::expiring_nonces::ExpiringNonce, rpc::TempoTransactionRequest};
use tempo_precompiles::{
    ACCOUNT_KEYCHAIN_ADDRESS,
    account_keychain::updateSpendingLimitCall,
    tip20::ITIP20::{self},
};
use tempo_primitives::{
    TempoTransaction, TempoTxEnvelope,
    transaction::{
        KeyAuthorization, SignedKeyAuthorization,
        tempo_transaction::Call,
        tt_signature::{
            KeychainSignature, PrimitiveSignature, TempoSignature, WebAuthnSignature, p256_keypair,
        },
    },
};

use super::helpers::*;

fn test_secp256k1_access_key_signature() -> TempoSignature {
    Signature::test_signature().into()
}

fn create_admin_key_authorization(
    signer: &impl SignerSync,
    admin_account: Address,
    key_id: Address,
    chain_id: u64,
) -> eyre::Result<SignedKeyAuthorization> {
    let key_auth = KeyAuthorization::unrestricted(
        chain_id,
        tempo_primitives::SignatureType::Secp256k1,
        key_id,
    )
    .into_admin(admin_account);
    let signature = signer.sign_hash_sync(&key_auth.signature_hash())?;
    Ok(key_auth.into_signed(PrimitiveSignature::Secp256k1(signature)))
}

fn authorize_admin_key_call(key_id: Address, witness: B256) -> Call {
    Call::new(
        ACCOUNT_KEYCHAIN_ADDRESS,
        authorizeAdminKeyCall {
            keyId: key_id,
            signatureType: tempo_contracts::precompiles::IAccountKeychain::SignatureType::Secp256k1,
            witness,
        }
        .abi_encode(),
    )
}

/// Single-node local test environment with direct node access.
pub(crate) struct Localnet {
    pub setup: SingleNodeSetup,
    pub provider: alloy::providers::RootProvider,
    pub chain_id: u64,
    pub funder_signer: PrivateKeySigner,
    pub funder_addr: Address,
}

impl Localnet {
    pub(crate) async fn new() -> eyre::Result<Self> {
        Self::with_schedule(ForkSchedule::Devnet).await
    }

    pub(crate) async fn with_schedule(schedule: ForkSchedule) -> eyre::Result<Self> {
        reth_tracing::init_test_tracing();
        let setup = TestNodeBuilder::new()
            .with_schedule(schedule)
            .build_with_node_access()
            .await?;
        let provider = alloy::providers::RootProvider::new_http(setup.node.rpc_url());
        let chain_id = provider.get_chain_id().await?;
        let funder_signer = test_signer(0);
        let funder_addr = funder_signer.address();
        Ok(Self {
            setup,
            provider,
            chain_id,
            funder_signer,
            funder_addr,
        })
    }

    /// Mines the encoded transaction alone in the next block and returns its receipt.
    async fn mine_tx(
        &mut self,
        encoded: Vec<u8>,
        tx_hash: B256,
    ) -> eyre::Result<TempoTransactionReceipt> {
        let receipt = self
            .setup
            .node
            .mine([encoded.into()])
            .await?
            .receipts
            .remove(0);
        eyre::ensure!(
            receipt.transaction_hash == tx_hash,
            "mined transaction {} instead of {tx_hash}",
            receipt.transaction_hash
        );
        Ok(receipt)
    }
}

impl super::types::TestEnv for Localnet {
    type P = alloy::providers::RootProvider;

    fn provider(&self) -> &Self::P {
        &self.provider
    }

    fn chain_id(&self) -> u64 {
        self.chain_id
    }

    fn hardfork(&self) -> TempoHardfork {
        self.setup.hardfork
    }

    async fn fund_account(&mut self, addr: Address) -> eyre::Result<U256> {
        let amount = rand_funding_amount();
        fund_address_with(
            &mut self.setup,
            &self.provider,
            &self.funder_signer,
            self.funder_addr,
            addr,
            amount,
            DEFAULT_FEE_TOKEN,
            self.chain_id,
        )
        .await?;
        Ok(amount)
    }

    async fn submit_tx_expecting_rejection(
        &self,
        encoded: Vec<u8>,
        expected_reason: Option<&str>,
    ) -> eyre::Result<()> {
        // Handler-level rejection
        let handler_result = self.setup.node.inject_tx(encoded.clone().into()).await;
        assert!(handler_result.is_err(), "Handler should reject the tx");

        // RPC-level rejection
        let rpc_result = self
            .provider()
            .raw_request::<_, B256>("eth_sendRawTransaction".into(), [encoded])
            .await;
        assert!(rpc_result.is_err(), "RPC should reject the transaction");

        if let (Some(reason), Err(err)) = (expected_reason, &rpc_result) {
            assert!(
                rpc_error_contains_reason(err, reason),
                "Rejection error should contain '{reason}', got: {err}"
            );
        }
        Ok(())
    }

    async fn submit_tx(
        &mut self,
        encoded: Vec<u8>,
        tx_hash: B256,
    ) -> eyre::Result<serde_json::Value> {
        let receipt = self.mine_tx(encoded, tx_hash).await?;
        assert!(receipt.status(), "Receipt status mismatch for {tx_hash}");
        Ok(serde_json::to_value(receipt)?)
    }

    async fn bump_protocol_nonce(
        &mut self,
        signer: &PrivateKeySigner,
        signer_addr: Address,
        count: u64,
    ) -> eyre::Result<()> {
        let recipient = Address::random();
        let start_nonce = self.provider.get_transaction_count(signer_addr).await?;

        for i in 0..count {
            let tx = create_basic_aa_tx(
                self.chain_id,
                start_nonce + i,
                vec![Call::new(recipient, Bytes::new())],
                300_000,
            );

            let signature = sign_aa_tx_secp256k1(&tx, signer)?;
            let envelope: TempoTxEnvelope = tx.into_signed(signature).into();
            let tx_hash = *envelope.tx_hash();
            self.mine_tx(envelope.encoded_2718(), tx_hash).await?;
            self.setup.node.wait_for_pool_removal([tx_hash]).await?;
        }

        let final_nonce = self.provider.get_transaction_count(signer_addr).await?;
        assert_eq!(
            final_nonce,
            start_nonce + count,
            "Protocol nonce should have bumped"
        );
        Ok(())
    }

    async fn current_block_timestamp(&mut self) -> eyre::Result<u64> {
        self.setup.node.advance_blocks(3).await?;
        let block = self
            .provider
            .get_block_by_number(Default::default())
            .await?
            .ok_or_else(|| eyre::eyre!("latest block missing"))?;
        Ok(block.header.timestamp())
    }

    /// Mined block timestamps advance by one second per block, so mining
    /// reaches `target` without waiting on wall time.
    async fn wait_for_block_timestamp(&mut self, target: u64) -> eyre::Result<u64> {
        let mut timestamp = self.current_block_timestamp().await?;
        while timestamp < target {
            let next = self.current_block_timestamp().await?;
            eyre::ensure!(next > timestamp, "local block timestamps stopped advancing");
            timestamp = next;
        }
        Ok(timestamp)
    }

    async fn submit_tx_unchecked(
        &mut self,
        encoded: Vec<u8>,
        tx_hash: B256,
    ) -> eyre::Result<serde_json::Value> {
        let receipt = self.mine_tx(encoded, tx_hash).await?;
        Ok(serde_json::to_value(receipt)?)
    }

    async fn submit_tx_sync(
        &mut self,
        encoded: Vec<u8>,
        tx_hash: B256,
    ) -> eyre::Result<serde_json::Value> {
        let sync = self
            .provider
            .raw_request::<_, serde_json::Value>("eth_sendRawTransactionSync".into(), [encoded]);
        self.setup
            .node
            .advance_while(sync)
            .await?
            .map_err(|err| eyre::eyre!("Sync request failed: {err}"))?;

        // The receipt may not be queryable as soon as the sync request completes.
        let receipt = self.setup.node.advance_until_receipt(tx_hash).await?;
        assert!(receipt.status(), "Receipt status mismatch for {tx_hash}");
        Ok(serde_json::to_value(receipt)?)
    }
}

/// From T14 a fee payer signature costs one cold account access, which the node's estimate includes
/// only for a request marked as sponsored. `TempoGasFiller` estimates a sponsored request without
/// the marker, so both providers must add that access when they fill: `TempoGasFiller` for a
/// request that carries the marker, and a provider built with `sponsor` for one that does not.
/// `SponsorFiller` marks a request only when it fills, after `TempoGasFiller` prepared in the same
/// round, and a request that carries its chain id, as `ChainIdFiller` sets it from its cache on
/// every request after a provider's first, is prepared in that first round.
#[tokio::test(flavor = "multi_thread")]
async fn test_fill_includes_the_fee_payer_access_at_t14() -> eyre::Result<()> {
    let mut env = Localnet::new().await?;
    assert!(env.hardfork().is_t14(), "the devnet schedule starts at T14");
    let signer = PrivateKeySigner::random();
    let current_timestamp = env.current_block_timestamp().await?;
    let test_case = FillTestCase::new(NonceMode::Protocol, KeyType::Secp256k1);
    let mut marked = sponsored_fill_request(
        &test_case,
        signer.address(),
        current_timestamp,
        env.hardfork().expiring_nonce_max_expiry_secs(),
    );
    marked.set_fee_token(DEFAULT_FEE_TOKEN);
    let mut marked_with_chain_id = marked.clone();
    marked_with_chain_id.inner.chain_id = Some(env.chain_id);
    let unmarked = TempoTransactionRequest {
        fee_payer_signature: None,
        ..marked_with_chain_id.clone()
    };

    let rpc_url = env.setup.node.rpc_url();
    let sponsor_provider = ProviderBuilder::new_with_network::<TempoNetwork>()
        .sponsor(rpc_url.as_str())
        .connect(rpc_url.as_str())
        .await?;
    let filled_by_gas_filler = env
        .setup
        .node
        .rpc_provider_for::<TempoNetwork>()
        .fill(marked.clone())
        .await?;
    let filled_by_sponsor_provider = sponsor_provider.fill(unmarked).await?;
    for (provider, filled, marked) in [
        ("gas filler", filled_by_gas_filler, &marked),
        (
            "sponsor provider",
            filled_by_sponsor_provider,
            &marked_with_chain_id,
        ),
    ] {
        let filled = filled
            .as_builder()
            .ok_or_eyre("the filler built the transaction")?;
        assert_eq!(
            filled.fee_payer_signature, marked.fee_payer_signature,
            "{provider}"
        );
        assert_eq!(
            filled.inner.gas,
            Some(estimate_gas(&env.provider, marked).await?),
            "{provider}"
        );
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn test_aa_2d_nonce_pool_comprehensive() -> eyre::Result<()> {
    let localnet = Localnet::new().await?;
    let Localnet {
        mut setup,
        provider,
        chain_id,
        funder_signer: alice_signer,
        funder_addr: alice_addr,
        ..
    } = localnet;

    println!("\n=== Comprehensive 2D Nonce Pool Test ===\n");
    println!("Alice address: {alice_addr}");

    let recipient = Address::random();

    // ===========================================================================
    // Scenario 1: Pool Routing & Independence
    // ===========================================================================
    println!("\n--- Scenario 1: Pool Routing & Independence ---");

    let initial_nonce = provider.get_transaction_count(alice_addr).await?;
    println!("Initial protocol nonce: {initial_nonce}");

    // Send 3 transactions with different nonce_keys
    let mut sent = vec![];
    sent.push(
        send_tx(
            &mut setup,
            &alice_signer,
            chain_id,
            recipient,
            0,
            initial_nonce,
            TEMPO_T1_BASE_FEE as u128,
        )
        .await?,
    ); // Protocol nonce lane
    sent.push(
        send_tx(
            &mut setup,
            &alice_signer,
            chain_id,
            recipient,
            1,
            0,
            TEMPO_T1_BASE_FEE as u128,
        )
        .await?,
    ); // 2D nonce lane
    sent.push(
        send_tx(
            &mut setup,
            &alice_signer,
            chain_id,
            recipient,
            2,
            0,
            TEMPO_T1_BASE_FEE as u128,
        )
        .await?,
    ); // 2D nonce lane

    for tx_hash in &sent {
        // Assert that transactions are in the pool
        assert!(
            setup.node.inner.pool.contains(tx_hash),
            "Transaction should be in the pool"
        );
    }

    // Mine block, which fails unless it includes all submitted transactions
    let mined1 = setup.node.mine_pooled(sent.iter().copied()).await?;

    println!(
        "\n  Block {} mined with {} transactions",
        mined1.block().inner.number,
        mined1.block().body().transactions.len()
    );

    // Verify protocol nonce incremented
    let protocol_nonce_after = provider.get_transaction_count(alice_addr).await?;
    assert_eq!(
        protocol_nonce_after,
        initial_nonce + 1,
        "Protocol nonce should increment only once"
    );
    println!("  ✓ Protocol nonce: {initial_nonce} → {protocol_nonce_after}",);

    setup
        .node
        .wait_for_pool_removal(sent.iter().copied())
        .await
        .wrap_err("scenario 1 transactions did not leave the pool")?;
    println!("  ✓ All 3 transactions from different nonce lanes included in block");

    // ===========================================================================
    // Scenario 2: Priority Fee Ordering (with subsequent nonces)
    // ===========================================================================
    println!("\n--- Scenario 2: Priority Fee Ordering ---");

    // Send transactions with different priority fees
    let low_fee = 1_000_000_000u128; // 1 gwei
    let mid_fee = 5_000_000_000u128; // 5 gwei
    let high_fee = 10_000_000_000u128; // 10 gwei

    let mut sent = vec![];
    sent.push(
        send_tx(
            &mut setup,
            &alice_signer,
            chain_id,
            recipient,
            0,
            protocol_nonce_after,
            low_fee,
        )
        .await?,
    ); // Protocol nonce lane, low fee
    sent.push(
        send_tx(
            &mut setup,
            &alice_signer,
            chain_id,
            recipient,
            1,
            1,
            high_fee,
        )
        .await?,
    ); // 2D nonce lane, highest fee
    sent.push(
        send_tx(
            &mut setup,
            &alice_signer,
            chain_id,
            recipient,
            2,
            1,
            mid_fee,
        )
        .await?,
    ); // 2D nonce lane, medium fee

    for tx_hash in &sent {
        // Assert that transactions are in the pool
        assert!(
            setup.node.inner.pool.contains(tx_hash),
            "Transaction should be in the pool"
        );
    }

    // Mine block, which fails unless it includes all submitted transactions
    let mined2 = setup.node.mine_pooled(sent.iter().copied()).await?;
    let block2_txs = &mined2.block().body().transactions;

    println!(
        "\n  Block {} mined with {} transactions",
        mined2.block().inner.number,
        block2_txs.len()
    );

    assert_eq!(
        provider.get_transaction_count(alice_addr).await?,
        initial_nonce + 2,
        "Protocol nonce should have incremented twice"
    );

    // Extract priority fees in block order, filtered to only our submitted txs
    let priority_fees: Vec<u128> = block2_txs
        .iter()
        .filter(|tx| sent.contains(tx.tx_hash()))
        .filter_map(|tx| match tx {
            TempoTxEnvelope::AA(aa_tx) => {
                println!(
                    "    TX with nonce_key={}, nonce={}, priority_fee={} gwei",
                    aa_tx.tx().nonce_key,
                    aa_tx.tx().nonce,
                    aa_tx.tx().max_priority_fee_per_gas / 1_000_000_000
                );
                Some(aa_tx.tx().max_priority_fee_per_gas)
            }
            _ => None,
        })
        .collect();

    // Verify all 3 transactions are included and ordered by descending priority fee
    assert_eq!(priority_fees.len(), 3, "Should have 3 AA transactions");
    assert!(
        priority_fees.windows(2).all(|w| w[0] >= w[1]),
        "Transactions should be ordered by descending priority fee, got: {priority_fees:?}"
    );
    println!("  ✓ All transactions included and ordered by descending priority fee");

    setup
        .node
        .wait_for_pool_removal(sent.iter().copied())
        .await
        .wrap_err("scenario 2 transactions did not leave the pool")?;

    // ===========================================================================
    // Scenario 3: Nonce Gap Handling
    // ===========================================================================
    println!("\n--- Scenario 3: Nonce Gap Handling ---");

    // Send nonce=0 for nonce_key=3 (should be pending)
    let pending = send_tx(
        &mut setup,
        &alice_signer,
        chain_id,
        recipient,
        3,
        0,
        TEMPO_T1_BASE_FEE as u128,
    )
    .await?;
    println!("  Sent nonce_key=3, nonce=0 (should be pending)");

    // Send nonce=2 for nonce_key=3 (should be queued - gap at nonce=1)
    let queued = send_tx(
        &mut setup,
        &alice_signer,
        chain_id,
        recipient,
        3,
        2,
        TEMPO_T1_BASE_FEE as u128,
    )
    .await?;
    println!("  Sent nonce_key=3, nonce=2 (should be queued - gap at nonce=1)");

    // Assert that both transactions are in the pool and tracked correctly
    assert!(
        setup
            .node
            .inner
            .pool
            .pending_transactions()
            .iter()
            .any(|tx| tx.hash() == &pending)
    );
    assert!(
        setup
            .node
            .inner
            .pool
            .queued_transactions()
            .iter()
            .any(|tx| tx.hash() == &queued)
    );

    // Mine block - only nonce=0 should be included
    let payload3 = setup.node.advance_block().await?;
    let block3_txs = &payload3.block().body().transactions;

    println!(
        "\n  Block {} mined with {} transactions",
        payload3.block().inner.number,
        block3_txs.len()
    );

    // Count AA transactions with nonce_key=3
    let nonce_key_3_txs: Vec<_> = block3_txs
        .iter()
        .filter_map(|tx| {
            if tx.nonce_key() == Some(U256::from(3)) {
                Some(tx.nonce())
            } else {
                None
            }
        })
        .collect();

    assert_eq!(
        nonce_key_3_txs.len(),
        1,
        "Only 1 transaction (nonce=0) should be included, nonce=2 should be queued"
    );
    assert_eq!(
        nonce_key_3_txs[0], 0,
        "The included transaction should have nonce=0"
    );
    println!("  ✓ Only nonce=0 included, nonce=2 correctly queued due to gap");

    // Fill the gap - send nonce=1
    let new_pending = send_tx(
        &mut setup,
        &alice_signer,
        chain_id,
        recipient,
        3,
        1,
        TEMPO_T1_BASE_FEE as u128,
    )
    .await?;
    println!("\n  Sent nonce_key=3, nonce=1 (fills the gap)");

    assert!(
        setup
            .node
            .inner
            .pool
            .pending_transactions()
            .iter()
            .any(|tx| tx.hash() == &new_pending)
    );
    assert!(
        setup
            .node
            .inner
            .pool
            .pending_transactions()
            .iter()
            .any(|tx| tx.hash() == &queued)
    );

    // Mine block - both nonce=1 and nonce=2 should be included now
    let payload4 = setup.node.advance_block().await?;
    let block4_txs = &payload4.block().body().transactions;

    println!(
        "\n  Block {} mined with {} transactions",
        payload4.block().inner.number,
        block4_txs.len()
    );

    // Count AA transactions with nonce_key=3
    let mut nonce_key_3_txs_after: Vec<_> = block4_txs
        .iter()
        .filter_map(|tx| {
            if tx.nonce_key() == Some(U256::from(3)) {
                Some(tx.nonce())
            } else {
                None
            }
        })
        .collect();

    nonce_key_3_txs_after.sort();

    // After filling the gap, both nonce=1 and nonce=2 should be mined
    assert!(
        nonce_key_3_txs_after.contains(&1),
        "nonce=1 should be included after filling gap"
    );
    assert!(
        nonce_key_3_txs_after.contains(&2),
        "nonce=2 should be promoted from queue after gap is filled"
    );
    println!("  ✓ Both nonce=1 and nonce=2 included");

    setup
        .node
        .wait_for_pool_removal([pending, queued, new_pending])
        .await
        .wrap_err("scenario 3 transactions did not leave the pool")?;

    Ok(())
}
/// Sign and inject a secp256k1 AA transaction with a custom nonce key and priority fee.
async fn send_tx(
    setup: &mut crate::utils::SingleNodeSetup,
    signer: &impl SignerSync,
    chain_id: u64,
    recipient: Address,
    nonce_key: u64,
    nonce: u64,
    priority_fee: u128,
) -> eyre::Result<B256> {
    let mut tx = create_basic_aa_tx(
        chain_id,
        nonce,
        vec![Call::new(recipient, Bytes::new())],
        2_000_000,
    );
    tx.nonce_key = U256::from(nonce_key);
    tx.max_priority_fee_per_gas = priority_fee;
    tx.max_fee_per_gas = TEMPO_T1_BASE_FEE as u128 + priority_fee;
    tx.fee_token = None;

    let signature = sign_aa_tx_secp256k1(&tx, signer)?;
    let envelope: TempoTxEnvelope = tx.into_signed(signature).into();
    let tx_hash = *envelope.tx_hash();
    setup.node.inject_tx(envelope.encoded_2718().into()).await?;
    println!(
        "  ✓ Sent tx: nonce_key={nonce_key}, nonce={nonce}, priority_fee={} gwei",
        priority_fee / 1_000_000_000
    );
    Ok(tx_hash)
}

#[tokio::test(flavor = "multi_thread")]
async fn test_aa_2d_nonce_out_of_order_arrival() -> eyre::Result<()> {
    let Localnet {
        mut setup,
        chain_id,
        funder_signer: alice_signer,
        ..
    } = Localnet::new().await?;

    let recipient = Address::random();

    println!("\n=== Out-of-Order Nonce Arrival Test ===");
    println!("Testing nonce_key=4 with nonces arriving as: [5, 0, 2]");
    println!("Expected: Only execute in order, queue out-of-order txs\n");

    // Step 1: Send nonce=5 (should be queued - large gap)
    println!("Step 1: Send nonce=5 (should be queued - gap at 0,1,2,3,4)");
    send_tx(
        &mut setup,
        &alice_signer,
        chain_id,
        recipient,
        4,
        5,
        10_000_000_000,
    )
    .await?;

    // Step 2: Send nonce=0 (should be pending - ready to execute)
    println!("\nStep 2: Send nonce=0 (should be pending - ready to execute)");
    send_tx(
        &mut setup,
        &alice_signer,
        chain_id,
        recipient,
        4,
        0,
        10_000_000_000,
    )
    .await?;

    // Step 3: Send nonce=2 (should be queued - gap at 1)
    println!("\nStep 3: Send nonce=2 (should be queued - gap at 1)");
    send_tx(
        &mut setup,
        &alice_signer,
        chain_id,
        recipient,
        4,
        2,
        10_000_000_000,
    )
    .await?;

    // Mine block - only nonce=0 should execute
    println!("\nMining block (should only include nonce=0)...");
    let payload1 = setup.node.advance_block().await?;
    let block1_txs = &payload1.block().body().transactions;

    let executed_nonces: Vec<u64> = block1_txs
        .iter()
        .filter_map(|tx| {
            if tx.nonce_key() == Some(U256::from(4)) {
                Some(tx.nonce())
            } else {
                None
            }
        })
        .collect();

    assert_eq!(executed_nonces, vec![0], "Only nonce=0 should execute");
    println!("  ✓ Block 1: Only nonce=0 executed (nonce=2 and nonce=5 correctly queued)");

    // Step 4: Send nonce=1 (fills first gap)
    println!("\nStep 4: Send nonce=1 (fills gap before nonce=2)");
    send_tx(
        &mut setup,
        &alice_signer,
        chain_id,
        recipient,
        4,
        1,
        10_000_000_000,
    )
    .await?;

    // Mine block - nonce=1 and nonce=2 should both execute (promotion!)
    println!("\nMining block (should include nonce=1 AND nonce=2 via promotion)...");
    let payload2 = setup.node.advance_block().await?;
    let block2_txs = &payload2.block().body().transactions;

    let mut executed_nonces: Vec<u64> = block2_txs
        .iter()
        .filter_map(|tx| {
            if tx.nonce_key() == Some(U256::from(4)) {
                Some(tx.nonce())
            } else {
                None
            }
        })
        .collect();
    executed_nonces.sort();

    assert!(executed_nonces.contains(&1), "nonce=1 should execute");
    assert!(
        executed_nonces.contains(&2),
        "nonce=2 should promote and execute"
    );
    println!("  ✓ Block 2: nonce=1 and nonce=2 executed (promotion worked!)");

    // Step 5: Send nonces 3 and 4 (fills remaining gaps)
    println!("\nStep 5: Send nonces 3 and 4 (fills gaps before nonce=5)");
    send_tx(
        &mut setup,
        &alice_signer,
        chain_id,
        recipient,
        4,
        3,
        10_000_000_000,
    )
    .await?;
    send_tx(
        &mut setup,
        &alice_signer,
        chain_id,
        recipient,
        4,
        4,
        10_000_000_000,
    )
    .await?;

    // Mine block - nonces 3, 4, and 5 should all execute
    println!("\nMining block (should include nonces 3, 4, AND 5 via promotion)...");
    let payload3 = setup.node.advance_block().await?;
    let block3_txs = &payload3.block().body().transactions;

    let mut executed_nonces: Vec<u64> = block3_txs
        .iter()
        .filter_map(|tx| {
            if tx.nonce_key() == Some(U256::from(4)) {
                Some(tx.nonce())
            } else {
                None
            }
        })
        .collect();
    executed_nonces.sort();

    assert!(executed_nonces.contains(&3), "nonce=3 should execute");
    assert!(executed_nonces.contains(&4), "nonce=4 should execute");
    assert!(
        executed_nonces.contains(&5),
        "nonce=5 should finally promote and execute"
    );
    Ok(())
}

#[tokio::test]
async fn test_aa_webauthn_signature_negative_cases() -> eyre::Result<()> {
    reth_tracing::init_test_tracing();

    // Setup test node with direct access
    let setup = TestNodeBuilder::new().build_with_node_access().await?;

    // Generate the correct P256 key pair for WebAuthn
    let (correct_signing_key, correct_pub_key_x, correct_pub_key_y, _) = p256_keypair();

    // Generate a different (wrong) P256 key pair
    let (wrong_signing_key, wrong_pub_key_x, wrong_pub_key_y, _) = p256_keypair();

    // Use TEST_MNEMONIC account for provider wallet
    let funder_signer = test_signer(0);

    // Create provider with funder's wallet
    let funder_wallet = EthereumWallet::from(funder_signer.clone());
    let provider = setup.node.rpc_provider_with_wallet(funder_wallet);

    println!("\n=== Testing WebAuthn Negative Cases ===\n");

    // Get chain ID
    let chain_id = provider.get_chain_id().await?;

    // Create recipient address for test transactions
    let recipient = Address::random();

    let create_test_tx = |nonce_seq: u64| {
        let mut tx = create_basic_aa_tx(
            chain_id,
            nonce_seq,
            vec![Call::new(recipient, Bytes::new())],
            2_000_000,
        );
        tx.fee_token = None;
        tx
    };

    // ===========================================
    // Test Case 1: Wrong Public Key
    // ===========================================
    println!("Test 1: Wrong public key in signature");

    let tx1 = create_test_tx(100);
    let sig_hash1 = tx1.signature_hash();

    // Create correct WebAuthn data
    let mut authenticator_data1 = vec![0u8; 37];
    authenticator_data1[32] = 0x01; // UP flag set

    let challenge_b64url1 = URL_SAFE_NO_PAD.encode(sig_hash1.as_slice());
    let client_data_json1 = format!(
        r#"{{"type":"webauthn.get","challenge":"{challenge_b64url1}","origin":"https://example.com","crossOrigin":false}}"#
    );

    // Compute message hash
    let client_data_hash1 = Sha256::digest(client_data_json1.as_bytes());

    let mut final_hasher = Sha256::new();
    final_hasher.update(&authenticator_data1);
    final_hasher.update(client_data_hash1);
    let message_hash1 = final_hasher.finalize();

    // Sign with CORRECT private key
    let signature1: p256::ecdsa::Signature = correct_signing_key.sign(&message_hash1);
    let sig_bytes1 = signature1.to_bytes();

    // But use WRONG public key in the signature
    let mut webauthn_data1 = Vec::new();
    webauthn_data1.extend_from_slice(&authenticator_data1);
    webauthn_data1.extend_from_slice(client_data_json1.as_bytes());

    let aa_signature1 =
        TempoSignature::Primitive(PrimitiveSignature::WebAuthn(WebAuthnSignature {
            webauthn_data: Bytes::from(webauthn_data1),
            r: alloy::primitives::B256::from_slice(&sig_bytes1[0..32]),
            s: alloy::primitives::B256::from_slice(&sig_bytes1[32..64]),
            pub_key_x: wrong_pub_key_x, // WRONG public key
            pub_key_y: wrong_pub_key_y, // WRONG public key
        }));

    // Try to verify - should fail
    let recovery_result1 = aa_signature1.recover_signer(&sig_hash1);
    assert!(
        recovery_result1.is_err(),
        "Should fail with wrong public key"
    );
    println!("✓ Signature recovery correctly failed with wrong public key");

    // Also verify pool rejects the transaction
    let signed_tx1 = tx1.into_signed(aa_signature1);
    let envelope1: TempoTxEnvelope = signed_tx1.into();
    let encoded1 = envelope1.encoded_2718();
    let inject_result1 = setup.node.inject_tx(encoded1.into()).await;
    assert!(
        inject_result1.is_err(),
        "Tx with wrong public key should be rejected by pool"
    );
    println!("  ✓ Pool correctly rejected transaction with wrong public key");

    // ===========================================
    // Test Case 2: Wrong Private Key (signature doesn't match public key)
    // ===========================================
    println!("\nTest 2: Wrong private key (signature doesn't match public key)");

    let tx2 = create_test_tx(101);
    let sig_hash2 = tx2.signature_hash();

    // Create correct WebAuthn data
    let mut authenticator_data2 = vec![0u8; 37];
    authenticator_data2[32] = 0x01; // UP flag set

    let challenge_b64url2 = URL_SAFE_NO_PAD.encode(sig_hash2.as_slice());
    let client_data_json2 = format!(
        r#"{{"type":"webauthn.get","challenge":"{challenge_b64url2}","origin":"https://example.com","crossOrigin":false}}"#
    );

    // Compute message hash
    let client_data_hash2 = Sha256::digest(client_data_json2.as_bytes());

    let mut final_hasher = Sha256::new();
    final_hasher.update(&authenticator_data2);
    final_hasher.update(client_data_hash2);
    let message_hash2 = final_hasher.finalize();

    // Sign with WRONG private key
    let signature2: p256::ecdsa::Signature = wrong_signing_key.sign(&message_hash2);
    let sig_bytes2 = signature2.to_bytes();

    // But use CORRECT public key in the signature
    let mut webauthn_data2 = Vec::new();
    webauthn_data2.extend_from_slice(&authenticator_data2);
    webauthn_data2.extend_from_slice(client_data_json2.as_bytes());

    let aa_signature2 =
        TempoSignature::Primitive(PrimitiveSignature::WebAuthn(WebAuthnSignature {
            webauthn_data: Bytes::from(webauthn_data2),
            r: alloy::primitives::B256::from_slice(&sig_bytes2[0..32]),
            s: alloy::primitives::B256::from_slice(&sig_bytes2[32..64]),
            pub_key_x: correct_pub_key_x, // Correct public key
            pub_key_y: correct_pub_key_y, // But signature is from wrong private key
        }));

    // Try to verify - should fail
    let recovery_result2 = aa_signature2.recover_signer(&sig_hash2);
    assert!(
        recovery_result2.is_err(),
        "Should fail with wrong private key"
    );
    println!("✓ Signature recovery correctly failed with wrong private key");

    let signed_tx2 = tx2.into_signed(aa_signature2);
    let envelope2: TempoTxEnvelope = signed_tx2.into();
    let encoded2 = envelope2.encoded_2718();
    let inject_result2 = setup.node.inject_tx(encoded2.into()).await;
    assert!(
        inject_result2.is_err(),
        "Tx with wrong private key should be rejected by pool"
    );
    println!("  ✓ Pool correctly rejected transaction with wrong private key");

    // ===========================================
    // Test Case 3: Wrong Challenge in clientDataJSON
    // ===========================================
    println!("\nTest 3: Wrong challenge in clientDataJSON");

    let tx3 = create_test_tx(102);
    let sig_hash3 = tx3.signature_hash();

    // Create WebAuthn data with WRONG challenge
    let mut authenticator_data3 = vec![0u8; 37];
    authenticator_data3[32] = 0x01; // UP flag set

    let wrong_challenge = B256::repeat_byte(0xFF); // Different hash
    let wrong_challenge_b64url = URL_SAFE_NO_PAD.encode(wrong_challenge.as_slice());
    let client_data_json3 = format!(
        r#"{{"type":"webauthn.get","challenge":"{wrong_challenge_b64url}","origin":"https://example.com","crossOrigin":false}}"#
    );

    // Compute message hash
    let client_data_hash3 = Sha256::digest(client_data_json3.as_bytes());

    let mut final_hasher = Sha256::new();
    final_hasher.update(&authenticator_data3);
    final_hasher.update(client_data_hash3);
    let message_hash3 = final_hasher.finalize();

    // Sign with correct private key
    let signature3: p256::ecdsa::Signature = correct_signing_key.sign(&message_hash3);
    let sig_bytes3 = signature3.to_bytes();

    let mut webauthn_data3 = Vec::new();
    webauthn_data3.extend_from_slice(&authenticator_data3);
    webauthn_data3.extend_from_slice(client_data_json3.as_bytes());

    let aa_signature3 =
        TempoSignature::Primitive(PrimitiveSignature::WebAuthn(WebAuthnSignature {
            webauthn_data: Bytes::from(webauthn_data3),
            r: alloy::primitives::B256::from_slice(&sig_bytes3[0..32]),
            s: alloy::primitives::B256::from_slice(&sig_bytes3[32..64]),
            pub_key_x: correct_pub_key_x,
            pub_key_y: correct_pub_key_y,
        }));

    // Try to verify - should fail during WebAuthn data validation
    let recovery_result3 = aa_signature3.recover_signer(&sig_hash3);
    assert!(
        recovery_result3.is_err(),
        "Should fail with wrong challenge"
    );
    println!("✓ Signature recovery correctly failed with wrong challenge");

    let signed_tx3 = tx3.into_signed(aa_signature3);
    let envelope3: TempoTxEnvelope = signed_tx3.into();
    let encoded3 = envelope3.encoded_2718();
    let inject_result3 = setup.node.inject_tx(encoded3.into()).await;
    assert!(
        inject_result3.is_err(),
        "Tx with wrong challenge should be rejected by pool"
    );
    println!("  ✓ Pool correctly rejected transaction with wrong challenge");

    // ===========================================
    // Test Case 4: Wrong Authenticator Data
    // ===========================================
    println!("\nTest 4: Wrong authenticator data (UP flag not set)");

    let tx4 = create_test_tx(103);
    let sig_hash4 = tx4.signature_hash();

    // Create WebAuthn data with UP flag NOT set
    let mut authenticator_data4 = vec![0u8; 37];
    authenticator_data4[32] = 0x00; // UP flag NOT set (should be 0x01)

    let challenge_b64url4 = URL_SAFE_NO_PAD.encode(sig_hash4.as_slice());
    let client_data_json4 = format!(
        r#"{{"type":"webauthn.get","challenge":"{challenge_b64url4}","origin":"https://example.com","crossOrigin":false}}"#
    );

    // Compute message hash
    let client_data_hash4 = Sha256::digest(client_data_json4.as_bytes());

    let mut final_hasher = Sha256::new();
    final_hasher.update(&authenticator_data4);
    final_hasher.update(client_data_hash4);
    let message_hash4 = final_hasher.finalize();

    // Sign with correct private key
    let signature4: p256::ecdsa::Signature = correct_signing_key.sign(&message_hash4);
    let sig_bytes4 = signature4.to_bytes();

    let mut webauthn_data4 = Vec::new();
    webauthn_data4.extend_from_slice(&authenticator_data4);
    webauthn_data4.extend_from_slice(client_data_json4.as_bytes());

    let aa_signature4 =
        TempoSignature::Primitive(PrimitiveSignature::WebAuthn(WebAuthnSignature {
            webauthn_data: Bytes::from(webauthn_data4),
            r: alloy::primitives::B256::from_slice(&sig_bytes4[0..32]),
            s: alloy::primitives::B256::from_slice(&sig_bytes4[32..64]),
            pub_key_x: correct_pub_key_x,
            pub_key_y: correct_pub_key_y,
        }));

    // Try to verify - should fail during WebAuthn data validation
    let recovery_result4 = aa_signature4.recover_signer(&sig_hash4);
    assert!(
        recovery_result4.is_err(),
        "Should fail with wrong authenticator data"
    );
    println!("✓ Signature recovery correctly failed with wrong authenticator data");

    let signed_tx4 = tx4.into_signed(aa_signature4);
    let envelope4: TempoTxEnvelope = signed_tx4.into();
    let encoded4 = envelope4.encoded_2718();
    let inject_result4 = setup.node.inject_tx(encoded4.into()).await;
    assert!(
        inject_result4.is_err(),
        "Tx with wrong authenticator data should be rejected by pool"
    );
    println!("  ✓ Pool correctly rejected transaction with wrong authenticator data");

    // ===========================================
    // Test Case 5: Transaction Injection Should Fail
    // ===========================================
    println!("\nTest 5: Transaction injection with invalid signature");

    // Try to inject a transaction with wrong signature
    let bad_tx = create_test_tx(0);
    let _bad_sig_hash = bad_tx.signature_hash();

    // Create WebAuthn data with wrong challenge (like test case 3)
    let mut bad_auth_data = vec![0u8; 37];
    bad_auth_data[32] = 0x01;

    let wrong_challenge = B256::repeat_byte(0xAA);
    let wrong_challenge_b64 = URL_SAFE_NO_PAD.encode(wrong_challenge.as_slice());
    let bad_client_data = format!(
        r#"{{"type":"webauthn.get","challenge":"{wrong_challenge_b64}","origin":"https://example.com","crossOrigin":false}}"#
    );

    // Sign with correct key but wrong data
    let client_hash = Sha256::digest(bad_client_data.as_bytes());

    let mut final_hasher = Sha256::new();
    final_hasher.update(&bad_auth_data);
    final_hasher.update(client_hash);
    let bad_message_hash = final_hasher.finalize();

    let bad_signature: p256::ecdsa::Signature = correct_signing_key.sign(&bad_message_hash);
    let bad_sig_bytes = bad_signature.to_bytes();

    let mut bad_webauthn_data = Vec::new();
    bad_webauthn_data.extend_from_slice(&bad_auth_data);
    bad_webauthn_data.extend_from_slice(bad_client_data.as_bytes());

    let bad_tempo_signature =
        TempoSignature::Primitive(PrimitiveSignature::WebAuthn(WebAuthnSignature {
            webauthn_data: Bytes::from(bad_webauthn_data),
            r: alloy::primitives::B256::from_slice(&bad_sig_bytes[0..32]),
            s: alloy::primitives::B256::from_slice(&bad_sig_bytes[32..64]),
            pub_key_x: correct_pub_key_x,
            pub_key_y: correct_pub_key_y,
        }));

    let signed_bad_tx = bad_tx.into_signed(bad_tempo_signature);
    let bad_envelope: TempoTxEnvelope = signed_bad_tx.into();
    let encoded_bad = bad_envelope.encoded_2718();

    // Try to inject - should fail
    let inject_result = setup.node.inject_tx(encoded_bad.clone().into()).await;
    assert!(
        inject_result.is_err(),
        "Transaction with invalid signature should be rejected"
    );
    println!("✓ Transaction with invalid WebAuthn signature correctly rejected");

    // Verify the rejected transaction is NOT available via eth_getTransactionByHash
    verify_tx_not_in_block_via_rpc(&provider, &encoded_bad).await?;

    Ok(())
}

/// Test that verifies that we can propagate 2d transactions
#[tokio::test(flavor = "multi_thread")]
async fn test_propagate_2d_transactions() -> eyre::Result<()> {
    reth_tracing::init_test_tracing();

    // Create wallet from mnemonic
    let wallet = test_signer(0);

    let mut setup = crate::utils::TestNodeBuilder::new()
        .with_node_count(2)
        .build_multi_node()
        .await?;

    let node1 = setup.nodes.remove(0);
    let node2 = setup.nodes.remove(0);

    // make sure both nodes are ready to broadcast
    node1.inner.network.update_sync_state(SyncState::Idle);
    node2.inner.network.update_sync_state(SyncState::Idle);

    let mut tx_listener1 = node1.inner.pool.pending_transactions_listener();
    let mut tx_listener2 = node2.inner.pool.pending_transactions_listener();

    let provider1 = node1.rpc_provider_for::<TempoNetwork>();
    let chain_id = provider1.get_chain_id().await?;

    let tx = TempoTransaction {
        chain_id,
        max_priority_fee_per_gas: 1_000_000_000u128,
        max_fee_per_gas: TEMPO_T1_BASE_FEE as u128,
        gas_limit: 2_000_000,
        calls: vec![Call::new(Address::random(), Bytes::new())],
        nonce_key: U256::from(123),
        nonce: 0,
        ..Default::default()
    };

    let sig_hash = tx.signature_hash();
    let signature = wallet.sign_hash_sync(&sig_hash)?;
    let signed_tx = tx.into_signed(signature.into());
    let envelope: TempoTxEnvelope = signed_tx.into();
    let encoded = envelope.encoded_2718();

    // Submitting transaction to first peer
    let _ = provider1.send_raw_transaction(&encoded).await.unwrap();

    // ensure we see it as pending from the first peer
    let pending_hash1 =
        tokio::time::timeout(std::time::Duration::from_secs(30), tx_listener1.recv())
            .await
            .expect("timed out waiting for tx on node1")
            .expect("tx listener1 channel closed");
    assert_eq!(pending_hash1, *envelope.tx_hash());
    let _rpc_tx = provider1
        .get_transaction_by_hash(pending_hash1)
        .await
        .unwrap();

    // ensure we see it as pending on the second peer as well (should be broadcasted from first to second)
    let pending_hash2 =
        tokio::time::timeout(std::time::Duration::from_secs(30), tx_listener2.recv())
            .await
            .expect("timed out waiting for tx on node2")
            .expect("tx listener2 channel closed");
    assert_eq!(pending_hash2, *envelope.tx_hash());

    // check we can fetch it from the second peer now
    let provider2 = node2.rpc_provider_for::<TempoNetwork>();
    let _rpc_tx = provider2
        .get_transaction_by_hash(pending_hash2)
        .await
        .unwrap();

    Ok(())
}

/// Test that a transaction delayed in the delayed sub-pool is announced to peers before it is valid.
#[tokio::test(flavor = "multi_thread")]
async fn test_propagate_delayed_transactions() -> eyre::Result<()> {
    reth_tracing::init_test_tracing();

    let wallet = test_signer(0);

    let mut setup = crate::utils::TestNodeBuilder::new()
        .with_node_count(2)
        .build_multi_node()
        .await?;

    let node1 = setup.nodes.remove(0);
    let node2 = setup.nodes.remove(0);

    node1.inner.network.update_sync_state(SyncState::Idle);
    node2.inner.network.update_sync_state(SyncState::Idle);

    let mut tx_listener2 = node2.inner.pool.pending_transactions_listener();

    let provider1 = node1.rpc_provider_for::<TempoNetwork>();
    let chain_id = provider1.get_chain_id().await?;
    let tip_timestamp = provider1
        .get_block_by_number(Default::default())
        .await?
        .ok_or_eyre("missing tip")?
        .header
        .timestamp();

    // Not valid until well past the tip, so both nodes delay it.
    let mut tx = create_expiring_nonce_tx(chain_id, tip_timestamp + 25, Address::random());
    tx.valid_after = Some(nonzero_timestamp(tip_timestamp + 15));
    let signature = sign_aa_tx_secp256k1(&tx, &wallet)?;
    let envelope: TempoTxEnvelope = tx.into_signed(signature).into();
    let hash = *envelope.tx_hash();

    let _ = provider1
        .send_raw_transaction(&envelope.encoded_2718())
        .await?;
    assert!(node1.inner.pool.contains(&hash));
    assert!(node1.inner.pool.pending_transactions().is_empty());

    let received = tokio::time::timeout(std::time::Duration::from_secs(30), tx_listener2.recv())
        .await
        .expect("timed out waiting for the delayed tx on node2")
        .expect("tx listener2 channel closed");
    assert_eq!(received, hash);
    assert!(node2.inner.pool.contains(&hash));
    assert!(node2.inner.pool.pending_transactions().is_empty());

    Ok(())
}

#[tokio::test]
async fn test_key_authorization_witness_mines_without_burning_and_allows_reuse() -> eyre::Result<()>
{
    reth_tracing::init_test_tracing();

    let mut setup = TestNodeBuilder::new().build_with_node_access().await?;
    let root_signer = test_signer(0);
    let root_addr = root_signer.address();
    let provider = setup
        .node
        .rpc_provider_with_wallet_for::<TempoNetwork, _>(root_signer.clone());
    let chain_id = provider.get_chain_id().await?;
    let witness = B256::with_last_byte(0x53);

    let access_key = PrivateKeySigner::random().address();
    let key_auth = create_key_authorization_with_witness(
        &root_signer,
        access_key,
        test_secp256k1_access_key_signature(),
        chain_id,
        None,
        None,
        witness,
    )?;

    let tx_nonce = provider.get_transaction_count(root_addr).await?;
    let mut tx = create_basic_aa_tx(
        chain_id,
        tx_nonce,
        vec![create_balance_of_call(root_addr)],
        2_000_000,
    );
    tx.key_authorization = Some(key_auth);
    let sig = sign_aa_tx_secp256k1(&tx, &root_signer)?;
    setup.node.mine_signed([tx.into_signed(sig)]).await?;

    let keychain = IAccountKeychainInstance::new(ACCOUNT_KEYCHAIN_ADDRESS, &provider);
    assert!(
        !keychain
            .isKeyAuthorizationWitnessBurned(root_addr, witness)
            .call()
            .await?
    );

    let replay_auth = create_key_authorization_with_witness(
        &root_signer,
        PrivateKeySigner::random().address(),
        test_secp256k1_access_key_signature(),
        chain_id,
        None,
        None,
        witness,
    )?;
    let mut replay_tx = create_basic_aa_tx(
        chain_id,
        tx_nonce + 1,
        vec![create_balance_of_call(root_addr)],
        2_000_000,
    );
    replay_tx.key_authorization = Some(replay_auth);
    let replay_sig = sign_aa_tx_secp256k1(&replay_tx, &root_signer)?;
    setup
        .node
        .mine_signed([replay_tx.into_signed(replay_sig)])
        .await?;

    Ok(())
}

#[tokio::test]
async fn test_key_authorization_witness_burn_evicts_pending_replay() -> eyre::Result<()> {
    reth_tracing::init_test_tracing();

    let mut setup = TestNodeBuilder::new().build_with_node_access().await?;
    let root_signer = test_signer(0);
    let root_addr = root_signer.address();
    let provider = setup
        .node
        .rpc_provider_with_wallet_for::<TempoNetwork, _>(root_signer.clone());
    let chain_id = provider.get_chain_id().await?;
    let witness = B256::with_last_byte(0x54);

    setup.node.advance_blocks(2).await?;
    let current_timestamp = provider
        .get_block_by_number(Default::default())
        .await?
        .ok_or_else(|| eyre::eyre!("latest block missing"))?
        .header
        .timestamp();

    let key_auth = create_key_authorization_with_witness(
        &root_signer,
        PrivateKeySigner::random().address(),
        test_secp256k1_access_key_signature(),
        chain_id,
        None,
        None,
        witness,
    )?;
    let mut delayed_tx = create_basic_aa_tx(
        chain_id,
        provider.get_transaction_count(root_addr).await?,
        vec![create_balance_of_call(root_addr)],
        2_000_000,
    );
    delayed_tx.valid_after = Some(nonzero_timestamp(current_timestamp + 60));
    delayed_tx.key_authorization = Some(key_auth);
    let delayed_sig = sign_aa_tx_secp256k1(&delayed_tx, &root_signer)?;
    let delayed_envelope: TempoTxEnvelope = delayed_tx.into_signed(delayed_sig).into();
    let delayed_hash = *delayed_envelope.tx_hash();

    setup
        .node
        .inject_tx(delayed_envelope.encoded_2718().into())
        .await?;
    assert!(setup.node.inner.pool.contains(&delayed_hash));

    let mut burn_tx = create_basic_aa_tx(
        chain_id,
        0,
        vec![Call::new(
            ACCOUNT_KEYCHAIN_ADDRESS,
            burnKeyAuthorizationWitnessCall { witness }.abi_encode(),
        )],
        2_000_000,
    );
    burn_tx.nonce_key = U256::ONE;
    let burn_sig = sign_aa_tx_secp256k1(&burn_tx, &root_signer)?;
    setup
        .node
        .mine_signed([burn_tx.into_signed(burn_sig)])
        .await?;

    let keychain = IAccountKeychainInstance::new(ACCOUNT_KEYCHAIN_ADDRESS, &provider);
    assert!(
        keychain
            .isKeyAuthorizationWitnessBurned(root_addr, witness)
            .call()
            .await?
    );

    setup.node.advance_block().await?;
    setup.node.wait_for_pool_removal([delayed_hash]).await?;

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn test_t6_authorize_admin_key_abi_e2e() -> eyre::Result<()> {
    reth_tracing::init_test_tracing();

    // TIP-1137 removes admin key creation at T14.
    let mut setup = TestNodeBuilder::new()
        .with_genesis(make_genesis_at(TempoHardfork::T13))
        .build_with_node_access()
        .await?;
    let root_signer = test_signer(0);
    let root_addr = root_signer.address();
    let provider = setup
        .node
        .rpc_provider_with_wallet_for::<TempoNetwork, _>(root_signer.clone());
    let chain_id = provider.get_chain_id().await?;

    let admin_signer = PrivateKeySigner::random();
    let admin_key = admin_signer.address();
    let witness = B256::repeat_byte(0xa1);
    let nonce = provider.get_transaction_count(root_addr).await?;
    let tx = create_basic_aa_tx(
        chain_id,
        nonce,
        vec![authorize_admin_key_call(admin_key, witness)],
        2_000_000,
    );

    let sig = sign_aa_tx_secp256k1(&tx, &root_signer)?;
    setup.node.mine_signed([tx.into_signed(sig)]).await?;

    let keychain = IAccountKeychainInstance::new(ACCOUNT_KEYCHAIN_ADDRESS, &provider);
    assert!(
        keychain.isAdminKey(root_addr, admin_key).call().await?,
        "ABI authorizeAdminKey should register an active admin key"
    );
    assert!(
        !keychain
            .isKeyAuthorizationWitnessBurned(root_addr, witness)
            .call()
            .await?,
        "authorizeAdminKey should check but not burn the witness"
    );

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn test_t6_inline_admin_key_authorization_e2e() -> eyre::Result<()> {
    reth_tracing::init_test_tracing();

    // TIP-1137 removes admin key creation at T14.
    let mut setup = TestNodeBuilder::new()
        .with_genesis(make_genesis_at(TempoHardfork::T13))
        .build_with_node_access()
        .await?;
    let root_signer = test_signer(0);
    let root_addr = root_signer.address();
    let provider = setup
        .node
        .rpc_provider_with_wallet_for::<TempoNetwork, _>(root_signer.clone());
    let chain_id = provider.get_chain_id().await?;

    let admin_key = PrivateKeySigner::random().address();
    let admin_auth = create_admin_key_authorization(&root_signer, root_addr, admin_key, chain_id)?;
    let nonce = provider.get_transaction_count(root_addr).await?;
    let mut tx = create_basic_aa_tx(
        chain_id,
        nonce,
        vec![create_balance_of_call(root_addr)],
        2_000_000,
    );
    tx.key_authorization = Some(admin_auth);

    let sig = sign_aa_tx_secp256k1(&tx, &root_signer)?;
    setup.node.mine_signed([tx.into_signed(sig)]).await?;

    let keychain = IAccountKeychainInstance::new(ACCOUNT_KEYCHAIN_ADDRESS, &provider);
    assert!(
        keychain.isAdminKey(root_addr, admin_key).call().await?,
        "inline admin_account authorization should register an active admin key"
    );

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn test_t6_admin_key_authorizes_child_admin_key_e2e() -> eyre::Result<()> {
    reth_tracing::init_test_tracing();

    // TIP-1137 removes admin key creation at T14.
    let mut setup = TestNodeBuilder::new()
        .with_genesis(make_genesis_at(TempoHardfork::T13))
        .build_with_node_access()
        .await?;
    let root_signer = test_signer(0);
    let root_addr = root_signer.address();
    let provider = setup
        .node
        .rpc_provider_with_wallet_for::<TempoNetwork, _>(root_signer.clone());
    let chain_id = provider.get_chain_id().await?;

    let admin_signer = PrivateKeySigner::random();
    let admin_key = admin_signer.address();
    let child_admin_key = PrivateKeySigner::random().address();

    let root_nonce = provider.get_transaction_count(root_addr).await?;
    let root_tx = create_basic_aa_tx(
        chain_id,
        root_nonce,
        vec![authorize_admin_key_call(admin_key, B256::repeat_byte(0xa2))],
        2_000_000,
    );
    let root_sig = sign_aa_tx_secp256k1(&root_tx, &root_signer)?;
    setup
        .node
        .mine_signed([root_tx.into_signed(root_sig)])
        .await?;

    let admin_signed_auth =
        create_admin_key_authorization(&admin_signer, root_addr, child_admin_key, chain_id)?;
    let mut admin_tx = create_basic_aa_tx(
        chain_id,
        provider.get_transaction_count(root_addr).await?,
        vec![create_balance_of_call(root_addr)],
        2_000_000,
    );
    admin_tx.key_authorization = Some(admin_signed_auth);
    let admin_sig = sign_aa_tx_with_secp256k1_access_key(&admin_tx, &admin_signer, root_addr)?;
    setup
        .node
        .mine_signed([admin_tx.into_signed(admin_sig)])
        .await?;

    let keychain = IAccountKeychainInstance::new(ACCOUNT_KEYCHAIN_ADDRESS, &provider);
    assert!(
        keychain
            .isAdminKey(root_addr, child_admin_key)
            .call()
            .await?,
        "admin access key should authorize a different admin key end-to-end"
    );

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn test_t6_admin_key_authorization_cross_account_replay_rejected_e2e() -> eyre::Result<()> {
    reth_tracing::init_test_tracing();

    let mut setup = TestNodeBuilder::new().build_with_node_access().await?;
    let alice_signer = test_signer(0);
    let alice_addr = alice_signer.address();
    let bob_signer = test_signer(1);
    let bob_addr = bob_signer.address();
    let provider = setup.node.rpc_provider_with_wallet(alice_signer.clone());
    let chain_id = provider.get_chain_id().await?;

    fund_address_with(
        &mut setup,
        &provider,
        &alice_signer,
        alice_addr,
        bob_addr,
        rand_funding_amount(),
        DEFAULT_FEE_TOKEN,
        chain_id,
    )
    .await?;

    let replayed_admin_key = PrivateKeySigner::random().address();
    let alice_bound_auth =
        create_admin_key_authorization(&alice_signer, alice_addr, replayed_admin_key, chain_id)?;
    let mut replay_tx = create_basic_aa_tx(
        chain_id,
        provider.get_transaction_count(bob_addr).await?,
        vec![create_balance_of_call(bob_addr)],
        2_000_000,
    );
    replay_tx.key_authorization = Some(alice_bound_auth);
    let replay_sig = sign_aa_tx_secp256k1(&replay_tx, &bob_signer)?;
    let replay_envelope: TempoTxEnvelope = replay_tx.into_signed(replay_sig).into();

    let result = setup
        .node
        .inject_tx(replay_envelope.encoded_2718().into())
        .await;
    assert!(
        result.is_err(),
        "admin_account-bound authorization for Alice must not be accepted by Bob"
    );
    let err = result.unwrap_err().to_string();
    assert!(
        err.contains("account mismatch") || err.contains("KeychainValidationFailed"),
        "expected account mismatch rejection, got: {err}"
    );

    Ok(())
}

/// Verifies that transactions signed with a revoked access key cannot be executed.
#[tokio::test]
async fn test_aa_keychain_revocation_toctou_dos() -> eyre::Result<()> {
    reth_tracing::init_test_tracing();

    println!("\n=== Testing AA Keychain Revocation TOCTOU DoS ===\n");

    let mut setup = TestNodeBuilder::new().build_with_node_access().await?;

    let root_signer = test_signer(0);
    let root_addr = root_signer.address();

    let provider = setup
        .node
        .rpc_provider_with_wallet_for::<TempoNetwork, _>(root_signer.clone());
    let chain_id = provider.get_chain_id().await?;

    // Generate an access key for the attack
    let (access_key_signing, access_pub_x, access_pub_y, access_key_addr) = p256_keypair();

    println!("Access key address: {access_key_addr}");

    let mut nonce = provider.get_transaction_count(root_addr).await?;

    // Get current block timestamp
    let block = provider
        .get_block_by_number(Default::default())
        .await?
        .unwrap();
    let current_timestamp = block.header.timestamp();
    println!("Current block timestamp: {current_timestamp}");

    // ========================================
    // STEP 1: Authorize the access key
    // ========================================
    println!("\n=== STEP 1: Authorize the access key ===");

    let funded = rand_funding_amount();
    let key_auth = create_key_authorization(
        &root_signer,
        access_key_addr,
        create_mock_p256_sig(access_pub_x, access_pub_y),
        chain_id,
        None, // Never expires
        Some(create_default_token_limit(funded)),
    )?;

    let mut auth_tx = create_basic_aa_tx(
        chain_id,
        nonce,
        vec![create_balance_of_call(root_addr)],
        2_000_000,
    );
    auth_tx.fee_token = Some(DEFAULT_FEE_TOKEN);
    auth_tx.key_authorization = Some(key_auth);

    let root_sig = sign_aa_tx_secp256k1(&auth_tx, &root_signer)?;
    setup
        .node
        .mine_signed([auth_tx.into_signed(root_sig)])
        .await?;
    nonce += 1;

    println!("Access key authorized");

    // ========================================
    // STEP 2: Submit a transaction with valid_after in the future using the access key
    // ========================================
    println!("\n=== STEP 2: Submit transaction with future valid_after using access key ===");

    // Advance a couple blocks to get a fresh timestamp
    setup.node.advance_blocks(2).await?;

    let block = provider
        .get_block_by_number(Default::default())
        .await?
        .unwrap();
    let new_timestamp = block.header.timestamp();

    // Set valid_after to be 10 seconds in the future (enough time to revoke the key)
    let valid_after_time = new_timestamp + 10;
    println!("Setting valid_after to {valid_after_time} (current: {new_timestamp})");

    // Create a transaction that uses the access key with valid_after
    let recipient = Address::random();
    let transfer_amount = rand_sub_amount(funded);

    let mut delayed_tx = create_basic_aa_tx(
        chain_id,
        nonce,
        vec![create_transfer_call(
            DEFAULT_FEE_TOKEN,
            recipient,
            transfer_amount,
        )],
        2_000_000,
    );
    delayed_tx.fee_token = Some(DEFAULT_FEE_TOKEN);
    delayed_tx.valid_after = Some(nonzero_timestamp(valid_after_time));

    // Sign with the access key (wrapped in Keychain signature)
    let access_key_sig = sign_aa_tx_with_p256_access_key(
        &delayed_tx,
        &access_key_signing,
        &access_pub_x,
        &access_pub_y,
        root_addr,
    )?;

    // Submit the transaction - it should pass validation because the key is still authorized
    let delayed_tx_envelope: TempoTxEnvelope = delayed_tx.into_signed(access_key_sig).into();
    let delayed_tx_hash = *delayed_tx_envelope.tx_hash();
    setup
        .node
        .inject_tx(delayed_tx_envelope.encoded_2718().into())
        .await?;
    // Note: We don't increment nonce here because the delayed tx won't be mined until valid_after.
    // The revoke tx below uses a different nonce_key (2D nonce) to be mined independently.

    println!("Delayed transaction submitted (hash: {delayed_tx_hash})");

    // Verify transaction is in the pool
    assert!(
        setup.node.inner.pool.contains(&delayed_tx_hash),
        "Delayed transaction should be in the pool"
    );
    println!("Transaction is in the mempool");

    // ========================================
    // STEP 3: Revoke the access key before valid_after is reached
    // ========================================
    println!("\n=== STEP 3: Revoke the access key ===");

    let revoke_call = revokeKeyCall {
        keyId: access_key_addr,
    };

    // Use a 2D nonce (different nonce_key) so this tx can be mined independently
    // of the delayed tx which is also using the root account but blocking on valid_after
    let mut revoke_tx = create_basic_aa_tx(
        chain_id,
        0, // nonce 0 for this new nonce_key
        vec![Call::new(
            ACCOUNT_KEYCHAIN_ADDRESS,
            revoke_call.abi_encode(),
        )],
        2_000_000,
    );
    revoke_tx.fee_token = Some(DEFAULT_FEE_TOKEN);
    revoke_tx.nonce_key = U256::ONE; // Use a different nonce key so it's independent

    let revoke_sig = sign_aa_tx_secp256k1(&revoke_tx, &root_signer)?;
    setup
        .node
        .mine_signed([revoke_tx.into_signed(revoke_sig)])
        .await?;

    // Verify the key is actually revoked by querying the keychain
    let keychain = IAccountKeychainInstance::new(ACCOUNT_KEYCHAIN_ADDRESS, &provider);
    let key_info = keychain.getKey(root_addr, access_key_addr).call().await?;
    assert!(key_info.isRevoked, "Key should be marked as revoked");
    println!("Access key revoked");

    // The evict_revoked_keychain_txs maintenance task has a 1-second startup delay,
    // then monitors storage changes on block commits and evicts transactions signed
    // with revoked keys. We need to advance a block to trigger the commit notification,
    // then wait for the maintenance task to process it.
    // Advance another block to trigger the commit notification
    setup.node.advance_block().await?;

    setup.node.wait_for_pool_removal([delayed_tx_hash]).await?;

    // ========================================
    // STEP 4: Verify transaction is evicted from the pool
    // ========================================
    println!("\n=== STEP 4: Verify transaction is evicted from pool ===");

    // Check pool state immediately after revocation
    let tx_still_in_pool = setup.node.inner.pool.contains(&delayed_tx_hash);

    // Check if transaction was mined (should not be, since it had valid_after in future)
    let receipt: Option<serde_json::Value> = provider
        .raw_request("eth_getTransactionReceipt".into(), [delayed_tx_hash])
        .await?;

    // Check the transfer recipient balance to verify if the transaction actually executed
    let recipient_balance = ITIP20::new(DEFAULT_FEE_TOKEN, &provider)
        .balanceOf(recipient)
        .call()
        .await?;

    println!("\n=== RESULTS ===");
    println!("Transaction still in pool: {tx_still_in_pool}");
    println!("Transaction mined: {}", receipt.is_some());
    println!("Recipient balance: {recipient_balance}");
    println!("Expected transfer amount: {transfer_amount}");

    assert!(
        !tx_still_in_pool,
        "DoS via AA keychain revocation TOCTOU: \
         Transaction signed with revoked key should be evicted from the mempool"
    );
    assert!(
        receipt.is_none(),
        "Transaction signed with revoked key should be evicted, not mined. \
         If it was mined (even if reverted), the eviction mechanism is not working."
    );
    assert_eq!(
        recipient_balance,
        U256::ZERO,
        "Recipient should have no balance since transaction was evicted"
    );

    Ok(())
}

// ============================================================================
// Expiring Nonce Tests
// ============================================================================

#[test_case::test_case(TempoHardfork::T11, [true, false, false] ; "t11")]
#[test_case::test_case(TempoHardfork::T12, [true, true, true] ; "t12")]
#[tokio::test(flavor = "multi_thread")]
async fn test_expiring_nonce_discriminators_across_t12(
    hardfork: TempoHardfork,
    expected_admission: [bool; 3],
) -> eyre::Result<()> {
    let mut localnet = Localnet::with_schedule(ForkSchedule::DevnetAt(hardfork)).await?;
    let valid_before = super::types::TestEnv::current_block_timestamp(&mut localnet).await?
        + localnet.setup.hardfork.expiring_nonce_max_expiry_secs();
    let Localnet {
        mut setup,
        provider,
        chain_id,
        funder_signer,
        funder_addr,
    } = localnet;
    let recipient = Address::random();
    let protocol_nonce = provider.get_transaction_count(funder_addr).await?;
    let tempo_provider = ProviderBuilder::new_with_network::<TempoNetwork>()
        .with_expiring_nonces()
        .wallet(funder_signer)
        .connect_http(setup.node.rpc_url());
    let mut accepted = Vec::new();

    for (discriminator, should_accept) in [0, 1, u64::MAX].into_iter().zip(expected_admission) {
        let mut tx = create_expiring_nonce_tx(chain_id, valid_before, recipient);
        tx.nonce = discriminator;
        let mut request = TempoTransactionRequest::from(tx);
        request.inner.from = Some(funder_addr);
        estimate_gas(&provider, &request).await?;

        let submission = tempo_provider.send_transaction(request).await;
        if should_accept {
            accepted.push(submission?);
        } else {
            assert!(
                submission.is_err(),
                "{hardfork:?} admitted discriminator {discriminator}"
            );
        }
    }

    assert!(
        accepted
            .iter()
            .all(|tx| setup.node.inner.pool.contains(tx.tx_hash())),
        "{hardfork:?} accepted discriminators must coexist in the pool"
    );
    setup
        .node
        .mine_pooled(accepted.iter().map(|tx| *tx.tx_hash()))
        .await?
        .ensure_success()?;
    assert_eq!(
        provider.get_transaction_count(funder_addr).await?,
        protocol_nonce,
        "expiring nonce discriminators must not change the protocol nonce"
    );
    Ok(())
}

/// Test expiring nonce replay protection - same tx hash should be rejected
#[tokio::test(flavor = "multi_thread")]
async fn test_aa_expiring_nonce_replay_protection() -> eyre::Result<()> {
    println!("\n=== Testing Expiring Nonce Replay Protection ===\n");

    let Localnet {
        mut setup,
        provider,
        chain_id,
        funder_signer: alice_signer,
        ..
    } = Localnet::new().await?;

    let recipient = Address::random();

    // Advance a few blocks to get a meaningful timestamp
    setup.node.advance_blocks(3).await?;

    // Get current block timestamp
    let block = provider
        .get_block_by_number(Default::default())
        .await?
        .unwrap();
    let current_timestamp = block.header.timestamp();

    // Create expiring nonce transaction
    let valid_before = current_timestamp + setup.hardfork.expiring_nonce_max_expiry_secs();

    let tx = create_expiring_nonce_tx(chain_id, valid_before, recipient);

    let aa_signature = sign_aa_tx_secp256k1(&tx, &alice_signer)?;
    let envelope: TempoTxEnvelope = tx.into_signed(aa_signature).into();
    let tx_hash = *envelope.tx_hash();
    let encoded = envelope.encoded_2718();

    println!("First submission - tx hash: {tx_hash}");

    // First submission should succeed
    setup
        .node
        .mine([encoded.clone().into()])
        .await?
        .ensure_success()?;
    println!("✓ First submission succeeded");

    // Second submission with SAME encoded tx (same hash) should fail
    println!("\nSecond submission - attempting replay with same tx hash...");

    // Try to inject the same transaction again - should be rejected at pool level
    let replay_result = setup.node.inject_tx(encoded.clone().into()).await;

    // The replay MUST be rejected at pool validation (we check seen[tx_hash] in validator)
    assert!(
        replay_result.is_err(),
        "Replay should be rejected at transaction pool level"
    );
    println!("✓ Replay rejected at transaction pool level");

    Ok(())
}

/// TIP-1173 activation: the first T16 block starts from an empty set and commits its root, the
/// ring stops being written, and an expiring nonce transaction included before T16 still cannot
/// be replayed inside the activation window, through the frozen seen slot.
#[tokio::test(flavor = "multi_thread")]
async fn test_t16_activation_keeps_pre_fork_replay_protection() -> eyre::Result<()> {
    use reth_trie_common::EMPTY_ROOT_HASH;
    use tempo_precompiles::NONCE_PRECOMPILE_ADDRESS;

    reth_tracing::init_test_tracing();
    // Far enough past the harness's starting timestamp to mine pre-fork blocks first.
    const ACTIVATION: u64 = 1_800_000_000;
    let mut setup = TestNodeBuilder::new()
        .with_schedule(ForkSchedule::DevnetAt(TempoHardfork::T15))
        .with_fork_time("t16Time", ACTIVATION)
        .build_with_node_access()
        .await?;
    let provider = alloy::providers::RootProvider::<TempoNetwork>::new_http(setup.node.rpc_url());
    let chain_id = provider.get_chain_id().await?;
    let signer = test_signer(0);
    let sign = |valid_before: u64| -> eyre::Result<TempoTxEnvelope> {
        let tx = create_expiring_nonce_tx(chain_id, valid_before, Address::random());
        let signature = sign_aa_tx_secp256k1(&tx, &signer)?;
        Ok(tx.into_signed(signature).into())
    };

    // Before T16: the ring records the entry and headers carry no root. The pool checks the
    // window against the head, so move the head close to activation first.
    setup.node.set_next_payload_timestamp(ACTIVATION - 30)?;
    setup.node.advance_block().await?;
    setup.node.set_next_payload_timestamp(ACTIVATION - 20)?;
    let pre_fork = sign(ACTIVATION + 60)?;
    let mined = setup
        .node
        .mine([pre_fork.encoded_2718().into()])
        .await?
        .ensure_success()?;
    assert_eq!(mined.block().header().expiring_nonce_root, None);
    let ptr_before = provider
        .get_storage_at(NONCE_PRECOMPILE_ADDRESS, U256::from(3))
        .await?;
    assert_ne!(ptr_before, U256::ZERO, "the pre-T16 ring records the entry");

    // First T16 block: empty set.
    setup.node.set_next_payload_timestamp(ACTIVATION)?;
    let first = setup.node.advance_block().await?;
    assert_eq!(
        first.block().header().expiring_nonce_root,
        Some(EMPTY_ROOT_HASH)
    );

    // Replaying the pre-fork transaction inside the activation window is never included.
    let replay_hash = *pre_fork.tx_hash();
    if setup
        .node
        .inject_tx(pre_fork.encoded_2718().into())
        .await
        .is_ok()
    {
        let block = setup.node.advance_block().await?;
        assert!(
            !block
                .block()
                .body()
                .transactions()
                .any(|tx| *tx.tx_hash() == replay_hash),
            "a pre-T16 entry was replayed inside the activation window"
        );
    }

    // A new T16 transaction is included, changes the root, and leaves the ring untouched.
    let latest = provider
        .get_block_by_number(Default::default())
        .await?
        .ok_or_eyre("missing latest block")?;
    let timestamp = latest.header.timestamp();
    let fresh = sign(timestamp + 30)?;
    let mined = setup
        .node
        .mine([fresh.encoded_2718().into()])
        .await?
        .ensure_success()?;
    let root = mined
        .block()
        .header()
        .expiring_nonce_root
        .ok_or_eyre("T16 header without expiring nonce root")?;
    assert_ne!(root, EMPTY_ROOT_HASH);
    assert_eq!(
        provider
            .get_storage_at(NONCE_PRECOMPILE_ADDRESS, U256::from(3))
            .await?,
        ptr_before,
        "T16 must not write the ring"
    );

    // Its replay is rejected by the pool against the set.
    assert!(
        setup
            .node
            .inject_tx(fresh.encoded_2718().into())
            .await
            .is_err(),
        "the pool admitted a replay of a T16 entry"
    );
    Ok(())
}

/// The expiring nonce set follows the canonical chain and holds included expiring nonce hashes
/// until they expire.
#[tokio::test(flavor = "multi_thread")]
async fn test_expiring_nonce_set_tracks_canonical_chain() -> eyre::Result<()> {
    let Localnet {
        mut setup,
        provider,
        chain_id,
        funder_signer: alice_signer,
        ..
    } = Localnet::new().await?;

    // The node's add-ons seed and follow the set (TIP-1173).
    let sets = setup.node.inner.evm_config.expiring_nonce_sets().clone();
    setup.node.advance_blocks(3).await?;

    let parent = provider
        .get_block_by_number(Default::default())
        .await?
        .ok_or_eyre("missing latest block")?;
    let valid_before = parent.header.timestamp() + setup.hardfork.expiring_nonce_max_expiry_secs();
    let tx = create_expiring_nonce_tx(chain_id, valid_before, Address::random());
    let aa_signature = sign_aa_tx_secp256k1(&tx, &alice_signer)?;
    let envelope: TempoTxEnvelope = tx.into_signed(aa_signature).into();
    let entry = ExpiringNonce {
        hash: envelope.unique_tx_identifier(alice_signer.address()),
        valid_before,
    };
    setup
        .node
        .mine([envelope.encoded_2718().into()])
        .await?
        .ensure_success()?;

    let tip = provider
        .get_block_by_number(Default::default())
        .await?
        .ok_or_eyre("missing latest block")?;
    let tip_hash = tip.header.hash;
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while !sets.contains(tip_hash) {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    })
    .await
    .wrap_err("expiring nonce set of the tip was never stored")?;

    let at_tip = sets
        .derive(tip_hash, tip.header.timestamp(), &[], true)
        .ok_or_eyre("tip set is known")?;
    assert!(at_tip.contains(&entry));
    let expired = sets
        .derive(tip_hash, valid_before, &[], true)
        .ok_or_eyre("tip set is known")?;
    assert!(!expired.contains(&entry));
    Ok(())
}

/// Verifies that transactions signed with a keychain key are evicted when spending limits change.
///
/// This tests the TOCTOU vulnerability (CHAIN-444) where:
/// 1. An attacker funds and authorizes an address with balance > spending limit
/// 2. Submits transactions that pass validation
/// 3. Reduces spending limit so execution would fail
/// 4. Transactions should be evicted from the mempool
#[tokio::test]
async fn test_aa_keychain_spending_limit_toctou_dos() -> eyre::Result<()> {
    reth_tracing::init_test_tracing();

    println!("\n=== Testing AA Keychain Spending Limit TOCTOU DoS ===\n");

    let mut setup = TestNodeBuilder::new().build_with_node_access().await?;

    let root_signer = test_signer(0);
    let root_addr = root_signer.address();

    let provider = setup
        .node
        .rpc_provider_with_wallet_for::<TempoNetwork, _>(root_signer.clone());
    let chain_id = provider.get_chain_id().await?;

    // Generate an access key for the attack
    let (access_key_signing, access_pub_x, access_pub_y, access_key_addr) = p256_keypair();

    println!("Access key address: {access_key_addr}");

    let mut nonce = provider.get_transaction_count(root_addr).await?;

    // Get current block timestamp
    let block = provider
        .get_block_by_number(Default::default())
        .await?
        .unwrap();
    let current_timestamp = block.header.timestamp();
    println!("Current block timestamp: {current_timestamp}");

    // ========================================
    // STEP 1: Authorize the access key with a spending limit
    // ========================================
    println!("\n=== STEP 1: Authorize the access key with spending limit ===");

    let funded = rand_funding_amount();
    let initial_spending_limit = funded / U256::from(2);

    let key_auth = create_key_authorization(
        &root_signer,
        access_key_addr,
        create_mock_p256_sig(access_pub_x, access_pub_y),
        chain_id,
        None, // Never expires
        Some(vec![tempo_primitives::transaction::TokenLimit {
            token: DEFAULT_FEE_TOKEN,
            limit: initial_spending_limit,
            period: 0,
        }]),
    )?;

    let mut auth_tx = create_basic_aa_tx(
        chain_id,
        nonce,
        vec![create_balance_of_call(root_addr)],
        2_000_000,
    );
    auth_tx.fee_token = Some(DEFAULT_FEE_TOKEN);
    auth_tx.key_authorization = Some(key_auth);

    let root_sig = sign_aa_tx_secp256k1(&auth_tx, &root_signer)?;
    setup
        .node
        .mine_signed([auth_tx.into_signed(root_sig)])
        .await?;
    nonce += 1;

    println!("Access key authorized with spending limit: {initial_spending_limit}");

    // ========================================
    // STEP 2: Submit a transaction with valid_after in the future using the access key
    // ========================================
    println!("\n=== STEP 2: Submit transaction with future valid_after using access key ===");

    // Advance a couple blocks to get a fresh timestamp
    setup.node.advance_blocks(2).await?;

    let block = provider
        .get_block_by_number(Default::default())
        .await?
        .unwrap();
    let new_timestamp = block.header.timestamp();

    // Set valid_after to be 10 seconds in the future (enough time to reduce spending limit)
    let valid_after_time = new_timestamp + 10;
    println!("Setting valid_after to {valid_after_time} (current: {new_timestamp})");

    // Create a transaction that uses the access key with valid_after
    let recipient = Address::random();
    let transfer_amount = rand_sub_amount(initial_spending_limit);

    let mut delayed_tx = create_basic_aa_tx(
        chain_id,
        nonce,
        vec![create_transfer_call(
            DEFAULT_FEE_TOKEN,
            recipient,
            transfer_amount,
        )],
        2_000_000,
    );
    delayed_tx.fee_token = Some(DEFAULT_FEE_TOKEN);
    delayed_tx.valid_after = Some(nonzero_timestamp(valid_after_time));

    // Sign with the access key (wrapped in Keychain signature)
    let access_key_sig = sign_aa_tx_with_p256_access_key(
        &delayed_tx,
        &access_key_signing,
        &access_pub_x,
        &access_pub_y,
        root_addr,
    )?;

    // Submit the transaction - it should pass validation because the spending limit is still high
    let delayed_tx_envelope: TempoTxEnvelope = delayed_tx.into_signed(access_key_sig).into();
    let delayed_tx_hash = *delayed_tx_envelope.tx_hash();
    setup
        .node
        .inject_tx(delayed_tx_envelope.encoded_2718().into())
        .await?;

    println!("Delayed transaction submitted (hash: {delayed_tx_hash})");

    // Verify transaction is in the pool
    assert!(
        setup.node.inner.pool.contains(&delayed_tx_hash),
        "Delayed transaction should be in the pool"
    );
    println!("Transaction is in the mempool");

    // ========================================
    // STEP 3: Reduce the spending limit to 0 before valid_after is reached
    // ========================================
    println!("\n=== STEP 3: Reduce spending limit to 0 ===");

    let update_limit_call = updateSpendingLimitCall {
        keyId: access_key_addr,
        token: DEFAULT_FEE_TOKEN,
        newLimit: U256::ZERO, // Set to 0, making all pending transfers fail
    };

    // Use a 2D nonce (different nonce_key) so this tx can be mined independently
    let mut update_tx = create_basic_aa_tx(
        chain_id,
        0, // nonce 0 for this new nonce_key
        vec![Call::new(
            ACCOUNT_KEYCHAIN_ADDRESS,
            update_limit_call.abi_encode(),
        )],
        2_000_000,
    );
    update_tx.fee_token = Some(DEFAULT_FEE_TOKEN);
    update_tx.nonce_key = U256::ONE; // Use a different nonce key so it's independent

    let update_sig = sign_aa_tx_secp256k1(&update_tx, &root_signer)?;
    setup
        .node
        .mine_signed([update_tx.into_signed(update_sig)])
        .await?;

    println!("Spending limit reduced to 0");

    // The maintenance task monitors for SpendingLimitUpdated events and evicts transactions
    // signed with keys whose spending limits have changed.
    // Advance another block to trigger the commit notification
    setup.node.advance_block().await?;

    setup.node.wait_for_pool_removal([delayed_tx_hash]).await?;

    // ========================================
    // STEP 4: Verify transaction is evicted from the pool
    // ========================================
    println!("\n=== STEP 4: Verify transaction is evicted from pool ===");

    // Check pool state after spending limit update
    let tx_still_in_pool = setup.node.inner.pool.contains(&delayed_tx_hash);

    // Check if transaction was mined (should not be, since it had valid_after in future)
    let receipt: Option<serde_json::Value> = provider
        .raw_request("eth_getTransactionReceipt".into(), [delayed_tx_hash])
        .await?;

    // Check the transfer recipient balance
    let recipient_balance = ITIP20::new(DEFAULT_FEE_TOKEN, &provider)
        .balanceOf(recipient)
        .call()
        .await?;

    println!("\n=== RESULTS ===");
    println!("Transaction still in pool: {tx_still_in_pool}");
    println!("Transaction mined: {}", receipt.is_some());
    println!("Recipient balance: {recipient_balance}");
    println!("Expected transfer amount: {transfer_amount}");

    assert!(
        !tx_still_in_pool,
        "DoS via AA keychain spending limit TOCTOU: \
         Transaction from key with reduced spending limit should be evicted from the mempool"
    );
    assert!(
        receipt.is_none(),
        "Transaction from key with reduced spending limit should be evicted, not mined. \
         If it was mined (even if reverted), the eviction mechanism is not working."
    );
    assert_eq!(
        recipient_balance,
        U256::ZERO,
        "Recipient should have no balance since transaction was evicted"
    );

    println!("\n=== Test passed: Transaction was correctly evicted ===");
    Ok(())
}

/// V1 keychain signature inside `tempo_authorization_list` must be rejected post-T1C.
/// Outer sig is a normal secp256k1 primitive, only the auth list entry carries V1 keychain.
#[tokio::test(flavor = "multi_thread")]
async fn test_v1_keychain_in_auth_list_rejected_post_t1c() -> eyre::Result<()> {
    reth_tracing::init_test_tracing();

    let localnet = Localnet::new().await?;
    let Localnet {
        setup,
        provider,
        chain_id,
        funder_signer: sender_signer,
        funder_addr: sender_addr,
        ..
    } = localnet;

    // Build an EIP-7702 authorization and sign it with a V1 keychain sig
    let delegate_address = ACCOUNT_KEYCHAIN_ADDRESS;
    let (auth, sig_hash) = build_authorization(chain_id, delegate_address);

    let inner_signer = alloy::signers::local::PrivateKeySigner::random();
    let inner_signature = inner_signer.sign_hash_sync(&sig_hash)?;
    let v1_keychain_sig = TempoSignature::Keychain(KeychainSignature::new_v1(
        Address::random(), // arbitrary user_address
        PrimitiveSignature::Secp256k1(inner_signature),
    ));
    let auth_signed = tempo_primitives::transaction::TempoSignedAuthorization::new_unchecked(
        auth,
        v1_keychain_sig,
    );

    // Tx with primitive outer sig and V1-keychain auth list entry
    let nonce = provider.get_transaction_count(sender_addr).await?;
    let mut tx = create_basic_aa_tx(
        chain_id,
        nonce,
        vec![create_balance_of_call(sender_addr)],
        2_000_000,
    );
    tx.tempo_authorization_list = vec![auth_signed];

    let outer_sig = sign_aa_tx_secp256k1(&tx, &sender_signer)?;
    let envelope: TempoTxEnvelope = tx.into_signed(outer_sig).into();

    setup
        .node
        .inject_tx(envelope.encoded_2718().into())
        .await
        .expect_err("V1 keychain sig in auth list must be rejected post-T1C");

    Ok(())
}

/// V2 keychain cross-account replay prevention. A shared access key
/// authorized on Alice and Bob must not allow replaying Alice's inner sig on Bob.
/// Tests both secp256k1 and P256.
#[tokio::test]
async fn test_v2_keychain_blocks_cross_account_replay() -> eyre::Result<()> {
    reth_tracing::init_test_tracing();

    let mut setup = TestNodeBuilder::new().build_with_node_access().await?;

    let alice_signer = test_signer(0);
    let alice_addr = alice_signer.address();
    let bob_signer = test_signer(1);
    let bob_addr = bob_signer.address();
    let provider = setup.node.rpc_provider_with_wallet(alice_signer.clone());
    let chain_id = provider.get_chain_id().await?;

    // Shared access keys, same key authorized on both accounts
    let secp_access_signer = alloy::signers::local::PrivateKeySigner::random();
    let secp_access_addr = secp_access_signer.address();
    let (p256_access_signer, pub_x, pub_y, p256_access_addr) = p256_keypair();

    let mut nonce_alice = provider.get_transaction_count(alice_addr).await?;

    // Fund Bob so he can receive txs
    fund_address_with(
        &mut setup,
        &provider,
        &alice_signer,
        alice_addr,
        bob_addr,
        U256::from(100e6),
        DEFAULT_FEE_TOKEN,
        chain_id,
    )
    .await?;
    nonce_alice += 1;

    let secp_mock = || TempoSignature::from(Signature::test_signature());
    let p256_mock = || create_mock_p256_sig(pub_x, pub_y);

    // Authorize both keys on Alice and Bob
    for (key_addr, mock_sig) in [
        (secp_access_addr, secp_mock()),
        (p256_access_addr, p256_mock()),
    ] {
        authorize_access_key(
            &mut setup,
            &alice_signer,
            alice_addr,
            key_addr,
            mock_sig,
            chain_id,
            nonce_alice,
        )
        .await?;
        nonce_alice += 1;
    }
    let mut nonce_bob = provider.get_transaction_count(bob_addr).await?;
    for (key_addr, mock_sig) in [
        (secp_access_addr, secp_mock()),
        (p256_access_addr, p256_mock()),
    ] {
        authorize_access_key(
            &mut setup,
            &bob_signer,
            bob_addr,
            key_addr,
            mock_sig,
            chain_id,
            nonce_bob,
        )
        .await?;
        nonce_bob += 1;
    }

    // secp256k1: Alice sends a valid V2 keychain tx
    let alice_tx = create_basic_aa_tx(
        chain_id,
        nonce_alice,
        vec![create_balance_of_call(alice_addr)],
        2_000_000,
    );
    let alice_sig =
        sign_aa_tx_with_secp256k1_access_key(&alice_tx, &secp_access_signer, alice_addr)?;
    setup
        .node
        .mine_signed([alice_tx.into_signed(alice_sig.clone())])
        .await?;
    nonce_alice += 1;

    // Extract Alice's inner sig, re-wrap claiming Bob's address.
    // Pool rejects because V2 hash includes user_address, so key recovery yields a
    // different (unauthorized) key.
    let bob_tx = create_basic_aa_tx(
        chain_id,
        nonce_bob,
        vec![create_balance_of_call(bob_addr)],
        2_000_000,
    );
    let inner = alice_sig.as_keychain().unwrap().signature.clone();
    let replay_sig = TempoSignature::Keychain(KeychainSignature::new(bob_addr, inner));
    let replay_tx: TempoTxEnvelope = bob_tx.into_signed(replay_sig).into();
    setup
        .node
        .inject_tx(replay_tx.encoded_2718().into())
        .await
        .expect_err("secp256k1 cross-account replay must be rejected at pool level");

    // P256: Alice sends a valid V2 keychain tx
    let alice_tx = create_basic_aa_tx(
        chain_id,
        nonce_alice,
        vec![create_balance_of_call(alice_addr)],
        2_000_000,
    );
    let alice_sig = sign_aa_tx_with_p256_access_key(
        &alice_tx,
        &p256_access_signer,
        &pub_x,
        &pub_y,
        alice_addr,
    )?;
    setup
        .node
        .mine_signed([alice_tx.into_signed(alice_sig.clone())])
        .await?;

    // Same replay: extract inner sig, re-wrap for Bob, pool rejects
    let bob_tx = create_basic_aa_tx(
        chain_id,
        nonce_bob,
        vec![create_balance_of_call(bob_addr)],
        2_000_000,
    );
    let inner = alice_sig.as_keychain().unwrap().signature.clone();
    let replay_sig = TempoSignature::Keychain(KeychainSignature::new(bob_addr, inner));
    let replay_env: TempoTxEnvelope = bob_tx.into_signed(replay_sig).into();
    setup
        .node
        .inject_tx(replay_env.encoded_2718().into())
        .await
        .expect_err("P256 cross-account replay must be rejected at pool level");

    Ok(())
}

/// Tests keychain signature V2 e2e: authorize a key, use it with V2 signature, verify it works.
/// Also verifies that V1 signatures are rejected (current chain runs post-T1C).
#[tokio::test(flavor = "multi_thread")]
async fn test_aa_keychain_v2_signature() -> eyre::Result<()> {
    reth_tracing::init_test_tracing();

    let mut setup = TestNodeBuilder::new().build_with_node_access().await?;
    let root_signer = test_signer(0);
    let root_addr = root_signer.address();
    let provider = setup
        .node
        .rpc_provider_with_wallet_for::<TempoNetwork, _>(root_signer.clone());
    let chain_id = provider.get_chain_id().await?;

    let (access_key_signing, pub_x, pub_y, access_key_addr) = p256_keypair();

    let mut nonce = provider.get_transaction_count(root_addr).await?;

    // Step 1: Authorize the access key via root key
    let key_auth = create_key_authorization(
        &root_signer,
        access_key_addr,
        create_mock_p256_sig(pub_x, pub_y),
        chain_id,
        None,
        None,
    )?;

    let mut auth_tx = create_basic_aa_tx(
        chain_id,
        nonce,
        vec![create_balance_of_call(root_addr)],
        2_000_000,
    );
    auth_tx.fee_token = Some(DEFAULT_FEE_TOKEN);
    auth_tx.key_authorization = Some(key_auth);

    let root_sig = sign_aa_tx_secp256k1(&auth_tx, &root_signer)?;
    setup
        .node
        .mine_signed([auth_tx.into_signed(root_sig)])
        .await?;
    nonce += 1;
    println!("✓ Access key authorized");

    // Step 2: Use the access key with V2 signature — should succeed
    let recipient = Address::random();
    let mut transfer_tx = create_basic_aa_tx(
        chain_id,
        nonce,
        vec![create_transfer_call(
            DEFAULT_FEE_TOKEN,
            recipient,
            U256::from(1_000_000u64),
        )],
        2_000_000,
    );
    transfer_tx.fee_token = Some(DEFAULT_FEE_TOKEN);

    let v2_sig = sign_aa_tx_with_p256_access_key(
        &transfer_tx,
        &access_key_signing,
        &pub_x,
        &pub_y,
        root_addr,
    )?;

    // Verify the signature is V2
    assert!(!v2_sig.is_legacy_keychain());
    assert!(v2_sig.is_keychain());

    setup
        .node
        .mine_signed([transfer_tx.into_signed(v2_sig)])
        .await
        .wrap_err("V2 keychain transfer must succeed")?;
    println!("✓ V2 keychain signature accepted and transfer succeeded");

    // Step 3: V1 signature should be rejected at pool level (post-T1C)
    nonce += 1;
    let mut v1_tx = create_basic_aa_tx(
        chain_id,
        nonce,
        vec![create_balance_of_call(root_addr)],
        2_000_000,
    );
    v1_tx.fee_token = Some(DEFAULT_FEE_TOKEN);

    let v1_sig =
        sign_aa_tx_with_p256_access_key_v1(&v1_tx, &access_key_signing, &pub_x, &pub_y, root_addr)?;

    assert!(v1_sig.is_legacy_keychain());

    let signed_v1 = v1_tx.into_signed(v1_sig);
    let envelope_v1: TempoTxEnvelope = signed_v1.into();
    let inject_result = setup
        .node
        .inject_tx(envelope_v1.encoded_2718().into())
        .await;

    assert!(
        inject_result.is_err(),
        "V1 keychain signature should be rejected post-T1C"
    );
    println!(
        "✓ V1 keychain signature rejected post-T1C: {}",
        inject_result.unwrap_err()
    );

    Ok(())
}
