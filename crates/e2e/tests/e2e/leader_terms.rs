//! Round-robin leader terms used by benchmark networks.

use std::{collections::HashMap, num::NonZeroU64, time::Duration};

use alloy::{
    consensus::{BlockHeader as _, transaction::TxHashRef as _},
    eips::{BlockNumberOrTag, Encodable2718},
    primitives::{Address, Bytes, TxHash},
    providers::{Provider, ProviderBuilder},
    signers::SignerSync,
    transports::http::reqwest::Url,
};
use commonware_macros::test_traced;
use commonware_p2p::simulated::Link;
use commonware_runtime::{
    Runner as _,
    deterministic::{Config, Runner},
};
use commonware_utils::NZU32;
use futures::future::join_all;
use reth_ethereum::provider::{BlockNumReader as _, BlockReader as _};
use tempo_alloy::TempoNetwork;
use tempo_chainspec::spec::TEMPO_T1_BASE_FEE;
use tempo_consensus::LeaderTerms;
use tempo_precompiles::PATH_USD_ADDRESS;
use tempo_primitives::{
    TempoHeader, TempoTransaction, TempoTxEnvelope,
    transaction::{Call, tempo_transaction::TEMPO_EXPIRING_NONCE_KEY},
};

use super::blocked_transfers::wallet;
use tempo_e2e::{Setup, metrics::wait_for_height, setup_validators};

/// Runs `setup` until every validator reaches `height` and returns the headers from height 1.
fn finalized_headers(setup: Setup, height: u64) -> Vec<TempoHeader> {
    let cfg = Config::default()
        .with_seed(setup.seed)
        .with_timeout(Some(Duration::from_secs(120)));

    Runner::from(cfg).start(|mut context| async move {
        let (mut nodes, _execution_runtime) = setup_validators(&mut context, setup).await;
        join_all(nodes.iter_mut().map(|node| node.start(&context))).await;
        join_all(
            nodes
                .iter()
                .map(|node| wait_for_height(&context, node, height)),
        )
        .await;

        let provider = nodes[0].execution_provider();
        (1..=height)
            .map(|height| provider.block_by_number(height).unwrap().unwrap().header)
            .collect()
    })
}

fn setup(length: u32) -> Setup {
    Setup::new()
        .how_many_signers(4)
        .epoch_length(100)
        .linkage(Link {
            latency: Duration::from_millis(80),
            jitter: Duration::from_millis(5),
            success_rate: commonware_utils::probability!(1.0),
        })
        .leader_terms(LeaderTerms {
            length: NZU32!(length),
            optimistic_views: 4,
        })
}

#[track_caller]
fn assert_leaders_follow_terms(headers: &[TempoHeader], length: u64) {
    let contexts: Vec<_> = headers
        .iter()
        .map(|header| header.consensus_context.unwrap())
        .collect();
    // Every view produced a block, so no term was cut short.
    for (index, context) in contexts.iter().enumerate() {
        assert_eq!(context.view, index as u64 + 1);
    }
    for pair in contexts.windows(2) {
        let same_term = (pair[0].view - 1) / length == (pair[1].view - 1) / length;
        assert_eq!(pair[0].proposer == pair[1].proposer, same_term);
    }
}

#[test_traced]
fn leader_keeps_its_term_of_20_views() {
    let _ = tempo_eyre::install();
    assert_leaders_follow_terms(&finalized_headers(setup(20), 50), 20);
}

#[test_traced]
fn leader_rotates_every_view_with_a_term_of_1() {
    let _ = tempo_eyre::install();
    assert_leaders_follow_terms(&finalized_headers(setup(1), 10), 1);
}

#[test_traced]
fn terms_continue_across_epochs() {
    let _ = tempo_eyre::install();
    let headers = finalized_headers(setup(20).epoch_length(30), 65);
    assert_eq!(headers[64].consensus_context.unwrap().epoch, 2);
}

/// Leaders build on their own unfinalized blocks, so every block's expiring nonce set has to be
/// derived from a parent that is not final yet.
#[test_traced]
fn expiring_nonces_are_included_once_across_terms() {
    let _ = tempo_eyre::install();
    Runner::from(Config::default().with_seed(1173)).start(|mut context| async move {
        let (mut nodes, execution_runtime) =
            setup_validators(&mut context, setup(10).seed(1173)).await;
        join_all(nodes.iter_mut().map(|node| node.start(&context))).await;
        let urls: Vec<Url> = nodes
            .iter()
            .map(|node| {
                let handle = node.execution().rpc_server_handle();
                handle.http_url().unwrap().parse().unwrap()
            })
            .collect();
        let sent = execution_runtime
            .run_async(async move {
                tokio::time::timeout(Duration::from_secs(120), send_expiring(urls, 45)).await?
            })
            .await
            .unwrap()
            .unwrap();

        let height = nodes[0].execution_provider().best_block_number().unwrap();
        for node in &nodes {
            wait_for_height(&context, node, height).await;
        }
        let provider = nodes[0].execution_provider();
        let mut included = HashMap::<TxHash, usize>::new();
        let mut headers = Vec::new();
        for number in 1..=height {
            let block = provider.block_by_number(number).unwrap().unwrap();
            assert!(block.header.expiring_nonce_root.is_some());
            for tx in &block.body.transactions {
                *included.entry(*tx.tx_hash()).or_default() += 1;
            }
            headers.push(block.header);
        }
        assert_leaders_follow_terms(&headers, 10);
        for hash in &sent {
            assert_eq!(included.get(hash), Some(&1), "{hash}");
        }
    });
}

/// Sends expiring nonce transfers to every node until the chain reaches `height`, then waits for
/// their receipts and returns their hashes.
async fn send_expiring(urls: Vec<Url>, height: u64) -> eyre::Result<Vec<TxHash>> {
    let providers: Vec<_> = urls
        .into_iter()
        .map(|url| ProviderBuilder::new_with_network::<TempoNetwork>().connect_http(url))
        .collect();
    let signer = wallet(0)?;
    let chain_id = providers[0].get_chain_id().await?;
    let mut hashes = Vec::new();
    loop {
        let block = providers[0]
            .get_block_by_number(BlockNumberOrTag::Latest)
            .await?
            .unwrap();
        if block.header.number() >= height {
            break;
        }
        for _ in 0..4 {
            let tx = TempoTransaction {
                chain_id,
                gas_limit: 2_000_000,
                max_priority_fee_per_gas: TEMPO_T1_BASE_FEE as u128,
                max_fee_per_gas: TEMPO_T1_BASE_FEE as u128,
                fee_token: Some(PATH_USD_ADDRESS),
                nonce_key: TEMPO_EXPIRING_NONCE_KEY,
                valid_before: NonZeroU64::new(block.header.timestamp() + 200),
                calls: vec![Call::new(Address::random(), Bytes::new())],
                ..Default::default()
            };
            let signature = signer.sign_hash_sync(&tx.signature_hash())?;
            let envelope: TempoTxEnvelope = tx.into_signed(signature.into()).into();
            let raw = envelope.encoded_2718();
            let sends = providers.iter().map(|p| p.send_raw_transaction(&raw));
            // Nodes that already learned the transaction from a peer reject the duplicate.
            if join_all(sends).await.iter().any(Result::is_ok) {
                hashes.push(*envelope.tx_hash());
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    for hash in &hashes {
        while providers[0].get_transaction_receipt(*hash).await?.is_none() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    eyre::ensure!(hashes.len() > 40, "only {} transactions sent", hashes.len());
    Ok(hashes)
}
