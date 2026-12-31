//! Parallelize only complete, byte-aligned subtries of an ordered transaction trie.
use super::{BlockBody, BlockHeader, ConsensusError, GotExpected, TempoHeader, TempoTxEnvelope};
use alloy_consensus::{EMPTY_OMMER_ROOT_HASH, proofs::calculate_transaction_root};
use alloy_eips::eip2718::Encodable2718;
use alloy_primitives::B256;
use alloy_trie::{HashBuilder, Nibbles, root::adjust_index_for_rlp};
use rayon::prelude::*;
use reth_primitives_traits::BlockBody as BodyTrait;
use std::sync::OnceLock;

fn root(txs: &[TempoTxEnvelope]) -> B256 {
    static POOL: OnceLock<Option<rayon::ThreadPool>> = OnceLock::new();
    let Some(pool) = POOL.get_or_init(|| {
        rayon::ThreadPoolBuilder::new()
            .num_threads(4)
            .thread_name(|i| format!("tempo-root-{i}"))
            .build()
            .ok()
    }) else {
        return calculate_transaction_root(txs);
    };

    // RLP(i) for 256..65536 is [0x82, hi, lo]. A complete group has all
    // sixteen children, so its root is a hashed branch, never an inline node
    // or an extension that would need merging with the parent path.
    let end = txs.len() / 256 * 256;
    let branches = pool.install(|| {
        txs[256..end]
            .par_chunks_exact(256)
            .map(|chunk| {
                let mut sub = HashBuilder::default();
                let mut value = Vec::new();
                for (lo, tx) in chunk.iter().enumerate() {
                    value.clear();
                    tx.encode_2718(&mut value);
                    sub.add_leaf(Nibbles::unpack([lo as u8]), &value);
                }
                sub.root()
            })
            .collect::<Vec<_>>()
    });
    let mut top = HashBuilder::default();
    let mut value = Vec::new();
    let mut insert = |builder: &mut HashBuilder, i: usize| {
        value.clear();
        txs[i].encode_2718(&mut value);
        builder.add_leaf(Nibbles::unpack(alloy_rlp::encode_fixed_size(&i)), &value);
    };
    for i in 0..256 {
        insert(&mut top, adjust_index_for_rlp(i, txs.len()));
    }
    for (i, hash) in branches.into_iter().enumerate() {
        top.add_branch(Nibbles::unpack([0x82, (i + 1) as u8]), hash, false);
    }
    // An incomplete tail may contain unary paths. Let the top builder compress them.
    for i in end..txs.len() {
        insert(&mut top, i);
    }
    top.root()
}

// Mirror reth validate_body_against_header in order, changing only the trie calculation.
pub(super) fn validate(body: &BlockBody, header: &TempoHeader) -> Result<(), ConsensusError> {
    let ommers_hash = BodyTrait::calculate_ommers_root(body);
    if Some(header.ommers_hash()) != ommers_hash {
        return Err(ConsensusError::BodyOmmersHashDiff(
            GotExpected {
                got: ommers_hash.unwrap_or(EMPTY_OMMER_ROOT_HASH),
                expected: header.ommers_hash(),
            }
            .into(),
        ));
    }
    let got = root(&body.transactions);
    if got != header.transactions_root() {
        return Err(ConsensusError::BodyTransactionRootDiff(
            GotExpected {
                got,
                expected: header.transactions_root(),
            }
            .into(),
        ));
    }
    match (
        header.withdrawals_root(),
        BodyTrait::calculate_withdrawals_root(body),
    ) {
        (Some(expected), Some(got)) if expected != got => Err(
            ConsensusError::BodyWithdrawalsRootDiff(GotExpected { got, expected }.into()),
        ),
        (None, None) | (Some(_), Some(_)) => Ok(()),
        _ => Err(ConsensusError::WithdrawalsRootUnexpected),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_consensus::{SignableTransaction, TxEip1559, TxLegacy};
    use alloy_primitives::Signature;

    fn transactions(n: usize) -> Vec<TempoTxEnvelope> {
        (0..n)
            .map(|i| {
                let nonce = i as u64;
                let input = vec![i as u8; i % 131].into();
                let sig = Signature::test_signature();
                if i % 2 == 0 {
                    TempoTxEnvelope::Legacy(
                        TxLegacy {
                            nonce,
                            input,
                            ..Default::default()
                        }
                        .into_signed(sig),
                    )
                } else {
                    TempoTxEnvelope::Eip1559(
                        TxEip1559 {
                            nonce,
                            input,
                            ..Default::default()
                        }
                        .into_signed(sig),
                    )
                }
            })
            .collect()
    }

    #[test]
    fn matches_serial_at_prefix_boundaries() {
        let txs = transactions(65536);
        for n in [2048, 2049, 2064, 2303, 2304, 4095, 4096, 4097, 65536] {
            assert_eq!(
                root(&txs[..n]),
                calculate_transaction_root(&txs[..n]),
                "n={n}"
            );
        }
    }

    #[test]
    fn checks_all_commitments() {
        let mut body = BlockBody {
            transactions: transactions(2049),
            ..Default::default()
        };
        let mut header = TempoHeader::default();
        header.inner.transactions_root = calculate_transaction_root(&body.transactions);
        header.inner.withdrawals_root = None;
        let check = |body: &BlockBody, header: &TempoHeader| {
            let got = super::super::validate_benchmark_body_against_header(body, header);
            let expected =
                reth_consensus_common::validation::validate_body_against_header(body, header);
            assert_eq!(format!("{got:?}"), format!("{expected:?}"));
            got
        };
        check(&body, &header).unwrap();
        body.transactions.swap(256, 2048);
        assert!(matches!(
            check(&body, &header),
            Err(ConsensusError::BodyTransactionRootDiff(_))
        ));
        header.inner.ommers_hash = B256::ZERO;
        assert!(matches!(
            check(&body, &header),
            Err(ConsensusError::BodyOmmersHashDiff(_))
        ));
        header.inner.ommers_hash = EMPTY_OMMER_ROOT_HASH;
        body.transactions.swap(256, 2048);
        header.inner.withdrawals_root = Some(B256::ZERO);
        assert!(matches!(
            check(&body, &header),
            Err(ConsensusError::WithdrawalsRootUnexpected)
        ));
        body.withdrawals = Some(Default::default());
        assert!(matches!(
            check(&body, &header),
            Err(ConsensusError::BodyWithdrawalsRootDiff(_))
        ));
    }
}
