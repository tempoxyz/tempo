//! The foundational data structure the Tempo network comes to consensus over.
//!
//! The Tempo [`Block`] wraps the execution-layer block transmitted over commonware p2p.

use alloy_consensus::BlockHeader as _;
use alloy_primitives::{B256, Bytes};
use bytes::{Buf, BufMut};
use commonware_codec::{EncodeSize, Read, Write};
use commonware_consensus::{
    Heightable,
    simplex::types::Context,
    types::{Epoch, Height, Round, View},
};
use commonware_cryptography::{
    Committable, Digested, Digestible, Signer as _,
    ed25519::{PrivateKey, PublicKey},
};
use reth_consensus::ConsensusError;
use reth_consensus_common::validation::MAX_RLP_BLOCK_SIZE;
use reth_ethereum::chainspec::{EthChainSpec as _, ForkCondition};
use reth_primitives_traits::{SealedBlock, SealedOrRecoveredBlock};
use std::{
    fmt::Display,
    sync::{
        OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
};
use tempo_chainspec::{BENCHMARK_CHAIN_IDS, TempoChainSpec, TempoHardfork, TempoHardforks};
use tempo_payload_types::{EncodedBlock, TempoExecutionData};
use tempo_primitives::TempoConsensusContext;
use tracing::warn;

use crate::consensus::Digest;
use tempo_evm::consensus::{
    MAX_BAL_BYTES, MAX_BLOCK_TRANSACTIONS, TempoConsensusError,
    validate_benchmark_body_against_header, validate_body_against_header, validate_sidecar,
};

/// Error message for a block with more than [`MAX_BLOCK_TRANSACTIONS`] transactions.
const TOO_MANY_TRANSACTIONS: &str =
    const_str::concat!("more than ", MAX_BLOCK_TRANSACTIONS, " transactions");

// Commonware uses the same unit codec config for the network and the archives.
// Install the chain's admission rules before opening either, and fail closed otherwise.
static BENCHMARK_T16: OnceLock<Option<u64>> = OnceLock::new();

/// Fixes the benchmark activation time for every consensus and archive reader in this process.
pub(crate) fn configure_admission(spec: &TempoChainSpec) -> eyre::Result<()> {
    let activation = if BENCHMARK_CHAIN_IDS.contains(&spec.chain_id())
        && let ForkCondition::Timestamp(start) = spec.tempo_fork_activation(TempoHardfork::T16)
    {
        Some(start)
    } else {
        None
    };
    eyre::ensure!(
        with_admission(|policy| *policy.get_or_init(|| activation)) == activation,
        "cannot change consensus block admission while the process is running"
    );
    Ok(())
}

fn with_admission<T>(read: impl Fn(&OnceLock<Option<u64>>) -> T) -> T {
    #[cfg(test)]
    if let Ok(result) = tests::TEST_ADMISSION.try_with(&read) {
        return result;
    }
    read(&BENCHMARK_T16)
}

fn benchmark_t16() -> Option<u64> {
    with_admission(|policy| policy.get().copied().flatten())
}

/// Consensus block shared through commonware.
///
/// This wraps the execution-layer block Tempo commits to.
/// Locally built blocks keep recovered senders so follow-up validation
/// paths can avoid recovery work; blocks received from the network or storage may only be sealed.
///
/// The shared encoded-byte cache lets payload building, proposal broadcast, and commonware
/// `EncodeSize` reuse the same execution-block RLP bytes once any path has encoded them.
#[derive(Clone, Debug, derive_more::PartialEq, derive_more::Eq)]
pub(crate) struct Block {
    /// The execution-layer block, either sealed-only or fully recovered when built locally.
    execution_block: SealedOrRecoveredBlock<tempo_primitives::Block>,
    /// Cached execution-layer RLP bytes when already encoded by the caller or a payload clone.
    #[eq(skip)]
    execution_block_encoded: EncodedBlock,
    /// The header commits to these RLP bytes. Historical blocks can omit them for serial rebuild.
    #[eq(skip)]
    block_access_list: Option<Bytes>,
}

impl Block {
    /// Validates an execution block whose sidecar, if any, must be reconstructed by execution.
    pub(crate) fn try_from_execution_block<T>(execution_block: T) -> Result<Self, Error>
    where
        T: Into<SealedOrRecoveredBlock<tempo_primitives::Block>>,
    {
        Self::try_from_execution_block_with_encoded_cache(
            TempoExecutionData {
                block: execution_block.into(),
                block_access_list: None,
            },
            EncodedBlock::default(),
        )
    }

    /// Creates a validated block with a shared execution-layer RLP byte cache, encoding the block
    /// into the cache if it is empty.
    pub(crate) fn try_from_execution_block_with_encoded_cache(
        data: TempoExecutionData,
        execution_block_encoded: EncodedBlock,
    ) -> Result<Self, Error> {
        let benchmark = benchmark_t16().is_some_and(|start| data.block.timestamp() >= start);
        let TempoExecutionData {
            block: execution_block,
            block_access_list,
        } = data;
        if !benchmark
            && (execution_block.block_access_list_hash().is_some() || block_access_list.is_some())
        {
            return Err(ConsensusError::BlockAccessListHashUnexpected.into());
        }
        let check_body = || {
            if benchmark {
                validate_benchmark_body_against_header(
                    execution_block.body(),
                    execution_block.header(),
                )
            } else {
                validate_body_against_header(execution_block.body(), execution_block.header())
            }
        };
        let check_sidecar = || {
            validate_sidecar(
                execution_block.header(),
                block_access_list.as_ref().map(AsRef::as_ref),
            )
        };
        // Only a received block pays for a cold sidecar hash. Bound parallelism
        // across concurrent archive and network readers, and keep the original
        // serial path when another reader has the slot.
        static HASHING: AtomicBool = AtomicBool::new(false);
        let sidecar_check = if matches!(&execution_block, SealedOrRecoveredBlock::Sealed(_))
            && block_access_list
                .as_ref()
                .is_some_and(|bytes| (262_144..=MAX_BAL_BYTES).contains(&bytes.len()))
            && !HASHING.swap(true, Ordering::Relaxed)
        {
            let start = Instant::now();
            let (body, elapsed, sidecar) = std::thread::scope(|scope| {
                let hash = std::thread::Builder::new()
                    .name("bal-hash".into())
                    .spawn_scoped(scope, check_sidecar);
                let body = check_body();
                let elapsed = start.elapsed();
                let sidecar = hash.ok().and_then(|task| task.join().ok());
                (body, elapsed, sidecar)
            });
            HASHING.store(false, Ordering::Relaxed);
            tracing::debug!(target: "tempo_consensus::admission", hash=?execution_block.hash(),
                body_us=elapsed.as_micros(), admission_us=start.elapsed().as_micros(),
                parallel=sidecar.is_some(), "checked block commitments");
            body?;
            sidecar
        } else {
            check_body()?;
            None
        };
        let transaction_count = execution_block.body().transactions.len();
        if transaction_count > MAX_BLOCK_TRANSACTIONS {
            return Err(
                ConsensusError::from(TempoConsensusError::TooManyTransactions {
                    count: transaction_count,
                    max: MAX_BLOCK_TRANSACTIONS,
                })
                .into(),
            );
        }
        let block = Self {
            execution_block,
            execution_block_encoded,
            block_access_list,
        };
        let rlp_length = block.encoded_execution_block().len();
        if rlp_length > MAX_RLP_BLOCK_SIZE {
            return Err(ConsensusError::BlockTooLarge {
                rlp_length,
                max_rlp_length: MAX_RLP_BLOCK_SIZE,
            }
            .into());
        }
        // A missing worker result is not validation. Keep body and size
        // errors ahead of the sidecar error, as in serial admission.
        sidecar_check.unwrap_or_else(|| {
            validate_sidecar(
                block.header(),
                block.block_access_list.as_ref().map(AsRef::as_ref),
            )
        })?;
        Ok(block)
    }

    /// Reconstructs trusted blocks from persisted execution data without checking body or size.
    pub(crate) fn from_execution_block_unchecked<T>(execution_block: T) -> Self
    where
        T: Into<SealedOrRecoveredBlock<tempo_primitives::Block>>,
    {
        Self::from_execution_block_unchecked_with_encoded_cache(
            execution_block,
            EncodedBlock::default(),
        )
    }

    /// Wraps a trusted execution block and its encoded bytes without validating body or header
    /// commitments. Network and archive reads must use the validating constructor instead.
    pub(crate) fn from_execution_block_unchecked_with_encoded_cache<T>(
        execution_block: T,
        execution_block_encoded: EncodedBlock,
    ) -> Self
    where
        T: Into<SealedOrRecoveredBlock<tempo_primitives::Block>>,
    {
        Self {
            execution_block: execution_block.into(),
            execution_block_encoded,
            block_access_list: None,
        }
    }

    /// Whether child speculation can start from the preceding state before verification.
    pub(crate) fn has_access_list(&self) -> bool {
        self.block_access_list.is_some()
    }

    /// Forwards the verified sidecar to the engine together with the shared execution block.
    pub(crate) fn execution_data(&self) -> TempoExecutionData {
        TempoExecutionData {
            block: self.execution_block(),
            block_access_list: self.block_access_list.clone(),
        }
    }

    /// Returns a shared handle to the wrapped execution block.
    pub(crate) fn execution_block(&self) -> SealedOrRecoveredBlock<tempo_primitives::Block> {
        self.execution_block.clone()
    }

    /// Consumes the block and returns the wrapped execution block handle.
    #[cfg(test)]
    pub(crate) fn into_execution_block(self) -> SealedOrRecoveredBlock<tempo_primitives::Block> {
        self.execution_block
    }

    /// Returns the hash of the wrapped block as a commonware [`Digest`].
    pub(crate) fn digest(&self) -> Digest {
        Digest(self.execution_block.hash())
    }

    /// Returns the parent hash of the wrapped block as a commonware [`Digest`].
    pub(crate) fn parent_digest(&self) -> Digest {
        Digest(self.execution_block.parent_hash())
    }

    /// Returns the wrapped block.
    pub(crate) fn block(&self) -> &SealedBlock<tempo_primitives::Block> {
        self.execution_block.sealed_block()
    }

    fn encoded_execution_block(&self) -> &Bytes {
        self.execution_block_encoded
            .get_or_encode(self.execution_block.sealed_block())
    }
}

impl Display for Block {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_fmt(format_args!(
            "digest: {}, height: {}",
            self.digest(),
            self.height()
        ))
    }
}

impl std::ops::Deref for Block {
    type Target = SealedBlock<tempo_primitives::Block>;

    fn deref(&self) -> &Self::Target {
        self.execution_block.sealed_block()
    }
}

impl Write for Block {
    fn write(&self, buf: &mut impl BufMut) {
        buf.put_slice(self.encoded_execution_block());
        // Legacy blocks remain byte-identical. Zero length is the serial reconstruction marker;
        // even an empty EIP-7928 list takes one RLP byte (0xc0).
        if self.block_access_list_hash().is_some() {
            self.block_access_list
                .as_ref()
                .map_or(0, |bytes| bytes.len())
                .write(buf);
            if let Some(bytes) = &self.block_access_list {
                buf.put_slice(bytes);
            }
        }
    }
}

/// Decode independent ranges from the already bounded transaction walk.
/// Keep the original header bytes, ommers and withdrawals on Alloy's sealed
/// decoder. Only the transaction list is temporarily replaced by an empty one.
/// A failed split or a busy reader falls back to the normal decoder.
fn decode_ranges(
    header: &[u8],
    tail: &[u8],
    transactions: &[u8],
    ends: &[usize],
) -> Option<SealedBlock<tempo_primitives::Block>> {
    static ACTIVE: AtomicBool = AtomicBool::new(false);
    if ends.len() < 4096 || ACTIVE.swap(true, Ordering::Relaxed) {
        return None;
    }
    let result = decode_partitioned(header, tail, transactions, ends);
    ACTIVE.store(false, Ordering::Relaxed);
    result
}

fn decode_partitioned(
    header: &[u8],
    tail: &[u8],
    transactions: &[u8],
    ends: &[usize],
) -> Option<SealedBlock<tempo_primitives::Block>> {
    use alloy_rlp::Decodable;
    use tempo_primitives::TempoTxEnvelope;

    if ends.last().copied() != Some(transactions.len()) {
        return None;
    }
    std::thread::scope(|scope| {
        let mut jobs = Vec::with_capacity(4);
        let mut start = 0;
        for range in ends.chunks(ends.len().div_ceil(4)) {
            let end = *range.last()?;
            let mut input = transactions.get(start..end)?;
            let count = range.len();
            start = end;
            jobs.push(
                std::thread::Builder::new()
                    .name("block-decode".into())
                    .spawn_scoped(scope, move || {
                        let mut decoded = Vec::with_capacity(count);
                        for &boundary in range {
                            decoded.push(TempoTxEnvelope::decode(&mut input).ok()?);
                            if input.len() != end.checked_sub(boundary)? {
                                return None;
                            }
                        }
                        input.is_empty().then_some(decoded)
                    })
                    .ok()?,
            );
        }
        let mut shell = Vec::new();
        alloy_rlp::Header {
            list: true,
            payload_length: header.len() + 1 + tail.len(),
        }
        .encode(&mut shell);
        shell.extend_from_slice(header);
        shell.push(alloy_rlp::EMPTY_LIST_CODE);
        shell.extend_from_slice(tail);
        let block = <tempo_primitives::Block as reth_primitives_traits::Block>::decode_sealed(
            &mut shell.as_slice(),
        )
        .ok()?;
        let (sealed, mut body) = block.split_sealed_header_body();
        body.transactions.reserve(ends.len());
        for job in jobs {
            body.transactions.append(&mut job.join().ok()??);
        }
        Some(SealedBlock::from_sealed_parts(sealed, body))
    })
}

impl Read for Block {
    type Cfg = ();

    fn read_cfg(
        buf: &mut impl commonware_codec::Buf,
        _cfg: &Self::Cfg,
    ) -> Result<Self, commonware_codec::Error> {
        // XXX: this does not advance `buf`. Also, it assumes that the rlp
        // header is fully contained in the first chunk of `buf`. As per
        // `bytes::Buf::chunk`'s documentation, the first slice should never be
        // empty is there are remaining bytes. We hence don't worry about edge
        // cases where the very tiny rlp header is spread over more than one
        // chunk.
        let header = alloy_rlp::Header::decode(&mut buf.chunk()).map_err(|rlp_err| {
            commonware_codec::Error::Wrapped("reading RLP header", rlp_err.into())
        })?;

        if header.length_with_payload() > buf.remaining() {
            // TODO: it would be nice to report more information here, but commonware_codex::Error does not
            // have the fidelity for it (outside abusing Error::Wrapped).
            return Err(commonware_codec::Error::EndOfBuffer);
        }
        let execution_block_encoded_size = header.length_with_payload();
        if execution_block_encoded_size > MAX_RLP_BLOCK_SIZE {
            return Err(commonware_codec::Error::Invalid(
                "Block",
                "oversized execution block",
            ));
        }
        let bytes = buf.copy_to_bytes(execution_block_encoded_size);

        // Count transactions before decoding them, since decoding expands small transactions about
        // a hundredfold. The walk follows `Decodable2718::network_decode`, so it counts exactly the
        // transactions `decode_sealed` would decode: a legacy transaction is an RLP list and a typed
        // one a type byte and an RLP list, either bare or after an RLP string header. The decoder
        // requires a string header to wrap exactly one envelope, so a block packing several
        // envelopes into one string is rejected by `decode_sealed`; this walk counts each of them,
        // which can only reject such a block earlier.
        let rlp_error = |rlp_err: alloy_rlp::Error| {
            commonware_codec::Error::Wrapped("reading RLP transaction list", rlp_err.into())
        };
        let mut block = bytes.as_ref();
        // Step into the block list: header, transactions, ommers, withdrawals.
        let mut fields = alloy_rlp::Header::decode_bytes(&mut block, true).map_err(rlp_error)?;
        let payload = fields;
        // Skip the block header.
        alloy_rlp::Header::decode_bytes(&mut fields, true).map_err(rlp_error)?;
        let raw_header = &payload[..payload.len() - fields.len()];
        let benchmark = match benchmark_t16() {
            None => false,
            Some(0) => true,
            Some(start) => {
                let header: tempo_primitives::TempoHeader =
                    alloy_rlp::decode_exact(raw_header).map_err(rlp_error)?;
                header.timestamp() >= start
            }
        };
        // Step into the transaction list.
        let mut transactions =
            alloy_rlp::Header::decode_bytes(&mut fields, true).map_err(rlp_error)?;
        let raw_transactions = transactions;
        let mut ends = Vec::new();
        let mut transaction_count = 0;
        while !transactions.is_empty() {
            transaction_count += 1;
            if transaction_count > MAX_BLOCK_TRANSACTIONS {
                return Err(commonware_codec::Error::Invalid(
                    "Block",
                    TOO_MANY_TRANSACTIONS,
                ));
            }
            let mut item = transactions;
            let tx_header = alloy_rlp::Header::decode(&mut item).map_err(rlp_error)?;
            if tx_header.list {
                transactions = &item[tx_header.payload_length..];
            } else {
                // `item` starts at the type byte: past the string header, or where it was for a bare
                // type byte, which `Header::decode` reads as a one-byte string without advancing.
                transactions = item
                    .get(1..)
                    .ok_or_else(|| rlp_error(alloy_rlp::Error::InputTooShort))?;
                // Skip the typed transaction's list.
                alloy_rlp::Header::decode_bytes(&mut transactions, true).map_err(rlp_error)?;
            }
            if benchmark && raw_transactions.len() >= 262_144 {
                ends.push(raw_transactions.len() - transactions.len());
            }
        }

        let started = Instant::now();
        let partitioned = decode_ranges(raw_header, fields, raw_transactions, &ends);
        let parallel = partitioned.is_some();
        let inner = if let Some(block) = partitioned {
            block
        } else {
            <tempo_primitives::Block as reth_primitives_traits::Block>::decode_sealed(
                &mut bytes.as_ref(),
            )
            .map_err(|rlp_err| {
                commonware_codec::Error::Wrapped("reading RLP encoded block", rlp_err.into())
            })?
        };
        if benchmark && transaction_count >= 4096 {
            tracing::debug!(target: "tempo_consensus::admission", hash=?inner.hash(), transactions=transaction_count, decode_us=started.elapsed().as_micros(), parallel, "decoded transaction ranges");
        }
        let block_access_list = if benchmark && inner.block_access_list_hash().is_some() {
            let sidecar = bytes::Bytes::read_cfg(buf, &(0..=MAX_BAL_BYTES).into())?;
            (!sidecar.is_empty()).then(|| sidecar.into())
        } else {
            None
        };
        let execution_block_encoded = EncodedBlock::new(bytes.into());
        let data = TempoExecutionData {
            block: inner.into(),
            block_access_list,
        };
        Self::try_from_execution_block_with_encoded_cache(data, execution_block_encoded).map_err(
            |error| commonware_codec::Error::Wrapped("validating execution block", error.into()),
        )
    }
}

impl commonware_consensus::BoundedBlock for Block {
    fn max_encode_size(_cfg: &Self::Cfg) -> usize {
        if benchmark_t16().is_some() {
            MAX_RLP_BLOCK_SIZE + MAX_BAL_BYTES.encode_size() + MAX_BAL_BYTES
        } else {
            MAX_RLP_BLOCK_SIZE
        }
    }
}

impl EncodeSize for Block {
    fn encode_size(&self) -> usize {
        let mut size = self.encoded_execution_block().len();
        if self.block_access_list_hash().is_some() {
            let len = self.block_access_list.as_ref().map_or(0, |bal| bal.len());
            size += len.encode_size() + len;
        }
        size
    }
}

impl Committable for Block {
    type Commitment = Digest;

    fn commitment(&self) -> Self::Commitment {
        self.digest()
    }
}

impl Digestible for Block {
    type Digest = Digest;

    fn digest(&self) -> Self::Digest {
        self.digest()
    }
}

/// The block's digest is its sealed hash, so wrapping it computes nothing.
impl From<Block> for Digested<Block> {
    fn from(block: Block) -> Self {
        let digest = block.digest();
        Self::precomputed(block, digest)
    }
}

impl Heightable for Block {
    fn height(&self) -> Height {
        Height::new(self.execution_block.number())
    }
}

impl commonware_consensus::Block for Block {
    fn parent(&self) -> Digest {
        self.parent_digest()
    }
}

impl commonware_consensus::CertifiableBlock for Block {
    type Context = Context<Digest, PublicKey>;

    fn context(&self) -> Self::Context {
        match self.consensus_context {
            Some(ctx) => Context {
                leader: ctx.proposer.to_inner(),
                round: round_from_context(ctx),
                parent: (View::new(ctx.parent_view), self.parent_digest()),
            },
            None => {
                // Returns a deterministic sentinel `Context`.
                //
                // All consensus-produced blocks must carry a `consensus_context`, so
                // reaching this branch indicates a malformed block. The sentinel
                // intentionally does not match any real consensus values, so it will
                // fail verification rather than panic.
                warn!(
                    "context request for block `{}` with no consensus context",
                    self.digest()
                );

                let leader = PublicKey::from(PrivateKey::from_seed(0));
                Context {
                    leader,
                    round: Round::new(Epoch::new(0), View::new(0)),
                    parent: (View::new(0), Digest(B256::ZERO)),
                }
            }
        }
    }
}

pub(crate) fn round_from_context(context: TempoConsensusContext) -> Round {
    Round::new(Epoch::new(context.epoch), View::new(context.view))
}

/// Error returned when validating an execution-layer consensus block.
#[derive(Debug, thiserror::Error)]
#[error(transparent)]
pub(crate) struct Error(#[from] ConsensusError);

#[cfg(test)]
pub(crate) mod tests {
    use alloy_consensus::{
        BlockBody, EMPTY_ROOT_HASH, SignableTransaction as _, TxEip1559, TxLegacy,
        proofs::calculate_transaction_root,
    };
    use alloy_primitives::{B256, Signature, bytes, keccak256};
    use commonware_codec::Encode;
    use commonware_runtime::{Runner as _, deterministic};
    use reth_node_core::primitives::SealedBlock;
    use tempo_chainspec::spec::DEV;
    use tempo_primitives::{Block as TempoBlock, TempoHeader, TempoTxEnvelope};

    use super::*;

    // A deterministic runner polls every actor on the calling thread. Scope the
    // startup policy to the whole runner, including the payload job's second check.
    tokio::task_local! {
        pub(crate) static TEST_ADMISSION: OnceLock<Option<u64>>;
    }

    /// Runs one deterministic executor test with the dev chain's benchmark admission policy.
    pub(crate) fn run_benchmark<F: Future<Output = ()>>(
        test: impl FnOnce(deterministic::Context) -> F,
    ) {
        TEST_ADMISSION.sync_scope(OnceLock::new(), || {
            configure_admission(&DEV).unwrap();
            deterministic::Runner::default().start(test);
        });
    }

    /// Encodes a block with valid roots carrying `transactions`.
    fn encoded_block_with_transactions(transactions: Vec<TempoTxEnvelope>) -> Vec<u8> {
        let execution_block = SealedBlock::seal_slow(TempoBlock {
            header: TempoHeader {
                inner: alloy_consensus::Header {
                    transactions_root: calculate_transaction_root(&transactions),
                    base_fee_per_gas: Some(0),
                    withdrawals_root: Some(EMPTY_ROOT_HASH),
                    blob_gas_used: Some(0),
                    excess_blob_gas: Some(0),
                    parent_beacon_block_root: Some(B256::ZERO),
                    requests_hash: Some(B256::ZERO),
                    ..Default::default()
                },
                ..Default::default()
            },
            body: BlockBody {
                transactions,
                withdrawals: Some(Default::default()),
                ..Default::default()
            },
        });
        alloy_rlp::encode(&execution_block)
    }

    /// Encodes a block with valid roots carrying `count` copies of a small legacy transaction.
    fn encoded_block_with_legacy_transactions(count: usize) -> Vec<u8> {
        let transaction =
            TempoTxEnvelope::Legacy(TxLegacy::default().into_signed(Signature::test_signature()));
        encoded_block_with_transactions(vec![transaction; count])
    }

    fn eip1559_transaction() -> TempoTxEnvelope {
        TempoTxEnvelope::Eip1559(TxEip1559::default().into_signed(Signature::test_signature()))
    }

    fn execution_block_with_block_access_list_hash(
        block_access_list_hash: B256,
    ) -> SealedBlock<TempoBlock> {
        SealedBlock::seal_slow(TempoBlock {
            header: TempoHeader {
                inner: alloy_consensus::Header {
                    base_fee_per_gas: Some(0),
                    withdrawals_root: Some(EMPTY_ROOT_HASH),
                    blob_gas_used: Some(0),
                    excess_blob_gas: Some(0),
                    parent_beacon_block_root: Some(B256::ZERO),
                    requests_hash: Some(B256::ZERO),
                    block_access_list_hash: Some(block_access_list_hash),
                    ..Default::default()
                },
                ..Default::default()
            },
            body: BlockBody {
                withdrawals: Some(Default::default()),
                ..Default::default()
            },
        })
    }

    // required unit tests:
    //
    // 1. roundtrip block write -> read -> equality
    // 2. encode size for block.
    // 3. roundtrip notarized write -> read -> equality
    // 4. encode size for notarized
    // 5. roundtrip finalized write -> read -> equality
    // 6. encode size for finalized
    //
    //
    // desirable snapshot tests:
    //
    // 1. block write -> stable hex or rlp representation
    // 2. block digest -> stable hex
    // 3. notarized write -> stable hex (necessary? good to guard against commonware xyz changes?)
    // 4. finalized write -> stable hex (necessary? good to guard against commonware xyz changes?)

    #[test]
    fn reads_block_without_block_access_list_bytes() {
        let execution_block = SealedBlock::seal_slow(TempoBlock {
            header: TempoHeader {
                inner: alloy_consensus::Header {
                    number: 42,
                    gas_limit: 30_000_000,
                    timestamp: 1_700_000_000,
                    base_fee_per_gas: Some(1_000_000_000),
                    withdrawals_root: Some(EMPTY_ROOT_HASH),
                    blob_gas_used: Some(0),
                    excess_blob_gas: Some(0),
                    parent_beacon_block_root: Some(B256::ZERO),
                    requests_hash: Some(B256::ZERO),
                    ..Default::default()
                },
                ..Default::default()
            },
            body: BlockBody {
                withdrawals: Some(Default::default()),
                ..Default::default()
            },
        });
        let expected = Block::try_from_execution_block(execution_block.clone())
            .expect("test block should be valid");
        let block_bytes = alloy_rlp::encode(&execution_block);

        let decoded =
            Block::read_cfg(&mut commonware_codec::Copying(block_bytes.as_ref()), &()).unwrap();
        assert_eq!(decoded, expected);
        assert_eq!(decoded.encode_size(), block_bytes.len());

        let encoded = decoded.encode();

        assert_eq!(encoded.as_ref(), block_bytes.as_slice());
    }

    #[test]
    fn reads_block_with_max_block_transactions() {
        let encoded = encoded_block_with_legacy_transactions(MAX_BLOCK_TRANSACTIONS);

        let decoded =
            Block::read_cfg(&mut commonware_codec::Copying(encoded.as_slice()), &()).unwrap();

        assert_eq!(decoded.body().transactions.len(), MAX_BLOCK_TRANSACTIONS);
    }

    #[test]
    fn read_rejects_block_with_more_than_max_block_transactions() {
        let encoded = encoded_block_with_legacy_transactions(MAX_BLOCK_TRANSACTIONS + 1);

        let err =
            Block::read_cfg(&mut commonware_codec::Copying(encoded.as_slice()), &()).unwrap_err();

        assert!(
            matches!(
                err,
                commonware_codec::Error::Invalid("Block", TOO_MANY_TRANSACTIONS)
            ),
            "unexpected error: {err:?}"
        );
        assert_eq!(TOO_MANY_TRANSACTIONS, "more than 65536 transactions");
    }

    #[test]
    fn read_rejects_malformed_transaction_list() {
        let mut encoded = encoded_block_with_legacy_transactions(0);
        // The block ends with its empty transaction, ommer and withdrawal lists. Turning the
        // transaction list into an empty string keeps every length valid.
        let transactions_at = encoded.len() - 3;
        assert_eq!(encoded[transactions_at..], [alloy_rlp::EMPTY_LIST_CODE; 3]);
        encoded[transactions_at] = alloy_rlp::EMPTY_STRING_CODE;

        let err =
            Block::read_cfg(&mut commonware_codec::Copying(encoded.as_slice()), &()).unwrap_err();

        assert!(
            matches!(
                err,
                commonware_codec::Error::Wrapped("reading RLP transaction list", _)
            ),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn constructor_rejects_block_with_more_than_max_block_transactions() {
        let transaction =
            TempoTxEnvelope::Legacy(TxLegacy::default().into_signed(Signature::test_signature()));
        let transactions = vec![transaction; MAX_BLOCK_TRANSACTIONS + 1];
        let execution_block = SealedBlock::seal_slow(TempoBlock {
            header: TempoHeader {
                inner: alloy_consensus::Header {
                    transactions_root: calculate_transaction_root(&transactions),
                    ..Default::default()
                },
                ..Default::default()
            },
            body: BlockBody {
                transactions,
                ..Default::default()
            },
        });

        let err = Block::try_from_execution_block(execution_block).unwrap_err();

        assert!(
            matches!(
                err.0.downcast_other_ref::<TempoConsensusError>(),
                Some(TempoConsensusError::TooManyTransactions {
                    count,
                    max: MAX_BLOCK_TRANSACTIONS,
                }) if *count == MAX_BLOCK_TRANSACTIONS + 1
            ),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn large_typed_block_matches_serial_decoder() {
        let txs = vec![eip1559_transaction(); 8195];
        let encoded = encoded_block_with_transactions(txs);
        let serial = <tempo_primitives::Block as reth_primitives_traits::Block>::decode_sealed(
            &mut encoded.as_slice(),
        )
        .unwrap();
        let mut rest = alloy_rlp::Header::decode_bytes(&mut encoded.as_slice(), true).unwrap();
        let payload = rest;
        alloy_rlp::Header::decode_bytes(&mut rest, true).unwrap();
        let header = &payload[..payload.len() - rest.len()];
        let raw = alloy_rlp::Header::decode_bytes(&mut rest, true).unwrap();
        let width = raw.len() / 8195;
        let mut ends: Vec<_> = (1..=8195).map(|n| n * width).collect();
        let parallel = super::decode_partitioned(header, rest, raw, &ends).unwrap();
        assert_eq!(parallel.body(), serial.body());
        assert_eq!(parallel.hash(), serial.hash());
        ends[1] -= 1;
        assert!(super::decode_partitioned(header, rest, raw, &ends).is_none());
        let decoded =
            Block::read_cfg(&mut commonware_codec::Copying(encoded.as_slice()), &()).unwrap();
        assert_eq!(decoded.body(), serial.body());
        assert_eq!(decoded.block().hash(), serial.hash());
        assert_eq!(decoded.encode().as_ref(), encoded.as_slice());
    }

    #[test]
    fn reads_block_with_typed_transactions() {
        let transactions = vec![eip1559_transaction(), eip1559_transaction()];
        let encoded = encoded_block_with_transactions(transactions.clone());

        let decoded =
            Block::read_cfg(&mut commonware_codec::Copying(encoded.as_slice()), &()).unwrap();

        assert_eq!(decoded.body().transactions, transactions);
    }

    /// Encodes a block whose transaction list holds `transactions` as raw bytes, with its
    /// transactions root over `transaction_root_of`.
    fn encoded_block_with_raw_transaction_list(
        transactions: &[u8],
        transaction_root_of: &[TempoTxEnvelope],
    ) -> Vec<u8> {
        let execution_block = SealedBlock::seal_slow(TempoBlock {
            header: TempoHeader {
                inner: alloy_consensus::Header {
                    transactions_root: calculate_transaction_root(transaction_root_of),
                    base_fee_per_gas: Some(0),
                    withdrawals_root: Some(EMPTY_ROOT_HASH),
                    blob_gas_used: Some(0),
                    excess_blob_gas: Some(0),
                    parent_beacon_block_root: Some(B256::ZERO),
                    requests_hash: Some(B256::ZERO),
                    ..Default::default()
                },
                ..Default::default()
            },
            body: BlockBody::default(),
        });
        let mut fields = alloy_rlp::encode(execution_block.header());
        alloy_rlp::Header {
            list: true,
            payload_length: transactions.len(),
        }
        .encode(&mut fields);
        fields.extend_from_slice(transactions);
        fields.extend_from_slice(&[alloy_rlp::EMPTY_LIST_CODE; 2]);
        let mut encoded = Vec::new();
        alloy_rlp::Header {
            list: true,
            payload_length: fields.len(),
        }
        .encode(&mut encoded);
        encoded.extend_from_slice(&fields);
        encoded
    }

    /// Returns the EIP-2718 envelope of a small EIP-1559 transaction: its type byte and RLP list.
    fn eip1559_envelope() -> Vec<u8> {
        let network_encoded = alloy_rlp::encode(eip1559_transaction());
        alloy_rlp::Header::decode_bytes(&mut network_encoded.as_slice(), false)
            .unwrap()
            .to_vec()
    }

    #[test]
    fn reads_block_with_bare_typed_envelope() {
        let encoded =
            encoded_block_with_raw_transaction_list(&eip1559_envelope(), &[eip1559_transaction()]);

        let decoded =
            Block::read_cfg(&mut commonware_codec::Copying(encoded.as_slice()), &()).unwrap();

        assert_eq!(decoded.body().transactions, vec![eip1559_transaction()]);
    }

    /// Packs `count` copies of a typed envelope into one RLP string, which `network_decode` rejects
    /// for more than one.
    fn typed_envelopes_packed_into_one_string(count: usize) -> Vec<u8> {
        let envelope = eip1559_envelope();
        let mut packed = Vec::new();
        alloy_rlp::Header {
            list: false,
            payload_length: count * envelope.len(),
        }
        .encode(&mut packed);
        for _ in 0..count {
            packed.extend_from_slice(&envelope);
        }
        packed
    }

    #[test]
    fn read_rejects_typed_envelopes_packed_into_one_string() {
        let transactions = vec![eip1559_transaction(), eip1559_transaction()];
        let encoded = encoded_block_with_raw_transaction_list(
            &typed_envelopes_packed_into_one_string(2),
            &transactions,
        );

        let err =
            Block::read_cfg(&mut commonware_codec::Copying(encoded.as_slice()), &()).unwrap_err();

        assert!(
            matches!(
                err,
                commonware_codec::Error::Wrapped("reading RLP encoded block", _)
            ),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn read_counts_every_typed_envelope_packed_into_one_string() {
        let encoded = encoded_block_with_raw_transaction_list(
            &typed_envelopes_packed_into_one_string(MAX_BLOCK_TRANSACTIONS + 1),
            &[],
        );

        let err =
            Block::read_cfg(&mut commonware_codec::Copying(encoded.as_slice()), &()).unwrap_err();

        assert!(
            matches!(
                err,
                commonware_codec::Error::Invalid("Block", TOO_MANY_TRANSACTIONS)
            ),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn constructor_rejects_block_larger_than_max_rlp_block_size() {
        let execution_block = SealedBlock::seal_slow(TempoBlock {
            header: TempoHeader {
                inner: alloy_consensus::Header {
                    base_fee_per_gas: Some(0),
                    withdrawals_root: Some(EMPTY_ROOT_HASH),
                    blob_gas_used: Some(0),
                    excess_blob_gas: Some(0),
                    parent_beacon_block_root: Some(B256::ZERO),
                    requests_hash: Some(B256::ZERO),
                    extra_data: vec![0; MAX_RLP_BLOCK_SIZE].into(),
                    ..Default::default()
                },
                ..Default::default()
            },
            body: BlockBody {
                withdrawals: Some(Default::default()),
                ..Default::default()
            },
        });

        let err = Block::try_from_execution_block(execution_block).unwrap_err();

        assert!(
            matches!(
                err.0,
                ConsensusError::BlockTooLarge {
                    max_rlp_length: MAX_RLP_BLOCK_SIZE,
                    ..
                }
            ),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn read_rejects_execution_body_that_does_not_match_header() {
        let execution_block = SealedBlock::seal_slow(TempoBlock {
            header: TempoHeader {
                inner: alloy_consensus::Header {
                    base_fee_per_gas: Some(0),
                    withdrawals_root: Some(B256::ZERO),
                    blob_gas_used: Some(0),
                    excess_blob_gas: Some(0),
                    parent_beacon_block_root: Some(B256::ZERO),
                    requests_hash: Some(B256::ZERO),
                    ..Default::default()
                },
                ..Default::default()
            },
            body: BlockBody {
                withdrawals: Some(Default::default()),
                ..Default::default()
            },
        });
        let encoded = alloy_rlp::encode(&execution_block);

        let err =
            Block::read_cfg(&mut commonware_codec::Copying(encoded.as_slice()), &()).unwrap_err();

        assert!(
            matches!(
                err,
                commonware_codec::Error::Wrapped("validating execution block", _)
            ),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn constructor_rejects_execution_body_that_does_not_match_header() {
        let execution_block = SealedBlock::seal_slow(TempoBlock {
            header: TempoHeader {
                inner: alloy_consensus::Header {
                    withdrawals_root: Some(B256::ZERO),
                    ..Default::default()
                },
                ..Default::default()
            },
            body: BlockBody {
                withdrawals: Some(Default::default()),
                ..Default::default()
            },
        });

        let err = Block::try_from_execution_block(execution_block).unwrap_err();

        assert!(matches!(
            err,
            Error(ConsensusError::BodyWithdrawalsRootDiff(_))
        ));
    }

    fn read_benchmark(bytes: &[u8]) -> Result<Block, commonware_codec::Error> {
        TEST_ADMISSION.sync_scope(OnceLock::from(Some(0)), || {
            Block::read_cfg(&mut commonware_codec::Copying(bytes), &())
        })
    }

    #[test_case::test_case(None)]
    #[test_case::test_case(Some(1))]
    fn rejects_sidecars_before_benchmark_activation_without_reading_them(activation: Option<u64>) {
        let sidecar = bytes!("0xc0");
        let block = execution_block_with_block_access_list_hash(keccak256(&sidecar));
        let mut encoded = alloy_rlp::encode(&block);
        let block_end = encoded.len();
        sidecar.write(&mut encoded);
        let mut input = commonware_codec::Copying(encoded.as_slice());
        let error = TEST_ADMISSION
            .sync_scope(OnceLock::from(activation), || {
                Block::read_cfg(&mut input, &())
            })
            .unwrap_err();
        let commonware_codec::Error::Wrapped("validating execution block", error) = error else {
            panic!("unexpected error: {error:?}");
        };
        assert!(matches!(
            error.downcast_ref::<Error>(),
            Some(Error(ConsensusError::BlockAccessListHashUnexpected))
        ));
        assert_eq!(input.remaining(), encoded.len() - block_end);
    }

    #[test]
    fn roundtrip_access_list_and_reject_corruption() {
        let sidecar = bytes!("0xc0");
        let block = execution_block_with_block_access_list_hash(keccak256(&sidecar));
        let mut encoded = alloy_rlp::encode(&block);
        let block_end = encoded.len();
        sidecar.write(&mut encoded);
        let decoded = read_benchmark(&encoded).unwrap();
        assert_eq!(decoded.encode_size(), encoded.len());
        assert_eq!(decoded.encode().as_ref(), encoded);
        assert!(decoded.has_access_list());
        assert_eq!(decoded.execution_data().block_access_list, Some(sidecar));
        assert_eq!(decoded.digest().0, block.hash());
        assert!(matches!(
            read_benchmark(&encoded[..block_end]),
            Err(commonware_codec::Error::EndOfBuffer)
        ));

        *encoded.last_mut().unwrap() = 0xc1;
        let err = read_benchmark(&encoded).unwrap_err();
        let commonware_codec::Error::Wrapped("validating execution block", error) = err else {
            panic!("unexpected error: {err:?}");
        };
        assert!(matches!(
            error.downcast_ref::<Error>(),
            Some(Error(ConsensusError::BlockAccessListHashMismatch(_)))
        ));
    }

    #[test]
    fn large_sidecar_rejects_a_mutated_commitment() {
        let sidecar = bytes::Bytes::from(vec![1; 262_144]);
        let block = execution_block_with_block_access_list_hash(keccak256(&sidecar));
        let mut encoded = alloy_rlp::encode(&block);
        sidecar.write(&mut encoded);
        assert!(read_benchmark(&encoded).is_ok());
        *encoded.last_mut().unwrap() ^= 1;
        let err = read_benchmark(&encoded).unwrap_err();
        let commonware_codec::Error::Wrapped("validating execution block", error) = err else {
            panic!("unexpected error: {err:?}");
        };
        assert!(matches!(
            error.downcast_ref::<Error>(),
            Some(Error(ConsensusError::BlockAccessListHashMismatch(_)))
        ));
    }

    #[test]
    fn sidecar_does_not_consume_the_execution_block_budget() {
        // Only the transport limit and commitment are checked here; execution
        // also verifies RLP, structure, gas and the rebuilt list.
        let bytes = vec![0u8; MAX_BAL_BYTES];
        let block = execution_block_with_block_access_list_hash(keccak256(&bytes));
        let mut encoded = alloy_rlp::encode(&block);
        let end = encoded.len();
        MAX_BAL_BYTES.write(&mut encoded);
        encoded.extend_from_slice(&bytes);
        let decoded = read_benchmark(&encoded).unwrap();
        assert_eq!(decoded.encode_size(), encoded.len());
        assert!(encoded.len() > MAX_RLP_BLOCK_SIZE);
        encoded.truncate(end);
        (MAX_BAL_BYTES + 1).write(&mut encoded);
        let error = read_benchmark(&encoded).unwrap_err();
        assert!(
            matches!(error, commonware_codec::Error::InvalidLength(_)),
            "{error:?}"
        );
    }

    #[test]
    fn archived_block_keeps_commitment_and_requests_rebuild() {
        let block = execution_block_with_block_access_list_hash(keccak256([0xc0]));
        let archived = TEST_ADMISSION.sync_scope(OnceLock::from(Some(0)), || {
            Block::try_from_execution_block(block.clone()).unwrap()
        });
        let encoded = archived.encode();
        let decoded = read_benchmark(&encoded).unwrap();
        assert_eq!(decoded.digest().0, block.hash());
        assert!(!decoded.has_access_list());
        assert!(decoded.execution_data().block_access_list.is_none());
    }

    #[test]
    fn equality_ignores_encoded_cache() {
        let execution_block = SealedBlock::seal_slow(TempoBlock::default());
        let uncached = Block::from_execution_block_unchecked(execution_block.clone());
        let cached = Block::from_execution_block_unchecked(execution_block);

        assert_eq!(uncached, cached);
        cached.encode();
        assert!(uncached.execution_block_encoded.get().is_none());
        assert!(cached.execution_block_encoded.get().is_some());
        assert_eq!(uncached, cached);
        assert!(!uncached.ne(&cached));

        let different = Block::from_execution_block_unchecked(SealedBlock::seal_slow(TempoBlock {
            header: TempoHeader {
                inner: alloy_consensus::Header {
                    number: 1,
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        }));
        assert_ne!(uncached, different);
    }
}
