//! The foundational data structure the Tempo network comes to consensus over.
//!
//! The Tempo [`Block`] wraps the execution-layer block transmitted over commonware p2p.

use alloy_consensus::BlockHeader as _;
use alloy_primitives::{B256, Bytes};
use bytes::{Buf, BufMut};
use commonware_codec::{BufsMut, EncodeSize, Read, Write};
use commonware_consensus::{
    Heightable,
    simplex::types::Context,
    types::{Epoch, Height, Round, View},
};
use commonware_cryptography::{
    Committable, Digested, Digestible, Signer as _,
    ed25519::{PrivateKey, PublicKey},
};
use commonware_runtime::Spawner;
use reth_consensus::ConsensusError;
use reth_consensus_common::validation::MAX_RLP_BLOCK_SIZE;
use reth_ethereum::chainspec::{EthChainSpec as _, ForkCondition};
use reth_primitives_traits::{SealedBlock, SealedOrRecoveredBlock};
use std::{
    fmt::Display,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
};
use tempo_alloy::contracts::precompiles::PaymentSlots;
use tempo_chainspec::{BENCHMARK_CHAIN_IDS, TempoChainSpec, TempoHardfork, TempoHardforks};
use tempo_payload_types::{EncodedBlock, TempoExecutionData};
use tempo_precompiles::{
    storage::StorageKey, tip20::tip20_slots, tip403_registry::tip403_registry_slots,
};
use tempo_primitives::{TempoConsensusContext, TempoTxEnvelope};
use tracing::{Span, warn};
use zstd::zstd_safe::CParameter;

use crate::consensus::Digest;
use tempo_evm::consensus::{
    MAX_BAL_BYTES, MAX_BLOCK_TRANSACTIONS, TempoConsensusError,
    validate_benchmark_body_against_header, validate_body_against_header, validate_sidecar,
};

/// Error message for a block with more than [`MAX_BLOCK_TRANSACTIONS`] transactions.
const TOO_MANY_TRANSACTIONS: &str =
    const_str::concat!("more than ", MAX_BLOCK_TRANSACTIONS, " transactions");

// A block always starts with an RLP list. Tag 1 instead introduces a
// Commonware byte string with exactly one zstd frame of the ordinary encoding.
const ZSTD_V1: u8 = 1;
// Tag 2 carries a length-prefixed execution frame, then a BAL frame. The
// recipient can rebuild the dictionary for the second from the first.
const ZSTD_V2: u8 = 2;
const DICTIONARY_CALLS: usize = 16_384;
const MIN_COMPRESSION_SIZE: usize = 64 * 1024;
const MAX_EXPANSION: usize = 64;

// Commonware uses the same unit codec config for the network and the archives.
// Install the chain's admission rules before opening either, and fail closed otherwise.
static BENCHMARK: OnceLock<Option<Benchmark>> = OnceLock::new();

/// Benchmark-only wire rules, fixed before any consensus workers start.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Benchmark {
    t16: u64,
    compress: bool,
}

/// Fixes the benchmark activation time for every consensus and archive reader in this process.
pub(crate) fn configure_admission(spec: &TempoChainSpec, compress: bool) -> eyre::Result<()> {
    let activation = if BENCHMARK_CHAIN_IDS.contains(&spec.chain_id())
        && let ForkCondition::Timestamp(start) = spec.tempo_fork_activation(TempoHardfork::T16)
    {
        Some(Benchmark {
            t16: start,
            compress,
        })
    } else {
        eyre::ensure!(
            !compress,
            "`--consensus.bench-compress-proposals` requires a benchmark chain with T16 scheduled"
        );
        None
    };
    eyre::ensure!(
        with_admission(|policy| *policy.get_or_init(|| activation)) == activation,
        "cannot change consensus block admission while the process is running"
    );
    Ok(())
}

fn with_admission<T>(read: impl Fn(&OnceLock<Option<Benchmark>>) -> T) -> T {
    #[cfg(test)]
    if let Ok(result) = tests::TEST_ADMISSION.try_with(&read) {
        return result;
    }
    read(&BENCHMARK)
}

fn benchmark() -> Option<Benchmark> {
    with_admission(|policy| policy.get().copied().flatten())
}

#[derive(Debug)]
struct Compressed {
    tag: u8,
    bytes: bytes::Bytes,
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
    /// Clones share both the compressed bytes and the decision to send plain bytes.
    #[eq(skip)]
    compressed: Option<Arc<OnceLock<Option<Compressed>>>>,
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
        let policy = benchmark().filter(|rules| data.block.timestamp() >= rules.t16);
        let benchmark = policy.is_some();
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
            compressed: policy
                .filter(|rules| rules.compress)
                .map(|_| Default::default()),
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
            compressed: None,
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
        if let Some(frame) = self.compressed_frame() {
            buf.put_u8(frame.tag);
            frame.bytes.write(buf);
        } else {
            self.write_plain(buf);
        }
    }

    fn write_bufs(&self, buf: &mut impl BufsMut) {
        if let Some(frame) = self.compressed_frame() {
            buf.put_u8(frame.tag);
            frame.bytes.write_bufs(buf);
        } else {
            self.write_plain(buf);
        }
    }
}

impl EncodeSize for Block {
    fn encode_size(&self) -> usize {
        self.compressed_frame()
            .map_or_else(|| self.plain_size(), |frame| 1 + frame.bytes.encode_size())
    }

    fn encode_inline_size(&self) -> usize {
        self.compressed_frame().map_or_else(
            || self.plain_size(),
            |frame| 1 + frame.bytes.encode_inline_size(),
        )
    }
}

impl Block {
    /// Start compressing while the proposer waits for its return deadline.
    /// If the runtime cancels this task, the first encoder fills the shared slot.
    pub(super) fn prepare_broadcast(&self, runtime: &impl Spawner) {
        if self.compressed.is_none() || self.encoded_execution_block().len() < MIN_COMPRESSION_SIZE
        {
            return;
        }
        let block = self.clone();
        let span = Span::current();
        runtime
            .child("compress_proposal")
            .shared(true)
            .spawn(move |_| async move {
                let _entered = span.enter();
                block.compressed_frame();
            });
    }

    fn compressed_frame(&self) -> Option<&Compressed> {
        self.compressed
            .as_ref()?
            .get_or_init(|| {
                let size = self.plain_size();
                if size < MIN_COMPRESSION_SIZE {
                    return None;
                }
                let start = Instant::now();
                let (tag, mut frame) = match self.compress(size) {
                    Ok(pair) => pair,
                    Err(error) => {
                        warn!(%error, "could not compress proposal; sending plain block");
                        return None;
                    }
                };
                if !valid_frame_size(size, frame.len()) {
                    return None;
                }
                frame.shrink_to_fit();
                let wire = 1 + frame.len().encode_size() + frame.len();
                tracing::debug!(
                    target: "tempo_consensus::wire",
                    hash = ?self.digest(),
                    version = tag,
                    plain_bytes = size,
                    wire_bytes = wire,
                    wire_percent = 100 * wire / size,
                    compress_us = start.elapsed().as_micros(),
                    "compressed proposal"
                );
                Some(Compressed {
                    tag,
                    bytes: frame.into(),
                })
            })
            .as_ref()
    }

    fn compress(&self, size: usize) -> std::io::Result<(u8, Vec<u8>)> {
        let body = self.encoded_execution_block();
        if body.len() >= MIN_COMPRESSION_SIZE
            && let Some(bal) = &self.block_access_list
            && bal.len() >= MIN_COMPRESSION_SIZE
        {
            let frames = std::thread::scope(|scope| -> std::io::Result<_> {
                // Neither the dictionary nor the BAL depends on the encoded body.
                let execution = std::thread::Builder::new()
                    .name("proposal-body".into())
                    .spawn_scoped(scope, || zstd::bulk::compress(body, 2));
                let dictionary = slot_dictionary(&self.body().transactions);
                if dictionary.len() == 1 {
                    return Ok(None);
                }
                let mut encoder = zstd::bulk::Compressor::with_dictionary(1, &dictionary)?;
                // Keep the transfer keys in reach even near the end of a large BAL.
                encoder.set_parameter(CParameter::WindowLog(22))?;
                encoder.set_parameter(CParameter::HashLog(18))?;
                encoder.set_parameter(CParameter::MinMatch(5))?;
                let access_list = encoder.compress(bal)?;
                let execution = match execution {
                    Ok(worker) => worker.join().map_err(|_| {
                        std::io::Error::other("execution block compression panicked")
                    })??,
                    Err(_) => zstd::bulk::compress(body, 2)?,
                };
                Ok(Some((execution, access_list)))
            })?;
            if let Some((execution, access_list)) = frames
                && valid_frame_size(body.len(), execution.len())
                && valid_frame_size(bal.len(), access_list.len())
            {
                let mut bytes = Vec::with_capacity(
                    execution.len().encode_size() + execution.len() + access_list.len(),
                );
                execution.len().write(&mut bytes);
                bytes.extend_from_slice(&execution);
                bytes.extend_from_slice(&access_list);
                return Ok((ZSTD_V2, bytes));
            }
        }
        let mut plain = Vec::with_capacity(size);
        self.write_plain(&mut plain);
        Ok((ZSTD_V1, zstd::bulk::compress(&plain, 1)?))
    }

    fn plain_size(&self) -> usize {
        let mut size = self.encoded_execution_block().len();
        if self.block_access_list_hash().is_some() {
            let len = self.block_access_list.as_ref().map_or(0, |bal| bal.len());
            size += len.encode_size() + len;
        }
        size
    }

    fn write_plain(&self, buf: &mut impl BufMut) {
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

// A transfer often mentions its recipient once, then touches two unrelated
// 32-byte mapping slots. Supply those bytes as a zstd dictionary. There is no
// assumption that either slot was accessed: unmatched bytes remain literals.
fn slot_dictionary(transactions: &[TempoTxEnvelope]) -> Vec<u8> {
    // Start with zero so zstd cannot mistake a slot for a dictionary header.
    let mut slots = Vec::with_capacity(1 + 66 * transactions.len().min(DICTIONARY_CALLS));
    slots.push(0);
    for (_, input) in transactions
        .iter()
        .flat_map(TempoTxEnvelope::calls)
        .take(DICTIONARY_CALLS)
    {
        let Some(recipient) = PaymentSlots::classify(input).and_then(|payment| payment.to()) else {
            continue;
        };
        for slot in [
            tip20_slots::BALANCES,
            tip403_registry_slots::RECEIVE_POLICIES,
        ] {
            slots.push(0xa0); // RLP prefix of a full-width storage key.
            slots.extend_from_slice(&recipient.mapping_slot(slot).to_be_bytes::<32>());
        }
    }
    slots
}

impl Read for Block {
    type Cfg = ();

    fn read_cfg(
        buf: &mut impl commonware_codec::Buf,
        _cfg: &Self::Cfg,
    ) -> Result<Self, commonware_codec::Error> {
        let tag = match buf.chunk().first() {
            Some(&tag @ (ZSTD_V1 | ZSTD_V2)) => tag,
            _ => {
                // Never reframe older archive entries or legacy network encodings.
                let mut block = Self::read_payload(buf, None)?;
                block.compressed = None;
                return Ok(block);
            }
        };
        let Some(Benchmark {
            t16,
            compress: true,
        }) = benchmark()
        else {
            return Err(commonware_codec::Error::Invalid(
                "Block",
                "compression disabled",
            ));
        };
        buf.advance(1);
        let start = Instant::now();
        let frame = bytes::Bytes::read_cfg(buf, &(1..=max_plain_size()).into())?;
        let (mut plain, compressed_bal) = if tag == ZSTD_V2 {
            let mut remaining = frame.clone();
            let body = bytes::Bytes::read_cfg(&mut remaining, &(1..=MAX_RLP_BLOCK_SIZE).into())?;
            let execution = decompress(&body, MAX_RLP_BLOCK_SIZE, &[])?;
            (execution, Some(remaining))
        } else {
            (decompress(&frame, max_plain_size(), &[])?, None)
        };
        let decompress_us = start.elapsed().as_micros();
        if matches!(plain.first(), Some(&ZSTD_V1 | &ZSTD_V2)) {
            return Err(commonware_codec::Error::Invalid(
                "Block",
                "invalid or nested compressed block",
            ));
        }

        // Decode once through the ordinary admission path, never recursively.
        let mut block = Self::read_payload(&mut plain, compressed_bal)?;
        let size = block.plain_size();
        if !valid_frame_size(size, frame.len()) {
            return Err(commonware_codec::Error::InvalidLength(size));
        }
        if !plain.is_empty() {
            return Err(commonware_codec::Error::ExtraData(plain.len()));
        }
        if block.header().timestamp() < t16 {
            return Err(commonware_codec::Error::Invalid(
                "Block",
                "compression before T16",
            ));
        }
        // The legacy decoder also accepts bare typed envelopes. A new frame
        // must contain the canonical network RLP, not just the same tx root.
        let canonical_start = Instant::now();
        if alloy_rlp::encode(block.block()).as_slice() != block.encoded_execution_block().as_ref() {
            return Err(commonware_codec::Error::Invalid(
                "Block",
                "noncanonical execution block",
            ));
        }
        tracing::debug!(
            target: "tempo_consensus::wire",
            hash = ?block.digest(),
            version = tag,
            plain_bytes = size,
            wire_bytes = 1 + frame.encode_size(),
            decompress_us,
            canonical_check_us = canonical_start.elapsed().as_micros(),
            admission_us = start.elapsed().as_micros(),
            "decoded compressed proposal"
        );
        block.compressed = Some(Arc::new(OnceLock::from(Some(Compressed {
            tag,
            bytes: frame,
        }))));
        Ok(block)
    }
}

fn decompress(
    frame: &[u8],
    limit: usize,
    dictionary: &[u8],
) -> Result<bytes::Bytes, commonware_codec::Error> {
    if !frame.starts_with(&zstd::zstd_safe::MAGICNUMBER.to_le_bytes()) {
        return Err(commonware_codec::Error::Invalid(
            "Block",
            "expected zstd frame",
        ));
    }
    let Ok(Some(size)) = zstd::zstd_safe::get_frame_content_size(frame) else {
        return Err(commonware_codec::Error::Invalid(
            "Block",
            "missing zstd content size",
        ));
    };
    let size = usize::try_from(size).map_err(|_| commonware_codec::Error::InvalidUsize)?;
    if size > limit || !valid_frame_size(size, frame.len()) {
        return Err(commonware_codec::Error::InvalidLength(size));
    }
    if zstd::zstd_safe::find_frame_compressed_size(frame) != Ok(frame.len()) {
        return Err(commonware_codec::Error::Invalid(
            "Block",
            "expected one complete zstd frame",
        ));
    }
    let plain = zstd::bulk::Decompressor::with_dictionary(dictionary)
        .and_then(|mut decoder| decoder.decompress(frame, size))
        .map_err(|error| commonware_codec::Error::Wrapped("decompressing block", error.into()))?;
    if plain.len() != size {
        return Err(commonware_codec::Error::InvalidLength(plain.len()));
    }
    Ok(plain.into())
}

fn max_plain_size() -> usize {
    MAX_RLP_BLOCK_SIZE + MAX_BAL_BYTES.encode_size() + MAX_BAL_BYTES
}

// Both sides enforce the same expansion limit. Plain encoding is always
// available, even when an unusually repetitive proposal would exceed it.
fn valid_frame_size(plain: usize, compressed: usize) -> bool {
    plain <= max_plain_size()
        && compressed < plain
        && 1 + compressed.encode_size() + compressed < plain
        && plain <= MAX_EXPANSION * compressed
}

impl Block {
    fn read_payload(
        buf: &mut impl commonware_codec::Buf,
        compressed_bal: Option<bytes::Bytes>,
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
        let benchmark = match benchmark().map(|rules| rules.t16) {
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
        let block_access_list = if let Some(frame) = compressed_bal {
            if !benchmark || inner.block_access_list_hash().is_none() {
                return Err(commonware_codec::Error::Invalid(
                    "Block",
                    "unexpected BAL frame",
                ));
            }
            let started = Instant::now();
            let dictionary = slot_dictionary(&inner.body().transactions);
            let bal = decompress(&frame, MAX_BAL_BYTES, &dictionary)?;
            tracing::debug!(target: "tempo_consensus::wire", hash=?inner.hash(),
                dictionary_bytes=dictionary.len(), bal_decode_us=started.elapsed().as_micros(),
                "decoded access list with proposal dictionary");
            Some(bal.into())
        } else if benchmark && inner.block_access_list_hash().is_some() {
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
        if benchmark().is_some() {
            max_plain_size()
        } else {
            MAX_RLP_BLOCK_SIZE
        }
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
    use commonware_codec::{Decode, Encode};
    use commonware_runtime::{Runner as _, deterministic, iobuf::EncodeExt as _};
    use reth_node_core::primitives::SealedBlock;
    use tempo_chainspec::spec::{DEV, MODERATO};
    use tempo_primitives::{Block as TempoBlock, TempoHeader, TempoTxEnvelope};

    use super::*;

    // A deterministic runner polls every actor on the calling thread. Scope the
    // startup policy to the whole runner, including the payload job's second check.
    tokio::task_local! {
        pub(crate) static TEST_ADMISSION: OnceLock<Option<Benchmark>>;
    }

    /// Runs one deterministic executor test with the dev chain's benchmark admission policy.
    pub(crate) fn run_benchmark<F: Future<Output = ()>>(
        test: impl FnOnce(deterministic::Context) -> F,
    ) {
        TEST_ADMISSION.sync_scope(OnceLock::new(), || {
            configure_admission(&DEV, false).unwrap();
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

    /// Runs a synchronous test under the ordinary T16 benchmark wire rules.
    pub(crate) fn with_benchmark<T>(f: impl FnOnce() -> T) -> T {
        TEST_ADMISSION.sync_scope(
            OnceLock::from(Some(Benchmark {
                t16: 0,
                compress: false,
            })),
            f,
        )
    }

    fn read_benchmark(bytes: &[u8]) -> Result<Block, commonware_codec::Error> {
        with_benchmark(|| Block::read_cfg(&mut commonware_codec::Copying(bytes), &()))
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
            .sync_scope(
                OnceLock::from(activation.map(|t16| Benchmark {
                    t16,
                    compress: false,
                })),
                || Block::read_cfg(&mut input, &()),
            )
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
        let archived = with_benchmark(|| Block::try_from_execution_block(block.clone()).unwrap());
        let encoded = archived.encode();
        let decoded = read_benchmark(&encoded).unwrap();
        assert_eq!(decoded.digest().0, block.hash());
        assert!(!decoded.has_access_list());
        assert!(decoded.execution_data().block_access_list.is_none());
    }

    fn with_compression<T>(t16: u64, f: impl FnOnce() -> T) -> T {
        TEST_ADMISSION.sync_scope(
            OnceLock::from(Some(Benchmark {
                t16,
                compress: true,
            })),
            f,
        )
    }

    fn framed(frame: Vec<u8>) -> Vec<u8> {
        let mut wire = vec![ZSTD_V1];
        bytes::Bytes::from(frame).write(&mut wire);
        wire
    }

    fn compressed(plain: &[u8]) -> Vec<u8> {
        framed(zstd::bulk::compress(plain, 1).unwrap())
    }

    #[test]
    fn compression_requires_benchmark_chain_and_explicit_opt_in() {
        TEST_ADMISSION.sync_scope(OnceLock::new(), || {
            assert_eq!(
                configure_admission(&MODERATO, true).unwrap_err().to_string(),
                "`--consensus.bench-compress-proposals` requires a benchmark chain with T16 scheduled"
            );
            configure_admission(&DEV, true).unwrap();
            assert_eq!(
                configure_admission(&DEV, false).unwrap_err().to_string(),
                "cannot change consensus block admission while the process is running"
            );
        });
        let plain = encoded_block_with_legacy_transactions(1);
        let wire = compressed(&plain);
        assert!(matches!(
            read_benchmark(&wire),
            Err(commonware_codec::Error::Invalid(
                "Block",
                "compression disabled"
            ))
        ));
        with_compression(1, || {
            assert!(matches!(
                Block::decode_cfg(wire.clone(), &()),
                Err(commonware_codec::Error::Invalid(
                    "Block",
                    "compression before T16"
                ))
            ));
            assert_eq!(
                Block::decode_cfg(plain.clone(), &())
                    .unwrap()
                    .encode()
                    .as_ref(),
                plain
            );
        });
        with_compression(0, || {
            let decoded = Block::decode_cfg(wire, &()).unwrap();
            assert_eq!(decoded.encoded_execution_block().as_ref(), plain);
            assert_eq!(
                Block::try_from_execution_block(decoded.block().clone())
                    .unwrap()
                    .encode()
                    .as_ref(),
                plain
            );
        });
    }

    #[test]
    fn compressed_proposal_shares_one_frame_and_preserves_commitments() {
        with_compression(0, || {
            let sidecar: Bytes = (0..32_768u32)
                .flat_map(u32::to_le_bytes)
                .collect::<Vec<_>>()
                .into();
            let sealed = execution_block_with_block_access_list_hash(keccak256(&sidecar));
            let mut plain = alloy_rlp::encode(&sealed);
            sidecar.write(&mut plain);
            let block = Block::try_from_execution_block_with_encoded_cache(
                TempoExecutionData {
                    block: sealed.clone().into(),
                    block_access_list: Some(sidecar.clone()),
                },
                EncodedBlock::default(),
            )
            .unwrap();
            let clone = block.clone();
            assert!(clone.compressed.as_ref().unwrap().get().is_none());
            let size = block.encode_size();
            assert!(size < plain.len());
            assert!(std::ptr::eq(
                block.compressed_frame().unwrap(),
                clone.compressed_frame().unwrap()
            ));
            let wire = clone.encode();
            assert_eq!(wire[0], ZSTD_V1);
            assert_eq!(wire.len(), size);
            let decoded = Block::decode_cfg(block.encode_iobufs(), &()).unwrap();
            assert_eq!(decoded.digest().0, sealed.hash());
            assert_eq!(decoded.commitment(), block.commitment());
            assert_eq!(decoded.execution_data().block_access_list, Some(sidecar));
            assert_eq!(decoded.encode(), wire);
            let mut restored = Vec::new();
            decoded.write_plain(&mut restored);
            assert_eq!(restored, plain);
            assert_eq!(
                Block::decode_cfg(plain.clone(), &())
                    .unwrap()
                    .encode()
                    .as_ref(),
                plain
            );
            *plain.last_mut().unwrap() ^= 1;
            let err = Block::decode_cfg(compressed(&plain), &()).unwrap_err();
            let commonware_codec::Error::Wrapped("validating execution block", error) = err else {
                panic!("unexpected error: {err:?}");
            };
            assert!(matches!(
                error.downcast_ref::<Error>(),
                Some(Error(ConsensusError::BlockAccessListHashMismatch(_)))
            ));
        });
    }

    fn payment(nonce: u64) -> TempoTxEnvelope {
        let mut input = vec![0; 68];
        input[..4].copy_from_slice(&keccak256(b"transfer(address,uint256)")[..4]);
        input[16..36].copy_from_slice(&keccak256(nonce.to_be_bytes())[..20]);
        input[67] = 1;
        TempoTxEnvelope::Legacy(
            TxLegacy {
                nonce,
                input: input.into(),
                to: tempo_precompiles::PATH_USD_ADDRESS.into(),
                ..Default::default()
            }
            .into_signed(Signature::test_signature()),
        )
    }

    #[test]
    fn payment_dictionary_bounds_calls_and_preserves_order() {
        let transfer = payment(9);
        let calls = vec![transfer.clone(); DICTIONARY_CALLS + 1];
        let dictionary = slot_dictionary(&calls);
        assert_eq!(dictionary.len(), 1 + 66 * DICTIONARY_CALLS);
        assert_eq!(dictionary, slot_dictionary(&calls[..DICTIONARY_CALLS]));
        assert_eq!(slot_dictionary(&[eip1559_transaction()]), [0]);
        assert_eq!(dictionary[..67], slot_dictionary(&[transfer]));
        assert_ne!(dictionary[..67], slot_dictionary(&[payment(10)]));
    }

    #[test]
    fn dictionary_proposal_roundtrips_and_binds_all_access_list_bytes() {
        with_compression(0, || {
            let transactions: Vec<_> = (0..2048).map(payment).collect();
            let dictionary = slot_dictionary(&transactions);
            // Include both predicted and unrelated slots, in a different order
            // from the calls. The header commits to the bytes, not the dictionary.
            let mut bal = Vec::new();
            for (i, keys) in dictionary[1..].chunks_exact(66).rev().enumerate() {
                bal.extend_from_slice(keys);
                bal.extend_from_slice(keccak256(i.to_be_bytes()).as_slice());
            }
            let mut execution =
                execution_block_with_block_access_list_hash(keccak256(&bal)).into_block();
            execution.body.transactions = transactions;
            execution.header.inner.transactions_root =
                calculate_transaction_root(&execution.body.transactions);
            let sealed = SealedBlock::seal_slow(execution);
            let block = Block::try_from_execution_block_with_encoded_cache(
                TempoExecutionData {
                    block: sealed.clone().into(),
                    block_access_list: Some(bal.clone().into()),
                },
                EncodedBlock::default(),
            )
            .unwrap();
            let mut plain = Vec::new();
            block.write_plain(&mut plain);
            let wire = block.encode();
            assert_eq!(wire[0], ZSTD_V2);
            assert_eq!(wire.len(), block.encode_size());
            let decoded = Block::decode_cfg(block.encode_iobufs(), &()).unwrap();
            assert_eq!(decoded.digest().0, sealed.hash());
            assert_eq!(decoded.encode(), wire);
            assert_eq!(
                decoded
                    .execution_data()
                    .block_access_list
                    .as_deref()
                    .map(bytes::Bytes::as_ref),
                Some(bal.as_slice())
            );
            let mut recovered = Vec::new();
            decoded.write_plain(&mut recovered);
            assert_eq!(recovered, plain);

            let mut frame = block.compressed_frame().unwrap().bytes.clone();
            let body =
                bytes::Bytes::read_cfg(&mut frame, &(1..=MAX_RLP_BLOCK_SIZE).into()).unwrap();
            let encode = |encoded: &[u8]| {
                let mut payload = Vec::new();
                body.write(&mut payload);
                payload.extend_from_slice(encoded);
                let mut envelope = vec![ZSTD_V2];
                bytes::Bytes::from(payload).write(&mut envelope);
                envelope
            };
            assert_eq!(encode(&frame).as_slice(), wire.as_ref());
            assert!(matches!(
                Block::decode_cfg(encode(&[]), &()),
                Err(commonware_codec::Error::Invalid(
                    "Block",
                    "expected zstd frame"
                ))
            ));
            let mut extra = frame.to_vec();
            extra.extend_from_slice(&zstd::bulk::compress(&[], 1).unwrap());
            assert!(matches!(
                Block::decode_cfg(encode(&extra), &()),
                Err(commonware_codec::Error::Invalid(
                    "Block",
                    "expected one complete zstd frame"
                ))
            ));
            *bal.last_mut().unwrap() ^= 1;
            let forged = zstd::bulk::Compressor::with_dictionary(4, &dictionary)
                .unwrap()
                .compress(&bal)
                .unwrap();
            let err = Block::decode_cfg(encode(&forged), &()).unwrap_err();
            let commonware_codec::Error::Wrapped("validating execution block", error) = err else {
                panic!("unexpected error: {err:?}");
            };
            assert!(matches!(
                error.downcast_ref::<Error>(),
                Some(Error(ConsensusError::BlockAccessListHashMismatch(_)))
            ));
        });
    }

    #[test]
    fn dictionary_frame_requires_a_commitment_and_compression_opt_in() {
        let execution = encoded_block_with_legacy_transactions(1);
        let mut payload = Vec::new();
        bytes::Bytes::from(zstd::bulk::compress(&execution, 2).unwrap()).write(&mut payload);
        let mut wire = vec![ZSTD_V2];
        bytes::Bytes::from(payload).write(&mut wire);
        assert!(matches!(
            read_benchmark(&wire),
            Err(commonware_codec::Error::Invalid(
                "Block",
                "compression disabled"
            ))
        ));
        with_compression(0, || {
            assert!(matches!(
                Block::decode_cfg(wire, &()),
                Err(commonware_codec::Error::Invalid(
                    "Block",
                    "unexpected BAL frame"
                ))
            ));
            let mut body = Vec::new();
            (MAX_RLP_BLOCK_SIZE + 1).write(&mut body);
            let mut oversized = vec![ZSTD_V2];
            bytes::Bytes::from(body).write(&mut oversized);
            assert!(matches!(Block::decode_cfg(oversized, &()),
                Err(commonware_codec::Error::InvalidLength(n)) if n == MAX_RLP_BLOCK_SIZE + 1));
        });
    }

    #[test]
    fn compressed_frames_require_exactly_one_canonical_block() {
        with_compression(0, || {
            let bare = encoded_block_with_raw_transaction_list(
                &eip1559_envelope(),
                &[eip1559_transaction()],
            );
            assert!(matches!(
                Block::decode_cfg(compressed(&bare), &()),
                Err(commonware_codec::Error::Invalid(
                    "Block",
                    "noncanonical execution block"
                ))
            ));
            let mut plain = encoded_block_with_legacy_transactions(1);
            let wire = compressed(&plain);
            for len in 1..wire.len() {
                assert!(matches!(
                    Block::decode_cfg(wire[..len].to_vec(), &()),
                    Err(commonware_codec::Error::EndOfBuffer)
                ));
            }
            assert!(matches!(
                Block::decode_cfg(compressed(&wire.repeat(4)), &()),
                Err(commonware_codec::Error::Invalid(
                    "Block",
                    "invalid or nested compressed block"
                ))
            ));
            let mut frame = zstd::bulk::compress(&plain, 1).unwrap();
            let mut concatenated = frame.clone();
            concatenated.extend(zstd::bulk::compress(&[], 1).unwrap());
            assert!(matches!(
                Block::decode_cfg(framed(concatenated), &()),
                Err(commonware_codec::Error::Invalid(
                    "Block",
                    "expected one complete zstd frame"
                ))
            ));
            frame.truncate(frame.len() - 1);
            assert!(matches!(
                Block::decode_cfg(framed(frame), &()),
                Err(commonware_codec::Error::Invalid(
                    "Block",
                    "expected one complete zstd frame"
                ))
            ));
            plain.push(0);
            assert!(matches!(
                Block::decode_cfg(compressed(&plain), &()),
                Err(commonware_codec::Error::ExtraData(1))
            ));
        });
    }

    #[test]
    fn compressed_frames_require_content_size_and_valid_payload() {
        with_compression(0, || {
            let plain = encoded_block_with_legacy_transactions(1);
            let mut compressor = zstd::bulk::Compressor::new(1).unwrap();
            compressor.include_contentsize(false).unwrap();
            let unknown = compressor.compress(&plain).unwrap();
            assert!(matches!(
                Block::decode_cfg(framed(unknown), &()),
                Err(commonware_codec::Error::Invalid(
                    "Block",
                    "missing zstd content size"
                ))
            ));
            compressor.include_contentsize(true).unwrap();
            compressor.include_checksum(true).unwrap();
            let mut corrupt = compressor.compress(&plain).unwrap();
            *corrupt.last_mut().unwrap() ^= 1;
            assert!(matches!(
                Block::decode_cfg(framed(corrupt), &()),
                Err(commonware_codec::Error::Wrapped("decompressing block", _))
            ));
        });
    }

    #[test]
    fn compressed_frames_bound_input_output_and_expansion() {
        with_compression(0, || {
            let mut oversized = vec![ZSTD_V1];
            (max_plain_size() + 1).write(&mut oversized);
            assert!(
                matches!(Block::decode_cfg(oversized, &()), Err(commonware_codec::Error::InvalidLength(len)) if len == max_plain_size() + 1)
            );
            assert!(matches!(
                Block::decode_cfg(framed(vec![0; 24]), &()),
                Err(commonware_codec::Error::Invalid(
                    "Block",
                    "expected zstd frame"
                ))
            ));
            let plain = vec![0; MIN_COMPRESSION_SIZE];
            assert!(matches!(
                Block::decode_cfg(compressed(&plain), &()),
                Err(commonware_codec::Error::InvalidLength(MIN_COMPRESSION_SIZE))
            ));
            assert!(!valid_frame_size(
                max_plain_size() + 1,
                max_plain_size() / 2
            ));
            assert!(valid_frame_size(max_plain_size(), max_plain_size() / 2));
            assert!(!valid_frame_size(100, 98));
            assert!(valid_frame_size(MAX_EXPANSION * 100, 100));
            assert!(!valid_frame_size(MAX_EXPANSION * 100 + 1, 100));
        });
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
