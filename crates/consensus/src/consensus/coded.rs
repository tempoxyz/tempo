//! Benchmark-only adapter for Commonware's shard-first voting path.

use std::{fmt, sync::Arc};

use commonware_actor::Feedback;
use commonware_codec::{EncodeSize, FixedSize, Read, ReadExt as _, Write};
use commonware_coding::{Config as CodingConfig, ReedSolomon};
use commonware_consensus::{
    BoundedBlock, CertifiableBlock, Heightable, Reporter,
    marshal::{
        Identifier, Update,
        coding::{
            Coding, Marshaled, shards,
            types::{CodedBlock, StoredCodedBlock, hash_context},
        },
        core::{self, DigestFallback},
    },
    simplex::{
        scheme::bls12381_threshold::vrf::Scheme,
        types::{Context, Finalization},
    },
    types::{FixedEpocher, Height, Round, coding::Commitment as CodingCommitment},
};
use commonware_cryptography::{
    Committable, Digest as _, Digested, Digestible, Sha256, bls12381::primitives::variant::MinSig,
    ed25519::PublicKey, sha256::Digest as Sha256Digest,
};
use commonware_parallel::Rayon;
use commonware_storage::{
    archive::{immutable, prunable},
    translator::TwoCap,
};
use commonware_utils::{NZU16, acknowledgement::Exact, vec::NonEmptyVec};
use tokio::sync::oneshot;

use super::{Block, Digest, application};
use crate::{alias, epoch::SchemeProvider};

pub(crate) type Code = ReedSolomon<Sha256>;
pub(crate) type Commitment = CodingCommitment<Candidate, Code, Sha256>;
pub(crate) type Variant = Coding<Candidate, Code, Sha256, PublicKey>;
pub(crate) type Certificate = Finalization<Scheme<PublicKey, MinSig>, Commitment>;
pub(crate) type Stored = StoredCodedBlock<Candidate, Code, Sha256>;
pub(crate) type Marshal<T> = core::Actor<
    T,
    Variant,
    SchemeProvider,
    immutable::Archive<T, Digest, Certificate>,
    prunable::Archive<TwoCap, T, Digest, Stored>,
    FixedEpocher,
    Rayon,
    Exact,
>;
pub(crate) type Shards<T, X> = shards::Engine<
    T,
    SchemeProvider,
    X,
    crate::peer_manager::Mailbox,
    Code,
    Sha256,
    Candidate,
    PublicKey,
    Rayon,
>;
pub(crate) type ShardMailbox = shards::Mailbox<Candidate, Code, Sha256>;
pub(crate) type Application<T> =
    Marshaled<T, application::Coded, Candidate, Code, Sha256, SchemeProvider, Rayon, FixedEpocher>;

/// The parent's coding commitment is consensus metadata, not part of the execution block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Candidate {
    pub(crate) execution: Block,
    pub(crate) parent: Commitment,
}

impl Candidate {
    pub(crate) fn genesis(execution: Block) -> Arc<CodedBlock<Self, Code, Sha256>> {
        // Genesis is known locally and is never dispersed. Use a deterministic sentinel
        // root and config, but preserve the execution digest and bind the genesis context.
        let cfg = CodingConfig {
            minimum_shards: NZU16!(1),
            extra_shards: NZU16!(1),
        };
        let digest = execution.digest();
        let parent = Commitment::from((
            execution.parent_digest(),
            Sha256Digest::EMPTY,
            Sha256Digest::EMPTY,
            cfg,
        ));
        let inner = Self { execution, parent };
        let commitment = Commitment::from((
            digest,
            Sha256Digest::EMPTY,
            hash_context::<Sha256, _>(&inner.context()),
            cfg,
        ));
        Arc::new(CodedBlock::precomputed(
            Digested::precomputed(inner, digest),
            commitment,
        ))
    }
}

impl fmt::Display for Candidate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.execution, f)
    }
}

impl Write for Candidate {
    fn write(&self, buf: &mut impl bytes::BufMut) {
        self.parent.write(buf);
        self.execution.write(buf);
    }
}

impl Read for Candidate {
    type Cfg = ();

    fn read_cfg(
        buf: &mut impl commonware_codec::Buf,
        cfg: &(),
    ) -> Result<Self, commonware_codec::Error> {
        let parent = Commitment::read(buf)?;
        let execution = Block::read_cfg(buf, cfg)?;
        if parent.block() != execution.parent_digest() {
            return Err(commonware_codec::Error::Invalid(
                "Candidate",
                "coding parent does not match execution parent",
            ));
        }
        Ok(Self { execution, parent })
    }
}

impl EncodeSize for Candidate {
    fn encode_size(&self) -> usize {
        Commitment::SIZE + self.execution.encode_size()
    }
}

impl BoundedBlock for Candidate {
    fn max_encode_size(cfg: &()) -> usize {
        Commitment::SIZE + Block::max_encode_size(cfg)
    }
}

impl Digestible for Candidate {
    type Digest = Digest;

    fn digest(&self) -> Digest {
        self.execution.digest()
    }
}

impl Committable for Candidate {
    type Commitment = Digest;

    fn commitment(&self) -> Digest {
        self.digest()
    }
}

impl Heightable for Candidate {
    fn height(&self) -> Height {
        self.execution.height()
    }
}

impl commonware_consensus::Block for Candidate {
    fn parent(&self) -> Digest {
        self.execution.parent_digest()
    }
}

impl CertifiableBlock for Candidate {
    type Context = Context<Commitment, PublicKey>;

    fn context(&self) -> Self::Context {
        let ctx = self.execution.context();
        Context {
            leader: ctx.leader,
            round: ctx.round,
            parent: (ctx.parent.0, self.parent),
        }
    }
}

pub(crate) fn execution_context(ctx: Context<Commitment, PublicKey>) -> Context<Digest, PublicKey> {
    Context {
        leader: ctx.leader,
        round: ctx.round,
        parent: (ctx.parent.0, ctx.parent.1.block()),
    }
}

pub(crate) fn execution_block(block: Digested<Candidate>) -> Digested<Block> {
    Digested::precomputed(block.inner().execution.clone(), block.digest())
}

#[derive(Clone)]
pub(crate) enum Reader {
    Standard(alias::marshal::Mailbox),
    Coded(core::Mailbox<Scheme<PublicKey, MinSig>, Variant>),
}

impl Reader {
    pub(crate) async fn get_block(
        &self,
        key: impl Into<Identifier<Digest>>,
    ) -> Option<Digested<Block>> {
        let key = key.into();
        match self {
            Self::Standard(mailbox) => mailbox.get_block(key).await,
            Self::Coded(mailbox) => mailbox
                .get_block(key)
                .await
                .map(|block| execution_block(block.inner_digested())),
        }
    }

    pub(crate) async fn get_info(&self, height: Height) -> Option<(Height, Digest)> {
        match self {
            Self::Standard(mailbox) => mailbox.get_info(height).await,
            Self::Coded(mailbox) => mailbox.get_info(height).await,
        }
    }

    pub(crate) fn subscribe(
        &self,
        digest: Digest,
        fallback: DigestFallback,
    ) -> oneshot::Receiver<Digested<Block>> {
        match self {
            Self::Standard(mailbox) => mailbox.subscribe_by_digest(digest, fallback),
            Self::Coded(mailbox) => {
                let receiver = mailbox.subscribe_by_digest(digest, fallback);
                let (mut tx, rx) = oneshot::channel();
                tokio::spawn(async move {
                    tokio::select! {
                        result = receiver => if let Ok(block) = result {
                            let _ = tx.send(execution_block(block.inner_digested()));
                        },
                        () = tx.closed() => {}
                    }
                });
                rx
            }
        }
    }

    pub(crate) fn hint_finalized(&self, height: Height, targets: NonEmptyVec<PublicKey>) {
        match self {
            Self::Standard(mailbox) => mailbox.hint_finalized(height, targets),
            Self::Coded(mailbox) => mailbox.hint_finalized(height, targets),
        }
    }
}

impl crate::executor::Marshal for Reader {
    fn get_block(
        &self,
        key: impl Into<Identifier<Digest>>,
    ) -> impl Future<Output = Option<Digested<Block>>> + Send {
        let key = key.into();
        async move { self.get_block(key).await }
    }

    fn get_info(&self, height: Height) -> impl Future<Output = Option<(Height, Digest)>> + Send {
        async move { self.get_info(height).await }
    }

    fn subscribe_by_digest(
        &self,
        digest: Digest,
        round: Round,
    ) -> oneshot::Receiver<Digested<Block>> {
        self.subscribe(digest, DigestFallback::FetchByRound { round })
    }
}

impl crate::dkg::manager::Marshal for Reader {
    fn get_block(&self, height: Height) -> impl Future<Output = Option<Digested<Block>>> + Send {
        async move { self.get_block(height).await }
    }

    fn subscribe_by_digest(
        &self,
        digest: Digest,
        fallback: DigestFallback,
    ) -> oneshot::Receiver<Digested<Block>> {
        self.subscribe(digest, fallback)
    }
}

/// The execution and DKG reporters only consume execution blocks and digests.
#[derive(Clone)]
pub(crate) struct ExecutionReports<R>(pub(crate) R);

impl<R: Reporter<Activity = Update<Block>>> Reporter for ExecutionReports<R> {
    type Activity = Update<Candidate>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        self.0.report(match activity {
            Update::Tip(round, height, digest) => Update::Tip(round, height, digest),
            Update::Block(block, ack) => Update::Block(execution_block(block), ack),
        })
    }
}

/// Initialize a separate archive. This experiment starts from a fresh benchmark genesis;
/// its finalizations cannot be used to resume a standard Tempo node (or vice versa).
pub(crate) async fn init_marshal<T>(
    context: T,
    page_cache: commonware_runtime::buffer::paged::CacheRef,
    execution_node: &tempo_node::TempoFullNode,
    config: alias::marshal::Config,
    strategy: Rayon,
) -> eyre::Result<(Marshal<T>, Reader, Commitment)>
where
    T: commonware_runtime::Clock
        + commonware_runtime::Metrics
        + commonware_runtime::Spawner
        + commonware_runtime::Storage
        + rand_core::CryptoRng,
{
    use commonware_cryptography::certificate::Verifier as _;
    use commonware_storage::archive::Archive as _;
    use eyre::{OptionExt as _, WrapErr as _, ensure};
    use reth_ethereum::chainspec::EthChainSpec as _;
    use reth_provider::{BlockNumReader as _, BlockReader as _};

    ensure!(
        execution_node.provider.best_block_number()? == 0,
        "coding marshal benchmark requires a fresh execution database at genesis"
    );
    let genesis_hash = execution_node.chain_spec().genesis_hash();
    let genesis = execution_node
        .provider
        .find_sealed_or_recovered_block(genesis_hash, reth_provider::BlockSource::Any)?
        .ok_or_eyre("execution layer did not contain the genesis block")?;
    let genesis = Candidate::genesis(
        Block::try_from_execution_block(genesis).wrap_err("genesis block is invalid")?,
    );
    let genesis_commitment = genesis.commitment();

    let finalizations = crate::storage::open_finalizations_archive::<_, Certificate>(
        &context,
        &config.partition_prefix,
        page_cache.clone(),
        Scheme::<PublicKey, MinSig>::certificate_codec_config_unbounded(),
    )
    .await?;
    let blocks = crate::storage::open_prunable_blocks_archive::<_, Stored>(
        &context,
        &config.partition_prefix,
        page_cache.clone(),
        (),
    )
    .await?;
    ensure!(
        finalizations.last_index().is_none() && blocks.last_index().is_none_or(|i| i == 0),
        "coding marshal benchmark requires a fresh consensus database"
    );
    let (actor, mailbox, floor) = core::Actor::init(
        context,
        finalizations,
        blocks,
        commonware_consensus::marshal::Config {
            provider: config.scheme_provider,
            epocher: config.epoch_strategy,
            start: commonware_consensus::marshal::Start::Genesis(genesis),
            partition_prefix: config.partition_prefix,
            mailbox_size: config.mailbox_size,
            view_retention: config.view_retention_timeout,
            prunable_items_per_section: crate::storage::PRUNABLE_ITEMS_PER_SECTION,
            page_cache,
            replay_buffer: crate::storage::REPLAY_BUFFER,
            key_write_buffer: crate::storage::WRITE_BUFFER,
            value_write_buffer: crate::storage::WRITE_BUFFER,
            max_repair: crate::storage::MAX_REPAIR,
            max_pending_acks: config.max_pending_acks,
            block_codec_config: (),
            strategy,
        },
    )
    .await;
    ensure!(
        floor
            .processed()
            .is_none_or(|processed| processed.height().is_zero()),
        "coding marshal benchmark cannot resume from a non-genesis consensus floor"
    );
    Ok((actor, Reader::Coded(mailbox), genesis_commitment))
}

#[cfg(test)]
mod tests {
    use alloy_primitives::B256;
    use commonware_codec::{DecodeExt as _, Encode as _};
    use reth_primitives_traits::SealedBlock;

    use super::*;

    #[test]
    fn coding_parent_must_match_execution_parent() {
        let execution = Block::try_from_execution_block(SealedBlock::seal_slow(
            tempo_primitives::Block::default(),
        ))
        .unwrap();
        let genesis = Candidate::genesis(execution);
        let mut candidate = genesis.inner_digested().inner().clone();
        let original = Candidate::decode(candidate.encode()).unwrap();
        assert_eq!(candidate, original);

        candidate.parent = Commitment::from((
            Digest(B256::repeat_byte(1)),
            candidate.parent.root(),
            candidate.parent.context(),
            candidate.parent.config(),
        ));
        assert!(matches!(
            Candidate::decode(candidate.encode()),
            Err(commonware_codec::Error::Invalid(
                "Candidate",
                "coding parent does not match execution parent"
            ))
        ));
    }
}
