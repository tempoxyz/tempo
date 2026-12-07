//! Benchmark transport for Reed–Solomon proposal dispersal with unchanged Simplex votes.
//!
//! Targeted repair, execution blocks, certificates and the marshal archive all retain their
//! normal format. This transport does not implement shard-first voting or data-availability
//! semantics from Commonware's coding marshal.

use std::{
    collections::VecDeque,
    num::{NonZeroU16, NonZeroUsize},
    sync::Arc,
    time::SystemTime,
};

use commonware_actor::{Feedback, Unreliable};
use commonware_codec::{Copying, Encode as _, Read as _, Write as _};
use commonware_coding::{Config, ReedSolomon, Scheme as _};
use commonware_cryptography::{
    Sha256, Signer as _, Verifier as _,
    ed25519::{PrivateKey, PublicKey, Signature},
};
use commonware_p2p::{
    CheckedSender, LimitedSender, Message, PeerSetSubscription, Receiver, Recipients, Sender,
};
use commonware_parallel::Strategy;
use commonware_runtime::{
    IoBufs, Metrics,
    telemetry::metrics::{Counter, MetricsExt as _},
};
use parking_lot::Mutex;
use reth_consensus_common::validation::MAX_RLP_BLOCK_SIZE;

const TAG: u8 = 1; // The first byte of an unwrapped block is an RLP list prefix.
const NAMESPACE: &[u8] = b"TEMPO_BENCH_PROPOSAL_SHARD_V1";
const MAX_ASSEMBLIES: usize = 8;
const MAX_SHARDS: u16 = 32;

type Code = ReedSolomon<Sha256>;
type Root = <Code as commonware_coding::Scheme>::Commitment;
type Shard = <Code as commonware_coding::Scheme>::Shard;
type CheckedShard = <Code as commonware_coding::Scheme>::CheckedShard;

fn coding(shards: u16) -> Option<Config> {
    if !(4..=MAX_SHARDS).contains(&shards) {
        return None;
    }
    let minimum_shards = NonZeroU16::new((shards - 1) / 3 + 1)?;
    Some(Config {
        minimum_shards,
        extra_shards: NonZeroU16::new(shards - minimum_shards.get())?,
    })
}

/// Wraps the proposal channel on an isolated benchmark network.
pub(crate) fn wrap<S, R, T: Strategy>(
    context: &impl Metrics,
    (sender, receiver): (S, R),
    signer: PrivateKey,
    updates: PeerSetSubscription<PublicKey>,
    strategy: T,
) -> (
    impl Sender<PublicKey = PublicKey>,
    impl Receiver<PublicKey = PublicKey>,
)
where
    S: Sender<PublicKey = PublicKey>,
    R: Receiver<PublicKey = PublicKey>,
{
    let me = signer.public_key();
    let context = context.child("bench_coded_broadcast");
    (
        CodedSender {
            inner: sender.clone(),
            signer,
            strategy: strategy.clone(),
            membership: Arc::new(Mutex::new(Membership {
                updates,
                peers: Vec::new(),
            })),
            dispersed: context.counter("dispersed", "Proposals submitted as shards"),
        },
        CodedReceiver {
            inner: receiver,
            relay: sender,
            me,
            assemblies: VecDeque::new(),
            strategy,
            reconstructed: context.counter("reconstructed", "Proposals reconstructed from shards"),
        },
    )
}

#[derive(Clone)]
struct CodedSender<S, T> {
    inner: S,
    strategy: T,
    signer: PrivateKey,
    membership: Arc<Mutex<Membership>>,
    dispersed: Counter,
}

struct Membership {
    updates: PeerSetSubscription<PublicKey>,
    peers: Vec<PublicKey>,
}

enum Checked<'a, S: LimitedSender, T> {
    Full(S::Checked<'a>),
    Coded {
        sender: &'a mut S,
        peers: Vec<PublicKey>,
        config: Config,
        signer: &'a PrivateKey,
        strategy: &'a T,
        dispersed: &'a Counter,
    },
}

impl<S: Sender<PublicKey = PublicKey>, T: Strategy> LimitedSender for CodedSender<S, T> {
    type PublicKey = PublicKey;
    type Checked<'a> = Checked<'a, S, T>;

    fn check(
        &mut self,
        recipients: Recipients<PublicKey>,
    ) -> Result<Self::Checked<'_>, SystemTime> {
        if matches!(recipients, Recipients::All) {
            let mut membership = self.membership.lock();
            while let Ok(update) = membership.updates.try_recv() {
                membership.peers = update
                    .all
                    .union()
                    .into_iter()
                    .filter(|peer| peer != &self.signer.public_key())
                    .collect();
            }
            if let Some(config) = u16::try_from(membership.peers.len()).ok().and_then(coding) {
                return Ok(Checked::Coded {
                    sender: &mut self.inner,
                    peers: membership.peers.clone(),
                    config,
                    signer: &self.signer,
                    strategy: &self.strategy,
                    dispersed: &self.dispersed,
                });
            }
        }
        self.inner.check(recipients).map(Checked::Full)
    }
}

impl<S: Sender<PublicKey = PublicKey>, T: Strategy> CheckedSender for Checked<'_, S, T> {
    type PublicKey = PublicKey;

    fn recipients(&self) -> Vec<PublicKey> {
        match self {
            Self::Full(sender) => sender.recipients(),
            Self::Coded { peers, .. } => peers.clone(),
        }
    }

    fn send(self, message: impl Into<IoBufs> + Send, priority: bool) -> Unreliable<Feedback> {
        let (sender, peers, config, signer, dispersed, strategy) = match self {
            Self::Full(sender) => return sender.send(message, priority),
            Self::Coded {
                sender,
                peers,
                config,
                signer,
                dispersed,
                strategy,
            } => (sender, peers, config, signer, dispersed, strategy),
        };
        let origin = signer.public_key();
        let count = config.minimum_shards.get() + config.extra_shards.get();
        let payload = message.into().coalesce();
        let (root, shards) = match Code::encode(&config, payload.as_ref(), strategy) {
            Ok(coded) => coded,
            Err(error) => {
                tracing::warn!(?error, "benchmark proposal encoding failed");
                return sender.check(Recipients::Some(peers)).map_or_else(
                    |_| Unreliable::new(Feedback::Closed),
                    |checked| checked.send(payload, priority),
                );
            }
        };
        let signature = signer.sign(NAMESPACE, &(root, count).encode());

        let mut submitted = false;
        for ((index, shard), peer) in (0..count).zip(shards).zip(peers) {
            let mut packet = vec![TAG];
            origin.write(&mut packet);
            signature.write(&mut packet);
            (root, count, index).write(&mut packet);
            shard.write(&mut packet);
            submitted |= !sender
                .send(Recipients::One(peer), bytes::Bytes::from(packet), priority)
                .is_empty();
        }
        if submitted {
            dispersed.inc();
        }
        Unreliable::new(if submitted {
            Feedback::Ok
        } else {
            Feedback::Closed
        })
    }
}

#[derive(Debug)]
struct Assembly {
    origin: PublicKey,
    root: Root,
    count: u16,
    relayed: bool,
    /// Cleared after decode so late shards cannot trigger repeated reconstruction.
    shards: Option<Vec<(u16, CheckedShard)>>,
}

struct CodedReceiver<S, R, T> {
    inner: R,
    relay: S,
    strategy: T,
    me: PublicKey,
    assemblies: VecDeque<Assembly>,
    reconstructed: Counter,
}

impl<S, R: std::fmt::Debug, T> std::fmt::Debug for CodedReceiver<S, R, T> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CodedReceiver")
            .field("inner", &self.inner)
            .finish_non_exhaustive()
    }
}

impl<S, R, T: Strategy> Receiver for CodedReceiver<S, R, T>
where
    S: Sender<PublicKey = PublicKey>,
    R: Receiver<PublicKey = PublicKey>,
{
    type PublicKey = PublicKey;
    type Error = R::Error;

    async fn recv(&mut self) -> Result<Message<PublicKey>, Self::Error> {
        loop {
            let (peer, message) = self.inner.recv().await?;
            if message.as_ref().first() != Some(&TAG) {
                return Ok((peer, message));
            }
            if let Some(rebuilt) = self.accept(peer, &message) {
                return Ok(rebuilt);
            }
        }
    }

    fn capacity(&self) -> NonZeroUsize {
        self.inner.capacity()
    }
}

impl<S: Sender<PublicKey = PublicKey>, R, T: Strategy> CodedReceiver<S, R, T> {
    fn accept(
        &mut self,
        peer: PublicKey,
        message: &commonware_runtime::IoBuf,
    ) -> Option<Message<PublicKey>> {
        let mut cursor = Copying(message.as_ref().get(1..)?);
        let (origin, signature, root, count, index) =
            <(PublicKey, Signature, Root, u16, u16)>::read_cfg(&mut cursor, &Default::default())
                .ok()?;
        if origin == self.me {
            return None;
        }
        let config = coding(count)?;
        let position = self
            .assemblies
            .iter()
            .position(|entry| entry.root == root && entry.origin == origin && entry.count == count);
        if let Some(position) = position {
            let entry = &self.assemblies[position];
            // A late direct shard may still need relaying even if reconstruction finished.
            if entry.shards.is_none() && (peer != origin || entry.relayed) {
                return None;
            }
        } else if !origin.verify(NAMESPACE, &(root, count).encode(), &signature) {
            return None;
        }

        let shard = Shard::read_cfg(&mut cursor, &(config, MAX_RLP_BLOCK_SIZE)).ok()?;
        if !cursor.0.is_empty() {
            return None;
        }
        let checked = Code::check(&config, &root, index, &shard, &self.strategy).ok()?;
        let position = position.unwrap_or_else(|| {
            if self.assemblies.len() == MAX_ASSEMBLIES {
                self.assemblies.pop_front();
            }
            self.assemblies.push_back(Assembly {
                origin: origin.clone(),
                root,
                count,
                relayed: false,
                shards: Some(Vec::new()),
            });
            self.assemblies.len() - 1
        });
        let entry = &mut self.assemblies[position];
        if peer == origin && !entry.relayed {
            entry.relayed = true;
            let _recipients = self.relay.send(Recipients::All, message.clone(), true);
        }
        let shards = entry.shards.as_mut()?;
        if shards.iter().any(|(seen, _)| *seen == index) {
            return None;
        }
        shards.push((index, checked));
        if shards.len() != usize::from(config.minimum_shards.get()) {
            return None;
        }
        let shards = entry.shards.take()?;
        let data = Code::decode(
            &config,
            &root,
            shards.iter().map(|(_, shard)| shard),
            &self.strategy,
        )
        .ok()?;
        if data.len() > MAX_RLP_BLOCK_SIZE {
            return None;
        }
        self.reconstructed.inc();
        Some((origin, bytes::Bytes::from(data).into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_p2p::{
        Manager as _, Provider as _,
        simulated::{Config as NetworkConfig, Link, Network},
        utils::StaticProvider,
    };
    use commonware_parallel::Sequential;
    use commonware_runtime::{Clock as _, Quota, Runner as _, Supervisor as _, deterministic};
    use commonware_utils::{NZU32, NZUsize, ordered::Set, probability};
    use std::time::Duration;

    #[test]
    fn reconstructs_without_a_direct_shard() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let (network, oracle) = Network::new(
                context.child("network"),
                NetworkConfig {
                    max_size: 1024 * 1024,
                    max_peers_per_set: NZUsize!(5),
                    tracked_peer_sets: NZUsize!(1),
                    disconnect_on_block: true,
                },
            );
            let _network = network.start();

            let signers = (0..5).map(PrivateKey::from_seed).collect::<Vec<_>>();
            let peers = signers
                .iter()
                .map(PrivateKey::public_key)
                .collect::<Vec<_>>();
            let mut provider = StaticProvider::new(0, Set::from_iter_dedup(peers.clone()));
            let mut nodes = Vec::new();
            for (index, signer) in signers.into_iter().enumerate() {
                let channel = oracle
                    .control(peers[index].clone())
                    .register(0, Quota::per_second(NZU32!(100)))
                    .await
                    .expect("register proposal channel");
                nodes.push(wrap(
                    &context,
                    channel,
                    signer,
                    provider.subscribe().await,
                    Sequential,
                ));
            }
            for (from, peer) in peers.iter().enumerate() {
                for (to, other) in peers.iter().enumerate() {
                    if from != to && (from, to) != (0, 4) {
                        oracle
                            .add_link(
                                peer.clone(),
                                other.clone(),
                                Link {
                                    latency: Duration::from_millis(10),
                                    jitter: Duration::ZERO,
                                    success_rate: probability!(1.0),
                                },
                            )
                            .await
                            .expect("connect validators");
                    }
                }
            }
            oracle
                .manager()
                .track(0, Set::from_iter_dedup(peers.clone()));
            context.sleep(Duration::from_millis(10)).await;

            let (mut proposer, _) = nodes.remove(0);
            let payload = bytes::Bytes::from(vec![0xc0; 128 * 1024]);
            assert_eq!(
                proposer.send(Recipients::All, payload.clone(), true).len(),
                4
            );
            let messages =
                futures::future::join_all(nodes.into_iter().map(|(_, mut receiver)| async move {
                    receiver
                        .recv()
                        .await
                        .expect("receive reconstructed proposal")
                }))
                .await;

            for (source, rebuilt) in messages {
                assert_eq!(source, peers[0]);
                assert_eq!(rebuilt.as_ref(), payload.as_ref());
            }
        });
    }
}
