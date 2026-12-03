//! A hybrid post-quantum handshake for Tempo's consensus p2p network: SAKE with an
//! X25519 + ML-KEM-768 key exchange and Ed25519 + Falcon-512 signatures
//! (<https://github.com/commonwarexyz/monorepo/issues/5905>, "Handshake").
//!
//! [HybridSake] implements [commonware_stream::Handshake] with Ed25519 identities, so it slots into
//! [Cups] (see [HybridSakeCups]) and p2p networks keyed by `ed25519::PublicKey` unchanged. Each
//! peer's Falcon-512 key comes from a [Directory] that binds it to the peer's Ed25519 identity.
//!
//! # Protocol
//!
//! ```text
//! Dialer D                                                           Listener L
//!   |-- D's Ed25519 identity (32 B) ---------------------------------->|  bouncer, then
//!   |                                                                  |  Directory lookup of D
//!   | (dk, ek) = generate X25519 + ML-KEM-768                          |
//!   |-- Syn(t_D, ek, sig_D) --------------------------------- 1,954 B ->|
//!   |                                           verify sig_D (both halves)
//!   |                                   (ct, secret) = encapsulate to ek
//!   |<- SynAck(t_L, ct, sig_L, confirmation_l2d) -------------- 1,890 B -|
//!   | verify sig_L (both halves)                                       |
//!   | secret = decapsulate ct, check confirmation_l2d                  |
//!   |-- Ack(confirmation_d2l) ------------------------------------ 32 B ->|  check confirmation_d2l
//!   |<=============== ChaCha20-Poly1305 records (CUPS) ===============>|
//! ```
//!
//! The dialer looks up the listener's Falcon-512 key before sending anything, and the listener
//! looks up the dialer's after its bouncer admits the claimed identity. Either side rejects a peer
//! without one with [Error::UnknownPeer]. Each signature verifies against the peer's hybrid
//! identity: its Ed25519 identity with the Falcon-512 key the [Directory] binds to it. A peer is
//! authenticated only if both halves of its signature verify.
//!
//! Every message has a canonical u32 varint length prefix and is bounded by its fixed size.
//!
//! # Transcript
//!
//! The transcript (BLAKE3, [transcript::Version::V1](commonware_cryptography::transcript::Version::V1)
//! framing) commits the application namespace as one packet, then forks with the protocol
//! namespace `_TEMPO_PQ_HYBRID_SAKE_V1`. Each field is then committed as its own packet:
//!
//! | Point | Fields |
//! |-------|--------|
//! | Before `sig_D` | `t_D, L, D, ek` |
//! | Before `sig_L` | `t_D, L, D, ek, t_L, ct` |
//! | Before confirmation | append the 64-byte shared secret |
//!
//! `L` and `D` are the full 929-byte hybrid identities, so both identities, including both
//! Falcon-512 keys, precede every signature (SAKE V1). The whole `ek` and the whole `ct` precede
//! the shared secret, which is what makes the KEM's plain concatenation of the ML-KEM-768 and
//! X25519 secrets sound here (see [crate::kem]). From the final transcript `T`, the confirmations
//! are `T.fork(b"confirmation_l2d").summarize()` and `T.fork(b"confirmation_d2l").summarize()`.
//! They also catch a modified ML-KEM ciphertext, which decapsulates to an unrelated secret rather
//! than an error. The returned `T` is what [Cups] derives its traffic keys from.
//!
//! # Timing
//!
//! Peer timestamps must lie in `[now - max_handshake_age, now + synchrony_bound)`, with arithmetic
//! saturated at the u64 bounds. The dialer samples its clock before sending `Syn` and checks
//! `SynAck` against that window; the listener samples its clock after receiving `Syn`. Callers
//! must enforce a deadline over the whole attempt, including the bouncer, as
//! [commonware_p2p]'s networks do with their handshake timeout.
//!
//! # Security
//!
//! Reading or altering a session needs a break of both X25519 and ML-KEM-768. Impersonating a peer
//! needs a forgery of both Ed25519 and Falcon-512, or a false binding in the [Directory]. A valid
//! `Syn` can be replayed within the accepted timestamp window, but only the holder of the
//! decapsulation key can produce the final confirmation. Fresh ephemeral keys provide forward
//! secrecy against later compromise of identity keys. Identities are not hidden.
//!
//! [commonware_p2p]: https://docs.rs/commonware-p2p

mod directory;
mod protocol;

pub use directory::Directory;

use crate::{hybrid, kem};
use commonware_codec::{DecodeExt, Encode, Error as CodecError, FixedSize};
use commonware_cryptography::{ChaCha20Poly1305, Signer as _, ed25519, transcript::Transcript};
use commonware_runtime::{Clock, Sink, Stream};
use commonware_stream::{
    cups::Cups,
    utils::codec::{Error as FrameError, recv_frame, send_frame},
};
use commonware_utils::{DurationExt as _, SystemTimeExt as _};
use core::ops::Range;
use protocol::{Ack, Context, Syn, SynAck, dial_end, dial_start, listen_end, listen_start};
use rand_core::CryptoRng;
use std::{future::Future, time::Duration};

/// [Cups] records over a [HybridSake] handshake, sealed with ChaCha20-Poly1305: the
/// [Upgrader](commonware_stream::Upgrader) to hand to a p2p network.
pub type HybridSakeCups = Cups<HybridSake, ChaCha20Poly1305>;

/// Errors from a [HybridSake] handshake.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The peer's Ed25519 identity has no Falcon-512 key in the [Directory].
    #[error("peer {0} has no Falcon-512 key in the directory")]
    UnknownPeer(Box<ed25519::PublicKey>),
    /// The listener's bouncer refused the dialer's claimed identity.
    #[error("peer {0} rejected by the bouncer")]
    PeerRejected(Box<ed25519::PublicKey>),
    /// A peer's hybrid signature does not verify over the transcript under its hybrid identity.
    #[error("invalid signature")]
    InvalidSignature,
    /// The peer's X25519 share yields a non-contributory result.
    #[error("key exchange failed: {0}")]
    KeyExchange(#[from] kem::Error),
    /// A peer's key confirmation does not match the transcript.
    #[error("invalid confirmation")]
    InvalidConfirmation,
    /// A peer's timestamp is outside the accepted window.
    #[error("timestamp {0} not in {1:?}")]
    InvalidTimestamp(u64, Range<u64>),
    /// A handshake message does not decode.
    #[error("unable to decode: {0}")]
    UnableToDecode(#[from] CodecError),
    /// Sending or receiving a handshake frame failed.
    #[error(transparent)]
    Frame(#[from] FrameError),
}

/// Implements [commonware_stream::Handshake] with the hybrid protocol described in the
/// [module docs](self).
///
/// Peers are identified by their Ed25519 public key; [Self::directory] supplies each peer's
/// Falcon-512 key.
///
/// # Examples
///
/// ```
/// use commonware_cryptography::ChaCha20Poly1305;
/// use commonware_math::algebra::Random as _;
/// use commonware_stream::cups::{self, Cups};
/// use commonware_utils::test_rng;
/// use std::time::Duration;
/// use tempo_pq::{handshake::{Directory, HybridSake, HybridSakeCups}, hybrid};
///
/// let directory = Directory::default();
/// let upgrader: HybridSakeCups = Cups::new(
///     HybridSake {
///         signer: hybrid::PrivateKey::random(test_rng()),
///         directory: directory.clone(),
///         synchrony_bound: Duration::from_secs(5),
///         max_handshake_age: Duration::from_secs(10),
///     },
///     cups::Version::V1,
/// );
/// ```
#[derive(Clone)]
pub struct HybridSake {
    /// Hybrid key authenticating the local peer, whose Ed25519 half is its identity.
    pub signer: hybrid::PrivateKey,

    /// Falcon-512 keys of the peers this node may connect to, by Ed25519 identity.
    pub directory: Directory,

    /// Maximum time drift allowed for future timestamps.
    pub synchrony_bound: Duration,

    /// Maximum age of handshake messages before rejection.
    pub max_handshake_age: Duration,
}

impl HybridSake {
    /// Returns the protocol context for a handshake with `peer` in `namespace`.
    fn context(self, clock: &impl Clock, namespace: &[u8], peer: hybrid::PublicKey) -> Context {
        // Accept peer timestamps from `max_handshake_age` before now up to, but excluding,
        // `synchrony_bound` after now.
        let current_time = clock.current().epoch().as_millis_u64();
        let ok_timestamps = current_time.saturating_sub(self.max_handshake_age.as_millis_u64())
            ..current_time.saturating_add(self.synchrony_bound.as_millis_u64());
        Context::new(namespace, current_time, ok_timestamps, self.signer, peer)
    }
}

impl commonware_stream::Handshake for HybridSake {
    type PublicKey = ed25519::PublicKey;
    type Error = Error;

    fn public_key(&self) -> Self::PublicKey {
        self.signer.ed25519().public_key()
    }

    async fn dial<E, I, O>(
        self,
        context: E,
        namespace: &[u8],
        peer: Self::PublicKey,
        stream: &mut I,
        sink: &mut O,
    ) -> Result<Transcript, Self::Error>
    where
        E: Clock + CryptoRng,
        I: Stream,
        O: Sink,
    {
        let Some(peer) = self.directory.get(&peer) else {
            return Err(Error::UnknownPeer(Box::new(peer)));
        };

        // Send the local identity as a cleartext prelude for the listener's bouncer and
        // directory lookup.
        send_handshake_frame(sink, self.public_key()).await?;

        let ctx = self.context(&context, namespace, peer);
        let (state, syn) = dial_start(context, ctx);
        send_handshake_frame(sink, syn).await?;

        let syn_ack = recv_handshake_frame::<SynAck, _>(stream).await?;
        let (ack, transcript) = dial_end(state, syn_ack)?;
        send_handshake_frame(sink, ack).await?;
        Ok(transcript)
    }

    async fn listen<E, I, O, B, F>(
        self,
        context: E,
        namespace: &[u8],
        bouncer: B,
        stream: &mut I,
        sink: &mut O,
    ) -> Result<(Self::PublicKey, Transcript), Self::Error>
    where
        E: Clock + CryptoRng,
        I: Stream,
        O: Sink,
        B: FnOnce(Self::PublicKey) -> F + Send,
        F: Future<Output = bool> + Send,
    {
        // The claimed identity is unauthenticated until `listen_end` succeeds.
        let peer = recv_handshake_frame::<ed25519::PublicKey, _>(stream).await?;
        if !bouncer(peer.clone()).await {
            return Err(Error::PeerRejected(Box::new(peer)));
        }
        let Some(hybrid_peer) = self.directory.get(&peer) else {
            return Err(Error::UnknownPeer(Box::new(peer)));
        };

        let syn = recv_handshake_frame::<Syn, _>(stream).await?;

        // Read the clock only after the Syn arrives, so the acceptance window and the SynAck
        // timestamp reflect when the Syn is checked.
        let ctx = self.context(&context, namespace, hybrid_peer);
        let (state, syn_ack) = listen_start(context, ctx, syn)?;
        send_handshake_frame(sink, syn_ack).await?;

        let ack = recv_handshake_frame::<Ack, _>(stream).await?;
        let transcript = listen_end(state, ack)?;
        Ok((peer, transcript))
    }
}

/// Sends a handshake message bounded by its fixed encoded size.
fn send_handshake_frame<M, T>(
    sink: &mut T,
    message: M,
) -> impl Future<Output = Result<(), FrameError>> + Send
where
    M: Encode + FixedSize,
    T: Sink,
{
    let max_size = u32::try_from(M::SIZE).expect("handshake messages are under 4 GiB");
    send_frame(sink, message.encode(), max_size)
}

/// Receives a handshake message bounded by its fixed encoded size and decodes it exactly.
async fn recv_handshake_frame<M, T>(stream: &mut T) -> Result<M, Error>
where
    M: DecodeExt<()> + FixedSize,
    T: Stream,
{
    let max_size = u32::try_from(M::SIZE).expect("handshake messages are under 4 GiB");
    let frame = recv_frame(stream, max_size).await?;
    Ok(M::decode(frame)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqisign;
    use commonware_math::algebra::Random as _;
    use commonware_runtime::{Runner as _, Spawner as _, Supervisor as _, deterministic, mocks};
    use commonware_stream::{Handshake as _, Upgrader as _, cups};
    use commonware_utils::test_rng;
    use test_case::test_case;

    const NAMESPACE: &[u8] = b"test_namespace";
    const MAX_MESSAGE_SIZE: u32 = 64 * 1024;

    /// The hybrid keys of a dialer and a listener, and a directory binding both.
    struct Peers {
        dialer: hybrid::PrivateKey,
        listener: hybrid::PrivateKey,
        directory: Directory,
    }

    impl Peers {
        fn new() -> Self {
            let mut rng = test_rng();
            let dialer = hybrid::PrivateKey::random(&mut rng);
            let listener = hybrid::PrivateKey::random(&mut rng);
            let directory = [&dialer, &listener]
                .into_iter()
                .map(|key| {
                    let key = key.public_key();
                    (key.ed25519().clone(), key.falcon().clone())
                })
                .collect();
            Self {
                dialer,
                listener,
                directory,
            }
        }

        fn handshake(signer: &hybrid::PrivateKey, directory: Directory) -> HybridSake {
            HybridSake {
                signer: signer.clone(),
                directory,
                synchrony_bound: Duration::from_secs(1),
                max_handshake_age: Duration::from_secs(1),
            }
        }

        fn dialer_id(&self) -> ed25519::PublicKey {
            self.dialer.ed25519().public_key()
        }

        fn listener_id(&self) -> ed25519::PublicKey {
            self.listener.ed25519().public_key()
        }
    }

    type Outcome = (
        Result<Transcript, Error>,
        Result<(ed25519::PublicKey, Transcript), Error>,
    );

    /// Runs a dialer with `dialer`'s directory against a listener with `listener`'s directory
    /// over in-memory channels and returns both results.
    fn run(peers: &Peers, dialer: Directory, listener: Directory, admit: bool) -> Outcome {
        let dialer = Peers::handshake(&peers.dialer, dialer);
        let listener = Peers::handshake(&peers.listener, listener);
        let listener_id = peers.listener_id();
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let (mut dialer_sink, mut listener_stream) = mocks::Channel::init();
            let (mut listener_sink, mut dialer_stream) = mocks::Channel::init();
            let listen = context.child("listener").spawn(move |context| async move {
                let result = listener
                    .listen(
                        context,
                        NAMESPACE,
                        |_| async move { admit },
                        &mut listener_stream,
                        &mut listener_sink,
                    )
                    .await;
                // Close the connection on failure, as a p2p network would.
                drop((listener_stream, listener_sink));
                result
            });
            let dialed = dialer
                .dial(
                    context.child("dialer"),
                    NAMESPACE,
                    listener_id,
                    &mut dialer_stream,
                    &mut dialer_sink,
                )
                .await;
            drop((dialer_stream, dialer_sink));
            (dialed, listen.await.unwrap())
        })
    }

    /// Returns a directory binding `key`'s Ed25519 identity to an unrelated Falcon-512 key, and
    /// `other` to its own.
    fn wrong_falcon_key(key: &hybrid::PrivateKey, other: &hybrid::PrivateKey) -> Directory {
        let other = other.public_key();
        [
            (
                key.ed25519().public_key(),
                sqisign::PrivateKey::random(test_rng()).public_key(),
            ),
            (other.ed25519().clone(), other.falcon().clone()),
        ]
        .into_iter()
        .collect()
    }

    #[test]
    fn handshake_derives_equal_transcripts() {
        let peers = Peers::new();
        let (dialed, listened) = run(
            &peers,
            peers.directory.clone(),
            peers.directory.clone(),
            true,
        );
        let (peer, listener) = listened.unwrap();
        assert_eq!(peer, peers.dialer_id());
        assert_eq!(dialed.unwrap().summarize(), listener.summarize());
    }

    #[test]
    fn public_key_is_ed25519_identity() {
        let peers = Peers::new();
        let handshake = Peers::handshake(&peers.dialer, peers.directory.clone());
        assert_eq!(handshake.public_key(), peers.dialer_id());
    }

    #[test]
    fn dialer_rejects_unknown_listener() {
        let peers = Peers::new();
        let dialer_only: Directory = [(peers.dialer_id(), peers.dialer.falcon().public_key())]
            .into_iter()
            .collect();
        let (dialed, listened) = run(&peers, dialer_only, peers.directory.clone(), true);
        assert!(matches!(dialed, Err(Error::UnknownPeer(peer)) if *peer == peers.listener_id()));
        // The dialer sent nothing, so the listener sees the connection close.
        assert!(matches!(
            listened,
            Err(Error::Frame(FrameError::RecvFailed(_)))
        ));
    }

    #[test]
    fn listener_rejects_unknown_dialer() {
        let peers = Peers::new();
        let listener_only: Directory =
            [(peers.listener_id(), peers.listener.falcon().public_key())]
                .into_iter()
                .collect();
        let (dialed, listened) = run(&peers, peers.directory.clone(), listener_only, true);
        assert!(matches!(listened, Err(Error::UnknownPeer(peer)) if *peer == peers.dialer_id()));
        assert!(matches!(
            dialed,
            Err(Error::Frame(FrameError::RecvFailed(_)))
        ));
    }

    #[test]
    fn listener_rejects_peer_refused_by_bouncer() {
        let peers = Peers::new();
        let (dialed, listened) = run(
            &peers,
            peers.directory.clone(),
            peers.directory.clone(),
            false,
        );
        assert!(matches!(listened, Err(Error::PeerRejected(peer)) if *peer == peers.dialer_id()));
        assert!(matches!(
            dialed,
            Err(Error::Frame(FrameError::RecvFailed(_)))
        ));
    }

    /// A wrong Falcon-512 key on either side fails the listener's check of `sig_D`: on the
    /// listener's side because `sig_D`'s Falcon half does not verify under it, and on the dialer's
    /// side because the dialer commits a listener identity other than the listener's own.
    #[test_case(true ; "in the listener's directory")]
    #[test_case(false ; "in the dialer's directory")]
    fn wrong_falcon_key_rejected(listener_side: bool) {
        let peers = Peers::new();
        let (dialer, listener) = if listener_side {
            (
                peers.directory.clone(),
                wrong_falcon_key(&peers.dialer, &peers.listener),
            )
        } else {
            (
                wrong_falcon_key(&peers.listener, &peers.dialer),
                peers.directory.clone(),
            )
        };
        let (dialed, listened) = run(&peers, dialer, listener, true);
        assert!(matches!(listened, Err(Error::InvalidSignature)));
        assert!(matches!(
            dialed,
            Err(Error::Frame(FrameError::RecvFailed(_)))
        ));
    }

    /// Completes the handshake through [HybridSakeCups] and exchanges encrypted messages in both
    /// directions.
    #[test_case(cups::Version::V0 ; "cups v0")]
    #[test_case(cups::Version::V1 ; "cups v1")]
    fn cups_exchanges_messages(version: cups::Version) {
        let peers = Peers::new();
        let upgrader = |signer: &hybrid::PrivateKey| -> HybridSakeCups {
            Cups::new(Peers::handshake(signer, peers.directory.clone()), version)
        };
        let (dialer, listener) = (upgrader(&peers.dialer), upgrader(&peers.listener));
        let (dialer_id, listener_id) = (peers.dialer_id(), peers.listener_id());
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let (dialer_sink, listener_stream) = mocks::Channel::init();
            let (listener_sink, dialer_stream) = mocks::Channel::init();
            let listen = context.child("listener").spawn(move |context| async move {
                listener
                    .listen(
                        context,
                        NAMESPACE,
                        MAX_MESSAGE_SIZE,
                        |_| async { true },
                        listener_stream,
                        listener_sink,
                    )
                    .await
            });
            let (mut dialer_sender, mut dialer_receiver) = dialer
                .dial(
                    context.child("dialer"),
                    NAMESPACE,
                    MAX_MESSAGE_SIZE,
                    listener_id,
                    dialer_stream,
                    dialer_sink,
                )
                .await
                .unwrap();
            let (peer, mut listener_sender, mut listener_receiver) = listen.await.unwrap().unwrap();
            assert_eq!(peer, dialer_id);

            dialer_sender.send(&b"hello"[..]).await.unwrap();
            assert_eq!(listener_receiver.recv().await.unwrap().coalesce(), b"hello");
            listener_sender.send(&b"world"[..]).await.unwrap();
            assert_eq!(dialer_receiver.recv().await.unwrap().coalesce(), b"world");
        });
    }
}
