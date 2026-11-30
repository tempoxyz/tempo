use super::keys::{
    Directory, HQC_CIPHERTEXT_BYTES, HQC_ENCAPSULATION_KEY_BYTES, HQC_NAME, LocalKeys,
    MCELIECE_CIPHERTEXT_BYTES, MCELIECE_NAME, PeerKeys, Sha2_128f, SharedSecret, SlhDsa,
};
use crate::utils::codec::{Error as FrameError, recv_frame, send_frame};
use commonware_codec::{
    Buf, DecodeExt, Encode, Error as CodecError, FixedSize, Read, ReadExt, Write,
};
use commonware_cryptography::{
    Signature, Signer,
    transcript::{self, Summary, Transcript},
};
use commonware_formatting::hex;
use commonware_runtime::{BufMut, Clock, Sink, Stream};
use commonware_utils::{DurationExt, SystemTimeExt};
use rand_core::CryptoRng;
use std::{future::Future, marker::PhantomData, ops::Range, sync::Arc, time::Duration};
use thiserror::Error;
use x25519_dalek::{X25519_BASEPOINT_BYTES, x25519};
use zeroize::Zeroizing;

/// Protocol namespace forked from the application namespace.
const PROTOCOL_NAMESPACE: &[u8] = b"_COMMONWARE_STREAM_PQ_SAKE_V0";
const LABEL_CONFIRMATION_L2D: &[u8] = b"confirmation_l2d";
const LABEL_CONFIRMATION_D2L: &[u8] = b"confirmation_d2l";

/// Size of an X25519 public key, in bytes.
const X25519_BYTES: usize = 32;

type HqcEncapsulationKey = hqc_kem::hqc128::EncapsulationKey;
type HqcDecapsulationKey = hqc_kem::hqc128::DecapsulationKey;
type HqcCiphertext = hqc_kem::hqc128::Ciphertext;

/// Errors that can occur during a PQ-SAKE handshake.
#[derive(Error, Debug)]
pub enum Error {
    /// A peer's Ed25519 or SLH-DSA signature does not verify over the transcript.
    #[error("invalid signature")]
    InvalidSignature,
    /// A peer's X25519 key yields a non-contributory shared secret.
    #[error("invalid ephemeral key")]
    InvalidEphemeralKey,
    /// A peer's HQC key or ciphertext does not parse.
    #[error("invalid kem encoding")]
    InvalidKemEncoding,
    /// A peer's confirmation does not match the transcript.
    #[error("invalid confirmation")]
    InvalidConfirmation,
    /// A peer's timestamp is outside the accepted window.
    #[error("timestamp {0} not in {1:?}")]
    InvalidTimestamp(u64, Range<u64>),
    /// The directory holds no post-quantum keys for the peer.
    #[error("unknown peer: {}", hex(_0))]
    UnknownPeer(Vec<u8>),
    /// The bouncer rejected the peer.
    #[error("peer rejected: {}", hex(_0))]
    PeerRejected(Vec<u8>),
    #[error("unable to decode: {0}")]
    UnableToDecode(CodecError),
    #[error(transparent)]
    Frame(#[from] FrameError),
}

impl From<CodecError> for Error {
    fn from(value: CodecError) -> Self {
        Self::UnableToDecode(value)
    }
}

/// Reads exactly `len` bytes.
fn read_bytes(buf: &mut impl Buf, len: usize) -> Result<Vec<u8>, CodecError> {
    if buf.remaining() < len {
        return Err(CodecError::EndOfBuffer);
    }
    let mut out = vec![0u8; len];
    buf.copy_to_slice(&mut out);
    Ok(out)
}

/// First handshake message, from dialer to listener.
#[derive(Clone)]
#[cfg_attr(test, derive(Debug))]
pub struct Syn<S, P> {
    pub(crate) time_ms: u64,
    /// Ephemeral X25519 public key.
    pub(crate) epk: [u8; X25519_BYTES],
    /// Ephemeral HQC encapsulation key.
    pub(crate) hqc_ek: Vec<u8>,
    /// Encapsulation to the listener's static Classic McEliece key.
    pub(crate) mceliece_ct: [u8; MCELIECE_CIPHERTEXT_BYTES],
    pub(crate) sig: S,
    pub(crate) slh_dsa_sig: Vec<u8>,
    _set: PhantomData<fn() -> P>,
}

impl<S: Signature, P: SlhDsa> FixedSize for Syn<S, P> {
    const SIZE: usize = u64::SIZE
        + X25519_BYTES
        + HQC_ENCAPSULATION_KEY_BYTES
        + MCELIECE_CIPHERTEXT_BYTES
        + S::SIZE
        + P::SIGNATURE_BYTES;
}

impl<S: Signature, P: SlhDsa> Write for Syn<S, P> {
    fn write(&self, buf: &mut impl BufMut) {
        self.time_ms.write(buf);
        buf.put_slice(&self.epk);
        buf.put_slice(&self.hqc_ek);
        buf.put_slice(&self.mceliece_ct);
        self.sig.write(buf);
        buf.put_slice(&self.slh_dsa_sig);
    }
}

impl<S: Signature, P: SlhDsa> Read for Syn<S, P> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        Ok(Self {
            time_ms: ReadExt::read(buf)?,
            epk: ReadExt::read(buf)?,
            hqc_ek: read_bytes(buf, HQC_ENCAPSULATION_KEY_BYTES)?,
            mceliece_ct: ReadExt::read(buf)?,
            sig: ReadExt::read(buf)?,
            slh_dsa_sig: read_bytes(buf, P::SIGNATURE_BYTES)?,
            _set: PhantomData,
        })
    }
}

/// Second handshake message, from listener to dialer.
#[derive(Clone)]
#[cfg_attr(test, derive(Debug))]
pub struct SynAck<S, P> {
    pub(crate) time_ms: u64,
    /// Ephemeral X25519 public key.
    pub(crate) epk: [u8; X25519_BYTES],
    /// Encapsulation to the dialer's ephemeral HQC key.
    pub(crate) hqc_ct: Vec<u8>,
    /// Encapsulation to the dialer's static Classic McEliece key.
    pub(crate) mceliece_ct: [u8; MCELIECE_CIPHERTEXT_BYTES],
    pub(crate) sig: S,
    pub(crate) slh_dsa_sig: Vec<u8>,
    pub(crate) confirmation: Summary,
    _set: PhantomData<fn() -> P>,
}

impl<S: Signature, P: SlhDsa> FixedSize for SynAck<S, P> {
    const SIZE: usize = u64::SIZE
        + X25519_BYTES
        + HQC_CIPHERTEXT_BYTES
        + MCELIECE_CIPHERTEXT_BYTES
        + S::SIZE
        + P::SIGNATURE_BYTES
        + Summary::SIZE;
}

impl<S: Signature, P: SlhDsa> Write for SynAck<S, P> {
    fn write(&self, buf: &mut impl BufMut) {
        self.time_ms.write(buf);
        buf.put_slice(&self.epk);
        buf.put_slice(&self.hqc_ct);
        buf.put_slice(&self.mceliece_ct);
        self.sig.write(buf);
        buf.put_slice(&self.slh_dsa_sig);
        self.confirmation.write(buf);
    }
}

impl<S: Signature, P: SlhDsa> Read for SynAck<S, P> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        Ok(Self {
            time_ms: ReadExt::read(buf)?,
            epk: ReadExt::read(buf)?,
            hqc_ct: read_bytes(buf, HQC_CIPHERTEXT_BYTES)?,
            mceliece_ct: ReadExt::read(buf)?,
            sig: ReadExt::read(buf)?,
            slh_dsa_sig: read_bytes(buf, P::SIGNATURE_BYTES)?,
            confirmation: ReadExt::read(buf)?,
            _set: PhantomData,
        })
    }
}

/// Final handshake message, from dialer to listener.
#[derive(Clone)]
#[cfg_attr(test, derive(Debug))]
pub struct Ack {
    pub(crate) confirmation: Summary,
}

impl FixedSize for Ack {
    const SIZE: usize = Summary::SIZE;
}

impl Write for Ack {
    fn write(&self, buf: &mut impl BufMut) {
        self.confirmation.write(buf);
    }
}

impl Read for Ack {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        Ok(Self {
            confirmation: ReadExt::read(buf)?,
        })
    }
}

/// Returns the transcript both peers start from.
///
/// It binds the algorithm suite, the dialer's timestamp, both identities and both peers'
/// post-quantum public keys (McEliece keys by fingerprint) before any signature.
fn initial_transcript<P: SlhDsa>(
    namespace: &[u8],
    dialer_time_ms: u64,
    listener: &[u8],
    dialer: &[u8],
    listener_keys: &PeerKeys,
    dialer_keys: &PeerKeys,
) -> Transcript {
    let mut transcript =
        Transcript::new(namespace, transcript::Version::V1).fork(PROTOCOL_NAMESPACE);
    transcript
        .commit(MCELIECE_NAME.as_bytes())
        .commit(HQC_NAME.as_bytes())
        .commit(P::NAME.as_bytes())
        .commit(dialer_time_ms.encode())
        .commit(listener)
        .commit(dialer)
        .commit(&listener_keys.slh_dsa[..])
        .commit(&dialer_keys.slh_dsa[..])
        .commit(listener_keys.mceliece.fingerprint().as_ref())
        .commit(dialer_keys.mceliece.fingerprint().as_ref());
    transcript
}

/// Signs the transcript with both the identity key and the SLH-DSA key.
fn sign<S: Signer, P: SlhDsa>(
    transcript: &Transcript,
    local: &LocalKeys<S, P>,
    rng: &mut impl CryptoRng,
) -> (S::Signature, Vec<u8>) {
    let summary = transcript.summarize();
    let sig = summary.sign(&local.signer);
    let mut randomizer = vec![0u8; P::RANDOMIZER_BYTES];
    rng.fill_bytes(&mut randomizer);
    let slh_dsa_sig = P::sign(summary.as_ref(), &local.slh_dsa_secret, &randomizer);
    (sig, slh_dsa_sig)
}

/// Verifies both signatures over the transcript. Both must verify.
fn verify<S: Signer, P: SlhDsa>(
    transcript: &Transcript,
    peer: &S::PublicKey,
    peer_keys: &PeerKeys,
    sig: &S::Signature,
    slh_dsa_sig: &[u8],
) -> bool {
    let summary = transcript.summarize();
    summary.verify(peer, sig) && P::verify(summary.as_ref(), slh_dsa_sig, &peer_keys.slh_dsa)
}

fn x25519_keypair(rng: &mut impl CryptoRng) -> (SharedSecret, [u8; X25519_BYTES]) {
    let mut secret = Zeroizing::new([0u8; 32]);
    rng.fill_bytes(&mut secret[..]);
    let public = x25519(*secret, X25519_BASEPOINT_BYTES);
    (secret, public)
}

/// Returns the X25519 shared secret, or `None` if the exchange is non-contributory.
fn x25519_exchange(secret: &[u8; 32], peer: &[u8; X25519_BYTES]) -> Option<SharedSecret> {
    let shared = Zeroizing::new(x25519(*secret, *peer));
    if shared.iter().fold(0u8, |acc, byte| acc | byte) == 0 {
        return None;
    }
    Some(shared)
}

fn hqc_secret(shared: &hqc_kem::hqc128::SharedSecret) -> SharedSecret {
    Zeroizing::new(
        shared
            .as_ref()
            .try_into()
            .expect("HQC shared secrets are 32 bytes"),
    )
}

/// Commits every shared secret, so the session stays secret while any one exchange holds.
fn commit_secrets(
    transcript: &mut Transcript,
    x25519: &SharedSecret,
    mceliece_to_listener: &SharedSecret,
    mceliece_to_dialer: &SharedSecret,
    hqc: &SharedSecret,
) {
    transcript
        .commit(&x25519[..])
        .commit(&mceliece_to_listener[..])
        .commit(&mceliece_to_dialer[..])
        .commit(&hqc[..]);
}

/// Dialer state between [Syn] and [SynAck].
pub(crate) struct DialState<S: Signer, P> {
    local: Arc<LocalKeys<S, P>>,
    peer: S::PublicKey,
    peer_keys: Arc<PeerKeys>,
    x25519_secret: SharedSecret,
    // Boxed to keep handshake futures small.
    hqc_dk: Box<HqcDecapsulationKey>,
    mceliece_to_listener: SharedSecret,
    transcript: Transcript,
    ok_timestamps: Range<u64>,
}

/// Listener state between [SynAck] and [Ack].
pub(crate) struct ListenState {
    transcript: Transcript,
}

/// Inputs shared by both roles.
pub(crate) struct Params<'a, S: Signer, P> {
    pub namespace: &'a [u8],
    pub current_time_ms: u64,
    pub ok_timestamps: Range<u64>,
    pub local: Arc<LocalKeys<S, P>>,
    pub peer: S::PublicKey,
    pub peer_keys: Arc<PeerKeys>,
}

pub(crate) fn dial_start<S: Signer, P: SlhDsa>(
    rng: &mut impl CryptoRng,
    params: Params<'_, S, P>,
) -> (DialState<S, P>, Syn<S::Signature, P>) {
    let Params {
        namespace,
        current_time_ms,
        ok_timestamps,
        local,
        peer,
        peer_keys,
    } = params;
    let mut transcript = initial_transcript::<P>(
        namespace,
        current_time_ms,
        &peer.encode(),
        &local.signer.public_key().encode(),
        &peer_keys,
        &local.public,
    );

    let (x25519_secret, epk) = x25519_keypair(rng);
    let (hqc_ek, hqc_dk) = hqc_kem::Hqc128::generate_key(rng);
    let hqc_ek = hqc_ek.as_ref().to_vec();
    debug_assert_eq!(hqc_ek.len(), HQC_ENCAPSULATION_KEY_BYTES);
    let (mceliece_ct, mceliece_to_listener) = peer_keys.mceliece.encapsulate(rng);

    transcript
        .commit(&epk[..])
        .commit(&hqc_ek[..])
        .commit(&mceliece_ct[..]);
    let (sig, slh_dsa_sig) = sign(&transcript, &local, rng);

    (
        DialState {
            local,
            peer,
            peer_keys,
            x25519_secret,
            hqc_dk: Box::new(hqc_dk),
            mceliece_to_listener,
            transcript,
            ok_timestamps,
        },
        Syn {
            time_ms: current_time_ms,
            epk,
            hqc_ek,
            mceliece_ct,
            sig,
            slh_dsa_sig,
            _set: PhantomData,
        },
    )
}

pub(crate) fn listen_start<S: Signer, P: SlhDsa>(
    rng: &mut impl CryptoRng,
    params: Params<'_, S, P>,
    msg: Syn<S::Signature, P>,
) -> Result<(ListenState, SynAck<S::Signature, P>), Error> {
    let Params {
        namespace,
        current_time_ms,
        ok_timestamps,
        local,
        peer,
        peer_keys,
    } = params;
    if !ok_timestamps.contains(&msg.time_ms) {
        return Err(Error::InvalidTimestamp(msg.time_ms, ok_timestamps));
    }
    let mut transcript = initial_transcript::<P>(
        namespace,
        msg.time_ms,
        &local.signer.public_key().encode(),
        &peer.encode(),
        &local.public,
        &peer_keys,
    );
    transcript
        .commit(&msg.epk[..])
        .commit(&msg.hqc_ek[..])
        .commit(&msg.mceliece_ct[..]);
    // Verify the dialer before any key exchange work.
    if !verify::<S, P>(&transcript, &peer, &peer_keys, &msg.sig, &msg.slh_dsa_sig) {
        return Err(Error::InvalidSignature);
    }
    let hqc_ek =
        HqcEncapsulationKey::try_from(&msg.hqc_ek[..]).map_err(|_| Error::InvalidKemEncoding)?;

    let (x25519_secret, epk) = x25519_keypair(rng);
    let x25519_shared =
        x25519_exchange(&x25519_secret, &msg.epk).ok_or(Error::InvalidEphemeralKey)?;
    let mceliece_to_listener = local.mceliece_secret.decapsulate(&msg.mceliece_ct);
    let (hqc_ct, hqc_shared) = hqc_ek.encapsulate(rng);
    let hqc_shared = hqc_secret(&hqc_shared);
    let hqc_ct = hqc_ct.as_ref().to_vec();
    debug_assert_eq!(hqc_ct.len(), HQC_CIPHERTEXT_BYTES);
    let (mceliece_ct, mceliece_to_dialer) = peer_keys.mceliece.encapsulate(rng);

    transcript
        .commit(current_time_ms.encode())
        .commit(&epk[..])
        .commit(&hqc_ct[..])
        .commit(&mceliece_ct[..]);
    let (sig, slh_dsa_sig) = sign(&transcript, &local, rng);

    commit_secrets(
        &mut transcript,
        &x25519_shared,
        &mceliece_to_listener,
        &mceliece_to_dialer,
        &hqc_shared,
    );
    let confirmation = transcript.fork(LABEL_CONFIRMATION_L2D).summarize();

    Ok((
        ListenState { transcript },
        SynAck {
            time_ms: current_time_ms,
            epk,
            hqc_ct,
            mceliece_ct,
            sig,
            slh_dsa_sig,
            confirmation,
            _set: PhantomData,
        },
    ))
}

pub(crate) fn dial_end<S: Signer, P: SlhDsa>(
    state: DialState<S, P>,
    msg: SynAck<S::Signature, P>,
) -> Result<(Ack, Transcript), Error> {
    let DialState {
        local,
        peer,
        peer_keys,
        x25519_secret,
        hqc_dk,
        mceliece_to_listener,
        mut transcript,
        ok_timestamps,
    } = state;
    if !ok_timestamps.contains(&msg.time_ms) {
        return Err(Error::InvalidTimestamp(msg.time_ms, ok_timestamps));
    }
    transcript
        .commit(msg.time_ms.encode())
        .commit(&msg.epk[..])
        .commit(&msg.hqc_ct[..])
        .commit(&msg.mceliece_ct[..]);
    if !verify::<S, P>(&transcript, &peer, &peer_keys, &msg.sig, &msg.slh_dsa_sig) {
        return Err(Error::InvalidSignature);
    }

    let x25519_shared =
        x25519_exchange(&x25519_secret, &msg.epk).ok_or(Error::InvalidEphemeralKey)?;
    let mceliece_to_dialer = local.mceliece_secret.decapsulate(&msg.mceliece_ct);
    let hqc_ct = HqcCiphertext::try_from(&msg.hqc_ct[..]).map_err(|_| Error::InvalidKemEncoding)?;
    let hqc_shared = hqc_secret(&hqc_dk.decapsulate(&hqc_ct));

    commit_secrets(
        &mut transcript,
        &x25519_shared,
        &mceliece_to_listener,
        &mceliece_to_dialer,
        &hqc_shared,
    );
    let confirmation_l2d = transcript.fork(LABEL_CONFIRMATION_L2D).summarize();
    if msg.confirmation != confirmation_l2d {
        return Err(Error::InvalidConfirmation);
    }
    let confirmation = transcript.fork(LABEL_CONFIRMATION_D2L).summarize();
    Ok((Ack { confirmation }, transcript))
}

pub(crate) fn listen_end(state: ListenState, msg: Ack) -> Result<Transcript, Error> {
    let confirmation_d2l = state.transcript.fork(LABEL_CONFIRMATION_D2L).summarize();
    if msg.confirmation != confirmation_d2l {
        return Err(Error::InvalidConfirmation);
    }
    Ok(state.transcript)
}

/// Implements [crate::Handshake] with PQ-SAKE.
///
/// The identity signer `S` (Ed25519 in practice) remains the peer identity. [Directory] maps
/// each identity to its published SLH-DSA and Classic McEliece public keys, and a handshake with an
/// identity missing from it fails.
pub struct PqSake<S: Signer, P = Sha2_128f> {
    /// Local identity signer and post-quantum secret keys.
    pub keys: Arc<LocalKeys<S, P>>,

    /// Published post-quantum keys of every reachable peer.
    pub directory: Arc<Directory<S::PublicKey>>,

    /// Maximum time drift allowed for future timestamps.
    pub synchrony_bound: Duration,

    /// Maximum age of handshake messages before rejection.
    pub max_handshake_age: Duration,
}

impl<S: Signer, P> Clone for PqSake<S, P> {
    fn clone(&self) -> Self {
        Self {
            keys: self.keys.clone(),
            directory: self.directory.clone(),
            synchrony_bound: self.synchrony_bound,
            max_handshake_age: self.max_handshake_age,
        }
    }
}

impl<S: Signer, P: SlhDsa> PqSake<S, P> {
    /// Returns parameters for a handshake with `peer`, sampling the clock now.
    fn params<'a>(
        &self,
        clock: &impl Clock,
        namespace: &'a [u8],
        peer: S::PublicKey,
        peer_keys: Arc<PeerKeys>,
    ) -> Params<'a, S, P> {
        let current_time_ms = clock.current().epoch().as_millis_u64();
        let ok_timestamps = current_time_ms.saturating_sub(self.max_handshake_age.as_millis_u64())
            ..current_time_ms.saturating_add(self.synchrony_bound.as_millis_u64());
        Params {
            namespace,
            current_time_ms,
            ok_timestamps,
            local: self.keys.clone(),
            peer,
            peer_keys,
        }
    }

    fn peer_keys(&self, peer: &S::PublicKey) -> Result<Arc<PeerKeys>, Error> {
        self.directory
            .get(peer)
            .ok_or_else(|| Error::UnknownPeer(peer.encode().to_vec()))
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
    let max_size = u32::try_from(M::SIZE).expect("handshake frame should fit in u32");
    send_frame(sink, message.encode(), max_size)
}

/// Receives and decodes a handshake message bounded by its fixed encoded size.
async fn recv_handshake_frame<M, T>(stream: &mut T) -> Result<M, Error>
where
    M: DecodeExt<()> + FixedSize,
    T: Stream,
{
    let frame = recv_frame(
        stream,
        u32::try_from(M::SIZE).expect("handshake frame should fit in u32"),
    )
    .await?;
    Ok(M::decode(frame)?)
}

impl<S: Signer, P: SlhDsa> crate::Handshake for PqSake<S, P> {
    type PublicKey = S::PublicKey;
    type Error = Error;

    fn public_key(&self) -> Self::PublicKey {
        self.keys.signer.public_key()
    }

    async fn dial<E, I, O>(
        self,
        mut context: E,
        namespace: &[u8],
        peer: S::PublicKey,
        stream: &mut I,
        sink: &mut O,
    ) -> Result<Transcript, Self::Error>
    where
        E: Clock + CryptoRng,
        I: Stream,
        O: Sink,
    {
        // Fail before sending anything if the peer has no published keys.
        let peer_keys = self.peer_keys(&peer)?;

        // Send the local identity as a cleartext prelude, as SAKE does.
        send_handshake_frame(sink, self.keys.signer.public_key()).await?;

        let params = self.params(&context, namespace, peer, peer_keys);
        let (state, syn) = dial_start(&mut context, params);
        send_handshake_frame(sink, syn).await?;

        let syn_ack = recv_handshake_frame::<SynAck<S::Signature, P>, _>(stream).await?;
        let (ack, transcript) = dial_end(state, syn_ack)?;
        send_handshake_frame(sink, ack).await?;
        Ok(transcript)
    }

    async fn listen<E, I, O, B, F>(
        self,
        mut context: E,
        namespace: &[u8],
        bouncer: B,
        stream: &mut I,
        sink: &mut O,
    ) -> Result<(S::PublicKey, Transcript), Self::Error>
    where
        E: Clock + CryptoRng,
        I: Stream,
        O: Sink,
        B: FnOnce(S::PublicKey) -> F + Send,
        F: Future<Output = bool> + Send,
    {
        // Consult the bouncer on the unauthenticated claim before any handshake work.
        let peer = recv_handshake_frame::<S::PublicKey, _>(stream).await?;
        if !bouncer(peer.clone()).await {
            return Err(Error::PeerRejected(peer.encode().to_vec()));
        }
        let peer_keys = self.peer_keys(&peer)?;

        let syn = recv_handshake_frame::<Syn<S::Signature, P>, _>(stream).await?;

        // Sample the clock only after the Syn arrives, as SAKE does.
        let params = self.params(&context, namespace, peer.clone(), peer_keys);
        let (state, syn_ack) = listen_start(&mut context, params, syn)?;
        send_handshake_frame(sink, syn_ack).await?;

        let ack = recv_handshake_frame::<Ack, _>(stream).await?;
        let transcript = listen_end(state, ack)?;
        Ok((peer, transcript))
    }
}
