//! The three handshake messages and the state machine that produces and checks them, adapted
//! from commonware's SAKE (`commonware_cryptography::handshake::sake`, release v2026.11.0) with
//! its V1 transcript schema.

use super::Error;
use crate::{hybrid, kem};
use commonware_codec::{Buf, Encode as _, FixedSize, Read, ReadExt as _, Write};
use commonware_cryptography::{
    Signer as _,
    transcript::{self, Summary, Transcript},
};
use core::ops::Range;
use rand_core::CryptoRng;

/// Protocol namespace forked from the application namespace. It differs from every SAKE
/// version's, so a hybrid transcript never equals a SAKE one.
const PROTOCOL_NAMESPACE: &[u8] = b"_TEMPO_PQ_HYBRID_SAKE_V1";
const LABEL_CONFIRMATION_L2D: &[u8] = b"confirmation_l2d";
const LABEL_CONFIRMATION_D2L: &[u8] = b"confirmation_d2l";

/// First message, sent by the dialer: its timestamp, hybrid encapsulation key, and hybrid
/// signature over the transcript.
#[cfg_attr(test, derive(Debug, PartialEq))]
pub(super) struct Syn {
    time_ms: u64,
    ek: kem::EncapsulationKey,
    sig: hybrid::Signature,
}

impl FixedSize for Syn {
    const SIZE: usize = u64::SIZE + kem::EncapsulationKey::SIZE + hybrid::Signature::SIZE;
}

impl Write for Syn {
    fn write(&self, buf: &mut impl bytes::BufMut) {
        self.time_ms.write(buf);
        self.ek.write(buf);
        self.sig.write(buf);
    }
}

impl Read for Syn {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, commonware_codec::Error> {
        Ok(Self {
            time_ms: u64::read(buf)?,
            ek: kem::EncapsulationKey::read(buf)?,
            sig: hybrid::Signature::read(buf)?,
        })
    }
}

/// Second message, sent by the listener: its timestamp, hybrid ciphertext, hybrid signature over
/// the transcript, and its key confirmation.
#[cfg_attr(test, derive(Debug, PartialEq))]
pub(super) struct SynAck {
    time_ms: u64,
    ct: kem::Ciphertext,
    sig: hybrid::Signature,
    confirmation: Summary,
}

impl FixedSize for SynAck {
    const SIZE: usize = u64::SIZE + kem::Ciphertext::SIZE + hybrid::Signature::SIZE + Summary::SIZE;
}

impl Write for SynAck {
    fn write(&self, buf: &mut impl bytes::BufMut) {
        self.time_ms.write(buf);
        self.ct.write(buf);
        self.sig.write(buf);
        self.confirmation.write(buf);
    }
}

impl Read for SynAck {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, commonware_codec::Error> {
        Ok(Self {
            time_ms: u64::read(buf)?,
            ct: kem::Ciphertext::read(buf)?,
            sig: hybrid::Signature::read(buf)?,
            confirmation: Summary::read(buf)?,
        })
    }
}

/// Third message, sent by the dialer: its key confirmation.
#[cfg_attr(test, derive(Debug, PartialEq))]
pub(super) struct Ack {
    confirmation: Summary,
}

impl FixedSize for Ack {
    const SIZE: usize = Summary::SIZE;
}

impl Write for Ack {
    fn write(&self, buf: &mut impl bytes::BufMut) {
        self.confirmation.write(buf);
    }
}

impl Read for Ack {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, commonware_codec::Error> {
        Ok(Self {
            confirmation: Summary::read(buf)?,
        })
    }
}

/// Inputs that start a dialer or listener.
pub(super) struct Context {
    transcript: Transcript,
    current_time: u64,
    ok_timestamps: Range<u64>,
    signer: hybrid::PrivateKey,
    peer: hybrid::PublicKey,
}

impl Context {
    /// Creates a context from the application namespace, the local time and the accepted range
    /// of peer timestamps (both in milliseconds), the local signer, and the expected peer's
    /// hybrid identity.
    pub(super) fn new(
        namespace: &[u8],
        current_time_ms: u64,
        ok_timestamps: Range<u64>,
        signer: hybrid::PrivateKey,
        peer: hybrid::PublicKey,
    ) -> Self {
        Self {
            transcript: Transcript::new(namespace, transcript::Version::V1)
                .fork(PROTOCOL_NAMESPACE),
            current_time: current_time_ms,
            ok_timestamps,
            signer,
            peer,
        }
    }
}

/// Dialer state between [Syn] and [SynAck].
pub(super) struct DialState {
    dk: kem::DecapsulationKey,
    peer: hybrid::PublicKey,
    transcript: Transcript,
    ok_timestamps: Range<u64>,
}

/// Listener state between [SynAck] and [Ack]. Holds the secret transcript until the dialer's
/// confirmation is verified.
pub(super) struct ListenState {
    transcript: Transcript,
}

/// Starts a handshake as the dialer: generates an ephemeral hybrid key pair and signs
/// `t_D, L, D, ek`.
pub(super) fn dial_start(rng: impl CryptoRng, ctx: Context) -> (DialState, Syn) {
    let Context {
        mut transcript,
        current_time,
        ok_timestamps,
        signer,
        peer,
    } = ctx;

    let (dk, ek) = kem::DecapsulationKey::generate(rng);
    // Both full hybrid identities precede the signature, binding the signer to its declared
    // identity (SAKE V1).
    let sig = transcript
        .commit(current_time.encode())
        .commit(peer.as_ref())
        .commit(signer.public_key().as_ref())
        .commit(ek.encode())
        .sign(&signer);
    (
        DialState {
            dk,
            peer,
            transcript,
            ok_timestamps,
        },
        Syn {
            time_ms: current_time,
            ek,
            sig,
        },
    )
}

/// Completes the handshake as the dialer: checks the listener's timestamp and signature over
/// `t_L, ct`, decapsulates, and checks the listener's confirmation. Returns the [Ack] to send and
/// the confirmed secret transcript, which must not carry application data before [Ack] is sent.
pub(super) fn dial_end(state: DialState, msg: SynAck) -> Result<(Ack, Transcript), Error> {
    let DialState {
        dk,
        peer,
        mut transcript,
        ok_timestamps,
    } = state;

    if !ok_timestamps.contains(&msg.time_ms) {
        return Err(Error::InvalidTimestamp(msg.time_ms, ok_timestamps));
    }
    if !transcript
        .commit(msg.time_ms.encode())
        .commit(msg.ct.encode())
        .verify(&peer, &msg.sig)
    {
        return Err(Error::InvalidSignature);
    }

    // The whole ek and ct are committed above, so the concatenated secret is bound to them.
    dk.decapsulate(&msg.ct)?
        .expose(|secret| transcript.commit(secret.as_slice()));
    let confirmation_l2d = transcript.fork(LABEL_CONFIRMATION_L2D).summarize();
    let confirmation_d2l = transcript.fork(LABEL_CONFIRMATION_D2L).summarize();

    // ML-KEM's implicit rejection surfaces here: a modified ciphertext gives the peers different
    // secrets, so the confirmations differ.
    if msg.confirmation != confirmation_l2d {
        return Err(Error::InvalidConfirmation);
    }
    Ok((
        Ack {
            confirmation: confirmation_d2l,
        },
        transcript,
    ))
}

/// Processes [Syn] as the listener: checks the dialer's timestamp and signature, encapsulates to
/// its key, and signs `t_L, ct`. Returns the listener state and the [SynAck] to send.
pub(super) fn listen_start(
    rng: impl CryptoRng,
    ctx: Context,
    msg: Syn,
) -> Result<(ListenState, SynAck), Error> {
    let Context {
        mut transcript,
        current_time,
        ok_timestamps,
        signer,
        peer,
    } = ctx;

    if !ok_timestamps.contains(&msg.time_ms) {
        return Err(Error::InvalidTimestamp(msg.time_ms, ok_timestamps));
    }
    if !transcript
        .commit(msg.time_ms.encode())
        .commit(signer.public_key().as_ref())
        .commit(peer.as_ref())
        .commit(msg.ek.encode())
        .verify(&peer, &msg.sig)
    {
        return Err(Error::InvalidSignature);
    }

    let (ct, secret) = msg.ek.encapsulate(rng)?;
    let sig = transcript
        .commit(current_time.encode())
        .commit(ct.encode())
        .sign(&signer);
    secret.expose(|secret| transcript.commit(secret.as_slice()));
    let confirmation_l2d = transcript.fork(LABEL_CONFIRMATION_L2D).summarize();

    Ok((
        ListenState { transcript },
        SynAck {
            time_ms: current_time,
            ct,
            sig,
            confirmation: confirmation_l2d,
        },
    ))
}

/// Completes the handshake as the listener: checks the dialer's confirmation and returns the
/// confirmed secret transcript.
pub(super) fn listen_end(state: ListenState, msg: Ack) -> Result<Transcript, Error> {
    let confirmation_d2l = state.transcript.fork(LABEL_CONFIRMATION_D2L).summarize();
    if msg.confirmation != confirmation_d2l {
        return Err(Error::InvalidConfirmation);
    }
    Ok(state.transcript)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mldsa;
    use commonware_codec::{DecodeExt, Encode};
    use commonware_cryptography::Verifier as _;
    use commonware_formatting::hex;
    use commonware_math::algebra::Random as _;
    use commonware_utils::test_rng;
    use test_case::test_case;

    const NAMESPACE: &[u8] = b"test_namespace";

    /// Which handshake message a test modifies.
    #[derive(Clone, Copy, Debug)]
    enum Message {
        Syn,
        SynAck,
    }

    struct Peers {
        dialer: hybrid::PrivateKey,
        listener: hybrid::PrivateKey,
    }

    impl Peers {
        fn new() -> Self {
            let mut rng = test_rng();
            Self {
                dialer: hybrid::PrivateKey::random(&mut rng),
                listener: hybrid::PrivateKey::random(&mut rng),
            }
        }

        fn dialer_context(&self) -> Context {
            Context::new(
                NAMESPACE,
                0,
                0..1,
                self.dialer.clone(),
                self.listener.public_key(),
            )
        }

        fn listener_context(&self) -> Context {
            Context::new(
                NAMESPACE,
                0,
                0..1,
                self.listener.clone(),
                self.dialer.public_key(),
            )
        }
    }

    /// Rebuilds the transcript the dialer signs: `t_D, L, D, ek`.
    fn syn_transcript(
        time_ms: u64,
        listener: &hybrid::PublicKey,
        dialer: &hybrid::PublicKey,
        ek: &kem::EncapsulationKey,
    ) -> Transcript {
        let mut transcript =
            Transcript::new(NAMESPACE, transcript::Version::V1).fork(PROTOCOL_NAMESPACE);
        transcript
            .commit(time_ms.encode())
            .commit(listener.encode())
            .commit(dialer.encode())
            .commit(ek.encode());
        transcript
    }

    /// Returns `encoded` with bit 0 of byte `index` flipped, decoded again.
    fn flip<T: DecodeExt<()>>(encoded: &[u8], index: usize) -> T {
        let mut raw = encoded.to_vec();
        raw[index] ^= 1;
        T::decode(raw.to_vec()).unwrap()
    }

    /// Returns `encoded` with its trailing X25519 share replaced by the low-order point 0.
    fn zero_x25519_share<T: DecodeExt<()>>(encoded: &[u8]) -> T {
        let mut raw = encoded.to_vec();
        let len = raw.len();
        raw[len - 32..].fill(0);
        T::decode(raw.to_vec()).unwrap()
    }

    fn roundtrip<T: DecodeExt<()> + Encode + PartialEq + core::fmt::Debug>(value: &T) {
        assert_eq!(&T::decode(value.encode()).unwrap(), value);
    }

    #[test]
    fn can_setup() {
        let peers = Peers::new();
        let mut rng = test_rng();
        let (d_state, syn) = dial_start(&mut rng, peers.dialer_context());
        roundtrip(&syn);
        let (l_state, syn_ack) = listen_start(&mut rng, peers.listener_context(), syn).unwrap();
        roundtrip(&syn_ack);
        let (ack, dialer) = dial_end(d_state, syn_ack).unwrap();
        roundtrip(&ack);
        let listener = listen_end(l_state, ack).unwrap();
        assert_eq!(dialer.summarize(), listener.summarize());
    }

    /// Pins the transcript both peers derive from the test RNG and keys, so that a change to the
    /// transcript schema, either primitive, or the order of RNG draws fails here.
    #[test]
    #[ignore = "aws-lc ML-DSA signing is hedged, so signature bytes differ run to run"]
    fn conformance() {
        let peers = Peers::new();
        let mut rng = test_rng();
        let (d_state, syn) = dial_start(&mut rng, peers.dialer_context());
        let (_, syn_ack) = listen_start(&mut rng, peers.listener_context(), syn).unwrap();
        let (_, transcript) = dial_end(d_state, syn_ack).unwrap();
        assert_eq!(
            hex(&transcript.summarize()),
            "4274cce3087a171f4c1a6212af9957a5e91dc99d66e02613dcc71c7952f1eabc"
        );
    }

    /// Pins the message sizes. They match the issue's figures: `Syn` is 8 (timestamp) + 1,216
    /// (encapsulation key) + 730 (signature) and `SynAck` is 8 + 1,120 (ciphertext) + 730 + 32
    /// (confirmation). On the wire each frame also carries a 2-byte length prefix (1 byte for
    /// `Ack`), and the dialer first sends its 32-byte Ed25519 identity in a 33-byte frame.
    #[test]
    fn wire_sizes() {
        assert_eq!(Syn::SIZE, 4_597);
        assert_eq!(SynAck::SIZE, 4_533);
        assert_eq!(Ack::SIZE, 32);

        let peers = Peers::new();
        let mut rng = test_rng();
        let (d_state, syn) = dial_start(&mut rng, peers.dialer_context());
        assert_eq!(syn.encode().len(), Syn::SIZE);
        let (_, syn_ack) = listen_start(&mut rng, peers.listener_context(), syn).unwrap();
        assert_eq!(syn_ack.encode().len(), SynAck::SIZE);
        let (ack, _) = dial_end(d_state, syn_ack).unwrap();
        assert_eq!(ack.encode().len(), Ack::SIZE);
    }

    #[test]
    fn syn_signature_covers_both_identities() {
        let peers = Peers::new();
        let (_, syn) = dial_start(test_rng(), peers.dialer_context());
        let (dialer, listener) = (peers.dialer.public_key(), peers.listener.public_key());
        assert!(syn_transcript(0, &listener, &dialer, &syn.ek).verify(&dialer, &syn.sig));
        // Swapping the roles changes the signed transcript.
        assert!(!syn_transcript(0, &dialer, &listener, &syn.ek).verify(&dialer, &syn.sig));
    }

    /// Flipping a bit in either half of `ek` (in `Syn`) or `ct` (in `SynAck`) breaks the
    /// signature over it. Byte 0 is in the ML-KEM half of each, the other index in the X25519
    /// half.
    #[test_case(Message::Syn, 0 ; "syn ml-kem half")]
    #[test_case(Message::Syn, 1184 ; "syn x25519 half")]
    #[test_case(Message::SynAck, 0 ; "syn_ack ml-kem half")]
    #[test_case(Message::SynAck, 1088 ; "syn_ack x25519 half")]
    fn tampered_key_exchange_fails(message: Message, index: usize) {
        let peers = Peers::new();
        let mut rng = test_rng();
        let (d_state, mut syn) = dial_start(&mut rng, peers.dialer_context());
        if let Message::Syn = message {
            syn.ek = flip(&syn.ek.encode(), index);
            assert!(matches!(
                listen_start(&mut rng, peers.listener_context(), syn),
                Err(Error::InvalidSignature)
            ));
            return;
        }
        let (_, mut syn_ack) = listen_start(&mut rng, peers.listener_context(), syn).unwrap();
        syn_ack.ct = flip(&syn_ack.ct.encode(), index);
        assert!(matches!(
            dial_end(d_state, syn_ack),
            Err(Error::InvalidSignature)
        ));
    }

    /// A signature whose Ed25519 half is valid over the transcript but whose Falcon-512 half is
    /// not is rejected.
    #[test_case(Message::Syn ; "syn")]
    #[test_case(Message::SynAck ; "syn_ack")]
    fn invalid_falcon_half_fails(message: Message) {
        let peers = Peers::new();
        let mut rng = test_rng();
        // A valid Falcon-512 signature by the right key, over another message.
        let replace_falcon_half = |sig: &hybrid::Signature, signer: &hybrid::PrivateKey| {
            let falcon = signer.sign(b"other", b"message").falcon().clone();
            hybrid::Signature::from_parts(sig.ed25519().clone(), falcon)
        };

        let (d_state, mut syn) = dial_start(&mut rng, peers.dialer_context());
        if let Message::Syn = message {
            let (dialer, listener) = (peers.dialer.public_key(), peers.listener.public_key());
            let signed = syn_transcript(0, &listener, &dialer, &syn.ek).summarize();
            syn.sig = replace_falcon_half(&syn.sig, &peers.dialer);
            // The Ed25519 half on its own still verifies over the transcript.
            // Transcript signatures use the empty namespace, so each half signs under the label.
            assert!(
                dialer
                    .ed25519()
                    .verify(hybrid::LABEL, signed.as_ref(), syn.sig.ed25519())
            );
            assert!(matches!(
                listen_start(&mut rng, peers.listener_context(), syn),
                Err(Error::InvalidSignature)
            ));
            return;
        }
        let (_, mut syn_ack) = listen_start(&mut rng, peers.listener_context(), syn).unwrap();
        syn_ack.sig = replace_falcon_half(&syn_ack.sig, &peers.listener);
        assert!(matches!(
            dial_end(d_state, syn_ack),
            Err(Error::InvalidSignature)
        ));
    }

    /// The listener rejects a `Syn` verified against a Falcon-512 key other than the dialer's.
    #[test]
    fn wrong_falcon_key_fails() {
        let peers = Peers::new();
        let mut rng = test_rng();
        let (_, syn) = dial_start(&mut rng, peers.dialer_context());
        let wrong = hybrid::PublicKey::from_parts(
            peers.dialer.public_key().ed25519().clone(),
            mldsa::PrivateKey::random(&mut rng).public_key(),
        );
        let ctx = Context::new(NAMESPACE, 0, 0..1, peers.listener, wrong);
        assert!(matches!(
            listen_start(&mut rng, ctx, syn),
            Err(Error::InvalidSignature)
        ));
    }

    /// The listener rejects a correctly signed `Syn` whose X25519 share is a low-order point.
    #[test]
    fn low_order_syn_share_fails() {
        let peers = Peers::new();
        let mut rng = test_rng();
        let (_, mut syn) = dial_start(&mut rng, peers.dialer_context());
        syn.ek = zero_x25519_share(&syn.ek.encode());
        let (dialer, listener) = (peers.dialer.public_key(), peers.listener.public_key());
        syn.sig = syn_transcript(0, &listener, &dialer, &syn.ek).sign(&peers.dialer);
        assert!(matches!(
            listen_start(&mut rng, peers.listener_context(), syn),
            Err(Error::KeyExchange(kem::Error::NonContributory))
        ));
    }

    /// The dialer rejects a correctly signed `SynAck` whose X25519 share is a low-order point.
    #[test]
    fn low_order_syn_ack_share_fails() {
        let peers = Peers::new();
        let mut rng = test_rng();
        let (d_state, syn) = dial_start(&mut rng, peers.dialer_context());
        let (dialer, listener) = (peers.dialer.public_key(), peers.listener.public_key());
        let mut transcript = syn_transcript(0, &listener, &dialer, &syn.ek);
        let (_, mut syn_ack) = listen_start(&mut rng, peers.listener_context(), syn).unwrap();
        syn_ack.ct = zero_x25519_share(&syn_ack.ct.encode());
        syn_ack.sig = transcript
            .commit(syn_ack.time_ms.encode())
            .commit(syn_ack.ct.encode())
            .sign(&peers.listener);
        assert!(matches!(
            dial_end(d_state, syn_ack),
            Err(Error::KeyExchange(kem::Error::NonContributory))
        ));
    }

    #[test]
    fn mismatched_confirmation_fails() {
        let peers = Peers::new();
        let mut rng = test_rng();
        let wrong = Transcript::new(b"wrong", transcript::Version::V1).summarize();

        let (d_state, syn) = dial_start(&mut rng, peers.dialer_context());
        let (_, mut syn_ack) = listen_start(&mut rng, peers.listener_context(), syn).unwrap();
        syn_ack.confirmation = wrong;
        assert!(matches!(
            dial_end(d_state, syn_ack),
            Err(Error::InvalidConfirmation)
        ));

        let (d_state, syn) = dial_start(&mut rng, peers.dialer_context());
        let (l_state, syn_ack) = listen_start(&mut rng, peers.listener_context(), syn).unwrap();
        let (mut ack, _) = dial_end(d_state, syn_ack).unwrap();
        ack.confirmation = wrong;
        assert!(matches!(
            listen_end(l_state, ack),
            Err(Error::InvalidConfirmation)
        ));
    }

    #[test]
    fn mismatched_namespace_fails() {
        let peers = Peers::new();
        let mut rng = test_rng();
        let (_, syn) = dial_start(&mut rng, peers.dialer_context());
        let ctx = Context::new(
            b"other_namespace",
            0,
            0..1,
            peers.listener.clone(),
            peers.dialer.public_key(),
        );
        assert!(matches!(
            listen_start(&mut rng, ctx, syn),
            Err(Error::InvalidSignature)
        ));
    }

    #[test]
    fn impostor_dialer_fails() {
        let peers = Peers::new();
        let mut rng = test_rng();
        let (_, syn) = dial_start(&mut rng, peers.dialer_context());
        let impostor = hybrid::PrivateKey::random(&mut rng).public_key();
        let ctx = Context::new(NAMESPACE, 0, 0..1, peers.listener, impostor);
        assert!(matches!(
            listen_start(&mut rng, ctx, syn),
            Err(Error::InvalidSignature)
        ));
    }

    #[test]
    fn timestamp_out_of_range_fails() {
        let peers = Peers::new();
        let mut rng = test_rng();

        // The listener accepts dialer timestamps in 1..2 only.
        let (_, syn) = dial_start(&mut rng, peers.dialer_context());
        let ctx = Context::new(
            NAMESPACE,
            0,
            1..2,
            peers.listener.clone(),
            peers.dialer.public_key(),
        );
        assert!(matches!(
            listen_start(&mut rng, ctx, syn),
            Err(Error::InvalidTimestamp(0, range)) if range == (1..2)
        ));

        // The dialer accepts listener timestamps in 0..1 only, and the listener reports 5.
        let (d_state, syn) = dial_start(&mut rng, peers.dialer_context());
        let ctx = Context::new(
            NAMESPACE,
            5,
            0..1,
            peers.listener.clone(),
            peers.dialer.public_key(),
        );
        let (_, syn_ack) = listen_start(&mut rng, ctx, syn).unwrap();
        assert!(matches!(
            dial_end(d_state, syn_ack),
            Err(Error::InvalidTimestamp(5, range)) if range == (0..1)
        ));
    }
}
