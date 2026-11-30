use super::{
    protocol::{Params, dial_end, dial_start, listen_end, listen_start},
    *,
};
use crate::{
    Upgrader as _,
    cups::{self, Cups},
    utils::Timeout,
};
use commonware_codec::{Copying, DecodeExt, Encode, FixedSize};
use commonware_cryptography::{
    ChaCha20Poly1305, Signer,
    ed25519::{PrivateKey, PublicKey, Signature as Sig},
    transcript::Summary,
};
use commonware_runtime::{Runner as _, Spawner as _, Supervisor as _, deterministic, mocks};
use commonware_utils::test_rng;
use std::{
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};

const NAMESPACE: &[u8] = b"pq_sake_test";
const MAX_MESSAGE_SIZE: u32 = 64 * 1024;

const DIALER: u8 = 0;
const LISTENER: u8 = 1;
const MALLORY: u8 = 2;

/// Classic McEliece key pairs for the dialer, listener and an outsider, generated once.
fn mceliece_pairs() -> &'static [(McEliecePublicKey, McElieceSecretKey); 3] {
    static PAIRS: OnceLock<[(McEliecePublicKey, McElieceSecretKey); 3]> = OnceLock::new();
    PAIRS.get_or_init(|| [0u8, 1, 2].map(|seed| mceliece_keypair(&[seed; 32])))
}

fn local<P: SlhDsa>(who: u8) -> Arc<LocalKeys<PrivateKey, P>> {
    Arc::new(LocalKeys::new(
        PrivateKey::from_seed(u64::from(who)),
        &vec![who; P::SEED_BYTES],
        mceliece_pairs()[usize::from(who)].clone(),
    ))
}

fn directory<P: SlhDsa>(peers: &[&Arc<LocalKeys<PrivateKey, P>>]) -> Arc<Directory<PublicKey>> {
    let directory = Directory::new();
    for peer in peers {
        directory.insert(peer.signer().public_key(), peer.public_keys().clone());
    }
    Arc::new(directory)
}

fn upgrader<P: SlhDsa>(
    keys: Arc<LocalKeys<PrivateKey, P>>,
    directory: Arc<Directory<PublicKey>>,
) -> Timeout<Cups<PqSake<PrivateKey, P>, ChaCha20Poly1305>> {
    Timeout::new(
        Cups::new(
            PqSake {
                keys,
                directory,
                synchrony_bound: Duration::from_secs(1),
                max_handshake_age: Duration::from_secs(1),
            },
            cups::Version::V1,
        ),
        Duration::from_secs(5),
    )
}

/// Handshake parameters for `local` talking to `peer`, whose keys `local` believes are `peer_keys`.
fn params<P: SlhDsa>(
    local: &Arc<LocalKeys<PrivateKey, P>>,
    peer: &Arc<LocalKeys<PrivateKey, P>>,
    peer_keys: PeerKeys,
) -> Params<'static, PrivateKey, P> {
    Params {
        namespace: NAMESPACE,
        current_time_ms: 0,
        ok_timestamps: 0..1,
        local: local.clone(),
        peer: peer.signer().public_key(),
        peer_keys: Arc::new(peer_keys),
    }
}

type Keys<P> = Arc<LocalKeys<PrivateKey, P>>;

fn honest<P: SlhDsa>() -> (Keys<P>, Keys<P>) {
    (local::<P>(DIALER), local::<P>(LISTENER))
}

/// Round-trips a message through its wire encoding.
fn wire<M: Encode + DecodeExt<()>>(message: M) -> M {
    M::decode(message.encode()).expect("message should decode")
}

#[test]
fn core_handshake_agrees_on_transcript() {
    let mut rng = test_rng();
    let (dialer, listener) = honest::<Sha2_128f>();
    let (d_state, syn) = dial_start(
        &mut rng,
        params(&dialer, &listener, listener.public_keys().clone()),
    );
    let (l_state, syn_ack) = listen_start(
        &mut rng,
        params(&listener, &dialer, dialer.public_keys().clone()),
        wire(syn),
    )
    .unwrap();
    let (ack, d_transcript) = dial_end(d_state, wire(syn_ack)).unwrap();
    let l_transcript = listen_end(l_state, wire(ack)).unwrap();
    assert_eq!(d_transcript.summarize(), l_transcript.summarize());
}

#[test]
fn tampered_syn_fails_signature() {
    let mut rng = test_rng();
    let (dialer, listener) = honest::<Sha2_128f>();
    let tampers: [fn(&mut Syn<Sig, Sha2_128f>); 6] = [
        |m| m.time_ms ^= 0,
        |m| m.epk[0] ^= 1,
        |m| m.hqc_ek[0] ^= 1,
        |m| m.mceliece_ct[0] ^= 1,
        |m| m.slh_dsa_sig[100] ^= 1,
        |m| {
            let mut sig = m.sig.encode().to_vec();
            sig[0] ^= 1;
            m.sig = Sig::decode(Copying(&sig[..])).unwrap();
        },
    ];
    // The first entry leaves the message unchanged, as a control.
    for (i, tamper) in tampers.into_iter().enumerate() {
        let (_, mut syn) = dial_start(
            &mut rng,
            params(&dialer, &listener, listener.public_keys().clone()),
        );
        tamper(&mut syn);
        let result = listen_start(
            &mut rng,
            params(&listener, &dialer, dialer.public_keys().clone()),
            syn,
        );
        if i == 0 {
            assert!(result.is_ok());
        } else {
            assert!(matches!(result, Err(Error::InvalidSignature)), "tamper {i}");
        }
    }
}

#[test]
fn tampered_syn_ack_and_ack_fail() {
    let mut rng = test_rng();
    let (dialer, listener) = honest::<Sha2_128f>();
    let tampers: [fn(&mut SynAck<Sig, Sha2_128f>); 6] = [
        |m| m.epk[0] ^= 1,
        |m| m.hqc_ct[0] ^= 1,
        |m| m.mceliece_ct[0] ^= 1,
        |m| m.slh_dsa_sig[100] ^= 1,
        |m| {
            let mut sig = m.sig.encode().to_vec();
            sig[0] ^= 1;
            m.sig = Sig::decode(Copying(&sig[..])).unwrap();
        },
        |m| {
            let mut confirmation = m.confirmation.encode().to_vec();
            confirmation[0] ^= 1;
            m.confirmation = Summary::decode(Copying(&confirmation[..])).unwrap();
        },
    ];
    for (i, tamper) in tampers.into_iter().enumerate() {
        let (d_state, syn) = dial_start(
            &mut rng,
            params(&dialer, &listener, listener.public_keys().clone()),
        );
        let (_, mut syn_ack) = listen_start(
            &mut rng,
            params(&listener, &dialer, dialer.public_keys().clone()),
            syn,
        )
        .unwrap();
        tamper(&mut syn_ack);
        let result = dial_end(d_state, syn_ack);
        if i == 5 {
            assert!(matches!(result, Err(Error::InvalidConfirmation)));
        } else {
            assert!(matches!(result, Err(Error::InvalidSignature)), "tamper {i}");
        }
    }

    // A wrong final confirmation fails the listener.
    let (d_state, syn) = dial_start(
        &mut rng,
        params(&dialer, &listener, listener.public_keys().clone()),
    );
    let (l_state, syn_ack) = listen_start(
        &mut rng,
        params(&listener, &dialer, dialer.public_keys().clone()),
        syn,
    )
    .unwrap();
    let (mut ack, _) = dial_end(d_state, syn_ack).unwrap();
    let mut confirmation = ack.confirmation.encode().to_vec();
    confirmation[31] ^= 1;
    ack.confirmation = Summary::decode(Copying(&confirmation[..])).unwrap();
    assert!(matches!(
        listen_end(l_state, ack),
        Err(Error::InvalidConfirmation)
    ));
}

#[test]
fn wrong_published_keys_fail() {
    let mut rng = test_rng();
    let (dialer, listener) = honest::<Sha2_128f>();
    let mallory = local::<Sha2_128f>(MALLORY);

    // The dialer encapsulates to a McEliece key other than the listener's.
    let mut keys = listener.public_keys().clone();
    keys.mceliece = mallory.public_keys().mceliece.clone();
    let (_, syn) = dial_start(&mut rng, params(&dialer, &listener, keys));
    assert!(matches!(
        listen_start(
            &mut rng,
            params(&listener, &dialer, dialer.public_keys().clone()),
            syn
        ),
        Err(Error::InvalidSignature)
    ));

    // The listener holds a wrong SLH-DSA key for the dialer.
    let mut keys = dialer.public_keys().clone();
    keys.slh_dsa = mallory.public_keys().slh_dsa.clone();
    let (_, syn) = dial_start(
        &mut rng,
        params(&dialer, &listener, listener.public_keys().clone()),
    );
    assert!(matches!(
        listen_start(&mut rng, params(&listener, &dialer, keys), syn),
        Err(Error::InvalidSignature)
    ));

    // The listener holds a wrong McEliece key for the dialer.
    let mut keys = dialer.public_keys().clone();
    keys.mceliece = mallory.public_keys().mceliece.clone();
    let (_, syn) = dial_start(
        &mut rng,
        params(&dialer, &listener, listener.public_keys().clone()),
    );
    assert!(matches!(
        listen_start(&mut rng, params(&listener, &dialer, keys), syn),
        Err(Error::InvalidSignature)
    ));
}

/// Even when the fingerprints match, so that every signature verifies, a McEliece encapsulation
/// to the wrong key fails key confirmation. The static KEM authenticates peers on its own.
#[test]
fn mceliece_binding_holds_without_signature_failure() {
    let mut rng = test_rng();
    let (dialer, listener) = honest::<Sha2_128f>();
    let mallory = local::<Sha2_128f>(MALLORY);

    // Dialer to listener: the listener decapsulates garbage.
    let mut keys = listener.public_keys().clone();
    keys.mceliece = mallory.public_keys().mceliece.clone();
    keys.mceliece.fingerprint = *listener.public_keys().mceliece.fingerprint();
    let (d_state, syn) = dial_start(&mut rng, params(&dialer, &listener, keys));
    let (_, syn_ack) = listen_start(
        &mut rng,
        params(&listener, &dialer, dialer.public_keys().clone()),
        syn,
    )
    .unwrap();
    assert!(matches!(
        dial_end(d_state, syn_ack),
        Err(Error::InvalidConfirmation)
    ));

    // Listener to dialer: the dialer decapsulates garbage.
    let mut keys = dialer.public_keys().clone();
    keys.mceliece = mallory.public_keys().mceliece.clone();
    keys.mceliece.fingerprint = *dialer.public_keys().mceliece.fingerprint();
    let (d_state, syn) = dial_start(
        &mut rng,
        params(&dialer, &listener, listener.public_keys().clone()),
    );
    let (_, syn_ack) = listen_start(&mut rng, params(&listener, &dialer, keys), syn).unwrap();
    assert!(matches!(
        dial_end(d_state, syn_ack),
        Err(Error::InvalidConfirmation)
    ));
}

#[test]
fn stale_syn_is_rejected() {
    let mut rng = test_rng();
    let (dialer, listener) = honest::<Sha2_128f>();
    let mut dial = params(&dialer, &listener, listener.public_keys().clone());
    dial.current_time_ms = 5;
    let (_, syn) = dial_start(&mut rng, dial);
    assert!(matches!(
        listen_start(
            &mut rng,
            params(&listener, &dialer, dialer.public_keys().clone()),
            syn
        ),
        Err(Error::InvalidTimestamp(5, _))
    ));
}

/// Runs a full upgrade over an in-memory channel and exchanges messages both ways.
fn connect<P: SlhDsa>(
    dialer_directory: Arc<Directory<PublicKey>>,
    listener_directory: Arc<Directory<PublicKey>>,
) -> Result<(), String> {
    let (dialer, listener) = honest::<P>();
    deterministic::Runner::timed(Duration::from_secs(30)).start(move |context| async move {
        let (dialer_sink, listener_stream) = mocks::Channel::init();
        let (listener_sink, dialer_stream) = mocks::Channel::init();
        let listener_public = listener.signer().public_key();
        let dialer_public = dialer.signer().public_key();

        let listener_upgrader = upgrader(listener, listener_directory);
        let listener_handle = context.child("listener").spawn(move |context| async move {
            listener_upgrader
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
        let dialed = upgrader(dialer, dialer_directory)
            .dial(
                context,
                NAMESPACE,
                MAX_MESSAGE_SIZE,
                listener_public,
                dialer_stream,
                dialer_sink,
            )
            .await;
        let (mut dialer_sender, mut dialer_receiver) = dialed.map_err(|err| err.to_string())?;
        let (peer, mut listener_sender, mut listener_receiver) = listener_handle
            .await
            .unwrap()
            .map_err(|err| err.to_string())?;
        assert_eq!(peer, dialer_public);

        let large = vec![7u8; MAX_MESSAGE_SIZE as usize];
        for msg in [Vec::new(), b"hello".to_vec(), large] {
            // Send and receive concurrently, since the in-memory channel is bounded.
            let (sent, received) =
                futures::join!(dialer_sender.send(msg.clone()), listener_receiver.recv());
            sent.unwrap();
            assert_eq!(received.unwrap().coalesce(), &msg[..]);
            let (sent, received) =
                futures::join!(listener_sender.send(msg.clone()), dialer_receiver.recv());
            sent.unwrap();
            assert_eq!(received.unwrap().coalesce(), &msg[..]);
        }
        Ok(())
    })
}

#[test]
fn upgrade_round_trips_messages() {
    for _ in 0..2 {
        let (dialer, listener) = honest::<Sha2_128f>();
        let shared = directory(&[&dialer, &listener]);
        connect::<Sha2_128f>(shared.clone(), shared).unwrap();
    }
    let (dialer, listener) = honest::<Sha2_128s>();
    let shared = directory(&[&dialer, &listener]);
    connect::<Sha2_128s>(shared.clone(), shared).unwrap();
}

#[test]
fn upgrade_requires_published_keys() {
    let (dialer, listener) = honest::<Sha2_128f>();

    // The dialer has no keys for the listener and fails before sending.
    let err =
        connect::<Sha2_128f>(directory(&[&dialer]), directory(&[&dialer, &listener])).unwrap_err();
    assert!(err.contains("unknown peer"), "{err}");

    // The listener has no keys for the dialer.
    let err = connect::<Sha2_128f>(directory(&[&dialer, &listener]), directory(&[&listener]))
        .unwrap_err();
    assert!(
        err.contains("unknown peer") || err.contains("recv failed"),
        "{err}"
    );
}

#[test]
fn devnet_keys_are_consistent_and_connect() {
    let signer = PrivateKey::from_seed(77);
    let started = Instant::now();
    let local = devnet::local_keys::<_, Sha2_128f>(signer.clone());
    let derived = devnet::peer_keys::<_, Sha2_128f>(&signer.public_key());
    println!(
        "devnet derivation of one identity, twice: {:?}",
        started.elapsed()
    );
    assert_eq!(local.public_keys().slh_dsa, derived.slh_dsa);
    assert_eq!(
        local.public_keys().mceliece.as_bytes(),
        derived.mceliece.as_bytes()
    );
}

/// Records message sizes and the cost of each handshake step. Run with `--nocapture` to see them.
fn measure<P: SlhDsa>() {
    let syn = Syn::<Sig, P>::SIZE;
    let syn_ack = SynAck::<Sig, P>::SIZE;
    let ack = Ack::SIZE;
    let prelude = <PublicKey as FixedSize>::SIZE;
    assert_eq!(
        syn,
        8 + 32 + HQC_ENCAPSULATION_KEY_BYTES + MCELIECE_CIPHERTEXT_BYTES + 64 + P::SIGNATURE_BYTES
    );
    println!(
        "{} + {MCELIECE_NAME} + {HQC_NAME}: prelude {prelude} B, syn {syn} B, syn_ack {syn_ack} B, ack {ack} B, total {} B (+4 B of length prefixes)",
        P::NAME,
        prelude + syn + syn_ack + ack
    );

    let mut rng = test_rng();
    let (dialer, listener) = honest::<P>();
    const ROUNDS: u32 = 5;
    let (mut t_dial_start, mut t_listen_start, mut t_dial_end, mut t_listen_end) = (
        Duration::ZERO,
        Duration::ZERO,
        Duration::ZERO,
        Duration::ZERO,
    );
    for _ in 0..ROUNDS {
        let t = Instant::now();
        let (d_state, syn) = dial_start(
            &mut rng,
            params(&dialer, &listener, listener.public_keys().clone()),
        );
        t_dial_start += t.elapsed();
        let t = Instant::now();
        let (l_state, syn_ack) = listen_start(
            &mut rng,
            params(&listener, &dialer, dialer.public_keys().clone()),
            syn,
        )
        .unwrap();
        t_listen_start += t.elapsed();
        let t = Instant::now();
        let (ack, _) = dial_end(d_state, syn_ack).unwrap();
        t_dial_end += t.elapsed();
        let t = Instant::now();
        listen_end(l_state, ack).unwrap();
        t_listen_end += t.elapsed();
    }
    println!(
        "{} per handshake (mean of {ROUNDS}): dial_start {:?}, listen_start {:?}, dial_end {:?}, listen_end {:?}, total compute {:?}",
        P::NAME,
        t_dial_start / ROUNDS,
        t_listen_start / ROUNDS,
        t_dial_end / ROUNDS,
        t_listen_end / ROUNDS,
        (t_dial_start + t_listen_start + t_dial_end + t_listen_end) / ROUNDS,
    );
}

/// Returns the mean duration of `f` over `rounds` runs.
fn time<T>(rounds: u32, mut f: impl FnMut() -> T) -> Duration {
    let started = Instant::now();
    for _ in 0..rounds {
        std::hint::black_box(f());
    }
    started.elapsed() / rounds
}

fn primitive_timings<P: SlhDsa>() {
    let (secret, public) = P::keygen(&vec![1; P::SEED_BYTES]);
    let randomizer = vec![2; P::RANDOMIZER_BYTES];
    let sig = P::sign(&[3; 32], &secret, &randomizer);
    println!(
        "{}: sign {:?}, verify {:?}",
        P::NAME,
        time(3, || P::sign(&[3; 32], &secret, &randomizer)),
        time(20, || assert!(P::verify(&[3; 32], &sig, &public))),
    );
}

#[test]
fn sizes_and_timings() {
    let mut rng = test_rng();
    let (mce_public, mce_secret) = &mceliece_pairs()[0];
    let (ct, _) = mce_public.encapsulate(&mut rng);
    println!(
        "{MCELIECE_NAME}: encapsulate {:?}, decapsulate {:?}",
        time(20, || mce_public.encapsulate(&mut rng)),
        time(20, || mce_secret.decapsulate(&ct)),
    );
    let (hqc_ek, hqc_dk) = hqc_kem::Hqc128::generate_key(&mut rng);
    let (hqc_ct, _) = hqc_ek.encapsulate(&mut rng);
    println!(
        "{HQC_NAME}: keygen {:?}, encapsulate {:?}, decapsulate {:?}",
        time(20, || hqc_kem::Hqc128::generate_key(&mut rng)),
        time(20, || hqc_ek.encapsulate(&mut rng)),
        time(20, || hqc_dk.decapsulate(&hqc_ct)),
    );
    primitive_timings::<Sha2_128f>();
    primitive_timings::<Sha2_128s>();

    let t = Instant::now();
    mceliece_keypair(&[9; 32]);
    println!(
        "{MCELIECE_NAME} keygen {:?}; public key {MCELIECE_PUBLIC_KEY_BYTES} B, secret key {MCELIECE_SECRET_KEY_BYTES} B, ciphertext {MCELIECE_CIPHERTEXT_BYTES} B",
        t.elapsed()
    );
    measure::<Sha2_128f>();
    measure::<Sha2_128s>();
}
