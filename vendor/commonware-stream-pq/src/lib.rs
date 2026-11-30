//! Exchange messages over arbitrary transport.
//!
//! # Status
//!
//! Stability varies by primitive. See [README](https://github.com/commonwarexyz/monorepo#stability) for details.

#![doc(
    html_logo_url = "https://commonware.xyz/imgs/rustdoc_logo.svg",
    html_favicon_url = "https://commonware.xyz/favicon.ico"
)]

commonware_macros::stability_scope!(BETA {
    use commonware_cryptography::transcript::Transcript;
    use commonware_runtime::{Clock, IoBufs, Sink, Stream};
    use rand_core::CryptoRng;
    use std::{error::Error, future::Future};

    pub mod cups;
    pub mod pq;
    pub mod sake;
    pub mod utils;

    /// [CUPS](cups::Cups) running a [SAKE](sake::Sake) handshake with cipher `C`.
    pub type SakeCups<S, C> = cups::Cups<sake::Sake<S>, C>;

    /// [CUPS](cups::Cups) running a post-quantum hybrid [PQ-SAKE](pq::PqSake) handshake with
    /// cipher `C` and SLH-DSA parameter set `P`.
    pub type PqSakeCups<S, C, P = pq::Sha2_128f> = cups::Cups<pq::PqSake<S, P>, C>;

    /// Authenticates a raw connection and upgrades it to an ordered message stream.
    ///
    /// Implementations must authenticate each peer's declared identity and bind the supplied
    /// application namespace, both peer identities, and both message directions to the established
    /// session. The returned sender and receiver must preserve message boundaries and protect message
    /// integrity. Confidentiality depends on the implementation. A successful dial must authenticate
    /// the expected peer. A listen may succeed only if the bouncer returns `true` for the same
    /// authenticated peer that is returned.
    ///
    /// `max_message_size` sets the plaintext message limit for the returned streams. Callers must
    /// supply a limit no greater than [`Self::MAX_SIZE`]. Implementations must reject larger outbound
    /// messages and enforce the limit before allocating for an inbound message. Protocol overhead
    /// does not count toward this limit.
    ///
    /// Callers must enforce a deadline, for example with [utils::Timeout]. Dropping a [Self::dial]
    /// or [Self::listen] future cancels the attempt, and implementations must release the
    /// underlying connection.
    pub trait Upgrader: Clone + Send + Sync + 'static {
        /// Largest plaintext message supported by the established streams, in bytes.
        const MAX_SIZE: u32;

        /// Public key identifying an authenticated peer.
        type PublicKey;

        /// Error returned when authentication or stream setup fails.
        type Error: Error + Send + Sync + 'static;

        /// Sender returned for a connection using raw stream `I` and sink `O`.
        type Sender<I: Stream, O: Sink>: Sender;

        /// Receiver returned for a connection using raw stream `I` and sink `O`.
        type Receiver<I: Stream, O: Sink>: Receiver;

        /// Returns the local authenticated identity.
        ///
        /// The identity must remain stable across attempts and clones of this upgrader.
        fn public_key(&self) -> Self::PublicKey;

        /// Authenticates an outbound connection to `peer`.
        ///
        /// # Panics
        ///
        /// Implementations may panic if `max_message_size` exceeds [`Self::MAX_SIZE`].
        #[allow(clippy::type_complexity)]
        fn dial<C, I, O>(
            self,
            context: C,
            namespace: &[u8],
            max_message_size: u32,
            peer: Self::PublicKey,
            stream: I,
            sink: O,
        ) -> impl Future<Output = Result<(Self::Sender<I, O>, Self::Receiver<I, O>), Self::Error>> + Send
        where
            C: Clock + CryptoRng,
            I: Stream,
            O: Sink;

        /// Authenticates an inbound connection accepted by `bouncer`.
        ///
        /// The bouncer may receive an unverified identity claim before authentication completes.
        /// Accepting this claim permits authentication to continue. Only a successful listen
        /// proves the returned peer's identity.
        ///
        /// # Panics
        ///
        /// Implementations may panic if `max_message_size` exceeds [`Self::MAX_SIZE`].
        #[allow(clippy::type_complexity)]
        fn listen<C, I, O, B, F>(
            self,
            context: C,
            namespace: &[u8],
            max_message_size: u32,
            bouncer: B,
            stream: I,
            sink: O,
        ) -> impl Future<
            Output = Result<
                (Self::PublicKey, Self::Sender<I, O>, Self::Receiver<I, O>),
                Self::Error,
            >,
        > + Send
        where
            C: Clock + CryptoRng,
            I: Stream,
            O: Sink,
            B: FnOnce(Self::PublicKey) -> F + Send,
            F: Future<Output = bool> + Send;
    }

    /// Sends ordered, authenticated messages on an established connection.
    ///
    /// Each send preserves its message boundary. After an I/O error or cancellation,
    /// callers must discard the connection because a message may have been partially sent.
    pub trait Sender: Send + 'static {
        /// Error returned when sending a message fails.
        type Error: Error + Send + Sync + 'static;

        /// Sends one message, rejecting messages larger than the connection's limit.
        fn send(
            &mut self,
            message: impl Into<IoBufs> + Send,
        ) -> impl Future<Output = Result<(), Self::Error>> + Send;

        /// Sends messages in order, preserving each message's boundary.
        ///
        /// An empty batch succeeds without sending data.
        fn send_many<I>(&mut self, messages: I) -> impl Future<Output = Result<(), Self::Error>> + Send
        where
            I: IntoIterator + Send,
            I::Item: Into<IoBufs> + Send,
            I::IntoIter: Send,
        {
            async move {
                for message in messages {
                    self.send(message).await?;
                }
                Ok(())
            }
        }
    }

    /// Receives ordered, authenticated messages on an established connection.
    ///
    /// Implementations must bound allocation by the connection's message-size limit.
    /// After an error or cancellation, callers must discard the connection because a
    /// message may have been partially consumed.
    pub trait Receiver: Send + 'static {
        /// Error returned when receiving a message fails.
        type Error: Error + Send + Sync + 'static;

        /// Receives one complete message within the connection's size limit.
        fn recv(&mut self) -> impl Future<Output = Result<IoBufs, Self::Error>> + Send;
    }

    /// Authenticates a raw connection and agrees on a secret [Transcript].
    ///
    /// Let `D` and `L` be the identities authenticated for the dialer and the listener. A
    /// successful handshake returns the same transcript `T` to both peers, where:
    ///
    /// 1. `T` commits to `namespace`, to `D` as dialer, and to `L` as listener.
    /// 2. `T` is fresh for each handshake and unpredictable to any party other than `D` and `L`.
    /// 3. Each peer returns `T` only after verifying that the other peer holds `T`.
    ///
    /// A dial to `peer` succeeds only if `L` is `peer`. A listen succeeds only if `bouncer`
    /// returns `true` for `D`, and returns `D`.
    ///
    /// Implementations must not read from `stream` beyond the final handshake message. Callers
    /// must enforce a deadline. Dropping the returned future cancels the attempt.
    pub trait Handshake: Clone + Send + Sync + 'static {
        /// Public key identifying an authenticated peer.
        type PublicKey: Send;

        /// Error returned when authentication fails.
        type Error: Error + Send + Sync + 'static;

        /// Returns the local authenticated identity.
        ///
        /// The identity must remain stable across attempts and clones of this handshake.
        fn public_key(&self) -> Self::PublicKey;

        /// Authenticates an outbound connection to `peer` and returns its secret transcript.
        fn dial<E, I, O>(
            self,
            context: E,
            namespace: &[u8],
            peer: Self::PublicKey,
            stream: &mut I,
            sink: &mut O,
        ) -> impl Future<Output = Result<Transcript, Self::Error>> + Send
        where
            E: Clock + CryptoRng,
            I: Stream,
            O: Sink;

        /// Authenticates an inbound connection accepted by `bouncer` and returns the peer with the
        /// secret transcript.
        ///
        /// The bouncer may receive an unverified identity claim before authentication completes.
        /// Accepting this claim permits authentication to continue. Only a successful handshake
        /// proves the returned peer's identity.
        fn listen<E, I, O, B, F>(
            self,
            context: E,
            namespace: &[u8],
            bouncer: B,
            stream: &mut I,
            sink: &mut O,
        ) -> impl Future<Output = Result<(Self::PublicKey, Transcript), Self::Error>> + Send
        where
            E: Clock + CryptoRng,
            I: Stream,
            O: Sink,
            B: FnOnce(Self::PublicKey) -> F + Send,
            F: Future<Output = bool> + Send;
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::utils::{Timeout, TimeoutError};
        use commonware_runtime::{Runner as _, Supervisor as _, deterministic, mocks};
        use commonware_utils::sync::Mutex;
        use futures::{FutureExt as _, future::Either};
        use std::{
            convert::Infallible,
            future,
            marker::PhantomData,
            rc::Rc,
            sync::{
                Arc,
                atomic::{AtomicBool, Ordering},
            },
            time::Duration,
        };

        struct OpaqueIdentity(PhantomData<Rc<()>>);

        struct Session<I, O> {
            _stream: I,
            _sink: O,
        }

        struct SharedHalf<I, O> {
            _session: Arc<Session<I, O>>,
        }

        impl<I: Stream, O: Sink> Sender for SharedHalf<I, O> {
            type Error = Infallible;

            fn send(
                &mut self,
                _message: impl Into<IoBufs> + Send,
            ) -> impl Future<Output = Result<(), Self::Error>> + Send {
                future::pending()
            }
        }

        impl<I: Stream, O: Sink> Receiver for SharedHalf<I, O> {
            type Error = Infallible;

            fn recv(&mut self) -> impl Future<Output = Result<IoBufs, Self::Error>> + Send {
                future::pending()
            }
        }

        #[derive(Clone, Copy, Debug)]
        enum Outcome {
            Success,
            Error,
            Pending,
        }

        #[derive(Debug, thiserror::Error)]
        #[error("authentication rejected")]
        struct Rejected;

        #[derive(Clone, Debug, PartialEq, Eq)]
        struct HandshakeParameters {
            namespace: Vec<u8>,
            max_message_size: u32,
        }

        #[derive(Clone)]
        struct OpaqueHandshake {
            outcome: Outcome,
            received: Arc<Mutex<Vec<HandshakeParameters>>>,
        }

        impl OpaqueHandshake {
            fn new(outcome: Outcome) -> Self {
                Self {
                    outcome,
                    received: Arc::default(),
                }
            }

            async fn establish<I: Stream, O: Sink>(
                self,
                stream: I,
                sink: O,
            ) -> Result<(SharedHalf<I, O>, SharedHalf<I, O>), Rejected> {
                if matches!(self.outcome, Outcome::Pending) {
                    future::pending::<()>().await;
                }
                if matches!(self.outcome, Outcome::Error) {
                    return Err(Rejected);
                }
                let session = Arc::new(Session {
                    _stream: stream,
                    _sink: sink,
                });
                Ok((
                    SharedHalf {
                        _session: session.clone(),
                    },
                    SharedHalf { _session: session },
                ))
            }
        }

        impl Upgrader for OpaqueHandshake {
            const MAX_SIZE: u32 = u32::MAX;

            type PublicKey = OpaqueIdentity;
            type Error = Rejected;
            type Sender<I: Stream, O: Sink> = SharedHalf<I, O>;
            type Receiver<I: Stream, O: Sink> = SharedHalf<I, O>;

            fn public_key(&self) -> Self::PublicKey {
                OpaqueIdentity(PhantomData)
            }

            fn dial<C, I, O>(
                self,
                _context: C,
                namespace: &[u8],
                max_message_size: u32,
                _peer: Self::PublicKey,
                stream: I,
                sink: O,
            ) -> impl Future<Output = Result<(Self::Sender<I, O>, Self::Receiver<I, O>), Self::Error>> + Send
            where
                C: Clock + CryptoRng,
                I: Stream,
                O: Sink,
            {
                self.received.lock().push(HandshakeParameters {
                    namespace: namespace.to_vec(),
                    max_message_size,
                });
                self.establish(stream, sink)
            }

            fn listen<C, I, O, B, F>(
                self,
                _context: C,
                namespace: &[u8],
                max_message_size: u32,
                bouncer: B,
                stream: I,
                sink: O,
            ) -> impl Future<
                Output = Result<
                    (Self::PublicKey, Self::Sender<I, O>, Self::Receiver<I, O>),
                    Self::Error,
                >,
            > + Send
            where
                C: Clock + CryptoRng,
                I: Stream,
                O: Sink,
                B: FnOnce(Self::PublicKey) -> F + Send,
                F: Future<Output = bool> + Send,
            {
                self.received.lock().push(HandshakeParameters {
                    namespace: namespace.to_vec(),
                    max_message_size,
                });
                let accepted = bouncer(self.public_key());
                async move {
                    if !accepted.await {
                        return Err(Rejected);
                    }
                    let (sender, receiver) = self.establish(stream, sink).await?;
                    Ok((OpaqueIdentity(PhantomData), sender, receiver))
                }
            }
        }

        /// Checks that [Timeout] dial and listen futures remain Send when the handshake's identity
        /// is not Send and its halves share one session, and that each call forwards its namespace
        /// and maximum message size.
        #[test]
        fn handshake_supports_opaque_identity_and_shared_session() {
            fn assert_send<T: Send>(_: T) {}

            deterministic::Runner::default().start(|context| async move {
                for (namespace, max_message_size) in [
                    (vec![1, 2, 3], 1),
                    (b"configured".to_vec(), OpaqueHandshake::MAX_SIZE),
                ] {
                    let handshake = OpaqueHandshake::new(Outcome::Success);
                    let received = handshake.received.clone();
                    let handshake = Timeout::new(handshake, Duration::from_secs(1));
                    let _: OpaqueIdentity = handshake.public_key();

                    // Reuse one handshake for multiple connections in each direction.
                    for _ in 0..2 {
                        let (sink, stream) = mocks::Channel::init();
                        assert_send(handshake.clone().dial(
                            context.child("dialer"),
                            &namespace,
                            max_message_size,
                            OpaqueIdentity(PhantomData),
                            stream,
                            sink,
                        ));
                        let (sink, stream) = mocks::Channel::init();
                        let accepted = true;
                        assert_send(handshake.clone().listen(
                            context.child("listener"),
                            &namespace,
                            max_message_size,
                            |_| async { accepted },
                            stream,
                            sink,
                        ));
                    }
                    assert_eq!(
                        *received.lock(),
                        vec![HandshakeParameters {
                            namespace,
                            max_message_size,
                        }; 4]
                    );
                }
            });
        }

        /// Starts the handshake deadline at the dial or listen call and releases the connection once
        /// the attempt expires.
        #[test]
        fn handshake_starts_timeout_when_called() {
            for dialer in [false, true] {
                deterministic::Runner::timed(Duration::from_secs(1)).start(|context| async move {
                    let (sink, mut peer_stream) = mocks::Channel::init();
                    let (mut peer_sink, stream) = mocks::Channel::init();
                    let handshake =
                        Timeout::new(OpaqueHandshake::new(Outcome::Pending), Duration::from_millis(50));
                    let attempt = if dialer {
                        Either::Left(handshake.dial(
                            context.child("handshake"),
                            b"timeout",
                            1,
                            OpaqueIdentity(PhantomData),
                            stream,
                            sink,
                        ))
                    } else {
                        Either::Right(
                            handshake
                                .listen(
                                    context.child("handshake"),
                                    b"timeout",
                                    1,
                                    |_| async { true },
                                    stream,
                                    sink,
                                )
                                .map(|result| result.map(|(_, sender, receiver)| (sender, receiver))),
                        )
                    };
                    let mut attempt = Box::pin(attempt);

                    // An unpolled attempt expires relative to the method call.
                    context.sleep(Duration::from_millis(100)).await;
                    assert!(matches!(
                        futures::poll!(attempt.as_mut()),
                        std::task::Poll::Ready(Err(TimeoutError::Timeout))
                    ));
                    drop(attempt);
                    assert!(peer_sink.send(&b"x"[..]).await.is_err());
                    assert!(peer_stream.recv(1).await.is_err());
                });
            }
        }

        #[test]
        fn timeout_preserves_results_and_releases_connections() {
            for dialer in [false, true] {
                for outcome in [Outcome::Success, Outcome::Error, Outcome::Pending] {
                    for duration in [Duration::ZERO, Duration::from_millis(50)] {
                        deterministic::Runner::timed(Duration::from_secs(1)).start(
                            |context| async move {
                                let (sink, mut peer_stream) = mocks::Channel::init();
                                let (mut peer_sink, stream) = mocks::Channel::init();
                                let handshake = Timeout::new(OpaqueHandshake::new(outcome), duration);
                                let start = context.current();
                                let result = if dialer {
                                    handshake
                                        .dial(
                                            context.child("handshake"),
                                            b"timeout",
                                            1,
                                            OpaqueIdentity(PhantomData),
                                            stream,
                                            sink,
                                        )
                                        .await
                                } else {
                                    handshake
                                        .listen(
                                            context.child("handshake"),
                                            b"timeout",
                                            1,
                                            |_| async { true },
                                            stream,
                                            sink,
                                        )
                                        .await
                                        .map(|(_, sender, receiver)| (sender, receiver))
                                };
                                match outcome {
                                    Outcome::Success => assert!(result.is_ok()),
                                    Outcome::Error => assert!(matches!(
                                        result,
                                        Err(TimeoutError::Upgrade(Rejected))
                                    )),
                                    Outcome::Pending => {
                                        assert!(matches!(result, Err(TimeoutError::Timeout)));
                                        let elapsed = context.current().duration_since(start).unwrap();
                                        assert!(
                                            elapsed >= duration
                                                && elapsed < duration + Duration::from_millis(1)
                                        );
                                    }
                                }
                                drop(result);
                                assert!(peer_sink.send(&b"x"[..]).await.is_err());
                                assert!(peer_stream.recv(1).await.is_err());
                            },
                        );
                    }
                }
            }
        }

        #[test]
        fn timeout_cancels_pending_admission() {
            struct Admission(Arc<AtomicBool>);
            impl Drop for Admission {
                fn drop(&mut self) {
                    self.0.store(true, Ordering::Relaxed);
                }
            }

            for cancel in [false, true] {
                deterministic::Runner::timed(Duration::from_secs(1)).start(|context| async move {
                    let (sink, mut peer_stream) = mocks::Channel::init();
                    let (mut peer_sink, stream) = mocks::Channel::init();
                    let dropped = Arc::new(AtomicBool::new(false));
                    let admission = Admission(dropped.clone());
                    let handshake =
                        Timeout::new(OpaqueHandshake::new(Outcome::Success), Duration::from_millis(50));
                    let mut attempt = Box::pin(handshake.listen(
                        context,
                        b"timeout",
                        1,
                        |_| async move {
                            future::pending::<()>().await;
                            drop(admission);
                            true
                        },
                        stream,
                        sink,
                    ));
                    assert!(futures::poll!(attempt.as_mut()).is_pending());
                    assert!(!dropped.load(Ordering::Relaxed));
                    if cancel {
                        drop(attempt);
                    } else {
                        assert!(matches!(attempt.await, Err(TimeoutError::Timeout)));
                    }
                    assert!(dropped.load(Ordering::Relaxed));
                    assert!(peer_sink.send(&b"x"[..]).await.is_err());
                    assert!(peer_stream.recv(1).await.is_err());
                });
            }
        }
    }
});
