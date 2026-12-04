//! Batched sender recovery for `eth_sendRawTransaction`.
//!
//! Each request hands its transaction's secp256k1 signature to one worker thread, which recovers
//! the signatures that arrive within a short window together with
//! [`tempo_ecrecover_batch::recover_batch`] (eight at a time on AVX-512 IFMA, about five times
//! less CPU per signature than libsecp256k1 one at a time). The request then recovers its
//! transaction with the usual code, which reaches the batch's answer through alloy's crypto
//! provider: [`SenderRecoveryBatcher::spawn`] installs one that returns the answer this thread
//! received when the signature and hash match it byte for byte, and runs libsecp256k1 otherwise.
//! So every check of every transaction type (EIP-2's low s, the Tempo signature kinds, the sender
//! cache) runs unchanged; only the libsecp256k1 call is replaced by its batched equal.

use alloy::consensus::crypto::{
    RecoveryError,
    backend::{CryptoProvider, install_default_provider},
};
use alloy_primitives::{Address, Signature};
use reth_tracing::tracing::{trace, warn};
use std::{
    cell::Cell,
    sync::{Arc, mpsc},
    thread,
    time::{Duration, Instant},
};
use tempo_ecrecover_batch::Input;
use tempo_primitives::{
    TempoTxEnvelope,
    transaction::{PrimitiveSignature, TempoSignature},
};
use tokio::sync::oneshot;

/// Longest wait for more requests after the first request of a batch.
const WINDOW: Duration = Duration::from_micros(250);
/// Most signatures recovered in one batch.
const MAX_BATCH: usize = 256;
/// Requests waiting for the worker; requests past it recover on their own thread.
const QUEUE: usize = 4096;

thread_local! {
    /// The batch's answer for the transaction this thread recovers now.
    static BATCHED: Cell<Option<Batched>> = const { Cell::new(None) };
}

/// A signature and the signer libsecp256k1 recovers from it (`None`: recovery fails).
#[derive(Debug, Clone, Copy)]
pub struct Batched {
    input: Input,
    signer: Option<Address>,
}

/// A recovery request for the worker.
struct Request {
    input: Input,
    reply: oneshot::Sender<Option<Address>>,
}

/// Handle to the sender recovery worker.
#[derive(Debug, Clone)]
pub struct SenderRecoveryBatcher {
    requests: mpsc::SyncSender<Request>,
}

impl SenderRecoveryBatcher {
    /// Installs the crypto provider and starts the worker thread, which exits once every handle
    /// is dropped. Returns `None` when the CPU lacks AVX-512 IFMA, another crypto provider is
    /// already installed or the thread cannot start.
    pub fn spawn() -> Option<Self> {
        if !tempo_ecrecover_batch::is_accelerated() {
            warn!(target: "rpc", "batched sender recovery needs AVX-512 IFMA, recovering one at a time");
            return None;
        }
        if install_default_provider(Arc::new(BatchedProvider)).is_err() {
            warn!(target: "rpc", "a crypto provider is already installed, recovering senders one at a time");
            return None;
        }
        let (requests, rx) = mpsc::sync_channel(QUEUE);
        match thread::Builder::new()
            .name("sender-recovery".into())
            .spawn(move || run(rx))
        {
            Ok(_) => Some(Self { requests }),
            Err(err) => {
                warn!(target: "rpc", %err, "failed to start the sender recovery thread");
                None
            }
        }
    }

    /// Recovers the secp256k1 signer of `transaction` in the next batch. Returns `None` for a
    /// transaction without a plain secp256k1 signature, or when the queue is full or the worker
    /// is gone; its recovery then runs one at a time.
    pub async fn recover(&self, transaction: &TempoTxEnvelope) -> Option<Batched> {
        let input = secp256k1_input(transaction)?;
        let (reply, signer) = oneshot::channel();
        self.requests.try_send(Request { input, reply }).ok()?;
        Some(Batched {
            input,
            signer: signer.await.ok()?,
        })
    }
}

/// Runs `f` with `batched` as the answer alloy's provider gives for its signature on this thread.
pub fn with_batched<T>(batched: Option<Batched>, f: impl FnOnce() -> T) -> T {
    // An answer left behind (when f panics) stays correct: it is libsecp256k1's result for those
    // exact bytes.
    BATCHED.set(batched);
    let out = f();
    BATCHED.set(None);
    out
}

/// The signature and hash that recovering `transaction`'s sender passes to alloy's provider, for
/// the transaction types whose sender is the plain secp256k1 signer.
fn secp256k1_input(transaction: &TempoTxEnvelope) -> Option<Input> {
    let (hash, signature): (_, &Signature) = match transaction {
        TempoTxEnvelope::Legacy(tx) => (tx.signature_hash(), tx.signature()),
        TempoTxEnvelope::Eip2930(tx) => (tx.signature_hash(), tx.signature()),
        TempoTxEnvelope::Eip1559(tx) => (tx.signature_hash(), tx.signature()),
        TempoTxEnvelope::Eip7702(tx) => (tx.signature_hash(), tx.signature()),
        TempoTxEnvelope::AA(tx) => match tx.signature() {
            TempoSignature::Primitive(PrimitiveSignature::Secp256k1(signature)) => {
                (tx.signature_hash(), signature)
            }
            _ => return None,
        },
    };
    // The layout alloy's recover_signer_unchecked hands the provider.
    let mut sig = [0u8; 65];
    sig[..32].copy_from_slice(&signature.r().to_be_bytes::<32>());
    sig[32..64].copy_from_slice(&signature.s().to_be_bytes::<32>());
    sig[64] = u8::from(signature.v());
    Some(Input { msg: hash.0, sig })
}

/// The worker: takes the first waiting request, then whatever arrives within `WINDOW` (up to
/// `MAX_BATCH`), recovers them together and answers each.
fn run(requests: mpsc::Receiver<Request>) {
    while let Ok(first) = requests.recv() {
        let mut batch = vec![first];
        let deadline = Instant::now() + WINDOW;
        while batch.len() < MAX_BATCH {
            let next = match requests.try_recv() {
                Ok(request) => Ok(request),
                Err(_) => requests.recv_timeout(deadline.saturating_duration_since(Instant::now())),
            };
            match next {
                Ok(request) => batch.push(request),
                Err(_) => break,
            }
        }
        metrics::histogram!("rpc_sender_recovery_batch_size").record(batch.len() as f64);
        let inputs: Vec<Input> = batch.iter().map(|request| request.input).collect();
        let keys = tempo_ecrecover_batch::recover_batch(&inputs);
        for (request, key) in batch.into_iter().zip(keys) {
            let signer = key.map(|key| Address::from_raw_public_key(&key));
            if request.reply.send(signer).is_err() {
                trace!(target: "rpc", "sender recovery request was dropped before its answer");
            }
        }
    }
}

/// alloy's crypto provider: the batched answer for this thread's signature, else the same
/// libsecp256k1 calls as alloy's own secp256k1 backend.
#[derive(Debug)]
struct BatchedProvider;

impl CryptoProvider for BatchedProvider {
    fn recover_signer_unchecked(
        &self,
        sig: &[u8; 65],
        msg: &[u8; 32],
    ) -> Result<Address, RecoveryError> {
        if let Some(batched) = BATCHED.get()
            && batched.input.sig == *sig
            && batched.input.msg == *msg
        {
            return batched.signer.ok_or_else(RecoveryError::new);
        }
        tempo_ecrecover_batch::recover(msg, sig)
            .map(|key| Address::from_raw_public_key(&key))
            .ok_or_else(RecoveryError::new)
    }

    fn verify_and_compute_signer_unchecked(
        &self,
        pubkey: &[u8; 65],
        sig: &[u8; 64],
        msg: &[u8; 32],
    ) -> Result<Address, RecoveryError> {
        let key = secp256k1::PublicKey::from_slice(pubkey).map_err(RecoveryError::from_source)?;
        let signature =
            secp256k1::ecdsa::Signature::from_compact(sig).map_err(RecoveryError::from_source)?;
        secp256k1::ecdsa::verify(&signature, secp256k1::Message::from_digest(*msg), &key)
            .map_err(RecoveryError::from_source)?;
        Ok(Address::from_raw_public_key(
            &key.serialize_uncompressed()[1..],
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::consensus::{
        SignableTransaction, TxEip1559, TxLegacy, crypto::secp256k1::sign_message,
        transaction::SignerRecoverable,
    };
    use alloy_primitives::{B256, U256};
    use std::sync::Once;
    use tempo_primitives::{AASigned, TempoTransaction, transaction::TEMPO_EXPIRING_NONCE_KEY};
    use test_case::test_case;

    const KEY: B256 = B256::repeat_byte(0x11);

    fn install() {
        static INSTALL: Once = Once::new();
        INSTALL.call_once(|| {
            assert!(install_default_provider(Arc::new(BatchedProvider)).is_ok());
        });
    }

    fn legacy() -> TempoTxEnvelope {
        let tx = TxLegacy {
            chain_id: Some(1),
            nonce: 3,
            gas_limit: 21_000,
            ..Default::default()
        };
        let signature = sign_message(KEY, tx.signature_hash()).expect("signs");
        TempoTxEnvelope::Legacy(tx.into_signed(signature))
    }

    fn eip1559() -> TempoTxEnvelope {
        let tx = TxEip1559 {
            chain_id: 1,
            nonce: 3,
            gas_limit: 21_000,
            ..Default::default()
        };
        let signature = sign_message(KEY, tx.signature_hash()).expect("signs");
        TempoTxEnvelope::Eip1559(tx.into_signed(signature))
    }

    fn aa(nonce_key: U256) -> TempoTxEnvelope {
        let tx = TempoTransaction {
            chain_id: 1,
            nonce_key,
            ..Default::default()
        };
        let signature = sign_message(KEY, tx.signature_hash()).expect("signs");
        TempoTxEnvelope::AA(AASigned::new_unhashed(
            tx,
            TempoSignature::Primitive(PrimitiveSignature::Secp256k1(signature)),
        ))
    }

    fn aa_2d() -> TempoTxEnvelope {
        aa(U256::from(5))
    }

    fn aa_expiring() -> TempoTxEnvelope {
        aa(TEMPO_EXPIRING_NONCE_KEY)
    }

    /// The batched answer reaches alloy's provider for each transaction type: a planted signer is
    /// returned, a planted failure fails, and without one libsecp256k1 recovers the real signer.
    #[test_case(legacy)]
    #[test_case(eip1559)]
    #[test_case(aa_2d)]
    #[test_case(aa_expiring)]
    fn recovery_takes_the_batched_answer(build: fn() -> TempoTxEnvelope) {
        install();
        let input = secp256k1_input(&build()).expect("secp256k1 signature");
        let signer = build().recover_signer().expect("valid signature");
        let planted = Address::repeat_byte(7);
        let batched = |signer| Some(Batched { input, signer });

        let got = with_batched(batched(Some(planted)), || build().recover_signer());
        assert_eq!(got.expect("planted signer"), planted);
        if let TempoTxEnvelope::AA(tx) = build() {
            let got = with_batched(batched(Some(planted)), || {
                tx.recover_signer_with_expiring_nonce_hash()
            });
            assert_eq!(got.expect("planted signer").0, planted);
        }
        assert!(with_batched(batched(None), || build().recover_signer()).is_err());
        let got = with_batched(None, || build().recover_signer());
        assert_eq!(got.expect("valid signature"), signer);
    }

    #[test]
    fn batcher_recovers_the_signer() {
        if !tempo_ecrecover_batch::is_accelerated() {
            return;
        }
        install();
        let (requests, rx) = mpsc::sync_channel(QUEUE);
        thread::spawn(move || run(rx));
        let batcher = SenderRecoveryBatcher { requests };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime");
        for build in [legacy, eip1559, aa_2d, aa_expiring] {
            let batched = runtime
                .block_on(batcher.recover(&build()))
                .expect("batched");
            assert_eq!(
                batched.signer,
                Some(build().recover_signer().expect("valid signature"))
            );
        }
    }
}
