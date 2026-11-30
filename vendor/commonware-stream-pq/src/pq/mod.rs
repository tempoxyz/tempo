//! Post-quantum hybrid SAKE (PQ-SAKE): a prototype [crate::Handshake] whose session keys stay
//! secret if either X25519 or HQC holds, and whose peers authenticate with both their identity
//! signature (Ed25519) and SLH-DSA.
//!
//! # Keys
//!
//! Each peer has, besides its identity signer:
//!
//! - an SLH-DSA key pair ([Sha2_128f] by default), co-signing its handshake transcripts, and
//! - a static HQC-128 key pair that peers encapsulate to.
//!
//! Public keys are published once, for example in a validator registry or genesis, and every peer
//! loads them into a [Directory] keyed by identity. Static encapsulation keys never cross the
//! wire; transcripts commit their 32-byte fingerprints.
//!
//! # Protocol
//!
//! Let `D` and `L` be the dialer and listener identities. After the cleartext identity prelude
//! that SAKE also sends, the peers exchange:
//!
//! ```text
//! Dialer                                                        Listener
//!   |-- Syn(t_D, X, E, C_L, sig_D, slh_D) ----------------------->|
//!   |<-- SynAck(t_L, Y, C_E, C_D, sig_L, slh_L, confirm_l2d) -----|
//!   |-- Ack(confirm_d2l) ------------------------------------------>|
//! ```
//!
//! - `X`, `Y`: ephemeral X25519 keys.
//! - `E`: the dialer's ephemeral HQC-128 encapsulation key; `C_E` encapsulates to it. This
//!   exchange gives post-quantum forward secrecy.
//! - `C_L`, `C_D`: HQC-128 encapsulations to the listener's and the dialer's static keys.
//!   Decapsulating them implicitly authenticates each peer, independently of signatures.
//! - `sig`, `slh`: identity and SLH-DSA signatures over the transcript so far. Both must verify.
//!
//! The transcript forks the application namespace with `_COMMONWARE_STREAM_PQ_SAKE_V0` and commits,
//! as separate packets: the HQC and SLH-DSA parameter set names, `t_D`, `L`, `D`, both SLH-DSA
//! public keys, both static HQC key fingerprints (listener first), then `X, E, C_L` (signed by the
//! dialer), then `t_L, Y, C_E, C_D` (signed by the listener), then the four shared secrets: X25519,
//! static HQC to listener, static HQC to dialer, ephemeral HQC. Confirmations and traffic keys
//! derive from that final transcript exactly as in SAKE and [crate::cups], so the session is secret
//! as long as any one of the four secrets is.
//!
//! # Security notes
//!
//! - Static KEM keys give no forward secrecy on their own: a later leak of both peers' static
//!   secret keys exposes `C_L` and `C_D`, but the session also depends on the ephemeral X25519
//!   and HQC secrets.
//! - As in SAKE, a valid `Syn` can be replayed within the timestamp window, which makes the listener
//!   sign again; a replay cannot finish the handshake.
//! - Signing and decapsulation run inline on the calling task.

mod keys;
mod protocol;

pub use keys::{
    Directory, HQC_CIPHERTEXT_BYTES, HQC_DECAPSULATION_KEY_BYTES, HQC_ENCAPSULATION_KEY_BYTES,
    HQC_NAME, HQC_SEED_BYTES, KemPublicKey, KemSecretKey, LocalKeys, PeerKeys, Sha2_128f,
    Sha2_128s, SlhDsa, devnet, kem_keypair,
};
pub use protocol::{Ack, Error, PqSake, Syn, SynAck};

#[cfg(test)]
mod tests;
