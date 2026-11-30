//! Post-quantum hybrid SAKE (PQ-SAKE): a prototype [crate::Handshake] whose session keys stay
//! secret if any one of X25519, Classic McEliece or HQC holds, and whose peers authenticate with
//! both their identity signature (Ed25519) and SLH-DSA.
//!
//! # Keys
//!
//! Each peer has, besides its identity signer:
//!
//! - an SLH-DSA key pair ([Sha2_128f] by default), co-signing its handshake transcripts, and
//! - a static Classic McEliece key pair (`mceliece460896`) that peers encapsulate to.
//!
//! Public keys are published once, for example in a validator registry or genesis, and every peer
//! loads them into a [Directory] keyed by identity. The McEliece public key (524,160 bytes) never
//! crosses the wire; transcripts commit its 32-byte fingerprint.
//!
//! # Protocol
//!
//! Let `D` and `L` be the dialer and listener identities. After the cleartext identity prelude
//! that SAKE also sends, the peers exchange:
//!
//! ```text
//! Dialer                                                        Listener
//!   |-- Syn(t_D, X, E_hqc, C_L, sig_D, slh_D) ------------------->|
//!   |<-- SynAck(t_L, Y, C_hqc, C_D, sig_L, slh_L, confirm_l2d) ---|
//!   |-- Ack(confirm_d2l) ------------------------------------------>|
//! ```
//!
//! - `X`, `Y`: ephemeral X25519 keys.
//! - `E_hqc`: the dialer's ephemeral HQC-128 encapsulation key; `C_hqc` encapsulates to it. This
//!   exchange gives post-quantum forward secrecy.
//! - `C_L`, `C_D`: Classic McEliece encapsulations to the listener's and the dialer's static keys.
//!   Decapsulating them implicitly authenticates each peer, independently of signatures.
//! - `sig`, `slh`: identity and SLH-DSA signatures over the transcript so far. Both must verify.
//!
//! The transcript forks the application namespace with `_COMMONWARE_STREAM_PQ_SAKE_V0` and commits,
//! as separate packets: the McEliece, HQC and SLH-DSA parameter set names, `t_D`, `L`, `D`, both
//! SLH-DSA public keys, both McEliece fingerprints (listener first), then `X, E_hqc, C_L` (signed by
//! the dialer), then `t_L, Y, C_hqc, C_D` (signed by the listener), then the four shared secrets:
//! X25519, McEliece to listener, McEliece to dialer, HQC. Confirmations and traffic keys derive from
//! that final transcript exactly as in SAKE and [crate::cups], so the session is secret as long as
//! any one of the four secrets is.
//!
//! # Security notes
//!
//! - Static McEliece keys give no forward secrecy on their own: a later leak of both peers' McEliece
//!   secret keys exposes `C_L` and `C_D`, but the session also depends on the ephemeral X25519 and
//!   HQC secrets.
//! - As in SAKE, a valid `Syn` can be replayed within the timestamp window, which makes the listener
//!   sign again; a replay cannot finish the handshake.
//! - Signing and decapsulation run inline on the calling task.

mod keys;
mod protocol;

pub use keys::{
    Directory, HQC_CIPHERTEXT_BYTES, HQC_ENCAPSULATION_KEY_BYTES, HQC_NAME, LocalKeys,
    MCELIECE_CIPHERTEXT_BYTES, MCELIECE_NAME, MCELIECE_PUBLIC_KEY_BYTES, MCELIECE_SECRET_KEY_BYTES,
    McEliecePublicKey, McElieceSecretKey, PeerKeys, Sha2_128f, Sha2_128s, SlhDsa, devnet,
    mceliece_keypair,
};
pub use protocol::{Ack, Error, PqSake, Syn, SynAck};

#[cfg(test)]
mod tests;
