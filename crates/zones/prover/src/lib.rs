//! Versioned request protocol for the Tempo Zone prover service.

pub mod attested_transport;
mod chainspec;
mod connection;
mod protocol;

pub use chainspec::{TrustedChainSpecError, TrustedChainSpecs};
pub use connection::{ProverConnection, ProverConnectionError, request_error_response};
pub use protocol::{
    ErrorCode, GenesisRequest, GenesisResponse, NITRO_VERIFIER_CONFIG_V1,
    NITRO_VERIFIER_CONFIG_V1_HASH, NO_PROOF_FALLBACK_VERIFIER, NO_PROOF_FALLBACK_VERIFIER_HASH,
    NitroBatchAttestation, NitroGenesisAttestation, PROTOCOL_VERSION, ProofBundle, ProverRequest,
    ProverResponse, VerifierMode, VerifierModeError, VerifyRequest, VerifyResponse,
    nitro_batch_attestation_hash, nitro_genesis_attestation_hash,
};

/// Default encoded request limit, also used to derive the CBOR value-count limit.
pub const DEFAULT_MAX_REQUEST_BYTES: usize = 2 * 1024 * 1024 * 1024;
