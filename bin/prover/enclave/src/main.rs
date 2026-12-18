//! AWS Nitro Enclave service for verifying Tempo Zone state transition proofs.

use std::{
    future::Future,
    io,
    path::PathBuf,
    process::ExitCode,
    sync::Arc,
    time::{Duration, Instant},
};

use alloy_genesis::Genesis;
use clap::{Args, Parser};
use tempo_chainspec::TempoChainSpec;
use tokio::net::TcpListener;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;
use zone_chainspec::ZoneChainSpec;
use zone_primitives::constants::zone_chain_id;
use zone_prover::{
    DEFAULT_MAX_REQUEST_BYTES, ErrorCode, GenesisRequest, GenesisResponse,
    NITRO_VERIFIER_CONFIG_V1, PROTOCOL_VERSION, ProofBundle, ProverConnection, ProverRequest,
    ProverResponse, TrustedChainSpecs, VerifyRequest, VerifyResponse,
    attested_transport::AttestedServer, nitro_batch_attestation_hash,
    nitro_genesis_attestation_hash, request_error_response,
};
use zone_spf::{BatchOutput, HistoryItem, HistoryReplay, SpfConfig, prove_zone_batch};

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::builder()
                .with_default_directive(tracing::Level::INFO.into())
                .from_env_lossy(),
        )
        .with_writer(std::io::stderr)
        .init();

    match Cli::parse().run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            error!(%error, "prover failed");
            ExitCode::FAILURE
        }
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "tempo-zone-prover-enclave",
    about = "AWS Nitro Enclave service for the Tempo Zone SPF"
)]
struct Cli {
    /// Port on which the service accepts verification requests.
    #[arg(long, env = "SPF_PORT", default_value_t = 5000)]
    port: u32,

    /// Maximum encoded CBOR request size in bytes. Also allows one CBOR value per 256 bytes.
    #[arg(
        long,
        env = "SPF_MAX_REQUEST_BYTES",
        default_value_t = DEFAULT_MAX_REQUEST_BYTES
    )]
    max_request_bytes: usize,

    /// Directory containing trusted custom Tempo genesis JSON files.
    #[arg(long, env = "SPF_TEMPO_GENESIS", value_name = "DIR")]
    tempo_genesis: Option<PathBuf>,

    /// Listen on TCP instead of AF_VSOCK.
    #[arg(long)]
    use_tcp: bool,

    #[command(flatten)]
    timeouts: Timeouts,
}

impl Cli {
    async fn run(self) -> io::Result<()> {
        let specs = self.load_trusted_chain_specs()?;

        #[cfg(target_os = "linux")]
        linux::verify_entropy_configuration()?;
        let tls = AttestedServer::new(|nonce, user_data| {
            nitro_attestation(user_data, Some(nonce)).map_err(io::Error::other)
        })?;

        if self.use_tcp {
            return serve_tcp(self.port, self.max_request_bytes, specs, self.timeouts, tls).await;
        }

        #[cfg(target_os = "linux")]
        {
            linux::serve_vsock(self.port, self.max_request_bytes, specs, self.timeouts, tls).await
        }

        #[cfg(not(target_os = "linux"))]
        {
            let _ = (self, specs);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "AF_VSOCK service is supported only on Linux".to_string(),
            ))
        }
    }

    fn load_trusted_chain_specs(&self) -> io::Result<TrustedChainSpecs> {
        let mut specs = TrustedChainSpecs::default();
        let Some(directory) = &self.tempo_genesis else {
            return Ok(specs);
        };
        let mut paths = std::fs::read_dir(directory)?
            .map(|entry| entry.map(|entry| entry.path()))
            .collect::<io::Result<Vec<_>>>()?;
        paths.retain(|path| {
            path.extension()
                .is_some_and(|extension| extension == "json")
        });
        paths.sort();

        for path in paths {
            let raw = std::fs::read(&path)?;
            let genesis = serde_json::from_slice::<Genesis>(&raw).map_err(|error| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("parse Tempo genesis {}: {error}", path.display()),
                )
            })?;
            let chain_id = genesis.config.chain_id;
            let spec = TempoChainSpec::try_from_genesis(genesis)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
            specs
                .insert(chain_id, Arc::new(spec))
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
            tracing::info!(chain_id, path = %path.display(), "loaded trusted custom Tempo genesis");
        }

        Ok(specs)
    }
}

#[derive(Debug, Args)]
struct Timeouts {
    /// Deadline for receiving one request frame. A history witness streams one frame per item.
    #[arg(long = "request-timeout-secs", env = "SPF_REQUEST_TIMEOUT_SECS", default_value = "300", value_parser = non_zero_secs)]
    request: Duration,
    /// Deadline for writing one complete logical response.
    #[arg(long = "response-timeout-secs", env = "SPF_RESPONSE_TIMEOUT_SECS", default_value = "300", value_parser = non_zero_secs)]
    response: Duration,
    /// Deadline for receiving a whole history witness after its genesis request. Bounds how long
    /// one history proof holds the enclave, which serves one connection at a time.
    #[arg(long = "genesis-timeout-secs", env = "SPF_GENESIS_TIMEOUT_SECS", default_value = "14400", value_parser = non_zero_secs)]
    genesis: Duration,
}

fn non_zero_secs(value: &str) -> Result<Duration, String> {
    let seconds = value
        .parse::<u64>()
        .map_err(|error| format!("invalid duration: {error}"))?;
    if seconds == 0 {
        return Err("duration must be greater than zero".into());
    }
    Ok(Duration::from_secs(seconds))
}

async fn serve_tcp(
    port: u32,
    maximum: usize,
    specs: TrustedChainSpecs,
    timeouts: Timeouts,
    tls: AttestedServer,
) -> io::Result<()> {
    let port = u16::try_from(port).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("TCP port {port} exceeds the maximum of {}", u16::MAX),
        )
    })?;
    let listener = TcpListener::bind(("127.0.0.1", port)).await?;
    info!(
        port,
        max_request_bytes = maximum,
        request_timeout_secs = timeouts.request.as_secs(),
        response_timeout_secs = timeouts.response.as_secs(),
        "SPF TCP service listening"
    );
    loop {
        let (connection, _peer) = match listener.accept().await {
            Ok(connection) => connection,
            Err(error) => {
                error!(%error, "failed to accept TCP connection");
                continue;
            }
        };
        handle_connection(connection, &tls, maximum, &specs, &timeouts).await;
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::io;

    use tokio_vsock::{VMADDR_CID_ANY, VsockAddr, VsockListener};
    use tracing::{error, info};

    use super::*;

    pub(super) fn verify_entropy_configuration() -> io::Result<()> {
        let cmdline = std::fs::read_to_string("/proc/cmdline")?;
        for required in ["random.trust_bootloader=off", "random.trust_cpu=off"] {
            if !cmdline
                .split_ascii_whitespace()
                .any(|argument| argument == required)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("Nitro guest kernel is missing required argument {required}"),
                ));
            }
        }
        let rng = std::fs::read_to_string("/sys/devices/virtual/misc/hw_random/rng_current")?;
        if rng.trim() != "nsm-hwrng" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Nitro guest RNG is {:?}; expected nsm-hwrng", rng.trim()),
            ));
        }
        Ok(())
    }

    pub(super) async fn serve_vsock(
        port: u32,
        maximum: usize,
        specs: TrustedChainSpecs,
        timeouts: Timeouts,
        tls: AttestedServer,
    ) -> io::Result<()> {
        let listener = VsockListener::bind(VsockAddr::new(VMADDR_CID_ANY, port))?;
        info!(
            port,
            max_request_bytes = maximum,
            request_timeout_secs = timeouts.request.as_secs(),
            response_timeout_secs = timeouts.response.as_secs(),
            "SPF enclave service listening"
        );
        loop {
            let connection = match listener.accept().await {
                Ok((connection, _peer)) => connection,
                Err(error) => {
                    error!(%error, "failed to accept vsock connection");
                    continue;
                }
            };
            handle_connection(connection, &tls, maximum, &specs, &timeouts).await;
        }
    }
}

/// Serves one attested connection to completion. The accept loop awaits this, so connections are
/// handled one at a time to bound witness memory. I/O is time-bounded; SPF execution is not.
/// Failures are logged, never returned.
async fn handle_connection<T>(
    stream: T,
    tls: &AttestedServer,
    maximum: usize,
    specs: &TrustedChainSpecs,
    timeouts: &Timeouts,
) where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let stream = match tls.accept(stream).await {
        Ok(stream) => stream,
        Err(error) => {
            error!(%error, "rejected attested TLS connection");
            return;
        }
    };
    let mut connection = ProverConnection::new(stream, maximum);
    let started = Instant::now();
    let request = match timed(connection.receive_request(), timeouts.request).await {
        Some(Ok(Some(request))) => request,
        Some(Err(error)) => {
            timed(
                connection.send(request_error_response::<BatchOutput>(&error)),
                timeouts.response,
            )
            .await;
            return;
        }
        Some(Ok(None)) => {
            warn!("connection closed before sending an SPF request frame");
            return;
        }
        None => return,
    };
    let request_bytes = connection.last_received_bytes().unwrap_or_default();
    let sent = match request {
        ProverRequest::Verify(request) => {
            let response = process_request(*request, specs);
            timed(connection.send(response), timeouts.response).await
        }
        ProverRequest::Genesis(request) => {
            let Some(response) = prove_genesis(&mut connection, request, specs, timeouts).await
            else {
                return;
            };
            timed(connection.send(response), timeouts.response).await
        }
    };
    if let Some(Ok(response_bytes)) = sent {
        info!(
            request_bytes,
            response_bytes,
            elapsed_ms = started.elapsed().as_millis(),
            "SPF request complete"
        );
    }
}

async fn timed<F, T, E>(future: F, limit: Duration) -> Option<Result<T, E>>
where
    F: Future<Output = Result<T, E>>,
    E: std::fmt::Display,
{
    match tokio::time::timeout(limit, future).await {
        Ok(Err(error)) => {
            tracing::warn!(%error, "SPF transport failed");
            Some(Err(error))
        }
        Ok(result) => Some(result),
        Err(_) => {
            tracing::warn!("SPF transport timed out");
            None
        }
    }
}

fn process_request(request: VerifyRequest, specs: &TrustedChainSpecs) -> VerifyResponse {
    if request.version != PROTOCOL_VERSION {
        return VerifyResponse::Error {
            version: PROTOCOL_VERSION,
            request_id: Some(request.request_id),
            code: ErrorCode::UnsupportedVersion,
            message: format!(
                "unsupported protocol version {}; expected {PROTOCOL_VERSION}",
                request.version
            ),
        };
    }

    let public_inputs = request.witness.public_inputs.clone();
    let config = match spf_config(specs, public_inputs.parent_chain_id, public_inputs.zone_id) {
        Ok(config) => config,
        Err((code, message)) => {
            return VerifyResponse::Error {
                version: PROTOCOL_VERSION,
                request_id: Some(request.request_id),
                code,
                message,
            };
        }
    };

    match prove_zone_batch(&config, request.witness) {
        Ok(output) => match build_proof_bundle(
            nitro_batch_attestation_hash(&public_inputs, &output),
            |digest| nitro_attestation(digest.as_slice(), None),
        ) {
            Ok(proof_bundle) => VerifyResponse::Ok {
                version: PROTOCOL_VERSION,
                request_id: request.request_id,
                output: Box::new(output),
                proof_bundle,
            },
            Err(message) => VerifyResponse::Error {
                version: PROTOCOL_VERSION,
                request_id: Some(request.request_id),
                code: ErrorCode::AttestationUnavailable,
                message,
            },
        },
        Err(error) => VerifyResponse::Error {
            version: PROTOCOL_VERSION,
            request_id: Some(request.request_id),
            code: ErrorCode::VerificationFailed,
            message: error.to_string(),
        },
    }
}

/// Replays the history witness streamed after `request` and attests its anchor. Returns `None`
/// when the connection closes, a frame times out, or the genesis deadline passes before the
/// witness ends.
async fn prove_genesis<IO>(
    connection: &mut ProverConnection<IO>,
    request: GenesisRequest,
    specs: &TrustedChainSpecs,
    timeouts: &Timeouts,
) -> Option<GenesisResponse>
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let GenesisRequest {
        version,
        request_id,
        parent_chain_id,
        zone_id,
    } = request;
    let error = |code, message| GenesisResponse::Error {
        version: PROTOCOL_VERSION,
        request_id: Some(request_id.clone()),
        code,
        message,
    };
    if version != PROTOCOL_VERSION {
        return Some(error(
            ErrorCode::UnsupportedVersion,
            format!("unsupported protocol version {version}; expected {PROTOCOL_VERSION}"),
        ));
    }
    let config = match spf_config(specs, parent_chain_id, zone_id) {
        Ok(config) => config,
        Err((code, message)) => return Some(error(code, message)),
    };

    let started = Instant::now();
    let mut replay = HistoryReplay::new(config);
    loop {
        // Replaying items between frames counts towards the deadline too.
        let remaining = timeouts.genesis.saturating_sub(started.elapsed());
        let item = match timed(
            connection.receive::<Option<HistoryItem>>(),
            timeouts.request.min(remaining),
        )
        .await?
        {
            Ok(Some(Some(item))) => item,
            Ok(Some(None)) => break,
            Ok(None) => {
                warn!("connection closed before the history witness ended");
                return None;
            }
            Err(receive_error) => {
                let mut response = request_error_response(&receive_error);
                if let ProverResponse::Error { request_id: id, .. } = &mut response {
                    *id = Some(request_id);
                }
                return Some(response);
            }
        };
        replay = match replay.apply(item) {
            Ok(replay) => replay,
            Err(spf_error) => {
                return Some(error(ErrorCode::VerificationFailed, spf_error.to_string()));
            }
        };
    }

    Some(match replay.finish() {
        Ok(output) => match build_proof_bundle(
            nitro_genesis_attestation_hash(parent_chain_id, zone_id, &output),
            |digest| nitro_attestation(digest.as_slice(), None),
        ) {
            Ok(proof_bundle) => GenesisResponse::Ok {
                version: PROTOCOL_VERSION,
                request_id,
                output: Box::new(output),
                proof_bundle,
            },
            Err(message) => error(ErrorCode::AttestationUnavailable, message),
        },
        Err(spf_error) => error(ErrorCode::VerificationFailed, spf_error.to_string()),
    })
}

/// Builds the verifier's configuration for Zone `zone_id` of the trusted Tempo chain
/// `parent_chain_id`, or the protocol error that rejects the request.
fn spf_config(
    specs: &TrustedChainSpecs,
    parent_chain_id: u64,
    zone_id: u32,
) -> Result<SpfConfig, (ErrorCode, String)> {
    let tempo_spec = specs.resolve(parent_chain_id).ok_or_else(|| {
        (
            ErrorCode::UnsupportedChain,
            format!("unsupported Tempo chain ID {parent_chain_id}"),
        )
    })?;
    let zone_chain_id = zone_chain_id(parent_chain_id, zone_id)
        .map_err(|error| (ErrorCode::VerificationFailed, error.to_string()))?;
    let mut zone_genesis = tempo_spec.inner.genesis.clone();
    zone_genesis.config.chain_id = zone_chain_id;
    let zone_spec = ZoneChainSpec::from_genesis_with_l1(zone_genesis, tempo_spec.as_ref())
        .map_err(|error| (ErrorCode::UnsupportedChain, error.to_string()))?;
    Ok(SpfConfig::new(Arc::new(zone_spec)))
}

/// Attests `digest` as Nitro `user_data` with `attestor`.
fn build_proof_bundle<F>(digest: alloy_primitives::B256, attestor: F) -> Result<ProofBundle, String>
where
    F: FnOnce(alloy_primitives::B256) -> Result<Vec<u8>, String>,
{
    let document = attestor(digest)?;
    Ok(ProofBundle {
        verifier_config: NITRO_VERIFIER_CONFIG_V1.into(),
        proof: document.into(),
    })
}

#[cfg(target_os = "linux")]
fn nitro_attestation(user_data: &[u8], nonce: Option<&[u8]>) -> Result<Vec<u8>, String> {
    use aws_nitro_enclaves_nsm_api::{
        api::{Request, Response},
        driver::{nsm_exit, nsm_init, nsm_process_request},
    };
    use serde_bytes::ByteBuf;

    let descriptor = nsm_init();
    if descriptor < 0 {
        return Err("Nitro Secure Module device is unavailable".into());
    }
    let response = nsm_process_request(
        descriptor,
        Request::Attestation {
            user_data: Some(ByteBuf::from(user_data.to_vec())),
            nonce: nonce.map(|nonce| ByteBuf::from(nonce.to_vec())),
            public_key: None,
        },
    );
    nsm_exit(descriptor);
    match response {
        Response::Attestation { document } => Ok(document),
        Response::Error(code) => Err(format!("Nitro attestation request failed: {code:?}")),
        _ => Err("Nitro Secure Module returned an unexpected response".into()),
    }
}

#[cfg(not(target_os = "linux"))]
fn nitro_attestation(_user_data: &[u8], _nonce: Option<&[u8]>) -> Result<Vec<u8>, String> {
    Err("Nitro attestation is supported only on Linux".into())
}

#[cfg(test)]
mod tests {
    use alloy_consensus::Header;
    use alloy_primitives::{B256, Bytes};
    use reth_trie_common::EMPTY_ROOT_HASH;
    use tempo_primitives::TempoHeader;
    use test_case::test_case;
    use zone_spf::{BatchWitness, PublicInputs, TempoStateWitness, ZoneStateWitness};

    use super::*;

    #[test]
    fn rejects_unsupported_protocol_version() {
        let request = VerifyRequest {
            version: PROTOCOL_VERSION + 1,
            request_id: "version-test".into(),
            witness: empty_witness(),
        };
        let response = process_request(request, &TrustedChainSpecs::default());

        assert!(matches!(
            response,
            VerifyResponse::Error {
                request_id: Some(id),
                code: ErrorCode::UnsupportedVersion,
                ..
            } if id == "version-test"
        ));
    }

    #[test]
    fn rejects_unknown_chain_before_execution() {
        let mut witness = empty_witness();
        witness.public_inputs.parent_chain_id = 99;
        let request = VerifyRequest {
            version: PROTOCOL_VERSION,
            request_id: "chain-test".into(),
            witness,
        };
        let response = process_request(request, &TrustedChainSpecs::default());

        assert!(matches!(
            response,
            VerifyResponse::Error {
                request_id: Some(id),
                code: ErrorCode::UnsupportedChain,
                ..
            } if id == "chain-test"
        ));
    }

    #[test]
    fn binds_the_digest_into_the_proof_bundle() {
        let digest = B256::with_last_byte(1);
        let document = vec![0xd2, 0x84, 0x43];

        let bundle = build_proof_bundle(digest, |attested| {
            assert_eq!(attested, digest);
            Ok(document.clone())
        })
        .unwrap();

        assert_eq!(bundle.verifier_config.as_ref(), NITRO_VERIFIER_CONFIG_V1);
        assert_eq!(bundle.proof.as_ref(), document);
    }

    /// Streams `frames` after a genesis request for Zone 1 of `parent_chain_id`, then closes the
    /// connection, and returns the error code of the response, if any.
    #[test_case(PROTOCOL_VERSION + 1, 42_431, vec![] => Some(ErrorCode::UnsupportedVersion) ; "unsupported version")]
    #[test_case(PROTOCOL_VERSION, 99, vec![] => Some(ErrorCode::UnsupportedChain) ; "unsupported chain")]
    #[test_case(PROTOCOL_VERSION, 42_431, vec![Some(HistoryItem::TempoHeader(Bytes::from_static(&[0x01])))] => Some(ErrorCode::VerificationFailed) ; "rejected item")]
    #[test_case(PROTOCOL_VERSION, 42_431, vec![None] => Some(ErrorCode::VerificationFailed) ; "rejected history")]
    #[test_case(PROTOCOL_VERSION, 42_431, vec![] => None ; "unfinished stream")]
    #[tokio::test]
    async fn answers_a_genesis_request(
        version: u16,
        parent_chain_id: u64,
        frames: Vec<Option<HistoryItem>>,
    ) -> Option<ErrorCode> {
        let maximum = 1024 * 1024;
        let (client, server) = tokio::io::duplex(maximum);
        let mut client = ProverConnection::new(client, maximum);
        for frame in frames {
            client.send(frame).await.unwrap();
        }
        drop(client);
        let request = GenesisRequest {
            version,
            request_id: "genesis-test".into(),
            parent_chain_id,
            zone_id: 1,
        };

        let response = prove_genesis(
            &mut ProverConnection::new(server, maximum),
            request,
            &TrustedChainSpecs::default(),
            &test_timeouts(),
        )
        .await?;
        let GenesisResponse::Error {
            request_id, code, ..
        } = response
        else {
            panic!("expected an error response");
        };
        assert_eq!(request_id.as_deref(), Some("genesis-test"));
        Some(code)
    }

    #[tokio::test]
    async fn rejects_a_malformed_history_frame() {
        let maximum = 1024 * 1024;
        let (client, server) = tokio::io::duplex(maximum);
        let mut client = ProverConnection::new(client, maximum);
        client.send("not a history item").await.unwrap();
        let request = GenesisRequest {
            version: PROTOCOL_VERSION,
            request_id: "malformed-test".into(),
            parent_chain_id: 42_431,
            zone_id: 1,
        };

        let response = prove_genesis(
            &mut ProverConnection::new(server, maximum),
            request,
            &TrustedChainSpecs::default(),
            &test_timeouts(),
        )
        .await;

        assert!(matches!(
            response,
            Some(GenesisResponse::Error {
                request_id: Some(id),
                code: ErrorCode::MalformedRequest,
                ..
            }) if id == "malformed-test"
        ));
    }

    #[tokio::test]
    async fn stops_waiting_for_history_at_the_genesis_deadline() {
        let maximum = 1024 * 1024;
        let (client, server) = tokio::io::duplex(maximum);
        let request = GenesisRequest {
            version: PROTOCOL_VERSION,
            request_id: "deadline-test".into(),
            parent_chain_id: 42_431,
            zone_id: 1,
        };
        let timeouts = Timeouts {
            genesis: Duration::from_millis(100),
            ..test_timeouts()
        };

        // The client stays connected without sending the witness.
        let started = Instant::now();
        let response = prove_genesis(
            &mut ProverConnection::new(server, maximum),
            request,
            &TrustedChainSpecs::default(),
            &timeouts,
        )
        .await;

        assert!(response.is_none());
        assert!(started.elapsed() < timeouts.request);
        drop(client);
    }

    fn test_timeouts() -> Timeouts {
        Timeouts {
            request: Duration::from_secs(5),
            response: Duration::from_secs(5),
            genesis: Duration::from_secs(5),
        }
    }

    #[test]
    fn reports_spf_verification_errors_without_panicking() {
        let request = VerifyRequest {
            version: PROTOCOL_VERSION,
            request_id: "spf-test".into(),
            witness: empty_witness(),
        };
        let response = process_request(request, &TrustedChainSpecs::default());

        assert!(matches!(
            response,
            VerifyResponse::Error {
                request_id: Some(id),
                code: ErrorCode::VerificationFailed,
                ..
            } if id == "spf-test"
        ));
    }

    #[test]
    fn accepts_a_configured_custom_chain() {
        let chain_id = 31_318;
        let mut genesis = Genesis::default();
        genesis.config.chain_id = chain_id;
        let mut specs = TrustedChainSpecs::default();
        specs
            .insert(chain_id, Arc::new(TempoChainSpec::from_genesis(genesis)))
            .unwrap();
        let request = VerifyRequest {
            version: PROTOCOL_VERSION,
            request_id: "custom-chain-test".into(),
            witness: empty_witness(),
        };

        let response = process_request(request, &specs);

        assert!(matches!(
            response,
            VerifyResponse::Error {
                request_id: Some(id),
                code: ErrorCode::VerificationFailed,
                ..
            } if id == "custom-chain-test"
        ));
    }

    fn empty_witness() -> BatchWitness {
        let tempo_header = TempoHeader {
            inner: Header {
                number: 2,
                state_root: EMPTY_ROOT_HASH,
                ..Default::default()
            },
            ..Default::default()
        };
        BatchWitness {
            public_inputs: PublicInputs {
                parent_chain_id: 42_431,
                zone_id: 1,
                tempo_block_number: 2,
                anchor_block_number: 2,
                anchor_block_hash: B256::ZERO,
                expected_withdrawal_batch_index: 3,
            },
            parent_header: TempoHeader::default(),
            zone_blocks: Vec::new(),
            zone_state_witness: ZoneStateWitness {
                node_pool: Vec::new(),
                bytecodes: Vec::new(),
            },
            tempo_state_witness: TempoStateWitness {
                initial_tempo_header_rlp: Bytes::from(alloy_rlp::encode(tempo_header)),
                node_pool: Vec::new(),
            },
            tempo_ancestry_headers: Vec::new(),
        }
    }
}
