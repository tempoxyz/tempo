//! Redacted zone RPC server.
//!
//! An axum HTTP server backed by the zone node's EthApi, with
//! authentication and privacy redactions applied per-method.
//!
//! Supports both HTTP POST and WebSocket transports.

use axum::{
    Router,
    body::{Body, Bytes},
    extract::{FromRequest, Request, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use metrics::Counter;
use std::{
    convert::Infallible,
    future::Future,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
    time::{Duration, Instant},
};
use tempo_contracts::precompiles::account_keychain::IAccountKeychain::{
    KeyInfo, SignatureType as KeyInfoSignatureType,
};
use tempo_primitives::transaction::tt_signature::TempoSignature;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::{OwnedSemaphorePermit, Semaphore},
    time::Sleep,
};
use tracing::info;

use crate::{
    auth::{self, AuthContext, AuthSigner, now_unix_seconds},
    config::RedactedRpcConfig,
    error::{AuthError, AuthenticateError},
    handlers::{self, ZoneRpcApi},
    metrics::{RedactedRpcAuthMetrics, RedactedRpcCallMetrics, RedactedRpcConnectionMetrics},
    types::{JsonRpcError, JsonRpcRequest, JsonRpcResponse},
    ws::handle_ws_upgrade,
};

/// Maximum number of requests in a single JSON-RPC batch.
pub(crate) const MAX_BATCH_SIZE: usize = 100;
/// Deadline for reading and dispatching an HTTP request, and for each WebSocket call.
///
/// Longer than reth's default `rpc.send-raw-transaction-sync-timeout` (30s), so
/// `eth_sendRawTransactionSync` reports its own timeout first.
pub(crate) const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
/// How long a write to a connection may make no progress before the connection is closed.
const WRITE_STALL_TIMEOUT: Duration = Duration::from_secs(30);
/// Size of the chunks an HTTP response body is handed to hyper in, so its permit is held until
/// hyper has buffered the last one.
const RESPONSE_CHUNK_SIZE: usize = 64 * 1024;

/// Shared state for the redacted RPC server.
#[derive(Clone)]
pub struct RpcState {
    /// Server configuration.
    pub config: RedactedRpcConfig,
    /// Type-erased EthApi for handling RPC methods.
    pub api: Arc<dyn ZoneRpcApi>,
    /// Authentication failure metric for the redacted RPC.
    auth_metrics: RedactedRpcAuthMetrics,
    /// Permits for in-flight HTTP requests, held from dispatch until the response is buffered.
    http_permits: Arc<Semaphore>,
    /// Permits for open WebSocket sessions, separate from HTTP like reth's HTTP and WS servers.
    pub(crate) ws_permits: Arc<Semaphore>,
    /// Connection limit metrics for the redacted RPC.
    pub(crate) connection_metrics: RedactedRpcConnectionMetrics,
}

/// Start the redacted zone RPC server.
///
/// The `api` argument provides the underlying EthApi methods (obtained from
/// the zone node's launched handle).
pub async fn start_redacted_rpc(
    config: RedactedRpcConfig,
    api: Arc<dyn ZoneRpcApi>,
) -> eyre::Result<SocketAddr> {
    let listen_addr = config.listen_addr;
    let max_connections = config.max_connections as usize;
    let state = Arc::new(RpcState {
        config,
        api,
        auth_metrics: RedactedRpcAuthMetrics::default(),
        http_permits: Arc::new(Semaphore::new(max_connections)),
        ws_permits: Arc::new(Semaphore::new(max_connections)),
        connection_metrics: RedactedRpcConnectionMetrics::default(),
    });

    let app = Router::new()
        .route("/", post(handle_rpc))
        .route("/", get(handle_ws_upgrade))
        .with_state(state);

    let listener = TcpListener::bind(listen_addr).await?;
    let local_addr = listener.local_addr()?;

    info!(target: "zone::rpc", %local_addr, "Starting redacted zone RPC server");

    tokio::spawn(async move {
        if let Err(err) = axum::serve(WriteStallListener(listener), app).await {
            tracing::error!(target: "zone::rpc", %err, "Redacted RPC server failed");
        }
    });

    Ok(local_addr)
}

/// Pre-serialized JSON-RPC response body.
pub(crate) struct RpcResult(String);

impl RpcResult {
    fn single(response: JsonRpcResponse, max_response_size: usize) -> Self {
        Self(serialize_response_with_limit(response, max_response_size))
    }

    /// HTTP response whose body holds `permit` until hyper has buffered its last chunk, so a
    /// client that stops reading keeps its permit instead of parking the body without one.
    fn into_response_holding(self, permit: OwnedSemaphorePermit) -> Response {
        let len = self.0.len();
        let chunks = futures::stream::unfold(
            (Bytes::from(self.0), permit),
            |(mut body, permit)| async move {
                (!body.is_empty()).then(|| {
                    let chunk = body.split_to(body.len().min(RESPONSE_CHUNK_SIZE));
                    (Ok::<_, Infallible>(chunk), (body, permit))
                })
            },
        );
        (
            [
                (header::CONTENT_TYPE, "application/json".to_string()),
                (header::CONTENT_LENGTH, len.to_string()),
            ],
            Body::from_stream(chunks),
        )
            .into_response()
    }
}

/// Takes a permit from `permits`, or returns the `429` reth's RPC server sends past
/// `rpc.max-connections` and counts it in `rejected`.
pub(crate) fn try_acquire_permit(
    permits: &Arc<Semaphore>,
    rejected: &Counter,
) -> Result<OwnedSemaphorePermit, (StatusCode, &'static str)> {
    permits.clone().try_acquire_owned().map_err(|_| {
        rejected.increment(1);
        (
            StatusCode::TOO_MANY_REQUESTS,
            "Too many connections. Please try again later.",
        )
    })
}

fn serialize_response(response: JsonRpcResponse) -> String {
    serde_json::to_string(&response).expect("JsonRpcResponse serialization is infallible")
}

pub(crate) fn append_batch_response(
    batch: &mut String,
    response: JsonRpcResponse,
    max_response_size: usize,
) -> Result<(), String> {
    let response = serialize_response_with_limit(response, max_response_size);
    if batch.len().saturating_add(response.len()).saturating_add(1) > max_response_size {
        return Err(serialize_response(JsonRpcResponse::error(
            serde_json::Value::Null,
            JsonRpcError::batch_response_too_large(max_response_size),
        )));
    }
    batch.push_str(&response);
    batch.push(',');
    Ok(())
}

pub(crate) fn serialize_response_with_limit(
    response: JsonRpcResponse,
    max_response_size: usize,
) -> String {
    let id = response.id.clone();
    let mut writer = BoundedWriter::new(max_response_size);
    if serde_json::to_writer(&mut writer, &response).is_ok() {
        String::from_utf8(writer.into_bytes())
            .expect("serde_json only emits valid UTF-8 response bytes")
    } else {
        serialize_response(JsonRpcResponse::error(
            id,
            JsonRpcError::response_too_large(max_response_size),
        ))
    }
}

/// Writer that refuses to buffer more than the configured response size.
struct BoundedWriter {
    max_len: usize,
    bytes: Vec<u8>,
}

impl BoundedWriter {
    fn new(max_len: usize) -> Self {
        Self {
            max_len,
            bytes: Vec::with_capacity(128.min(max_len)),
        }
    }

    fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}

impl io::Write for &mut BoundedWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.bytes.len().saturating_add(bytes.len()) > self.max_len {
            return Err(io::Error::new(
                io::ErrorKind::OutOfMemory,
                "response size limit exceeded",
            ));
        }

        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Parse and dispatch a JSON-RPC text payload, handling both single and batch
/// requests. Shared by HTTP and WebSocket transports.
pub(crate) async fn process_rpc_text(
    text: &str,
    auth: &AuthContext,
    api: &dyn ZoneRpcApi,
    max_response_size: usize,
) -> RpcResult {
    let trimmed = text.trim_start();

    if trimmed.starts_with('[') {
        match serde_json::from_str::<Vec<JsonRpcRequest>>(trimmed) {
            Ok(requests) if requests.is_empty() => RpcResult::single(
                JsonRpcResponse::error(
                    serde_json::Value::Null,
                    JsonRpcError::parse_error("empty batch"),
                ),
                max_response_size,
            ),
            Ok(requests) if requests.len() > MAX_BATCH_SIZE => RpcResult::single(
                JsonRpcResponse::error(
                    serde_json::Value::Null,
                    JsonRpcError::invalid_params(format!(
                        "batch too large ({} > {MAX_BATCH_SIZE})",
                        requests.len()
                    )),
                ),
                max_response_size,
            ),
            Ok(requests) => {
                let mut responses = String::from("[");
                for req in &requests {
                    let response = dispatch_request(req, auth, api).await;
                    if let Err(error) =
                        append_batch_response(&mut responses, response, max_response_size)
                    {
                        return RpcResult(error);
                    }
                }
                responses.pop();
                responses.push(']');
                RpcResult(responses)
            }
            Err(e) => RpcResult::single(
                JsonRpcResponse::error(
                    serde_json::Value::Null,
                    JsonRpcError::parse_error(format!("parse error: {e}")),
                ),
                max_response_size,
            ),
        }
    } else {
        match serde_json::from_str::<JsonRpcRequest>(trimmed) {
            Ok(request) => RpcResult::single(
                dispatch_request(&request, auth, api).await,
                max_response_size,
            ),
            Err(e) => RpcResult::single(
                JsonRpcResponse::error(
                    serde_json::Value::Null,
                    JsonRpcError::parse_error(format!("parse error: {e}")),
                ),
                max_response_size,
            ),
        }
    }
}

pub(crate) async fn dispatch_request(
    req: &JsonRpcRequest,
    auth: &AuthContext,
    api: &dyn ZoneRpcApi,
) -> JsonRpcResponse {
    let metrics = RedactedRpcCallMetrics::new_for(&req.method);
    let started_at = Instant::now();

    metrics.started_total.increment(1);
    let response = handlers::dispatch(req, auth, api).await;
    metrics
        .time_seconds
        .record(started_at.elapsed().as_secs_f64());

    if response.error.is_some() {
        metrics.failed_total.increment(1);
    } else {
        metrics.successful_total.increment(1);
    }

    response
}

/// Main HTTP RPC handler — authenticates, dispatches, returns response.
///
/// The caller is authenticated from the headers before the body is read, and the body is read
/// before a permit is taken, so slow or unauthenticated senders hold no permit.
async fn handle_rpc(
    State(state): State<Arc<RpcState>>,
    headers: HeaderMap,
    request: Request,
) -> Response {
    let deadline = tokio::time::Instant::now() + REQUEST_TIMEOUT;
    let auth = match authenticate(&headers, &state.config, state.api.as_ref()).await {
        Ok(auth) => auth,
        Err(e) => {
            if e.is_invalid() {
                state.auth_metrics.auth_failures_total.increment(1);
            }
            e.log("http");
            return (e.status_code(), "").into_response();
        }
    };

    let body = match tokio::time::timeout_at(deadline, Bytes::from_request(request, &state)).await {
        Ok(Ok(body)) => body,
        Ok(Err(rejection)) => return rejection.into_response(),
        Err(_) => {
            state.connection_metrics.timed_out_total.increment(1);
            return StatusCode::REQUEST_TIMEOUT.into_response();
        }
    };
    let body_str = match std::str::from_utf8(&body) {
        Ok(s) => s,
        Err(_) => {
            return (StatusCode::BAD_REQUEST, "invalid UTF-8").into_response();
        }
    };

    let permit = match try_acquire_permit(
        &state.http_permits,
        &state.connection_metrics.http_rejected_total,
    ) {
        Ok(permit) => permit,
        Err(rejection) => return rejection.into_response(),
    };
    let max_response_size = state.config.max_response_size;
    let result = tokio::time::timeout_at(
        deadline,
        process_rpc_text(body_str, &auth, state.api.as_ref(), max_response_size),
    )
    .await
    .unwrap_or_else(|_| {
        state.connection_metrics.timed_out_total.increment(1);
        RpcResult::single(
            JsonRpcResponse::error(
                serde_json::Value::Null,
                JsonRpcError::internal("request timed out"),
            ),
            max_response_size,
        )
    });
    result.into_response_holding(permit)
}

/// Authenticate the request using the `X-Authorization-Token` header.
async fn authenticate(
    headers: &HeaderMap,
    config: &RedactedRpcConfig,
    api: &dyn ZoneRpcApi,
) -> Result<AuthContext, AuthenticateError> {
    let header_value = headers
        .get(auth::X_AUTHORIZATION_TOKEN)
        .and_then(|v| v.to_str().ok())
        .ok_or(AuthError::Missing)?;

    authenticate_token(header_value, config, api).await
}

/// Authenticate using a raw token string (shared by HTTP and WebSocket paths).
pub(crate) async fn authenticate_token(
    token_value: &str,
    config: &RedactedRpcConfig,
    api: &dyn ZoneRpcApi,
) -> Result<AuthContext, AuthenticateError> {
    let token = auth::parse_auth_header(token_value)?;
    let max_auth_token_validity = config
        .max_auth_token_validity
        .min(auth::DEFAULT_MAX_AUTH_TOKEN_VALIDITY);

    // Validate token fields against server config
    token.validate_with_max_auth_token_validity(
        config.zone_id,
        config.chain_id,
        max_auth_token_validity,
    )?;

    let signature =
        TempoSignature::from_bytes(&token.signature).map_err(|_| AuthError::InvalidSignature)?;
    // The legacy keychain signature does not cover `user_address`.
    if signature.is_legacy_keychain() {
        return Err(AuthError::InvalidSignature.into());
    }
    let caller = signature
        .recover_signer(&token.digest)
        .map_err(|_| AuthError::InvalidSignature)?;

    let signer = match &signature {
        TempoSignature::Primitive(_) => {
            ensure_not_retired_root(api.get_config_commitment(caller).await?)?;
            AuthSigner::Root
        }
        TempoSignature::Keychain(keychain_signature) => {
            let key_id = keychain_signature
                .key_id(&token.digest)
                .map_err(|_| AuthError::InvalidSignature)?;
            let (key_info, commitment) = tokio::try_join!(
                api.get_keychain_key(caller, key_id),
                api.get_config_commitment(key_id),
            )?;
            validate_keychain_key_info(&key_info)?;
            let signature_type: KeyInfoSignatureType =
                keychain_signature.signature.signature_type().into();
            let migrated = commitment.is_some_and(|commitment| !commitment.is_zero());
            // As in `AccountKeychain`, a primitive grant also accepts its key's owner quorum once
            // the key migrated on Tempo.
            if key_info.signatureType != signature_type
                && !(signature_type == KeyInfoSignatureType::ConfigurableAccount && migrated)
            {
                return Err(AuthError::KeychainSignatureTypeMismatch.into());
            }
            let config_commitment = match keychain_signature.signature.as_configurable_account() {
                None => {
                    ensure_not_retired_root(commitment)?;
                    None
                }
                Some(approval) => {
                    // Before T14 zones reject configurable accounts.
                    let commitment = commitment.ok_or(AuthError::InvalidSignature)?;
                    approval
                        .validate_account_commitment(commitment)
                        .map_err(|_| AuthError::InvalidSignature)?;
                    Some(approval.config_commitment())
                }
            };
            AuthSigner::Keychain {
                key_id,
                config_commitment,
            }
        }
        TempoSignature::ConfigurableAccount(configurable_signature) => {
            // The owners' configuration must be the account's Tempo commitment at the anchor, or
            // derive the account while it has none. Before T14 zones reject configurable accounts.
            let commitment = api
                .get_config_commitment(caller)
                .await?
                .ok_or(AuthError::InvalidSignature)?;
            configurable_signature
                .validate_account_commitment(commitment)
                .map_err(|_| AuthError::InvalidSignature)?;
            AuthSigner::ConfigurableAccount {
                config_commitment: configurable_signature.config_commitment(),
            }
        }
    };

    Ok(AuthContext {
        caller,
        expires_at: token.expires_at,
        signer,
    })
}

/// Rejects a token signing key whose address has a nonzero Tempo `commitment`: from TIP-1113, such
/// a key is a retired root and no longer signs for its address (TIP-1154). Before T14, when the
/// commitment is `None`, no key is retired.
pub(crate) fn ensure_not_retired_root(
    commitment: Option<alloy_primitives::B256>,
) -> Result<(), AuthenticateError> {
    if commitment.is_none_or(|commitment| commitment.is_zero()) {
        Ok(())
    } else {
        Err(AuthError::RetiredRootKey.into())
    }
}

pub(crate) fn validate_keychain_key_info(key_info: &KeyInfo) -> Result<(), AuthenticateError> {
    if key_info.isRevoked {
        return Err(AuthError::RevokedKeychainKey.into());
    }
    if key_info.keyId.is_zero() {
        return Err(AuthError::UnauthorizedKeychainKey.into());
    }
    if key_info.expiry <= now_unix_seconds() {
        return Err(AuthError::ExpiredKeychainKey.into());
    }

    Ok(())
}

/// TCP listener whose connections close once a write stalls for [`WRITE_STALL_TIMEOUT`], so a
/// client that stops reading releases its HTTP permit or WebSocket session.
struct WriteStallListener(TcpListener);

impl axum::serve::Listener for WriteStallListener {
    type Io = WriteStallStream;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        let (stream, addr) = axum::serve::Listener::accept(&mut self.0).await;
        (
            WriteStallStream {
                stream,
                stalled: None,
            },
            addr,
        )
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.0.local_addr()
    }
}

/// TCP stream whose writes fail with [`io::ErrorKind::TimedOut`] after making no progress for
/// [`WRITE_STALL_TIMEOUT`].
struct WriteStallStream {
    stream: TcpStream,
    /// Started when a write first returns `Pending`, cleared when one makes progress.
    stalled: Option<Pin<Box<Sleep>>>,
}

impl WriteStallStream {
    fn poll_progress<T>(
        &mut self,
        cx: &mut Context<'_>,
        poll: Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        if poll.is_ready() {
            self.stalled = None;
            return poll;
        }
        let stalled = self
            .stalled
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(WRITE_STALL_TIMEOUT)));
        ready!(stalled.as_mut().poll(cx));
        Poll::Ready(Err(io::ErrorKind::TimedOut.into()))
    }
}

impl AsyncRead for WriteStallStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for WriteStallStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let poll = Pin::new(&mut this.stream).poll_write(cx, buf);
        this.poll_progress(cx, poll)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let poll = Pin::new(&mut this.stream).poll_write_vectored(cx, bufs);
        this.poll_progress(cx, poll)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let poll = Pin::new(&mut this.stream).poll_flush(cx);
        this.poll_progress(cx, poll)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let poll = Pin::new(&mut this.stream).poll_shutdown(cx);
        this.poll_progress(cx, poll)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        append_batch_response, authenticate_token, serialize_response,
        serialize_response_with_limit,
    };
    use crate::{
        RedactedRpcConfig,
        auth::{AuthContext, AuthError, AuthSigner, build_token_fields},
        error::AuthenticateError,
        handlers::ZoneRpcApi,
        types::{BoxEyreFut, BoxFut, JsonRpcError, JsonRpcResponse, to_raw},
    };
    use alloy_primitives::{Address, B256, Bytes};
    use axum::http::StatusCode;
    use p256::{ecdsa::SigningKey as P256SigningKey, elliptic_curve::rand_core::OsRng};
    use parking_lot::Mutex;
    use std::collections::HashMap;
    use tempo_contracts::precompiles::account_keychain::IAccountKeychain::{
        KeyInfo, SignatureType as KeyInfoSignatureType,
    };
    use tempo_primitives::transaction::tt_signature::{KeychainSignature, TempoSignature};

    #[allow(dead_code)]
    mod auth_tokens {
        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/test-utils/auth_tokens.rs"
        ));
    }

    use auth_tokens::{
        build_token_with_signature, now_secs, sign_configurable_account_signature,
        sign_keychain_signature, sign_p256_signature,
    };

    const ZONE_ID: u32 = 7;
    const CHAIN_ID: u64 = 99;
    const PORTAL: Address = Address::repeat_byte(0x22);

    #[derive(Default)]
    struct TestApi {
        key_infos: Mutex<HashMap<(Address, Address), KeyInfo>>,
        commitments: Mutex<HashMap<Address, B256>>,
        /// Whether the zone has not activated configurable accounts yet.
        before_t14: bool,
    }

    impl TestApi {
        fn with_key_info(account: Address, key_id: Address, key_info: KeyInfo) -> Self {
            let api = Self::default();
            api.key_infos.lock().insert((account, key_id), key_info);
            api
        }
    }

    macro_rules! stub {
        ($method:ident $(, $arg:ident : $ty:ty)*) => {
            fn $method(&self $(, $arg: $ty)*) -> BoxFut<'_> {
                Box::pin(async { Err(JsonRpcError::internal("not implemented")) })
            }
        };
    }

    impl ZoneRpcApi for TestApi {
        fn get_keychain_key(&self, account: Address, key_id: Address) -> BoxEyreFut<'_, KeyInfo> {
            let key_info = self
                .key_infos
                .lock()
                .get(&(account, key_id))
                .cloned()
                .unwrap_or(KeyInfo {
                    signatureType: KeyInfoSignatureType::Secp256k1,
                    keyId: Address::ZERO,
                    expiry: 0,
                    enforceLimits: false,
                    isRevoked: false,
                });
            Box::pin(async move { Ok(key_info) })
        }

        fn get_config_commitment(&self, account: Address) -> BoxEyreFut<'_, Option<B256>> {
            let commitment = (!self.before_t14).then(|| {
                self.commitments
                    .lock()
                    .get(&account)
                    .copied()
                    .unwrap_or_default()
            });
            Box::pin(async move { Ok(commitment) })
        }

        stub!(block_number);
        stub!(chain_id);
        stub!(net_version);
        stub!(client_version);
        stub!(syncing);
        stub!(coinbase);
        stub!(gas_price);
        stub!(max_priority_fee_per_gas);
        stub!(fee_history, _a: u64, _b: alloy_rpc_types_eth::BlockNumberOrTag, _c: Option<Vec<f64>>);
        stub!(get_balance, _a: Address, _b: Option<alloy_rpc_types_eth::BlockId>, _c: crate::auth::AuthContext);
        stub!(get_transaction_count, _a: Address, _b: Option<alloy_rpc_types_eth::BlockId>, _c: crate::auth::AuthContext);
        stub!(block_by_number, _a: alloy_rpc_types_eth::BlockNumberOrTag, _b: bool, _c: crate::auth::AuthContext);
        stub!(block_by_hash, _a: alloy_primitives::B256, _b: bool, _c: crate::auth::AuthContext);
        stub!(transaction_by_hash, _a: alloy_primitives::B256, _c: crate::auth::AuthContext);
        stub!(transaction_receipt, _a: alloy_primitives::B256, _c: crate::auth::AuthContext);
        stub!(call, _a: tempo_alloy::rpc::TempoTransactionRequest, _b: Option<alloy_rpc_types_eth::BlockId>, _c: Option<alloy_rpc_types_eth::state::StateOverride>, _d: crate::auth::AuthContext);
        stub!(estimate_gas, _a: tempo_alloy::rpc::TempoTransactionRequest, _b: Option<alloy_rpc_types_eth::BlockId>, _c: Option<alloy_rpc_types_eth::state::StateOverride>, _d: crate::auth::AuthContext);
        stub!(send_raw_transaction, _a: Bytes, _c: crate::auth::AuthContext);
        stub!(send_raw_transaction_sync, _a: Bytes, _c: crate::auth::AuthContext);
        stub!(fill_transaction, _a: tempo_alloy::rpc::TempoTransactionRequest, _c: crate::auth::AuthContext);
        stub!(get_logs, _a: alloy_rpc_types_eth::Filter, _c: crate::auth::AuthContext);
        stub!(new_filter, _a: alloy_rpc_types_eth::Filter, _c: crate::auth::AuthContext);
        stub!(get_filter_logs, _a: alloy_rpc_types_eth::FilterId, _c: crate::auth::AuthContext);
        stub!(get_filter_changes, _a: alloy_rpc_types_eth::FilterId, _c: crate::auth::AuthContext);
        stub!(new_block_filter, _c: crate::auth::AuthContext);
        stub!(uninstall_filter, _a: alloy_rpc_types_eth::FilterId, _c: crate::auth::AuthContext);
        stub!(zone_get_authorization_token_info, _c: crate::auth::AuthContext);
        stub!(zone_get_zone_info, _c: crate::auth::AuthContext);
        stub!(zone_get_encryption_key, _c: crate::auth::AuthContext);
    }

    fn test_config() -> RedactedRpcConfig {
        RedactedRpcConfig {
            listen_addr: ([127, 0, 0, 1], 0).into(),
            zone_id: ZONE_ID,
            chain_id: CHAIN_ID,
            max_auth_token_validity: crate::auth::DEFAULT_MAX_AUTH_TOKEN_VALIDITY,
            max_response_size: 160 * 1024 * 1024,
            max_connections: 500,
            zone_portal: PORTAL,
        }
    }

    #[test]
    fn oversized_response_matches_jsonrpsee_error() {
        let response = JsonRpcResponse::success(
            serde_json::json!(7),
            to_raw(&"x".repeat(128)).expect("test response serializes"),
        );

        let response = serialize_response_with_limit(response, 64);
        let response: serde_json::Value =
            serde_json::from_str(&response).expect("response is valid JSON");

        assert_eq!(response["id"], serde_json::json!(7));
        assert_eq!(response["error"]["code"], serde_json::json!(-32008));
        assert_eq!(response["error"]["message"], "Response is too big");
        assert_eq!(response["error"]["data"], "Exceeded max limit of 64");
    }

    #[test]
    fn batch_response_limit_is_aggregate() {
        let response = JsonRpcResponse::success(
            serde_json::json!(1),
            to_raw(&"result").expect("test response serializes"),
        );
        let serialized = serialize_response(response.clone());
        // Exactly enough bytes for `[response]`, but not for a second response.
        let max_response_size = serialized.len() + 2;
        let mut batch = String::from("[");

        append_batch_response(&mut batch, response.clone(), max_response_size)
            .expect("one response fits");
        let error = append_batch_response(&mut batch, response, max_response_size)
            .expect_err("aggregate batch response exceeds the limit");
        let error: serde_json::Value =
            serde_json::from_str(&error).expect("response is valid JSON");

        assert_eq!(error["id"], serde_json::Value::Null);
        assert_eq!(error["error"]["code"], serde_json::json!(-32011));
        assert_eq!(
            error["error"]["message"],
            "The batch response was too large"
        );
        assert_eq!(
            error["error"]["data"],
            format!("Exceeded max limit of {max_response_size}")
        );
    }

    #[tokio::test]
    async fn configured_auth_token_validity_limit_is_enforced() {
        let mut config = test_config();
        config.max_auth_token_validity = std::time::Duration::from_secs(60);

        let now = now_secs();
        let (fields, _digest) = build_token_fields(ZONE_ID, CHAIN_ID, now, now + 600);
        let mut blob = vec![0u8; 65];
        blob.extend_from_slice(&fields);
        let token = alloy_primitives::hex::encode(blob);
        let api = TestApi::default();

        let err = authenticate_token(&token, &config, &api)
            .await
            .expect_err("token window should exceed configured maximum");
        assert!(matches!(
            err,
            AuthenticateError::Invalid(crate::auth::AuthError::WindowTooLarge)
        ));
        assert_eq!(err.status_code(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn protocol_max_auth_token_validity_is_enforced_even_if_configured_higher() {
        let mut config = test_config();
        config.max_auth_token_validity =
            crate::auth::DEFAULT_MAX_AUTH_TOKEN_VALIDITY + std::time::Duration::from_secs(60);

        let now = now_secs();
        let (fields, _digest) = build_token_fields(
            ZONE_ID,
            CHAIN_ID,
            now,
            now + crate::auth::DEFAULT_MAX_AUTH_TOKEN_VALIDITY.as_secs() + 1,
        );
        let mut blob = vec![0u8; 65];
        blob.extend_from_slice(&fields);
        let token = alloy_primitives::hex::encode(blob);
        let api = TestApi::default();

        let err = authenticate_token(&token, &config, &api)
            .await
            .expect_err("token window should exceed protocol maximum");
        assert!(matches!(
            err,
            AuthenticateError::Invalid(crate::auth::AuthError::WindowTooLarge)
        ));
        assert_eq!(err.status_code(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn revoked_keychain_key_is_classified_as_revoked() {
        let root_account = Address::repeat_byte(0x55);
        let access_signer = P256SigningKey::random(&mut OsRng);
        let now = now_secs();
        let (fields, digest) = build_token_fields(ZONE_ID, CHAIN_ID, now, now + 600);
        let (signature, key_id) =
            sign_keychain_signature(digest, &access_signer, root_account, 0x04)
                .expect("keychain signing failed");
        let token = build_token_with_signature(signature, &fields);
        let api = TestApi::with_key_info(
            root_account,
            key_id,
            KeyInfo {
                signatureType: KeyInfoSignatureType::P256,
                keyId: Address::ZERO,
                expiry: 0,
                enforceLimits: false,
                isRevoked: true,
            },
        );

        let err = authenticate_token(&token, &test_config(), &api)
            .await
            .expect_err("revoked key should fail authentication");
        assert!(matches!(
            err,
            AuthenticateError::Invalid(crate::auth::AuthError::RevokedKeychainKey)
        ));
        assert_eq!(err.status_code(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn expired_keychain_key_is_classified_as_expired() {
        let root_account = Address::repeat_byte(0x55);
        let access_signer = P256SigningKey::random(&mut OsRng);
        let now = now_secs();
        let (fields, digest) = build_token_fields(ZONE_ID, CHAIN_ID, now, now + 600);
        let (signature, key_id) =
            sign_keychain_signature(digest, &access_signer, root_account, 0x04)
                .expect("keychain signing failed");
        let token = build_token_with_signature(signature, &fields);
        let api = TestApi::with_key_info(
            root_account,
            key_id,
            KeyInfo {
                signatureType: KeyInfoSignatureType::P256,
                keyId: key_id,
                expiry: now,
                enforceLimits: false,
                isRevoked: false,
            },
        );

        let err = authenticate_token(&token, &test_config(), &api)
            .await
            .expect_err("expired key should fail authentication");
        assert!(matches!(
            err,
            AuthenticateError::Invalid(crate::auth::AuthError::ExpiredKeychainKey)
        ));
        assert_eq!(err.status_code(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn retired_root_signing_keys_are_rejected() {
        let signer = P256SigningKey::random(&mut OsRng);
        let now = now_secs();
        let (fields, digest) = build_token_fields(ZONE_ID, CHAIN_ID, now, now + 600);

        // A primitive token from an address with a Tempo commitment.
        let signature = sign_p256_signature(digest, &signer).expect("p256 signing failed");
        let root = signature
            .recover_signer(&digest)
            .expect("the signature recovers");
        let api = TestApi::default();
        let token = build_token_with_signature(signature, &fields);
        authenticate_token(&token, &test_config(), &api)
            .await
            .expect("an unregistered root signs");
        api.commitments.lock().insert(root, B256::repeat_byte(1));
        let err = authenticate_token(&token, &test_config(), &api)
            .await
            .expect_err("a retired root must not sign");
        assert!(matches!(
            err,
            AuthenticateError::Invalid(crate::auth::AuthError::RetiredRootKey)
        ));

        // A keychain token whose access key ID has a Tempo commitment.
        let account = Address::repeat_byte(0x55);
        let (signature, key_id) = sign_keychain_signature(digest, &signer, account, 0x04)
            .expect("keychain signing failed");
        let api = TestApi::with_key_info(
            account,
            key_id,
            KeyInfo {
                signatureType: KeyInfoSignatureType::P256,
                keyId: key_id,
                expiry: u64::MAX,
                enforceLimits: false,
                isRevoked: false,
            },
        );
        api.commitments.lock().insert(key_id, B256::repeat_byte(1));
        let err = authenticate_token(
            &build_token_with_signature(signature, &fields),
            &test_config(),
            &api,
        )
        .await
        .expect_err("a retired access key must not sign");
        assert!(matches!(
            err,
            AuthenticateError::Invalid(crate::auth::AuthError::RetiredRootKey)
        ));
    }

    #[tokio::test]
    async fn legacy_keychain_tokens_are_rejected() {
        let access_signer = P256SigningKey::random(&mut OsRng);
        let root_account = Address::repeat_byte(0x55);
        let now = now_secs();
        let (fields, digest) = build_token_fields(ZONE_ID, CHAIN_ID, now, now + 600);
        let token_and_api = |version| {
            let (signature, key_id) =
                sign_keychain_signature(digest, &access_signer, root_account, version)
                    .expect("signing failed");
            let token = build_token_with_signature(signature, &fields);
            let api = TestApi::with_key_info(
                root_account,
                key_id,
                KeyInfo {
                    signatureType: KeyInfoSignatureType::P256,
                    keyId: key_id,
                    expiry: u64::MAX,
                    enforceLimits: false,
                    isRevoked: false,
                },
            );
            (token, api)
        };

        let (token, api_v1) = token_and_api(0x03);
        let err = authenticate_token(&token, &test_config(), &api_v1)
            .await
            .expect_err("legacy keychain token must be rejected");
        assert!(matches!(
            err,
            AuthenticateError::Invalid(AuthError::InvalidSignature)
        ));

        let (token, api_v2) = token_and_api(0x04);
        let auth = authenticate_token(&token, &test_config(), &api_v2)
            .await
            .expect("the same key authenticates with a V2 token");
        assert_eq!(auth.caller, root_account);
    }

    /// Zone tokens accept SLH-DSA and ML-DSA-65 (TIP-1190, TIP-1193): a post-quantum root
    /// authenticates as its derived address, and a post-quantum access key registered on the zone
    /// authenticates as its root account when it signs the Keychain V2 digest.
    #[tokio::test]
    async fn post_quantum_tokens_authenticate() {
        use tempo_primitives::{SignatureType, crypto::post_quantum_test_utils};

        let root = Address::repeat_byte(0x55);
        let now = now_secs();
        let (fields, digest) = build_token_fields(ZONE_ID, CHAIN_ID, now, now + 600);
        for signature_type in [SignatureType::SlhDsa128s, SignatureType::MlDsa65] {
            let key_id = post_quantum_test_utils::address(signature_type, 7);
            let sign = |digest: B256| post_quantum_test_utils::sign(signature_type, 7, &digest);
            let api = TestApi::with_key_info(
                root,
                key_id,
                KeyInfo {
                    signatureType: signature_type.into(),
                    keyId: key_id,
                    expiry: u64::MAX,
                    enforceLimits: false,
                    isRevoked: false,
                },
            );
            let keychain =
                |digest| TempoSignature::Keychain(KeychainSignature::new(root, sign(digest)));

            let token =
                build_token_with_signature(TempoSignature::Primitive(sign(digest)), &fields);
            let auth = authenticate_token(&token, &test_config(), &api)
                .await
                .expect("a post-quantum root token authenticates");
            assert_eq!(auth.caller, key_id);

            let token = build_token_with_signature(
                keychain(KeychainSignature::signing_hash(digest, root)),
                &fields,
            );
            let auth = authenticate_token(&token, &test_config(), &api)
                .await
                .expect("a post-quantum access key token authenticates");
            assert_eq!(auth.caller, root);

            // An access key that signs the raw digest instead of the V2 signing hash still fails.
            let token = build_token_with_signature(keychain(digest), &fields);
            let err = authenticate_token(&token, &test_config(), &api)
                .await
                .expect_err("a keychain token over the wrong digest must be rejected");
            assert!(matches!(
                err,
                AuthenticateError::Invalid(AuthError::InvalidSignature)
            ));
        }
    }

    #[tokio::test]
    async fn configurable_access_keys_follow_their_tempo_commitment() {
        let owner = P256SigningKey::random(&mut OsRng);
        let root = Address::repeat_byte(0x55);
        let now = now_secs();
        let (fields, digest) = build_token_fields(ZONE_ID, CHAIN_ID, now, now + 600);
        // The access key is the configurable account of `owner`, signing for `root`.
        let (approval, key_id, config) = sign_configurable_account_signature(
            KeychainSignature::signing_hash(digest, root),
            &owner,
        )
        .expect("signing failed");
        let TempoSignature::ConfigurableAccount(approval) = approval else {
            unreachable!("a configurable account signature")
        };
        let config_commitment = config.commitment().expect("valid configuration");
        let token = build_token_with_signature(
            TempoSignature::Keychain(KeychainSignature::new(root, approval)),
            &fields,
        );
        let api = |signature_type| {
            TestApi::with_key_info(
                root,
                key_id,
                KeyInfo {
                    signatureType: signature_type,
                    keyId: key_id,
                    expiry: u64::MAX,
                    enforceLimits: false,
                    isRevoked: false,
                },
            )
        };
        let invalid = |result: Result<AuthContext, AuthenticateError>, expected: AuthError| {
            assert!(
                matches!(result, Err(AuthenticateError::Invalid(ref error))
                    if std::mem::discriminant(error) == std::mem::discriminant(&expected)),
                "{result:?}"
            );
        };

        // Unregistered, the owners derive the key ID. Then its matching commitment.
        let configurable = api(KeyInfoSignatureType::ConfigurableAccount);
        for commitment in [B256::ZERO, config_commitment] {
            configurable.commitments.lock().insert(key_id, commitment);
            let auth = authenticate_token(&token, &test_config(), &configurable)
                .await
                .expect("the configurable access key signs");
            assert_eq!(auth.caller, root);
            assert_eq!(
                auth.signer,
                AuthSigner::Keychain {
                    key_id,
                    config_commitment: Some(config_commitment),
                }
            );
        }
        // An owner update on Tempo retires the signed configuration.
        configurable
            .commitments
            .lock()
            .insert(key_id, B256::repeat_byte(1));
        invalid(
            authenticate_token(&token, &test_config(), &configurable).await,
            AuthError::InvalidSignature,
        );

        // A primitive grant accepts the owner quorum once its key migrated on Tempo.
        let primitive = api(KeyInfoSignatureType::P256);
        primitive
            .commitments
            .lock()
            .insert(key_id, config_commitment);
        authenticate_token(&token, &test_config(), &primitive)
            .await
            .expect("the migrated key signs under its primitive grant");
        primitive.commitments.lock().insert(key_id, B256::ZERO);
        invalid(
            authenticate_token(&token, &test_config(), &primitive).await,
            AuthError::KeychainSignatureTypeMismatch,
        );

        let before_t14 = TestApi {
            before_t14: true,
            ..api(KeyInfoSignatureType::ConfigurableAccount)
        };
        invalid(
            authenticate_token(&token, &test_config(), &before_t14).await,
            AuthError::InvalidSignature,
        );
    }

    #[tokio::test]
    async fn configurable_account_tokens_are_rejected_before_t14() {
        let key = P256SigningKey::random(&mut OsRng);
        let now = now_secs();
        let (fields, digest) = build_token_fields(ZONE_ID, CHAIN_ID, now, now + 600);
        let api = TestApi {
            before_t14: true,
            ..Default::default()
        };

        let (signature, _, _) =
            sign_configurable_account_signature(digest, &key).expect("signing failed");
        let err = authenticate_token(
            &build_token_with_signature(signature, &fields),
            &test_config(),
            &api,
        )
        .await
        .expect_err("configurable accounts are inactive before T14");
        assert!(matches!(
            err,
            AuthenticateError::Invalid(crate::auth::AuthError::InvalidSignature)
        ));

        // No root is retired before T14.
        let signature = sign_p256_signature(digest, &key).expect("p256 signing failed");
        let auth = authenticate_token(
            &build_token_with_signature(signature, &fields),
            &test_config(),
            &api,
        )
        .await
        .expect("a root signs before T14");
        assert_eq!(auth.signer, AuthSigner::Root);
    }

    #[tokio::test]
    async fn configurable_account_tokens_follow_the_tempo_commitment() {
        let owner = P256SigningKey::random(&mut OsRng);
        let now = now_secs();
        let (fields, digest) = build_token_fields(ZONE_ID, CHAIN_ID, now, now + 600);
        let (signature, account, config) =
            sign_configurable_account_signature(digest, &owner).expect("signing failed");
        let config_commitment = config.commitment().expect("valid configuration");
        let token = build_token_with_signature(signature, &fields);
        let api = TestApi::default();

        // Unregistered, the owners derive the account.
        let auth = authenticate_token(&token, &test_config(), &api)
            .await
            .expect("the derived account signs");
        assert_eq!(auth.caller, account);
        assert_eq!(
            auth.signer,
            AuthSigner::ConfigurableAccount { config_commitment }
        );
        api.commitments.lock().insert(account, config_commitment);
        authenticate_token(&token, &test_config(), &api)
            .await
            .expect("the registered account signs with its configuration");

        // An owner update on Tempo retires the signed configuration.
        api.commitments.lock().insert(account, B256::repeat_byte(1));
        let err = authenticate_token(&token, &test_config(), &api)
            .await
            .expect_err("a stale configuration must not sign");
        assert!(matches!(
            err,
            AuthenticateError::Invalid(crate::auth::AuthError::InvalidSignature)
        ));
    }
}
