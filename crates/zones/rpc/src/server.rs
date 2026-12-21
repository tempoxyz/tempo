//! Redacted zone RPC server.
//!
//! An axum HTTP server backed by the zone node's EthApi, with
//! authentication and privacy redactions applied per-method.
//!
//! Supports both HTTP POST and WebSocket transports.

use axum::{
    Router,
    body::Bytes,
    extract::{ConnectInfo, State},
    http::{HeaderMap, StatusCode, header},
    response::IntoResponse,
    routing::{get, post},
};
use parking_lot::Mutex;
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};
use tempo_contracts::precompiles::account_keychain::IAccountKeychain::{
    KeyInfo, SignatureType as KeyInfoSignatureType,
};
use tempo_primitives::transaction::tt_signature::TempoSignature;
use tracing::info;

use crate::{
    auth::{self, AuthContext, AuthSigner, now_unix_seconds},
    config::RedactedRpcConfig,
    error::{AuthError, AuthenticateError},
    handlers::{self, ZoneRpcApi},
    metrics::{RedactedRpcAuthMetrics, RedactedRpcCallMetrics},
    types::{JsonRpcError, JsonRpcRequest, JsonRpcResponse, Method},
    ws::handle_ws_upgrade,
};

/// Maximum number of requests in a single JSON-RPC batch.
pub(crate) const MAX_BATCH_SIZE: usize = 100;

/// Methods served to requests without an `X-Authorization-Token`. Their handlers must not read
/// the caller from the [`AuthContext`].
pub(crate) const UNAUTHENTICATED_METHODS: &[Method] = &[Method::ZoneIssueDepositCodes];

/// Most unauthenticated requests the server answers per second from one client.
pub(crate) const UNAUTHENTICATED_REQUESTS_PER_CLIENT_SECOND: u32 = 20;

/// Most unauthenticated requests the server answers per second from one IPv6 /48, so one
/// allocation cannot fill the global budget by spreading requests over its /64s.
pub(crate) const UNAUTHENTICATED_REQUESTS_PER_NETWORK_SECOND: u32 = 100;

/// Most unauthenticated requests the server answers per second across all clients.
pub(crate) const UNAUTHENTICATED_REQUESTS_PER_SECOND: u32 = 1_000;

/// Most clients tracked in one window; a new client past it is refused until the window resets.
const MAX_TRACKED_CLIENTS: usize = 65_536;

/// The client an unauthenticated request is counted against: its IPv4 address, or the /64 of its
/// IPv6 address, so one host cannot rotate through its own prefix for fresh budgets.
fn client_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(Ipv6Addr::from(u128::from(v6) & (u128::MAX << 64))),
        },
        v4 => v4,
    }
}

/// The IPv6 /48 a client key belongs to, budgeted as a whole on top of its /64s. `None` for
/// IPv4, whose addresses are budgeted individually.
fn network_key(client: IpAddr) -> Option<Ipv6Addr> {
    match client {
        IpAddr::V6(v6) => Some(Ipv6Addr::from(u128::from(v6) & (u128::MAX << 80))),
        IpAddr::V4(_) => None,
    }
}

/// Fixed one-second windows limiting unauthenticated requests per client, under a global cap.
#[derive(Debug)]
pub(crate) struct UnauthenticatedRateLimit {
    per_client: u32,
    per_network: u32,
    total: u32,
    window: Mutex<RateWindow>,
}

#[derive(Debug)]
struct RateWindow {
    started: Instant,
    total: u32,
    clients: HashMap<IpAddr, u32>,
    networks: HashMap<Ipv6Addr, u32>,
}

impl UnauthenticatedRateLimit {
    pub(crate) fn new(per_client: u32, per_network: u32, total: u32) -> Self {
        Self {
            per_client,
            per_network,
            total,
            window: Mutex::new(RateWindow {
                started: Instant::now(),
                total: 0,
                clients: HashMap::new(),
                networks: HashMap::new(),
            }),
        }
    }

    /// Takes `requests` from `client`'s budget, its IPv6 /48's budget and the global budget for
    /// the current window, or none if they do not all fit in each.
    pub(crate) fn try_acquire(&self, client: IpAddr, requests: usize) -> bool {
        let mut window = self.window.lock();
        let now = Instant::now();
        if now.duration_since(window.started) >= Duration::from_secs(1) {
            window.started = now;
            window.total = 0;
            window.clients.clear();
            window.networks.clear();
        }
        let Ok(requests) = u32::try_from(requests) else {
            return false;
        };
        let client = client_key(client);
        let used = window.clients.get(&client).copied().unwrap_or_default();
        if used == 0 && window.clients.len() >= MAX_TRACKED_CLIENTS {
            return false;
        }
        let (Some(client_used), Some(total_used)) = (
            used.checked_add(requests),
            window.total.checked_add(requests),
        ) else {
            return false;
        };
        if client_used > self.per_client || total_used > self.total {
            return false;
        }
        if let Some(network) = network_key(client) {
            let used = window.networks.get(&network).copied().unwrap_or_default();
            if used == 0 && window.networks.len() >= MAX_TRACKED_CLIENTS {
                return false;
            }
            match used.checked_add(requests) {
                Some(network_used) if network_used <= self.per_network => {
                    window.networks.insert(network, network_used);
                }
                _ => return false,
            }
        }
        window.clients.insert(client, client_used);
        window.total = total_used;
        true
    }
}

/// The number of requests in `body` if it is a single request or a batch made only of
/// [`UNAUTHENTICATED_METHODS`], or `None` otherwise.
pub(crate) fn unauthenticated_request_count(body: &str) -> Option<usize> {
    let allowed = |request: &JsonRpcRequest| {
        Method::from_name(&request.method)
            .is_some_and(|method| UNAUTHENTICATED_METHODS.contains(&method))
    };
    let trimmed = body.trim_start();
    if trimmed.starts_with('[') {
        let requests = serde_json::from_str::<Vec<JsonRpcRequest>>(trimmed).ok()?;
        (!requests.is_empty() && requests.len() <= MAX_BATCH_SIZE && requests.iter().all(allowed))
            .then_some(requests.len())
    } else {
        let request = serde_json::from_str::<JsonRpcRequest>(trimmed).ok()?;
        allowed(&request).then_some(1)
    }
}

/// The context unauthenticated requests are dispatched with. It names no caller.
fn unauthenticated_context() -> AuthContext {
    AuthContext {
        caller: alloy_primitives::Address::ZERO,
        expires_at: 0,
        signer: AuthSigner::Root,
    }
}

/// Shared state for the redacted RPC server.
#[derive(Clone)]
pub struct RpcState {
    /// Server configuration.
    pub config: RedactedRpcConfig,
    /// Type-erased EthApi for handling RPC methods.
    pub api: Arc<dyn ZoneRpcApi>,
    /// Authentication failure metric for the redacted RPC.
    auth_metrics: RedactedRpcAuthMetrics,
    /// Limit on requests served without authentication.
    unauthenticated_limit: Arc<UnauthenticatedRateLimit>,
}

/// Start the redacted zone RPC server.
///
/// The `api` argument provides the underlying EthApi methods (obtained from
/// the zone node's launched handle).
pub async fn start_redacted_rpc(
    config: RedactedRpcConfig,
    api: Arc<dyn ZoneRpcApi>,
) -> eyre::Result<std::net::SocketAddr> {
    let listen_addr = config.listen_addr;
    let state = Arc::new(RpcState {
        config,
        api,
        auth_metrics: RedactedRpcAuthMetrics::default(),
        unauthenticated_limit: Arc::new(UnauthenticatedRateLimit::new(
            UNAUTHENTICATED_REQUESTS_PER_CLIENT_SECOND,
            UNAUTHENTICATED_REQUESTS_PER_NETWORK_SECOND,
            UNAUTHENTICATED_REQUESTS_PER_SECOND,
        )),
    });

    let app = Router::new()
        .route("/", post(handle_rpc))
        .route("/", get(handle_ws_upgrade))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind(listen_addr).await?;
    let local_addr = listener.local_addr()?;

    info!(target: "zone::rpc", %local_addr, "Starting redacted zone RPC server");

    tokio::spawn(async move {
        if let Err(err) = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        {
            tracing::error!(target: "zone::rpc", %err, "Redacted RPC server failed");
        }
    });

    Ok(local_addr)
}

/// Pre-serialized JSON-RPC response body.
pub(crate) struct RpcResult(String);

impl IntoResponse for RpcResult {
    fn into_response(self) -> axum::response::Response {
        ([(header::CONTENT_TYPE, "application/json")], self.0).into_response()
    }
}

impl RpcResult {
    fn single(response: JsonRpcResponse, max_response_size: usize) -> Self {
        Self(serialize_response_with_limit(response, max_response_size))
    }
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
async fn handle_rpc(
    State(state): State<Arc<RpcState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    let body_str = match std::str::from_utf8(&body) {
        Ok(s) => s,
        Err(_) => {
            return (StatusCode::BAD_REQUEST, "invalid UTF-8").into_response();
        }
    };

    let auth = match authenticate(&headers, &state.config, state.api.as_ref()).await {
        Ok(auth) => auth,
        // TIP-1196: a few methods are served to callers without a token, under a rate limit.
        Err(AuthenticateError::Invalid(AuthError::Missing))
            if let Some(requests) = unauthenticated_request_count(body_str) =>
        {
            if !state.unauthenticated_limit.try_acquire(peer.ip(), requests) {
                return (StatusCode::TOO_MANY_REQUESTS, "").into_response();
            }
            unauthenticated_context()
        }
        Err(e) => {
            if e.is_invalid() {
                state.auth_metrics.auth_failures_total.increment(1);
            }
            e.log("http");
            return (e.status_code(), "").into_response();
        }
    };

    process_rpc_text(
        body_str,
        &auth,
        state.api.as_ref(),
        state.config.max_response_size,
    )
    .await
    .into_response()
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
    use alloy_primitives::{Address, B256, Bytes, map::AddressMap};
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

    #[test]
    fn only_unauthenticated_methods_skip_authentication() {
        use super::unauthenticated_request_count as count;
        let issue = r#"{"jsonrpc":"2.0","id":1,"method":"zone_issueDepositCodes","params":[]}"#;
        let balance = r#"{"jsonrpc":"2.0","id":2,"method":"eth_getBalance","params":[]}"#;
        assert_eq!(count(issue), Some(1));
        assert_eq!(count(&format!("[{issue},{issue}]")), Some(2));
        assert_eq!(count(balance), None);
        assert_eq!(count(&format!("[{issue},{balance}]")), None);
        assert_eq!(count("[]"), None);
        assert_eq!(count("not json"), None);
        let oversized = vec![issue; super::MAX_BATCH_SIZE + 1].join(",");
        assert_eq!(count(&format!("[{oversized}]")), None);
    }

    #[test]
    fn unauthenticated_rate_limit_is_per_client_and_resets_each_second() {
        use std::net::IpAddr;
        let a: IpAddr = "10.0.0.1".parse().unwrap();
        let b: IpAddr = "10.0.0.2".parse().unwrap();
        let c: IpAddr = "10.0.0.3".parse().unwrap();
        let limit = super::UnauthenticatedRateLimit::new(3, 5, 5);
        assert!(limit.try_acquire(a, 2));
        assert!(
            !limit.try_acquire(a, 2),
            "a batch that does not fit is refused whole"
        );
        assert!(limit.try_acquire(a, 1));
        assert!(!limit.try_acquire(a, 1));
        assert!(
            limit.try_acquire(b, 2),
            "one client exhausting its budget leaves others theirs"
        );
        assert!(
            !limit.try_acquire(c, 1),
            "the global cap still bounds the total"
        );
        limit.window.lock().started -= std::time::Duration::from_secs(1);
        assert!(limit.try_acquire(a, 3));
    }

    #[test]
    fn unauthenticated_clients_are_keyed_by_ipv4_or_ipv6_prefix() {
        use std::net::IpAddr;
        let limit = super::UnauthenticatedRateLimit::new(1, 100, 100);
        let first: IpAddr = "2001:db8::1".parse().unwrap();
        let same_prefix: IpAddr = "2001:db8::ffff:2".parse().unwrap();
        let other_prefix: IpAddr = "2001:db8:0:1::1".parse().unwrap();
        assert!(limit.try_acquire(first, 1));
        assert!(!limit.try_acquire(same_prefix, 1));
        assert!(limit.try_acquire(other_prefix, 1));

        let v4: IpAddr = "192.0.2.1".parse().unwrap();
        let mapped: IpAddr = "::ffff:192.0.2.1".parse().unwrap();
        assert!(limit.try_acquire(v4, 1));
        assert!(!limit.try_acquire(mapped, 1));
    }

    #[test]
    fn one_ipv6_allocation_cannot_fill_the_global_budget() {
        use std::net::{IpAddr, Ipv6Addr};
        let limit = super::UnauthenticatedRateLimit::new(2, 6, 100);
        let subnet =
            |net: u16, sub: u16| IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, net, sub, 0, 0, 0, 1));
        for sub in 0..3 {
            assert!(limit.try_acquire(subnet(0, sub), 2));
        }
        assert!(
            !limit.try_acquire(subnet(0, 3), 1),
            "a fresh /64 in a spent /48 is refused"
        );
        assert!(
            limit.try_acquire(subnet(1, 0), 2),
            "another /48 keeps its budget"
        );
        assert!(limit.try_acquire("192.0.2.1".parse().unwrap(), 2));
    }

    const ZONE_ID: u32 = 7;
    const CHAIN_ID: u64 = 99;
    const PORTAL: Address = Address::repeat_byte(0x22);

    #[derive(Default)]
    struct TestApi {
        key_infos: Mutex<HashMap<(Address, Address), KeyInfo>>,
        commitments: Mutex<AddressMap<B256>>,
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
