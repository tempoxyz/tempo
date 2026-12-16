use std::{
    task::{Context, Poll},
    time::Duration,
};

use alloy_json_rpc::{RequestPacket, ResponsePacket};
use alloy_rpc_client::{ConnectionConfig, RpcClient, WebSocketConfig};
use alloy_transport::{TransportError, TransportErrorKind, TransportFut, TransportResult};
use tower::{Layer, Service};
use zone_primitives::constants::MAX_WS_FRAME_AND_MESSAGE_SIZE;

/// Timeout for L1 RPC connects, requests, and head notifications.
pub const L1_RPC_TIMEOUT: Duration = Duration::from_secs(10);

/// Tower layer bounding every RPC request with a timeout.
#[derive(Clone, Copy, Debug)]
pub struct TimeoutLayer {
    timeout: Duration,
}

impl TimeoutLayer {
    /// Creates a timeout layer with the given request timeout.
    pub const fn new(timeout: Duration) -> Self {
        Self { timeout }
    }
}

impl<S> Layer<S> for TimeoutLayer {
    type Service = TimeoutService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        TimeoutService {
            inner,
            timeout: self.timeout,
        }
    }
}

/// Tower service bounding each RPC request future with `tokio::time::timeout`.
#[derive(Clone, Debug)]
pub struct TimeoutService<S> {
    inner: S,
    timeout: Duration,
}

impl<S> Service<RequestPacket> for TimeoutService<S>
where
    S: Service<RequestPacket, Response = ResponsePacket, Error = TransportError>,
    S::Future: Send + 'static,
{
    type Response = ResponsePacket;
    type Error = TransportError;
    type Future = TransportFut<'static>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: RequestPacket) -> Self::Future {
        let fut = self.inner.call(req);
        let timeout = self.timeout;
        Box::pin(async move {
            tokio::time::timeout(timeout, fut)
                .await
                .unwrap_or_else(|_| Err(TransportErrorKind::custom_str("L1 RPC request timed out")))
        })
    }
}

/// WebSocket connection config with Tempo's max frame and message size limits.
pub fn ws_connection_config() -> ConnectionConfig {
    ConnectionConfig::new().with_ws_config(
        WebSocketConfig::default()
            .max_frame_size(Some(MAX_WS_FRAME_AND_MESSAGE_SIZE))
            .max_message_size(Some(MAX_WS_FRAME_AND_MESSAGE_SIZE)),
    )
}

/// Connection config for long-lived L1 RPC clients with unbounded WebSocket reconnects.
pub fn rpc_connection_config(retry_connection_interval: Duration) -> ConnectionConfig {
    ws_connection_config()
        .with_max_retries(u32::MAX)
        .with_retry_interval(retry_connection_interval)
}

/// Connects an L1 [`RpcClient`] with [`TimeoutLayer`] and a bounded connect timeout.
pub async fn connect_l1_rpc_client(
    url: &str,
    retry_connection_interval: Duration,
) -> TransportResult<RpcClient> {
    connect_l1_rpc_client_with_config(url, rpc_connection_config(retry_connection_interval)).await
}

/// Connects an L1 [`RpcClient`] with a custom [`ConnectionConfig`], [`TimeoutLayer`], and a
/// bounded connect timeout.
pub async fn connect_l1_rpc_client_with_config(
    url: &str,
    config: ConnectionConfig,
) -> TransportResult<RpcClient> {
    tokio::time::timeout(
        L1_RPC_TIMEOUT,
        RpcClient::builder()
            .layer(TimeoutLayer::new(L1_RPC_TIMEOUT))
            .connect_with_config(url, config),
    )
    .await
    .unwrap_or_else(|_| Err(TransportErrorKind::custom_str("L1 RPC connect timed out")))
}
