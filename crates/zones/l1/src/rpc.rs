use alloy_json_rpc::{RequestPacket, ResponsePacket};
use alloy_provider::{DynProvider, Provider as _, ProviderBuilder};
use alloy_rpc_client::{ConnectionConfig, RpcClient, WebSocketConfig};
use alloy_transport::{
    Authorization, BoxTransport, IntoBoxTransport, TransportError, TransportErrorKind,
    TransportFut, TransportResult,
};
use std::{
    task::{Context, Poll},
    time::Duration,
};
use tempo_alloy::TempoNetwork;
use tower::{Layer, Service, layer::util::Identity};
use zone_primitives::constants::MAX_WS_FRAME_AND_MESSAGE_SIZE;

/// Timeout for L1 RPC connects, requests, and head notifications.
pub const L1_RPC_TIMEOUT: Duration = Duration::from_secs(10);

/// Tower layer bounding every RPC request with [`L1_RPC_TIMEOUT`].
#[derive(Clone, Copy, Debug)]
pub struct TimeoutLayer;

impl<S> Layer<S> for TimeoutLayer {
    type Service = TimeoutService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        TimeoutService { inner }
    }
}

/// Tower service that bounds each RPC request with [`L1_RPC_TIMEOUT`].
#[derive(Clone, Debug)]
pub struct TimeoutService<S> {
    inner: S,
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
        Box::pin(async move {
            tokio::time::timeout(L1_RPC_TIMEOUT, fut)
                .await
                .unwrap_or_else(|_| Err(TransportErrorKind::custom_str("L1 RPC request timed out")))
        })
    }
}

fn connection_config(url: &str, retry_interval: Option<Duration>) -> ConnectionConfig {
    let mut config = ConnectionConfig::new().with_ws_config(
        WebSocketConfig::default()
            .max_frame_size(Some(MAX_WS_FRAME_AND_MESSAGE_SIZE))
            .max_message_size(Some(MAX_WS_FRAME_AND_MESSAGE_SIZE)),
    );
    if let Some(interval) = retry_interval {
        config = config
            .with_max_retries(u32::MAX)
            .with_retry_interval(interval);
    }
    if let Ok(parsed) = url::Url::parse(url)
        && (!parsed.username().is_empty() || parsed.password().is_some())
    {
        config = config.with_auth(Authorization::basic(
            parsed.username(),
            parsed.password().unwrap_or_default(),
        ));
    }
    config
}

/// Connects an L1 [`RpcClient`] with [`L1_RPC_TIMEOUT`].
///
/// Passing `Some(interval)` enables unbounded WebSocket reconnects at that interval.
pub async fn connect_l1_rpc_client(
    url: &str,
    retry_interval: Option<Duration>,
) -> TransportResult<RpcClient> {
    connect_l1_rpc_client_with_layer(url, retry_interval, Identity::new()).await
}

/// Connects an L1 [`RpcClient`] with an outer Tower layer stacked outside [`TimeoutLayer`].
pub async fn connect_l1_rpc_client_with_layer<L>(
    url: &str,
    retry_interval: Option<Duration>,
    layer: L,
) -> TransportResult<RpcClient>
where
    L: Layer<TimeoutService<BoxTransport>>,
    L::Service: IntoBoxTransport,
{
    tokio::time::timeout(
        L1_RPC_TIMEOUT,
        RpcClient::builder()
            .layer(layer)
            .layer(TimeoutLayer)
            .connect_with_config(url, connection_config(url, retry_interval)),
    )
    .await
    .unwrap_or_else(|_| Err(TransportErrorKind::custom_str("L1 RPC connect timed out")))
}

/// Connects a read-only L1 [`DynProvider`] with [`L1_RPC_TIMEOUT`].
pub async fn connect_l1_provider(
    url: &str,
    retry_interval: Option<Duration>,
) -> TransportResult<DynProvider<TempoNetwork>> {
    connect_l1_provider_with_layer(url, retry_interval, Identity::new()).await
}

/// Connects a read-only L1 [`DynProvider`] with an outer Tower layer stacked outside
/// [`TimeoutLayer`].
pub async fn connect_l1_provider_with_layer<L>(
    url: &str,
    retry_interval: Option<Duration>,
    layer: L,
) -> TransportResult<DynProvider<TempoNetwork>>
where
    L: Layer<TimeoutService<BoxTransport>>,
    L::Service: IntoBoxTransport,
{
    let client = connect_l1_rpc_client_with_layer(url, retry_interval, layer).await?;
    Ok(ProviderBuilder::new_with_network::<TempoNetwork>()
        .connect_client(client)
        .erased())
}
