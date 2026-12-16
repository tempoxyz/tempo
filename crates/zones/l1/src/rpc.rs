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
pub const TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug)]
pub(crate) struct TimeoutLayer;

impl<S> Layer<S> for TimeoutLayer {
    type Service = TimeoutService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        TimeoutService(inner)
    }
}

#[derive(Clone, Debug)]
pub(crate) struct TimeoutService<S>(S);

impl<S> Service<RequestPacket> for TimeoutService<S>
where
    S: Service<RequestPacket, Response = ResponsePacket, Error = TransportError>,
    S::Future: Send + 'static,
{
    type Response = ResponsePacket;
    type Error = TransportError;
    type Future = TransportFut<'static>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.0.poll_ready(cx)
    }

    fn call(&mut self, req: RequestPacket) -> Self::Future {
        if matches!(&req, RequestPacket::Single(r) if r.method() == "eth_sendRawTransactionSync") {
            return Box::pin(self.0.call(req));
        }
        let fut = self.0.call(req);
        Box::pin(async move {
            tokio::time::timeout(TIMEOUT, fut)
                .await
                .unwrap_or_else(|_| Err(TransportErrorKind::custom_str("L1 RPC request timed out")))
        })
    }
}

/// Connects an L1 [`RpcClient`] with [`TIMEOUT`] and optional WS reconnects.
pub async fn connect_client(
    url: &str,
    retry_interval: Option<Duration>,
) -> TransportResult<RpcClient> {
    connect_client_with_layer(url, retry_interval, Identity::new()).await
}

async fn connect_client_with_layer<L>(
    url: &str,
    retry_interval: Option<Duration>,
    layer: L,
) -> TransportResult<RpcClient>
where
    L: Layer<TimeoutService<BoxTransport>>,
    L::Service: IntoBoxTransport,
{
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
    tokio::time::timeout(
        TIMEOUT,
        RpcClient::builder()
            .layer(layer)
            .layer(TimeoutLayer)
            .connect_with_config(url, config),
    )
    .await
    .unwrap_or_else(|_| Err(TransportErrorKind::custom_str("L1 RPC connect timed out")))
}

/// Connects an L1 [`DynProvider`] with [`TIMEOUT`] and optional WS reconnects.
pub async fn connect_provider(
    url: &str,
    retry_interval: Option<Duration>,
) -> TransportResult<DynProvider<TempoNetwork>> {
    connect_provider_with_layer(url, retry_interval, Identity::new()).await
}

pub(crate) async fn connect_provider_with_layer<L>(
    url: &str,
    retry_interval: Option<Duration>,
    layer: L,
) -> TransportResult<DynProvider<TempoNetwork>>
where
    L: Layer<TimeoutService<BoxTransport>>,
    L::Service: IntoBoxTransport,
{
    Ok(ProviderBuilder::new_with_network::<TempoNetwork>()
        .connect_client(connect_client_with_layer(url, retry_interval, layer).await?)
        .erased())
}
