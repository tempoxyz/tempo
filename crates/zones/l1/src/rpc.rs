use alloy_provider::{DynProvider, Provider as _, ProviderBuilder};
use alloy_rpc_client::{ConnectionConfig, RpcClient, WebSocketConfig};
use alloy_transport::{
    BoxTransport, IntoBoxTransport, TransportErrorKind, TransportResult,
    layers::{TimeoutLayer, TimeoutService},
};
use std::time::Duration;
use tempo_alloy::TempoNetwork;
use tower::{Layer, layer::util::Identity};
use zone_primitives::constants::MAX_WS_FRAME_AND_MESSAGE_SIZE;

/// Timeout for L1 RPC connects and head notifications.
pub const TIMEOUT: Duration = Duration::from_secs(10);

/// Timeout for each L1 RPC request, after which it fails with [`TransportErrorKind::Timeout`].
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);

/// Connects an L1 [`RpcClient`] within [`TIMEOUT`], with optional WS reconnects. Requests time out
/// after [`REQUEST_TIMEOUT`].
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
    tokio::time::timeout(
        TIMEOUT,
        RpcClient::builder()
            .layer(layer)
            .layer(TimeoutLayer::new(REQUEST_TIMEOUT))
            .connect_with_config(url, config),
    )
    .await
    .unwrap_or_else(|_| Err(TransportErrorKind::custom_str("L1 RPC connect timed out")))
}

/// Connects an L1 [`DynProvider`] within [`TIMEOUT`], with optional WS reconnects. Requests time
/// out after [`REQUEST_TIMEOUT`].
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
