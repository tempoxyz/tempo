use alloy_provider::{DynProvider, Provider as _, ProviderBuilder};
use alloy_rpc_client::{ConnectionConfig, RpcClient, WebSocketConfig};
use alloy_transport::{
    Authorization, BoxTransport, IntoBoxTransport, TransportErrorKind, TransportResult,
};
use futures::FutureExt as _;
use std::time::Duration;
use tempo_alloy::TempoNetwork;
use tower::{Layer, layer::util::Identity};
use zone_primitives::constants::MAX_WS_FRAME_AND_MESSAGE_SIZE;

/// Timeout for L1 RPC connects, head notifications, and requests.
pub const TIMEOUT: Duration = Duration::from_secs(10);

/// Connects an L1 [`RpcClient`] within [`TIMEOUT`], with optional WS reconnects.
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
    L: Layer<BoxTransport>,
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
    with_timeout(
        TIMEOUT,
        RpcClient::builder()
            .layer(layer)
            .connect_with_config(url, config),
        "L1 RPC connect timed out",
    )
    .await
}

/// Awaits an L1 `request`, failing with a transport error carrying `message` after `timeout`.
///
/// Not an `async fn`, which would hold both `request` and its timeout future and grow the
/// already large node launch future enough to overflow a 2 MiB stack in debug builds.
pub(crate) fn with_timeout<'a, T>(
    timeout: Duration,
    request: impl IntoFuture<Output = TransportResult<T>> + 'a,
    message: &'a str,
) -> impl Future<Output = TransportResult<T>> + 'a {
    tokio::time::timeout(timeout, request)
        .map(|result| result.unwrap_or_else(|_| Err(TransportErrorKind::custom_str(message))))
}

/// Connects an L1 [`DynProvider`] within [`TIMEOUT`], with optional WS reconnects.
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
    L: Layer<BoxTransport>,
    L::Service: IntoBoxTransport,
{
    Ok(ProviderBuilder::new_with_network::<TempoNetwork>()
        .connect_client(connect_client_with_layer(url, retry_interval, layer).await?)
        .erased())
}
