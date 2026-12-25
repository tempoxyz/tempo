use std::{net::SocketAddr, sync::Arc};

use axum::{
    Extension, Router,
    body::Body,
    http::{Response, StatusCode, header},
    routing::get,
};
use commonware_runtime::{Handle, Metrics as _, Spawner as _, tokio::Context};
use eyre::WrapErr as _;
use tokio::net::TcpListener;

use crate::readiness::Readiness;

/// Installs a metrics server so that commonware can publish its metrics.
///
/// It also serves `/readyz`, which answers 200 if `readiness` passes, and otherwise 503 with the
/// reason.
///
/// This is lifted straight from [`commonware_runtime::tokio::telemetry::init`],
/// because it also wants to install a tracing subscriber, which clashes with
/// reth ethereum cli doing the same thing.
pub fn install(
    context: Context,
    listen_addr: SocketAddr,
    readiness: Readiness,
) -> Handle<eyre::Result<()>> {
    context.spawn(move |context| async move {
        // Create a tokio listener for the metrics server.
        //
        // We explicitly avoid using a runtime `Listener` because
        // it will track bandwidth used for metrics and apply a policy
        // for read/write timeouts fit for a p2p network.
        let listener = TcpListener::bind(listen_addr)
            .await
            .wrap_err("failed to bind provided address")?;

        // Create a router for the metrics server
        let context = Arc::new(context);
        let readiness = Arc::new(readiness);
        let app = Router::new()
            .route(
                "/metrics",
                get(|Extension(ctx): Extension<Arc<Context>>| async move {
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_TYPE, "text/plain; version=0.0.4")
                        .body(Body::from(ctx.encode()))
                        .expect("Failed to create response")
                }),
            )
            .route(
                "/readyz",
                get(|Extension(ctx): Extension<Arc<Context>>| async move {
                    match readiness.check(&*ctx) {
                        Ok(()) => (StatusCode::OK, "ready".to_string()),
                        Err(reason) => (StatusCode::SERVICE_UNAVAILABLE, reason.to_string()),
                    }
                }),
            )
            .layer(Extension(context));

        // Serve the metrics over HTTP.
        //
        // `serve` will spawn its own tasks using `tokio::spawn` (and there is no way to specify
        // it to do otherwise). These tasks will not be tracked like metrics spawned using `Spawner`.
        axum::serve(listener, app.into_make_service())
            .await
            .map_err(Into::into)
    })
}
