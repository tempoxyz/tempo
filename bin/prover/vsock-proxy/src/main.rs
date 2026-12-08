//! TCP-to-VSOCK proxy for connections to the Zones prover enclave.

use std::{
    io,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    num::{NonZeroU64, NonZeroUsize},
    process::ExitCode,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use axum::{Router, extract::State, http::StatusCode, routing::get};
use clap::Parser;
use metrics::{Counter, Gauge, Histogram};
use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};
use reth_metrics::Metrics;
use tokio::{
    io::copy_bidirectional,
    net::{TcpListener, TcpStream},
    signal::unix::{SignalKind, signal},
    sync::{OwnedSemaphorePermit, Semaphore},
    time::{sleep, timeout},
};
use tokio_util::task::TaskTracker;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

mod metrics_io;

const ACCEPT_RETRY_DELAY: Duration = Duration::from_millis(100);
const METRICS_UPKEEP_INTERVAL: Duration = Duration::from_secs(5);

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::builder()
                .with_default_directive(tracing::Level::INFO.into())
                .from_env_lossy(),
        )
        .with_writer(std::io::stderr)
        .init();

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            error!(%error, "Failed to start the Tokio runtime");
            return ExitCode::FAILURE;
        }
    };
    let result = runtime.block_on(Cli::parse().run());
    // A timed-out VSOCK connect keeps its blocking thread until the kernel call returns, and
    // dropping the runtime would wait for it.
    runtime.shutdown_background();

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            error!(%error, "VSOCK proxy failed");
            ExitCode::FAILURE
        }
    }
}

#[derive(Debug, Parser, PartialEq)]
#[command(
    version,
    about = "Forward TCP connections to a VSOCK endpoint via the host transport"
)]
struct Cli {
    /// TCP port on which to accept connections.
    #[arg(value_name = "TCP_PORT")]
    listen_port: u16,

    /// Destination VSOCK context identifier.
    #[arg(value_name = "VSOCK_CID")]
    vsock_cid: u32,

    /// Destination VSOCK port.
    #[arg(value_name = "VSOCK_PORT")]
    vsock_port: u32,

    /// Maximum number of connections that may be active at once.
    #[arg(long, default_value = "256")]
    max_connections: NonZeroUsize,

    /// Maximum time to wait for a VSOCK connection, in seconds.
    #[arg(long, default_value = "10", value_name = "SECONDS")]
    connect_timeout_secs: NonZeroU64,

    /// Maximum time to wait for active sessions after SIGTERM before exiting, in seconds.
    #[arg(long, default_value = "40", value_name = "SECONDS")]
    shutdown_timeout_secs: NonZeroU64,

    /// Address for the HTTP listener serving `/metrics` and `/ready`.
    #[arg(long, default_value = "127.0.0.1:9100")]
    metrics_addr: SocketAddr,
}

impl Cli {
    async fn run(self) -> io::Result<()> {
        let listen_addr = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, self.listen_port);
        let listener = TcpListener::bind(listen_addr).await?;
        let mut terminate = signal(SignalKind::terminate())?;
        let prometheus = PrometheusBuilder::new()
            .set_buckets(&[0.001, 0.01, 0.1, 0.5, 1.0, 5.0, 10.0, 30.0, 60.0, 300.0])
            .map_err(io::Error::other)?
            .install_recorder()
            .map_err(io::Error::other)?;
        let connect_timeout = Duration::from_secs(self.connect_timeout_secs.get());
        let http = HttpState {
            prometheus,
            enclave_reached: Arc::new(AtomicBool::new(false)),
            vsock_cid: self.vsock_cid,
            vsock_port: self.vsock_port,
            connect_timeout,
        };
        let http_listener = TcpListener::bind(self.metrics_addr).await?;
        tokio::spawn(serve_http(http_listener, http));
        let metrics = ProxyMetrics::default();
        metrics.active_connections.set(0.0);
        metrics
            .max_connections
            .set(self.max_connections.get() as f64);
        let connections = Arc::new(Semaphore::new(self.max_connections.get()));
        let sessions = TaskTracker::new();

        info!(
            %listen_addr,
            metrics_addr = %self.metrics_addr,
            vsock_cid = self.vsock_cid,
            vsock_port = self.vsock_port,
            max_connections = self.max_connections.get(),
            connect_timeout_secs = self.connect_timeout_secs.get(),
            "Listening for TCP connections"
        );

        loop {
            let (tcp, peer) = tokio::select! {
                _ = terminate.recv() => break,
                accepted = listener.accept() => match accepted {
                    Ok(connection) => connection,
                    Err(error) => {
                        metrics.accept_errors_total.increment(1);
                        error!(%error, "Failed to accept TCP connection; retrying");
                        sleep(ACCEPT_RETRY_DELAY).await;
                        continue;
                    }
                },
            };

            metrics.accepted_connections_total.increment(1);
            let permit = match Arc::clone(&connections).try_acquire_owned() {
                Ok(permit) => permit,
                Err(_) => {
                    metrics.rejected_connections_total.increment(1);
                    warn!(%peer, "Connection limit reached; rejecting client");
                    continue;
                }
            };
            metrics.active_connections.increment(1.0);
            let session = Session {
                _permit: permit,
                started: Instant::now(),
                metrics: metrics.clone(),
            };

            let cid = self.vsock_cid;
            let port = self.vsock_port;

            sessions.spawn(async move {
                if let Err(error) = proxy_connection(tcp, cid, port, session, connect_timeout).await
                {
                    error!(%peer, %error, "Connection failed");
                }
            });
        }

        // Kubernetes stops routing to the pod concurrently with SIGTERM, so the pod's preStop
        // delay must cover endpoint propagation before the listener closes here.
        drop(listener);
        sessions.close();
        info!(
            active_sessions = sessions.len(),
            "Received SIGTERM; stopped accepting and draining active sessions"
        );
        let shutdown_timeout = Duration::from_secs(self.shutdown_timeout_secs.get());
        if drain_sessions(&sessions, shutdown_timeout).await {
            info!("Drained all sessions");
        } else {
            warn!(
                active_sessions = sessions.len(),
                "Shutdown timeout elapsed; dropping remaining sessions"
            );
        }
        Ok(())
    }
}

#[derive(Metrics, Clone)]
#[metrics(scope = "vsock_proxy")]
struct ProxyMetrics {
    /// Accepted TCP connections, including rejected clients.
    accepted_connections_total: Counter,
    /// Clients rejected at the connection limit.
    rejected_connections_total: Counter,
    /// Successfully established VSOCK sessions.
    connected_connections_total: Counter,
    /// Sessions whose forwarding completed without error.
    completed_connections_total: Counter,
    /// Occupied connection slots, including connecting sessions.
    active_connections: Gauge,
    /// Configured connection limit.
    max_connections: Gauge,
    /// TCP accept failures.
    accept_errors_total: Counter,
    /// VSOCK setup failures, excluding timeouts.
    connect_errors_total: Counter,
    /// VSOCK setup timeouts.
    connect_timeouts_total: Counter,
    /// Bidirectional forwarding failures.
    forward_errors_total: Counter,
    /// Time awaiting VSOCK setup, including failures and timeouts.
    connect_duration_seconds: Histogram,
    /// Time holding a connection slot, including setup and failed sessions.
    session_duration_seconds: Histogram,
    /// Bytes successfully written to VSOCK, including partial transfers before errors.
    tcp_to_vsock_bytes_total: Counter,
    /// Bytes successfully written to TCP, including partial transfers before errors.
    vsock_to_tcp_bytes_total: Counter,
}

#[derive(Clone)]
struct HttpState {
    prometheus: PrometheusHandle,
    // Latched on the first successful dial: the enclave binds VSOCK only after initializing.
    enclave_reached: Arc<AtomicBool>,
    vsock_cid: u32,
    vsock_port: u32,
    connect_timeout: Duration,
}

async fn serve_http(listener: TcpListener, state: HttpState) {
    let prometheus = state.prometheus.clone();
    tokio::spawn(async move {
        let mut upkeep = tokio::time::interval(METRICS_UPKEEP_INTERVAL);
        loop {
            upkeep.tick().await;
            prometheus.run_upkeep();
        }
    });
    let router = Router::new()
        .route("/metrics", get(render_metrics))
        .route("/ready", get(ready))
        .with_state(state);
    if let Err(error) = axum::serve(listener, router).await {
        error!(%error, "HTTP listener failed");
    }
}

async fn render_metrics(State(state): State<HttpState>) -> String {
    state.prometheus.render()
}

/// Returns 200 once the enclave has accepted a VSOCK connection, 503 until then.
async fn ready(State(state): State<HttpState>) -> StatusCode {
    if state.enclave_reached.load(Ordering::Relaxed) {
        return StatusCode::OK;
    }
    let (cid, port) = (state.vsock_cid, state.vsock_port);
    let dial = tokio::task::spawn_blocking(move || connect_blocking(cid, port));
    match timeout(state.connect_timeout, dial).await {
        Ok(Ok(Ok(_stream))) => {
            info!(
                vsock_cid = cid,
                vsock_port = port,
                "Enclave reachable over VSOCK"
            );
            state.enclave_reached.store(true, Ordering::Relaxed);
            StatusCode::OK
        }
        _ => StatusCode::SERVICE_UNAVAILABLE,
    }
}

struct Session {
    _permit: OwnedSemaphorePermit,
    started: Instant,
    metrics: ProxyMetrics,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.metrics.active_connections.decrement(1.0);
        self.metrics
            .session_duration_seconds
            .record(self.started.elapsed().as_secs_f64());
    }
}

async fn proxy_connection(
    tcp: TcpStream,
    cid: u32,
    port: u32,
    session: Session,
    connect_timeout: Duration,
) -> io::Result<()> {
    // A timed-out blocking task cannot be cancelled, so move the permit into it to keep the
    // connection counted until connect_blocking returns. On success, the returned permit remains
    // held for the lifetime of the proxy session.
    let metrics = session.metrics.clone();
    let started = Instant::now();
    let result = timeout(
        connect_timeout,
        tokio::task::spawn_blocking(move || (connect_blocking(cid, port), session)),
    )
    .await;
    metrics
        .connect_duration_seconds
        .record(started.elapsed().as_secs_f64());
    let (mut vsock, _session) = result
        .map_err(|_| {
            metrics.connect_timeouts_total.increment(1);
            io::Error::new(io::ErrorKind::TimedOut, "VSOCK connection timed out")
        })?
        .map_err(io::Error::other)
        .and_then(|(stream, session)| Ok((tokio_vsock::VsockStream::new(stream?)?, session)))
        .inspect_err(|_| {
            metrics.connect_errors_total.increment(1);
        })?;
    metrics.connected_connections_total.increment(1);
    let mut tcp = metrics_io::MeteredStream {
        inner: tcp,
        bytes: metrics.vsock_to_tcp_bytes_total.clone(),
    };
    let mut vsock = metrics_io::MeteredStream {
        inner: &mut vsock,
        bytes: metrics.tcp_to_vsock_bytes_total.clone(),
    };
    copy_bidirectional(&mut tcp, &mut vsock)
        .await
        .inspect_err(|_| {
            metrics.forward_errors_total.increment(1);
        })?;
    metrics.completed_connections_total.increment(1);
    Ok(())
}

/// Waits for every session in the closed `sessions` tracker to finish. Returns `false` if
/// `limit` elapses first.
async fn drain_sessions(sessions: &TaskTracker, limit: Duration) -> bool {
    timeout(limit, sessions.wait()).await.is_ok()
}

#[cfg(target_os = "linux")]
const VMADDR_FLAG_TO_HOST: u8 = 1;

#[cfg(target_os = "linux")]
#[repr(C)]
struct SockAddrVm {
    family: libc::sa_family_t,
    reserved: libc::c_ushort,
    port: libc::c_uint,
    cid: libc::c_uint,
    flags: u8,
    zero: [u8; 3],
}

#[cfg(target_os = "linux")]
fn connect_blocking(cid: u32, port: u32) -> io::Result<vsock::VsockStream> {
    use std::{mem::size_of, os::fd::FromRawFd};

    let fd = unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }

    let addr = SockAddrVm {
        family: libc::AF_VSOCK as libc::sa_family_t,
        reserved: 0,
        port,
        cid,
        flags: VMADDR_FLAG_TO_HOST,
        zero: [0; 3],
    };

    let result = unsafe {
        libc::connect(
            fd,
            &addr as *const SockAddrVm as *const libc::sockaddr,
            size_of::<SockAddrVm>() as libc::socklen_t,
        )
    };

    if result < 0 {
        let error = io::Error::last_os_error();
        unsafe {
            libc::close(fd);
        }
        return Err(error);
    }

    Ok(unsafe { vsock::VsockStream::from_raw_fd(fd) })
}

#[cfg(not(target_os = "linux"))]
fn connect_blocking(_cid: u32, _port: u32) -> io::Result<vsock::VsockStream> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "VMADDR_FLAG_TO_HOST is supported only on Linux",
    ))
}

#[cfg(test)]
#[cfg(target_os = "linux")]
mod tests {
    use super::*;

    #[tokio::test]
    async fn timed_out_connect_keeps_slot_and_gauge_until_blocking_task_finishes() {
        let handle = PrometheusBuilder::new().install_recorder().unwrap();
        let connections = Arc::new(Semaphore::new(1));
        let permit = Arc::clone(&connections).try_acquire_owned().unwrap();
        let metrics = ProxyMetrics::default();
        metrics.active_connections.increment(1.0);
        let session = Session {
            _permit: permit,
            started: Instant::now(),
            metrics,
        };
        let (release, wait) = std::sync::mpsc::channel();
        let mut connect = tokio::task::spawn_blocking(move || {
            wait.recv_timeout(Duration::from_secs(5)).unwrap();
            session
        });
        assert!(
            timeout(Duration::from_millis(10), &mut connect)
                .await
                .is_err()
        );
        assert_eq!(connections.available_permits(), 0);
        assert!(handle.render().contains("vsock_proxy_active_connections 1"));
        release.send(()).unwrap();
        drop(
            timeout(Duration::from_secs(1), connect)
                .await
                .unwrap()
                .unwrap(),
        );
        assert_eq!(connections.available_permits(), 1);
        let rendered = handle.render();
        assert!(rendered.contains("vsock_proxy_active_connections 0"));
        assert!(rendered.contains("vsock_proxy_session_duration_seconds_count 1"));
    }

    #[tokio::test]
    async fn drain_waits_for_sessions_until_the_shutdown_timeout() {
        let sessions = TaskTracker::new();
        let (finish, finished) = tokio::sync::oneshot::channel::<()>();
        sessions.spawn(async move {
            finished.await.unwrap();
        });
        sessions.close();
        assert!(!drain_sessions(&sessions, Duration::from_millis(50)).await);

        finish.send(()).unwrap();
        assert!(drain_sessions(&sessions, Duration::from_secs(1)).await);
    }

    #[test]
    fn socket_address_matches_linux_abi() {
        assert_eq!(
            std::mem::size_of::<SockAddrVm>(),
            std::mem::size_of::<libc::sockaddr_vm>()
        );
        assert_eq!(std::mem::offset_of!(SockAddrVm, flags), 12);

        let addr = SockAddrVm {
            family: libc::AF_VSOCK as libc::sa_family_t,
            reserved: 0,
            port: 5000,
            cid: 16,
            flags: VMADDR_FLAG_TO_HOST,
            zero: [0; 3],
        };

        assert_eq!(addr.flags, VMADDR_FLAG_TO_HOST);
    }
}
