//! [`TestChecker`]: the zone checker in a test zone, on the blocks as they are or on falsified ones.

use std::{
    future::{Future as _, poll_fn},
    mem,
    pin::pin,
    sync::Arc,
};

use alloy_primitives::Log;
use futures::{Stream, StreamExt as _};
use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusRecorder};
use reth_chainspec::ChainSpecProvider;
use reth_exex::{ExExContext, ExExNotification, ExExNotifications, Wal};
use reth_node_api::{FullNodeComponents, NodeTypes};
use tempo_chainspec::spec::TempoHardforks;
use tempo_primitives::TempoPrimitives;
use tokio::sync::mpsc;
use zone_checker::{CheckerConfig, CheckerExEx};

use super::{DEFAULT_POLL, L1_TIMEOUT, poll_until};

/// Changes the logs of one receipt and returns `true`, or leaves them alone and returns `false`.
pub(crate) type Falsify = fn(&mut [Log]) -> bool;

/// A checker that [`ZoneLaunch::checkers`](super::ZoneLaunch::checkers) installs in a zone.
#[derive(Clone)]
pub(crate) struct TestChecker {
    /// Changes the first receipt that it applies to before the checker sees it.
    falsify: Option<Falsify>,
    /// Keeps the metrics of this checker apart from those of the zone's other checkers.
    metrics: Arc<PrometheusRecorder>,
}

impl TestChecker {
    pub(crate) fn new(falsify: Option<Falsify>) -> Self {
        Self {
            falsify,
            metrics: Arc::new(PrometheusBuilder::new().build_recorder()),
        }
    }

    /// Runs the checker as an execution extension of the zone.
    pub(crate) async fn run<Node>(
        self,
        config: CheckerConfig,
        mut ctx: ExExContext<Node>,
    ) -> eyre::Result<()>
    where
        Node: FullNodeComponents<Types: NodeTypes<Primitives = TempoPrimitives>>,
        <Node::Provider as ChainSpecProvider>::ChainSpec: TempoHardforks,
    {
        // Only read for a checker whose head is not in the zone's history.
        let wal = tempfile::tempdir()?;
        if let Some(falsify) = self.falsify {
            let (sender, receiver) = mpsc::channel(1);
            let falsified = ExExNotifications::new(
                ctx.head,
                ctx.provider().clone(),
                ctx.evm_config().clone(),
                receiver,
                Wal::new(wal.path())?.handle(),
            );
            let original = mem::replace(&mut ctx.notifications, falsified);
            tokio::spawn(forward_falsified(original, falsify, sender));
        }

        let mut run = pin!(CheckerExEx::new(config).run(ctx));
        poll_fn(|cx| metrics::with_local_recorder(&*self.metrics, || run.as_mut().poll(cx))).await
    }

    /// Waits until the checker accounted for the L1 block `number` without a finding.
    pub(crate) async fn assert_imports(&self, number: u64) -> eyre::Result<()> {
        poll_until(
            L1_TIMEOUT,
            DEFAULT_POLL,
            &format!("the checker accounts for L1 block {number}"),
            || async {
                self.ensure_enabled()?;
                eyre::ensure!(
                    self.gauge("divergence_active") != Some(1),
                    "the checker found a divergence after zone block {:?}",
                    self.gauge("verified_zone_height")
                );
                Ok((self.gauge("imported_tempo_height") >= Some(number)).then_some(()))
            },
        )
        .await
    }

    /// Waits for a finding and asserts that it is about the zone block `number`.
    pub(crate) async fn assert_rejects(&self, number: u64) -> eyre::Result<()> {
        poll_until(
            L1_TIMEOUT,
            DEFAULT_POLL,
            &format!("the checker rejects zone block {number}"),
            || async {
                self.ensure_enabled()?;
                Ok((self.gauge("divergence_active") == Some(1)).then_some(()))
            },
        )
        .await?;
        assert_eq!(self.gauge("verified_zone_height"), Some(number - 1));
        Ok(())
    }

    fn ensure_enabled(&self) -> eyre::Result<()> {
        eyre::ensure!(
            self.gauge("disabled") != Some(1),
            "the checker disabled itself"
        );
        Ok(())
    }

    /// Reads the checker's gauge `name`, or `None` before its first update.
    fn gauge(&self, name: &str) -> Option<u64> {
        let metrics = self.metrics.handle().render();
        metrics.lines().find_map(|line| {
            let (gauge, value) = line.split_once(' ')?;
            (gauge.strip_prefix("tempo_zone_checker_")? == name).then(|| {
                value
                    .parse()
                    .expect("a gauge of the checker is a block or a flag")
            })
        })
    }
}

/// Passes on `original` with the first receipt changed that `falsify` applies to.
async fn forward_falsified(
    mut original: impl Stream<Item = eyre::Result<ExExNotification<TempoPrimitives>>> + Unpin,
    falsify: Falsify,
    sender: mpsc::Sender<ExExNotification<TempoPrimitives>>,
) {
    let mut done = false;
    while let Some(Ok(mut notification)) = original.next().await {
        if let ExExNotification::ChainCommitted { new } = &mut notification
            && !done
        {
            done = Arc::make_mut(new)
                .execution_outcome_mut()
                .receipts
                .iter_mut()
                .flatten()
                .any(|receipt| falsify(&mut receipt.logs));
        }
        if sender.send(notification).await.is_err() {
            return;
        }
    }
}
