//! Non-generic launch entrypoint for [`TempoNode`].
//!
//! Launching a reth node monomorphizes the entire node stack for the concrete node types.
//! Routing every launch through the non-generic [`launch`] makes that happen once, in this
//! crate, instead of once per crate that launches a node (the binary and each test harness).

use std::{future::IntoFuture, sync::Arc};

use futures::future::BoxFuture;
use reth_db::DatabaseEnv;
use reth_node_builder::{
    Node, NodeBuilderWithComponents, NodeHandleFor, RethFullAdapter, WithLaunchContext,
};
use reth_tempodb::TempoDbEnv;
use tempo_node::node::TempoNode;

type TempoAdapter = RethFullAdapter<DatabaseEnv, TempoNode>;

/// A node builder configured with [`TempoNode`] components and add-ons, ready to launch.
pub type TempoLaunchBuilder = WithLaunchContext<
    NodeBuilderWithComponents<
        TempoAdapter,
        <TempoNode as Node<TempoAdapter>>::ComponentsBuilder,
        <TempoNode as Node<TempoAdapter>>::AddOns,
    >,
>;

/// Handle to a launched [`TempoNode`].
pub type TempoNodeHandle = NodeHandleFor<TempoNode>;

/// Launches the node with reth's debug capabilities, which are inert unless configured.
pub fn launch(builder: TempoLaunchBuilder) -> BoxFuture<'static, eyre::Result<TempoNodeHandle>> {
    builder.launch_with_debug_capabilities().into_future()
}

type TempoDbAdapter = RethFullAdapter<Arc<TempoDbEnv>, TempoNode>;

/// A node builder configured with [`TempoNode`] components and add-ons backed by [`TempoDbEnv`]
/// (zero libmdbx), ready to launch.
pub type TempoDbLaunchBuilder = WithLaunchContext<
    NodeBuilderWithComponents<
        TempoDbAdapter,
        <TempoNode as Node<TempoDbAdapter>>::ComponentsBuilder,
        <TempoNode as Node<TempoDbAdapter>>::AddOns,
    >,
>;

/// Handle to a launched [`TempoNode`] backed by [`TempoDbEnv`].
pub type TempoDbNodeHandle = NodeHandleFor<TempoNode, Arc<TempoDbEnv>>;

/// Launches [`TempoNode`] on [`TempoDbEnv`] (zero libmdbx) with reth's debug capabilities.
pub fn launch_with_tempodb(
    builder: TempoDbLaunchBuilder,
) -> BoxFuture<'static, eyre::Result<TempoDbNodeHandle>> {
    builder.launch_with_debug_capabilities().into_future()
}
