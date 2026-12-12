//! Read access to the post-state of blocks that the engine has executed.

use std::sync::{Arc, RwLock};

use alloy_primitives::{Address, B256};
use eyre::{OptionExt as _, WrapErr as _};
use reth_node_api::{AddOnsContext, FullNodeComponents, PrimitivesTy, TreeConfig};
use reth_node_builder::rpc::{BasicEngineValidatorBuilder, EngineValidatorBuilder};
use reth_storage_api::{
    AccountReader as _, DatabaseProviderROFactory, EvmStateProviderBox, StateProvider,
    StateProviderBox,
};
use reth_storage_overlay::{OverlayManager, OverlayStateProviderFactory};
use tempo_primitives::TempoPrimitives;

use crate::{TempoNode, engine::EagerHeaderValidatorBuilder, node::TempoEngineValidatorBuilder};

/// Reads the post-state of blocks that the engine has executed, including
/// blocks on forks.
///
/// The provider serves state only for the canonical chain and for the
/// engine's single pending block. The engine keeps each block that it has
/// executed in memory until the block is persisted or its fork is pruned, and
/// this does not depend on which block is the head. This handle reads through
/// that in-memory overlay. The engine uses the same overlay when it executes a
/// payload on top of its parent. Blocks that are persisted are read from the
/// database.
///
/// reth creates the overlay when it launches the engine, and gives it only to
/// the engine validator builder. [`TempoEngineTreeValidatorBuilder`] puts it
/// into this handle. Until then, the handle is empty and all reads fail.
#[derive(Clone, Default)]
pub struct ExecutedState {
    overlay_manager: Arc<RwLock<Option<OverlayManager<TempoPrimitives>>>>,
    state_provider_fn: Arc<RwLock<Option<tempo_evm::ParentStateProviderFn>>>,
}

impl core::fmt::Debug for ExecutedState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ExecutedState")
            .field("launched", &self.is_launched())
            .finish()
    }
}

impl ExecutedState {
    /// Returns whether reth has given the engine's overlay to this handle,
    /// which happens when the node launches.
    pub fn is_launched(&self) -> bool {
        self.overlay_manager
            .read()
            .expect("the lock is never held across a panic")
            .is_some()
    }

    /// Returns the post-state of the block `block_hash`.
    ///
    /// Fails if the engine has not executed the block, or if the block was on
    /// a fork that the engine has pruned.
    pub fn state_by_block_hash<P>(
        &self,
        provider: P,
        block_hash: B256,
    ) -> eyre::Result<StateProviderBox>
    where
        OverlayStateProviderFactory<P, TempoPrimitives>:
            DatabaseProviderROFactory<Provider: StateProvider + Send + 'static>,
    {
        let overlay_manager = self
            .overlay_manager
            .read()
            .expect("the lock is never held across a panic")
            .clone()
            .ok_or_eyre("the engine is not launched yet")?;
        let state =
            OverlayStateProviderFactory::new(provider, overlay_manager.overlay_builder(block_hash))
                .database_provider_ro()
                .wrap_err("failed opening a read-only database provider")?;

        // The overlay looks up `block_hash` on the first read. Read once here
        // so that an unknown block fails now, and callers never run on a
        // state that cannot be resolved.
        state.basic_account(&Address::ZERO).wrap_err_with(|| {
            format!("failed reading the engine's state for block `{block_hash}`")
        })?;
        Ok(Box::new(state))
    }

    fn set(
        &self,
        overlay_manager: OverlayManager<TempoPrimitives>,
        state_provider_fn: tempo_evm::ParentStateProviderFn,
    ) {
        *self
            .overlay_manager
            .write()
            .expect("the lock is never held across a panic") = Some(overlay_manager);
        *self
            .state_provider_fn
            .write()
            .expect("the lock is never held across a panic") = Some(state_provider_fn);
    }

    /// Returns a lazy state provider callback using the engine overlay once launched.
    pub fn parent_state_provider_fn(&self) -> tempo_evm::ParentStateProviderFn {
        let slot = self.state_provider_fn.clone();
        Arc::new(move |parent_hash| {
            let f = slot
                .read()
                .expect("the lock is never held across a panic")
                .clone()?;
            f(parent_hash)
        })
    }
}

/// Builds the engine validator and gives the engine's in-memory overlay to an
/// [`ExecutedState`].
#[derive(Clone, Debug)]
pub struct TempoEngineTreeValidatorBuilder {
    inner: EagerHeaderValidatorBuilder<BasicEngineValidatorBuilder<TempoEngineValidatorBuilder>>,
    executed_state: ExecutedState,
}

impl TempoEngineTreeValidatorBuilder {
    /// Creates a builder that fills `executed_state` when reth launches the
    /// engine.
    pub fn new(executed_state: ExecutedState) -> Self {
        Self {
            inner: EagerHeaderValidatorBuilder::default(),
            executed_state,
        }
    }
}

impl<Node> EngineValidatorBuilder<Node> for TempoEngineTreeValidatorBuilder
where
    Node: FullNodeComponents<Types = TempoNode>,
    OverlayStateProviderFactory<Node::Provider, TempoPrimitives>:
        DatabaseProviderROFactory<Provider: StateProvider + Send + 'static>,
    EagerHeaderValidatorBuilder<BasicEngineValidatorBuilder<TempoEngineValidatorBuilder>>:
        EngineValidatorBuilder<Node>,
{
    type EngineValidator = <EagerHeaderValidatorBuilder<
        BasicEngineValidatorBuilder<TempoEngineValidatorBuilder>,
    > as EngineValidatorBuilder<Node>>::EngineValidator;

    async fn build_tree_validator(
        self,
        ctx: &AddOnsContext<'_, Node>,
        tree_config: TreeConfig,
        overlay_manager: OverlayManager<PrimitivesTy<Node::Types>>,
    ) -> eyre::Result<Self::EngineValidator> {
        let provider = ctx.node.provider().clone();
        let om = overlay_manager.clone();
        type CachedOverlayFactory<P> =
            std::sync::Mutex<Option<(B256, OverlayStateProviderFactory<P, TempoPrimitives>)>>;
        let cached_factory: Arc<CachedOverlayFactory<Node::Provider>> =
            Arc::new(std::sync::Mutex::new(None));
        let state_fn: tempo_evm::ParentStateProviderFn = Arc::new(move |parent_hash| {
            let factory = {
                let mut guard = cached_factory
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                match &*guard {
                    Some((hash, factory)) if *hash == parent_hash => factory.clone(),
                    _ => {
                        let factory = OverlayStateProviderFactory::new(
                            provider.clone(),
                            om.overlay_builder(parent_hash),
                        );
                        *guard = Some((parent_hash, factory.clone()));
                        factory
                    }
                }
            };
            factory.database_provider_ro().ok().map(|p| {
                Box::new((Box::new(p) as StateProviderBox).into_evm_state_provider())
                    as EvmStateProviderBox
            })
        });
        self.executed_state.set(overlay_manager.clone(), state_fn);
        self.inner
            .build_tree_validator(ctx, tree_config, overlay_manager)
            .await
    }
}
