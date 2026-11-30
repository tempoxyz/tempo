//! The scheme provider of a static validator set.

use std::sync::Arc;

use commonware_consensus::types::Epoch;
use commonware_cryptography::certificate::{Provider, Scoped};

use crate::alias::Scheme;

/// Provides the same scheme for every epoch: without a DKG, the validator
/// set and its keys never change.
#[derive(Clone)]
pub(crate) struct SchemeProvider {
    scheme: Arc<Scheme>,
}

impl SchemeProvider {
    /// Creates a provider that returns `scheme` for every epoch.
    pub(crate) fn new(scheme: Scheme) -> Self {
        Self {
            scheme: Arc::new(scheme),
        }
    }
}

impl Provider for SchemeProvider {
    type Scope = Epoch;
    type Scheme = Scheme;

    fn scoped(&self, _: Self::Scope) -> Option<Scoped<Self::Scheme>> {
        Some(Scoped::scheme(self.scheme.clone()))
    }
}
