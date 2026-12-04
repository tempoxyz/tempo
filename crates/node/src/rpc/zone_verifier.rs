use jsonrpsee::{core::RpcResult, proc_macros::rpc};
use std::sync::Arc;
use tempo_chainspec::zone_verifier::PcrPolicy;

#[rpc(server, namespace = "tempo")]
pub trait TempoZoneVerifierApi {
    /// Returns the chain's zone verifier PCR policy.
    #[method(name = "zoneVerifierPcrs")]
    fn zone_verifier_pcrs(&self) -> RpcResult<Arc<PcrPolicy>>;
}

/// Implementation of `tempo_zoneVerifierPcrs`.
#[derive(Debug, Clone)]
pub struct TempoZoneVerifierRpc {
    pcrs: Arc<PcrPolicy>,
}

impl TempoZoneVerifierRpc {
    /// Create a new zone verifier PCRs RPC handler.
    pub const fn new(pcrs: Arc<PcrPolicy>) -> Self {
        Self { pcrs }
    }
}

impl TempoZoneVerifierApiServer for TempoZoneVerifierRpc {
    fn zone_verifier_pcrs(&self) -> RpcResult<Arc<PcrPolicy>> {
        Ok(self.pcrs.clone())
    }
}
