//! TIP-1189 GasBurn precompile.

pub mod dispatch;

pub use tempo_contracts::precompiles::{GAS_BURN_ADDRESS, IGasBurn};
use tempo_precompiles_macros::contract;

use crate::error::{Result, TempoPrecompileError};
use alloy::primitives::U256;

#[contract(addr = GAS_BURN_ADDRESS)]
pub struct GasBurn {}

impl GasBurn {
    /// Consumes exactly `amount` gas, the whole cost of the call to this precompile.
    ///
    /// Out of gas, which consumes all forwarded gas, when less than `amount` remains. An `amount`
    /// above `u64::MAX` can never be covered.
    pub fn burn_gas(&self, amount: U256) -> Result<()> {
        let amount = u64::try_from(amount).map_err(|_| TempoPrecompileError::OutOfGas)?;
        self.storage.deduct_gas(amount)
    }
}
