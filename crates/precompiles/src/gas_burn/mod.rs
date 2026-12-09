//! TIP-1189 GasBurn precompile.

pub mod dispatch;

pub use tempo_contracts::precompiles::{GAS_BURN_ADDRESS, IGasBurn};
use tempo_precompiles_macros::contract;

use crate::error::{Result, TempoPrecompileError};
use alloy::primitives::U256;

/// Length of canonical `burnGas(uint256)` calldata: a selector and one word. Only calldata of this
/// length is free of input cost, so longer calldata still pays for the copy in proportion to its
/// length.
pub const BURN_GAS_CALLDATA_LEN: usize = 4 + 32;

#[contract(addr = GAS_BURN_ADDRESS)]
pub struct GasBurn {}

impl GasBurn {
    /// Consumes exactly `amount` gas, the whole cost of a call with canonical calldata.
    ///
    /// Out of gas, which consumes all forwarded gas, when less than `amount` remains. An `amount`
    /// above `u64::MAX` can never be covered.
    pub fn burn_gas(&self, amount: U256) -> Result<()> {
        let amount = u64::try_from(amount).map_err(|_| TempoPrecompileError::OutOfGas)?;
        self.storage.deduct_gas(amount)
    }
}
