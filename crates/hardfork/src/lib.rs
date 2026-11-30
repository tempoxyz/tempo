//! Tempo-specific hardfork definitions, activation schedules, and protocol constants.
//!
//! This crate is the lightweight source of truth for Tempo hardfork identifiers. It intentionally
//! does not depend on `tempo-chainspec` or Reth, so SDK crates can use [`TempoHardfork`] without
//! pulling in chain-spec/node integration.
//!
//! ## Adding a New Hardfork
//!
//! When a new hardfork is needed (e.g., `Vivace`):
//!
//! ### In `tempo-hardfork`
//! 1. Append a `Vivace` variant to `tempo_hardfork!` — automatically:
//!    * defines the enum variant via [`hardfork!`]
//!    * adds the variant to [`TempoHardfork::VARIANTS`]
//!    * generates the `is_vivace()` inherent helper
//!    * exports the variant through [`tempo_post_genesis_hardforks!`] for downstream generated APIs
//!    * adds tests for the generated hardfork helpers
//! 2. Update activation schedule methods/constants for the new fork.
//! 3. Update `From<TempoHardfork> for SpecId` if the hardfork requires a different Ethereum
//!    `SpecId`.
//!
//! The genesis config key (`vivaceTime`), `TempoGenesisInfo` parsing in `tempo-chainspec`, and
//! the `--vivace-time` genesis generator flag are all derived from the variant list, so they need
//! no manual changes.
//!
//! ### In genesis files
//! 4. Add `"vivaceTime": 0` to `genesis/dev.json`.

#![cfg_attr(not(feature = "std"), no_std)]

pub mod constants;

#[cfg(feature = "evm")]
pub mod gas_params;

use crate::constants::gas;
use alloy_eips::eip7825::MAX_TX_GAS_LIMIT_OSAKA;
use alloy_hardforks::hardfork;
#[cfg(feature = "evm")]
use evm2::SpecId;

/// Single-source hardfork definition macro. Append a new variant and everything else is generated:
///
/// * Defines the `TempoHardfork` enum via [`hardfork!`] (including `Display`, `FromStr`,
///   `Hardfork` trait impl, and `VARIANTS` const)
/// * Generates `is_<fork>()` inherent methods on `TempoHardfork` — returns `true` when
///   `*self >= Self::<Fork>`
/// * Generates the `TempoHardforks` trait with:
///   - `tempo_fork_activation()` (required — the only method implementors provide)
///   - `tempo_hardfork_at()` — walks `VARIANTS` in reverse to find the latest active fork
///   - `is_<fork>_active_at_timestamp()` — per-fork convenience helpers
/// * Generates a `#[cfg(test)] mod tests` with activation, naming, trait, and serde tests
///
/// `Genesis` (first variant) is treated as the baseline and does not get `is_*()` methods.
///  All subsequent variants are considered post-Genesis hardforks.
macro_rules! tempo_hardfork {
    (
        $(#[$enum_meta:meta])*
        TempoHardfork {
            $(#[$genesis_meta:meta])* Genesis,
            $( $(#[$meta:meta])* $variant:ident ),* $(,)?
        }
    ) => {

        // delegate to alloy's `hardfork!` macro
        hardfork!(
            $(#[$enum_meta])*
            TempoHardfork {
                $(#[$genesis_meta])* Genesis,
                $( $(#[$meta])* $variant ),*
            }
        );

        impl TempoHardfork {
            paste::paste! {
                $(
                    #[doc = concat!("Returns true if this hardfork is ", stringify!($variant), " or later.")]
                    pub const fn [<is_ $variant:lower>](&self) -> bool {
                        *self as u64 >= Self::$variant as u64
                    }
                )*

                /// Returns the genesis `config` key holding this hardfork's activation timestamp,
                /// for example `t1aTime`. Genesis has no configurable activation.
                pub const fn genesis_key(&self) -> Option<&'static str> {
                    match self {
                        Self::Genesis => None,
                        $(Self::$variant => Some(stringify!([<$variant:lower Time>])),)*
                    }
                }
            }
        }

        /// Invokes the given macro with all post-Genesis Tempo hardfork variants.
        ///
        /// This lets downstream crates generate per-hardfork APIs from the same variant list as
        /// [`TempoHardfork`] without depending on Tempo's chainspec implementation.
        #[macro_export]
        macro_rules! tempo_post_genesis_hardforks {
            ($callback:ident) => {
                $callback! { $($variant),* }
            };
        }

        #[cfg(test)]
        mod tests {
            use super::*;
            use TempoHardfork::*;
            use alloy_hardforks::Hardfork;

            #[test]
            fn test_hardfork_name() {
                assert_eq!(Genesis.name(), "Genesis");
                $(assert_eq!($variant.name(), stringify!($variant));)*
            }

            #[test]
            fn test_genesis_keys() {
                assert_eq!(Genesis.genesis_key(), None);
                $(
                    let key = $variant.genesis_key().unwrap();
                    assert!(key.eq_ignore_ascii_case(concat!(stringify!($variant), "Time")));
                    assert!(key.starts_with('t') && key.ends_with("Time"), "{key}");
                )*
            }

            #[test]
            fn test_hardfork_trait_implementation() {
                for fork in TempoHardfork::VARIANTS {
                    let _name: &str = Hardfork::name(fork);
                }
            }

            #[test]
            fn test_variant_index_roundtrip() {
                for fork in TempoHardfork::VARIANTS {
                    assert_eq!(
                        TempoHardfork::from_variant_index(fork.variant_index()),
                        Some(*fork)
                    );
                }
                assert_eq!(
                    TempoHardfork::from_variant_index(TempoHardfork::VARIANTS.len() as u8),
                    None
                );
            }

            #[test]
            #[cfg(feature = "serde")]
            fn test_tempo_hardfork_serde() {
                for fork in TempoHardfork::VARIANTS {
                    let json = serde_json::to_string(fork).expect("serialize");
                    let deserialized: TempoHardfork = serde_json::from_str(&json).expect("deserialize");
                    assert_eq!(deserialized, *fork);
                }
            }

            paste::paste! {
                $(
                    #[test]
                    fn [<test_is_ $variant:lower>]() {
                        let idx = TempoHardfork::VARIANTS.iter().position(|v| *v == $variant)
                            .expect(concat!(stringify!($variant), " missing from VARIANTS"));
                        for (i, fork) in TempoHardfork::VARIANTS.iter().enumerate() {
                            let active = TempoHardfork::[<is_ $variant:lower>](fork);
                            if i >= idx {
                                assert!(active, "{fork:?} should satisfy is_{}", stringify!([<$variant:lower>]));
                            } else {
                                assert!(!active, "{fork:?} should not satisfy is_{}", stringify!([<$variant:lower>]));
                            }
                        }
                    }
                )*
            }
        }
    };
}

// -------------------------------------------------------------------------------------
// Tempo hardfork definitions — append new variants here.
// -------------------------------------------------------------------------------------
tempo_hardfork!(
    /// Tempo-specific hardforks for network upgrades.
    #[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
    #[derive(Default)]
    TempoHardfork {
        /// Genesis hardfork.
        Genesis,
        #[default]
        /// T0 hardfork.
        T0,
        /// T1 hardfork.
        T1,
        /// T1.A hardfork.
        T1A,
        /// T1.B hardfork.
        T1B,
        /// T1.C hardfork.
        T1C,
        /// T2 hardfork.
        ///
        /// See <https://docs.tempo.xyz/docs/protocol/upgrades/t2>.
        T2,
        /// T3 hardfork.
        ///
        /// See <https://docs.tempo.xyz/docs/protocol/upgrades/t3>.
        T3,
        /// T4 hardfork.
        ///
        /// See <https://docs.tempo.xyz/docs/protocol/upgrades/t4>.
        T4,
        /// T5 hardfork.
        ///
        /// See <https://docs.tempo.xyz/docs/protocol/upgrades/t5>.
        T5,
        /// T6 hardfork.
        ///
        /// See <https://docs.tempo.xyz/docs/protocol/upgrades/t6>.
        T6,
        /// T7 hardfork.
        ///
        /// See <https://docs.tempo.xyz/docs/protocol/upgrades/t7>.
        T7,
        /// T8 hardfork.
        ///
        /// See <https://docs.tempo.xyz/docs/protocol/upgrades/t8>.
        T8,
        /// T9 hardfork.
        ///
        /// See <https://docs.tempo.xyz/docs/protocol/upgrades/t9>.
        T9,
        /// T10 hardfork.
        ///
        /// See <https://docs.tempo.xyz/docs/protocol/upgrades/t10>.
        T10,
        /// T11 hardfork.
        ///
        /// See <https://docs.tempo.xyz/docs/protocol/upgrades/t11>.
        T11,
        /// T12 hardfork.
        ///
        /// See <https://docs.tempo.xyz/docs/protocol/upgrades/t12>.
        T12,
        /// T13 hardfork.
        ///
        /// See <https://docs.tempo.xyz/docs/protocol/upgrades/t13>.
        T13,
        /// T14 hardfork.
        ///
        /// See <https://docs.tempo.xyz/docs/protocol/upgrades/t14>.
        T14,
        /// T15 hardfork.
        ///
        /// See <https://docs.tempo.xyz/docs/protocol/upgrades/t15>.
        T15,
        /// T16 hardfork.
        ///
        /// See <https://docs.tempo.xyz/docs/protocol/upgrades/t16>.
        T16,
        /// T17 hardfork.
        ///
        /// See <https://docs.tempo.xyz/docs/protocol/upgrades/t17>.
        T17,
    }
);

impl TempoHardfork {
    /// Returns the ordered fallback fee tokens activated by this hardfork.
    pub const fn fallback_fee_tokens(&self) -> &'static [alloy_primitives::Address] {
        if self.is_t13() {
            &[constants::PATH_USD_ADDRESS, constants::OUSD_ADDRESS]
        } else {
            &[constants::PATH_USD_ADDRESS]
        }
    }

    /// Returns the position of this hardfork in [`Self::VARIANTS`].
    ///
    /// Useful for storing the hardfork in an atomic, see [`Self::from_variant_index`].
    pub const fn variant_index(&self) -> u8 {
        *self as u8
    }

    /// Returns the latest defined Tempo hardfork.
    pub const fn latest() -> Self {
        Self::VARIANTS[Self::VARIANTS.len() - 1]
    }

    /// Returns the hardfork at the given [`Self::VARIANTS`] position, see
    /// [`Self::variant_index`].
    ///
    /// Returns `None` if the index is out of bounds.
    pub const fn from_variant_index(index: u8) -> Option<Self> {
        if (index as usize) < Self::VARIANTS.len() {
            Some(Self::VARIANTS[index as usize])
        } else {
            None
        }
    }

    /// Returns the fixed general gas limit for T1+, or None for pre-T1.
    /// - Pre-T1: None
    /// - T1+: 30M gas (fixed)
    pub const fn general_gas_limit(&self) -> Option<u64> {
        if self.is_t1() {
            return Some(gas::TEMPO_T1_GENERAL_GAS_LIMIT);
        }
        None
    }

    /// Returns the shared gas limit for the given block gas limit.
    /// - T4+: 0 gas
    /// - Pre-T4: block_gas_limit / 10
    pub const fn shared_gas_limit(&self, block_gas_limit: u64) -> u64 {
        if self.is_t4() {
            0
        } else {
            block_gas_limit / 10
        }
    }

    /// Returns the per-transaction gas limit cap.
    /// - Pre-T1A: EIP-7825 Osaka limit (16,777,216 gas)
    /// - T1A+: 30M gas (allows maximum-sized contract deployments under [TIP-1000] state creation)
    ///
    /// [TIP-1000]: <https://docs.tempo.xyz/protocol/tips/tip-1000>
    pub const fn tx_gas_limit_cap(&self) -> Option<u64> {
        if self.is_t1a() {
            return Some(gas::TEMPO_T1_TX_GAS_LIMIT_CAP);
        }
        Some(MAX_TX_GAS_LIMIT_OSAKA)
    }

    /// Gas cost for using an existing 2D nonce key
    pub const fn gas_existing_nonce_key(&self) -> u64 {
        if self.is_t2() {
            return gas::TEMPO_T2_EXISTING_NONCE_KEY_GAS;
        }
        gas::TEMPO_T1_EXISTING_NONCE_KEY_GAS
    }

    /// Gas cost for using a new 2D nonce key
    pub const fn gas_new_nonce_key(&self) -> u64 {
        if self.is_t2() {
            return gas::TEMPO_T2_NEW_NONCE_KEY_GAS;
        }
        gas::TEMPO_T1_NEW_NONCE_KEY_GAS
    }

    /// Cold storage read surcharge. T17 uses TIP-1174 lane prices, excluding the 100 warm cost.
    pub const fn gas_cold_storage_additional_cost(&self, is_payment: bool) -> u32 {
        if self.is_t17() {
            if is_payment { 2_000 } else { 4_900 }
        } else {
            2_000
        }
    }

    /// Cold account read surcharge. T17 uses TIP-1174 lane prices, excluding the 100 warm cost.
    pub const fn gas_cold_account_additional_cost(&self, is_payment: bool) -> u32 {
        if self.is_t17() {
            if is_payment { 2_000 } else { 4_900 }
        } else {
            2_500
        }
    }

    /// Returns the expiring nonce replay-protection capacity.
    pub const fn expiring_nonce_set_capacity(&self) -> u32 {
        const PRE_T11_CAPACITY: u32 = 300_000;
        const POST_T11_CAPACITY: u32 = 3_000_000;

        if self.is_t11() {
            POST_T11_CAPACITY
        } else {
            PRE_T11_CAPACITY
        }
    }

    /// Returns the maximum expiring nonce validity window in seconds.
    pub const fn expiring_nonce_max_expiry_secs(&self) -> u64 {
        const PRE_T11_MAX_EXPIRY_SECS: u64 = 30;
        const POST_T11_MAX_EXPIRY_SECS: u64 = 300;

        if self.is_t11() {
            POST_T11_MAX_EXPIRY_SECS
        } else {
            PRE_T11_MAX_EXPIRY_SECS
        }
    }

    /// Returns the active hardfork at the given timestamp for the specified chain.
    ///
    /// Returns `None` if the chain ID is not a known Tempo chain.
    pub const fn from_chain_and_timestamp(chain_id: u64, timestamp: u64) -> Option<Self> {
        // Walk variants in reverse to find the latest active fork, mirroring
        // `TempoHardforks::tempo_hardfork_at` but without needing a chainspec instance.
        let variants = Self::VARIANTS;
        let mut i = variants.len();
        while i > 0 {
            i -= 1;
            let activation = match chain_id {
                4217 => variants[i].mainnet_activation_timestamp(),
                42431 => variants[i].moderato_activation_timestamp(),
                _ => return None,
            };
            if let Some(ts) = activation
                && timestamp >= ts
            {
                return Some(variants[i]);
            }
        }
        Some(Self::Genesis)
    }

    /// Retrieves the activation block for this hardfork on mainnet.
    pub const fn mainnet_activation_block(&self) -> Option<u64> {
        use crate::constants::mainnet::*;
        match self {
            Self::Genesis => Some(MAINNET_GENESIS_BLOCK),
            Self::T0 => Some(MAINNET_T0_BLOCK),
            Self::T1 => Some(MAINNET_T1_BLOCK),
            Self::T1A => Some(MAINNET_T1A_BLOCK),
            Self::T1B => Some(MAINNET_T1B_BLOCK),
            Self::T1C => Some(MAINNET_T1C_BLOCK),
            Self::T2 => Some(MAINNET_T2_BLOCK),
            Self::T3 => None, // not yet known
            Self::T4 => None,
            Self::T5 => None,
            Self::T6 => None,
            Self::T7 => None,
            Self::T8 => None,
            Self::T9 => None,
            Self::T10 => None,
            Self::T11 => None,
            Self::T12 => None,
            Self::T13 => None,
            Self::T14 => None,
            Self::T15 => None,
            Self::T16 => None,
            Self::T17 => None,
        }
    }

    /// Retrieves the activation timestamp for this hardfork on mainnet.
    pub const fn mainnet_activation_timestamp(&self) -> Option<u64> {
        use crate::constants::mainnet::*;
        match self {
            Self::Genesis => Some(MAINNET_GENESIS_TIMESTAMP),
            Self::T0 => Some(MAINNET_T0_TIMESTAMP),
            Self::T1 => Some(MAINNET_T1_TIMESTAMP),
            Self::T1A => Some(MAINNET_T1A_TIMESTAMP),
            Self::T1B => Some(MAINNET_T1B_TIMESTAMP),
            Self::T1C => Some(MAINNET_T1C_TIMESTAMP),
            Self::T2 => Some(MAINNET_T2_TIMESTAMP),
            Self::T3 => Some(MAINNET_T3_TIMESTAMP),
            Self::T4 => Some(MAINNET_T4_TIMESTAMP),
            Self::T5 => Some(MAINNET_T5_TIMESTAMP),
            Self::T6 => Some(MAINNET_T6_TIMESTAMP),
            Self::T7 => Some(MAINNET_T7_TIMESTAMP),
            Self::T8 => Some(MAINNET_T8_TIMESTAMP),
            Self::T9 => Some(MAINNET_T9_TIMESTAMP),
            Self::T10 => Some(MAINNET_T10_TIMESTAMP),
            Self::T11 => Some(MAINNET_T11_TIMESTAMP),
            Self::T12 => Some(MAINNET_T12_TIMESTAMP),
            Self::T13 => Some(MAINNET_T13_TIMESTAMP),
            Self::T14 => Some(MAINNET_T14_TIMESTAMP),
            Self::T15 => None,
            Self::T16 => None,
            Self::T17 => None,
        }
    }

    /// Retrieves the activation block for this hardfork on moderato testnet.
    pub const fn moderato_activation_block(&self) -> Option<u64> {
        use crate::constants::moderato::*;
        match self {
            Self::Genesis => Some(MODERATO_GENESIS_BLOCK),
            Self::T0 => Some(MODERATO_T0_BLOCK),
            Self::T1 => Some(MODERATO_T1_BLOCK),
            Self::T1A => Some(MODERATO_T1A_BLOCK),
            Self::T1B => Some(MODERATO_T1B_BLOCK),
            Self::T1C => Some(MODERATO_T1C_BLOCK),
            Self::T2 => Some(MODERATO_T2_BLOCK),
            Self::T3 => None, // not yet known
            Self::T4 => None,
            Self::T5 => None,
            Self::T6 => None,
            Self::T7 => None,
            Self::T8 => None,
            Self::T9 => None,
            Self::T10 => None,
            Self::T11 => None,
            Self::T12 => None,
            Self::T13 => None,
            Self::T14 => None,
            Self::T15 => None,
            Self::T16 => None,
            Self::T17 => None,
        }
    }

    /// Retrieves the activation timestamp for this hardfork on moderato testnet.
    pub const fn moderato_activation_timestamp(&self) -> Option<u64> {
        use crate::constants::moderato::*;
        match self {
            Self::Genesis => Some(MODERATO_GENESIS_TIMESTAMP),
            Self::T0 => Some(MODERATO_T0_TIMESTAMP),
            Self::T1 => Some(MODERATO_T1_TIMESTAMP),
            Self::T1A => Some(MODERATO_T1A_TIMESTAMP),
            Self::T1B => Some(MODERATO_T1B_TIMESTAMP),
            Self::T1C => Some(MODERATO_T1C_TIMESTAMP),
            Self::T2 => Some(MODERATO_T2_TIMESTAMP),
            Self::T3 => Some(MODERATO_T3_TIMESTAMP),
            Self::T4 => Some(MODERATO_T4_TIMESTAMP),
            Self::T5 => Some(MODERATO_T5_TIMESTAMP),
            Self::T6 => Some(MODERATO_T6_TIMESTAMP),
            Self::T7 => Some(MODERATO_T7_TIMESTAMP),
            Self::T8 => Some(MODERATO_T8_TIMESTAMP),
            Self::T9 => Some(MODERATO_T9_TIMESTAMP),
            Self::T10 => Some(MODERATO_T10_TIMESTAMP),
            Self::T11 => Some(MODERATO_T11_TIMESTAMP),
            Self::T12 => Some(MODERATO_T12_TIMESTAMP),
            Self::T13 => Some(MODERATO_T13_TIMESTAMP),
            Self::T14 => Some(MODERATO_T14_TIMESTAMP),
            Self::T15 => None,
            Self::T16 => None,
            Self::T17 => None,
        }
    }
}

#[cfg(feature = "evm")]
impl From<TempoHardfork> for SpecId {
    fn from(_value: TempoHardfork) -> Self {
        Self::OSAKA
    }
}

#[cfg(feature = "evm")]
impl From<&TempoHardfork> for SpecId {
    fn from(value: &TempoHardfork) -> Self {
        Self::from(*value)
    }
}

#[cfg(feature = "evm")]
impl From<SpecId> for TempoHardfork {
    fn from(_spec: SpecId) -> Self {
        // All Tempo hardforks map to SpecId::OSAKA, so we cannot derive the hardfork from SpecId.
        // Default to the default hardfork when converting from SpecId.
        // The actual hardfork should be passed explicitly where needed.
        Self::default()
    }
}

#[cfg(test)]
mod gas_pricing_tests {
    use super::*;

    #[test]
    fn payment_prices_activate_at_t17() {
        assert_eq!(
            TempoHardfork::T15.gas_cold_storage_additional_cost(true),
            2_000
        );
        assert_eq!(
            TempoHardfork::T15.gas_cold_account_additional_cost(true),
            2_500
        );
        let t16 = TempoHardfork::T16;
        let t17 = TempoHardfork::T17;
        assert_eq!(t16.gas_cold_storage_additional_cost(false), 2_000);
        assert_eq!(t16.gas_cold_storage_additional_cost(true), 2_000);
        assert_eq!(t17.gas_cold_storage_additional_cost(false), 4_900);
        assert_eq!(t17.gas_cold_storage_additional_cost(true), 2_000);
        assert_eq!(t16.gas_cold_account_additional_cost(false), 2_500);
        assert_eq!(t16.gas_cold_account_additional_cost(true), 2_500);
        assert_eq!(t17.gas_cold_account_additional_cost(false), 4_900);
        assert_eq!(t17.gas_cold_account_additional_cost(true), 2_000);
    }
}
