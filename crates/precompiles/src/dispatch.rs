//! ABI dispatch helpers for Tempo precompiles.

use crate::{
    EncodePrecompileResult, IntoPrecompileResult, Result, error, input_cost, storage::StorageCtx,
    storage_credits::StorageCredits,
};
use alloy::{
    primitives::{Address, Bytes},
    sol,
    sol_types::{SolCall, SolError, SolInterface},
};
use evm2::precompiles::{PrecompileError, PrecompileHalt, PrecompileResult};
use tempo_chainspec::hardfork::TempoHardfork;

sol! {
    error StaticCallNotAllowed();
}

/// Maximum memory the ABI decoder may allocate for a precompile call.
pub const ABI_DECODER_MEMORY_LIMIT: usize = 16 * 1024 * 1024;

/// Returns the hardfork-aware ABI decoder configuration used to dispatch precompile calls.
/// Strict decoding starts at T11; T12 additionally permits trailing bytes.
#[inline]
pub const fn abi_decoder_config_for_spec(
    spec: TempoHardfork,
) -> alloy::sol_types::abi::AbiDecoderConfig {
    alloy::sol_types::abi::AbiDecoderConfig::new()
        .memory_limit(ABI_DECODER_MEMORY_LIMIT)
        .strict(spec.is_t11())
        .validate_allow_trailing_bytes(spec.is_t12())
}

pub mod typed {
    use super::*;

    #[inline]
    fn reject_static_call() -> PrecompileResult {
        if !StorageCtx.spec().is_t12() {
            return Err(PrecompileError::Revert(
                StaticCallNotAllowed {}.abi_encode().into(),
            ));
        }
        error::TempoPrecompileError::StaticCallNotAllowed.into_precompile_result()
    }

    /// Dispatches a read-only call with decoded arguments, encoding the return via `T`.
    ///
    /// The `Fn` bound prevents the handler from mutably borrowing its captured precompile.
    #[inline]
    pub fn view<T: SolCall, E: IntoPrecompileResult>(
        call: T,
        f: impl Fn(T) -> core::result::Result<T::Return, E>,
    ) -> PrecompileResult {
        f(call).encode_precompile_result(|ret| T::abi_encode_returns(&ret).into())
    }

    /// Dispatches a state-mutating call, ABI-encoding its return values.
    ///
    /// Handlers for calls without return values may return `()`; Alloy converts it into the
    /// generated empty return container through [`Into`]. Rejects static calls pre-T12 with
    /// [`StaticCallNotAllowed`] and from T12 with an execution halt.
    #[inline]
    pub fn mutate<T: SolCall, E: IntoPrecompileResult, R: Into<T::Return>>(
        call: T,
        sender: Address,
        f: impl FnOnce(Address, T) -> core::result::Result<R, E>,
    ) -> PrecompileResult {
        if StorageCtx.is_static() {
            return reject_static_call();
        }
        f(sender, call).encode_precompile_result(|ret| T::abi_encode_returns(&ret.into()).into())
    }
}

/// Dispatches a read-only call with decoded arguments, encoding the return via `T`.
#[inline]
pub fn view<T: SolCall>(call: T, f: impl Fn(T) -> Result<T::Return>) -> PrecompileResult {
    typed::view(call, f)
}

/// Dispatches a state-mutating call, ABI-encoding its return values.
///
/// Rejects static calls with [`StaticCallNotAllowed`].
#[inline]
pub fn mutate<T: SolCall, R: Into<T::Return>>(
    call: T,
    sender: Address,
    f: impl FnOnce(Address, T) -> Result<R>,
) -> PrecompileResult {
    typed::mutate(call, sender, f)
}

/// Sets TIP-1060 storage creation mode to Preserve for the given storage-credit owner.
#[inline]
pub fn preserve_storage_credits(credit_owner: Address) -> Result<()> {
    if StorageCtx.spec().is_t7() {
        StorageCredits::new().set_mode(
            credit_owner,
            tempo_contracts::precompiles::IStorageCredits::Mode::Preserve,
        )?;
    }
    Ok(())
}

/// Deducts the calldata input cost, returning an OOG halt result if insufficient gas.
#[inline]
pub fn charge_input_cost(storage: &mut StorageCtx, calldata: &[u8]) -> Option<PrecompileResult> {
    if input_cost(storage.spec(), calldata.len())
        .and_then(|cost| storage.deduct_gas(cost))
        .is_err()
    {
        return Some(Err(PrecompileHalt::OutOfGas.into()));
    }
    None
}

/// Decodes and classifies precompile calldata without executing the `decoded` call.
///
/// Handles missing selectors (revert on T1+, error on earlier forks), unknown selectors
/// (ABI-encoded `UnknownFunctionSelector`), and malformed ABI data (empty revert).
#[inline]
pub fn decode_call<T>(
    calldata: &[u8],
    decode: impl FnOnce(&[u8]) -> core::result::Result<T, alloy::sol_types::Error>,
) -> core::result::Result<T, PrecompileResult> {
    if calldata.len() < 4 {
        return Err(missing_selector_result());
    }

    match decode(calldata) {
        Ok(call) => Ok(call),
        Err(alloy::sol_types::Error::UnknownSelector { selector, .. }) => {
            Err(StorageCtx::default().error_result(
                error::TempoPrecompileError::UnknownFunctionSelector(*selector),
            ))
        }
        Err(_) => Err(Err(PrecompileError::Revert(Bytes::new()))),
    }
}

/// Decodes calldata via [`decode_call`], then dispatches to `f`.
#[inline]
pub fn dispatch_call<T>(
    calldata: &[u8],
    decode: impl FnOnce(&[u8]) -> core::result::Result<T, alloy::sol_types::Error>,
    f: impl FnOnce(T) -> PrecompileResult,
) -> PrecompileResult {
    let call = match decode_call(calldata, decode) {
        Ok(call) => call,
        Err(result) => return result,
    };
    f(call)
}

/// Decodes calldata as call `C` of interface `I` with the hardfork's decoder configuration.
///
/// Like `I::abi_decode_with_config`, rejects calldata shorter than the shortest call of `I`,
/// which lenient pre-T11 decoding of `C` alone could accept.
#[doc(hidden)]
#[inline]
pub fn decode_interface_call<I: SolInterface, C: SolCall>(
    calldata: &[u8],
) -> core::result::Result<C, alloy::sol_types::Error> {
    if calldata.len() < I::MIN_DATA_LENGTH.saturating_add(4) {
        return Err(alloy::sol_types::Error::type_check_fail(calldata, I::NAME));
    }
    // The `dispatch!` arm already matched the selector, so decode only the arguments.
    C::abi_decode_raw_with_config(
        &calldata[4..],
        abi_decoder_config_for_spec(StorageCtx.spec()),
    )
}

#[macro_export]
macro_rules! dispatch {
    ($calldata:expr, |$call:ident| match $match_call:ident {
        $($iface:ident::$calls:ident {
            $(
                $(#[schedule($($gate:ident = $hf:ident),+ $(,)?)])*
                $variant:ident($binding:pat) => $body:expr
            ),* $(,)?
        })+
    } $(,)?) => {
        paste::paste! {{
            #[cfg(debug_assertions)]
            {
                extern crate alloc as __alloc;
                let mut selectors = __alloc::collections::BTreeSet::new();
                $(assert!(
                    <$iface::$calls as alloy::sol_types::SolInterface>::selectors().all(|s| selectors.insert(s)),
                    "duplicate precompile selector in dispatch! macro",
                );)*
            }

            // Every call of each interface must have an arm, as the enum match used to enforce.
            $(const _: () = assert!(
                <$iface::$calls as alloy::sol_types::SolInterface>::COUNT
                    == [$(stringify!($variant)),*].len(),
                "dispatch! macro must handle every call of the interface",
            );)+

            if let Some(selector) = $crate::dispatch::selector_from_calldata($calldata) {
                $($(
                    const [<$iface:upper _ $variant:upper>]: u32 = u32::from_be_bytes(
                        <$iface::[<$variant Call>] as alloy::sol_types::SolCall>::SELECTOR,
                    );
                )*)+
                // Decode only the matched call instead of the whole interface enum.
                match u32::from_be_bytes(selector) {
                    $($(
                        [<$iface:upper _ $variant:upper>] => {
                            $($(
                                if !$crate::dispatch::$gate(tempo_chainspec::hardfork::TempoHardfork::$hf) {
                                    return $crate::dispatch::unknown_selector_result($calldata);
                                }
                            )+)*
                            $crate::dispatch::dispatch_call(
                                $calldata,
                                $crate::dispatch::decode_interface_call::<$iface::$calls, $iface::[<$variant Call>]>,
                                |$binding| $body,
                            )
                        }
                    )*)+
                    _ => $crate::dispatch::unknown_selector_result($calldata),
                }
            } else {
                $crate::dispatch::missing_selector_result()
            }
        }}
    };
}

pub use crate::dispatch;

pub fn selector_from_calldata(calldata: &[u8]) -> Option<[u8; 4]> {
    calldata.first_chunk::<4>().copied()
}

pub fn missing_selector_result() -> PrecompileResult {
    let storage = StorageCtx::default();

    if storage.spec().is_t1() {
        Err(PrecompileError::Revert(Bytes::new()))
    } else {
        Err(PrecompileHalt::Other("Invalid input: missing function selector".into()).into())
    }
}

#[inline]
pub fn since(hardfork: tempo_chainspec::hardfork::TempoHardfork) -> bool {
    StorageCtx.spec() >= hardfork
}

#[inline]
pub fn until(hardfork: tempo_chainspec::hardfork::TempoHardfork) -> bool {
    StorageCtx.spec() < hardfork
}

pub fn unknown_selector_result(calldata: &[u8]) -> PrecompileResult {
    let selector = selector_from_calldata(calldata).expect("calldata len >= 4 after decode");
    StorageCtx::default().error_result(error::TempoPrecompileError::UnknownFunctionSelector(
        selector,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        IntoPrecompileResult,
        error::TempoPrecompileError,
        storage::{StorageCtx, hashmap::HashMapStorageProvider},
        test_util::with_storage,
    };
    use alloy::{
        primitives::{B256, U256},
        sol_types::{SolCall, SolError},
    };
    use tempo_chainspec::hardfork::TempoHardfork;

    sol! {
        interface ITestDispatch {
            function get(uint256 value) external view returns (uint256);
            function set(uint256 value) external returns (uint256);
            function clear(uint256 value) external;
        }

        interface ITestMemoryDispatch {
            function setValues(uint256[] values) external;
        }

        error CustomTypedError(uint256 code);
    }

    enum CustomError {
        Typed(CustomTypedError),
        Tempo(TempoPrecompileError),
    }

    impl IntoPrecompileResult for CustomError {
        fn into_precompile_result(self) -> PrecompileResult {
            match self {
                Self::Typed(error) => Err(PrecompileError::Revert(error.abi_encode().into())),
                Self::Tempo(error) => error.into_precompile_result(),
            }
        }
    }

    #[test]
    fn trailing_bytes_are_allowed_from_t12() -> eyre::Result<()> {
        let canonical = ITestMemoryDispatch::setValuesCall {
            values: vec![U256::ONE, U256::from(2)],
        }
        .abi_encode();

        for spec in [
            TempoHardfork::Genesis,
            TempoHardfork::T10,
            TempoHardfork::T11,
            TempoHardfork::T12,
            TempoHardfork::T13,
        ] {
            let config = abi_decoder_config_for_spec(spec);
            assert_eq!(config.get_strict(), spec.is_t11());
            assert_eq!(config.get_validate(), spec.is_t11());
            assert_eq!(config.get_validate_allow_trailing_bytes(), spec.is_t12());
            assert_eq!(config.get_memory_limit(), ABI_DECODER_MEMORY_LIMIT);

            let mut storage = HashMapStorageProvider::new_with_spec(1, spec);
            for suffix_len in [0, 1, 32, 33] {
                let mut calldata = canonical.clone();
                calldata.extend(vec![0xff; suffix_len]);
                let output = StorageCtx::enter(&mut storage, || {
                    dispatch!(
                        &calldata,
                        |call| match call {
                            ITestMemoryDispatch::ITestMemoryDispatchCalls {
                                setValues(_) => Ok(evm2::precompile::PrecompileOutput::new(
                                    Bytes::new(),
                                )),
                            }
                        }
                    )
                });
                let expected_success = suffix_len == 0 || !spec.is_t11() || spec.is_t12();
                assert_eq!(output.is_ok(), expected_success, "{spec:?}, {suffix_len}");
            }

            // Allowing a suffix must not permit gaps inside the encoding.
            let mut gapped = canonical.clone();
            gapped[4..36].copy_from_slice(B256::with_last_byte(64).as_slice());
            gapped.splice(36..36, [0u8; 32]);
            assert_eq!(
                ITestMemoryDispatch::setValuesCall::abi_decode_with_config(&gapped, config).is_ok(),
                !spec.is_t11(),
                "{spec:?}"
            );
            assert!(
                ITestMemoryDispatch::setValuesCall::abi_decode_with_config(
                    &canonical[..canonical.len() - 1],
                    config,
                )
                .is_err(),
                "{spec:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn generic_helpers_encode_success_outputs() -> eyre::Result<()> {
        let target = U256::ONE;
        let output = typed::view(
            ITestDispatch::getCall {
                value: U256::from(41),
            },
            |c| core::result::Result::<_, CustomError>::Ok(target + c.value),
        )?;
        assert_eq!(
            output.bytes(),
            ITestDispatch::getCall::abi_encode_returns(&U256::from(42)).as_slice()
        );

        with_storage(TempoHardfork::T1, || -> eyre::Result<()> {
            let mut target = U256::ZERO;
            let output = typed::mutate(
                ITestDispatch::setCall {
                    value: U256::from(7),
                },
                Address::ZERO,
                |_, c| {
                    target = c.value;
                    core::result::Result::<_, CustomError>::Ok(target)
                },
            )?;
            assert_eq!(target, U256::from(7));
            assert_eq!(
                output.bytes(),
                ITestDispatch::setCall::abi_encode_returns(&U256::from(7)).as_slice()
            );

            let output = typed::mutate(
                ITestDispatch::clearCall {
                    value: U256::from(7),
                },
                Address::ZERO,
                |_, _| {
                    target = U256::ZERO;
                    core::result::Result::<_, CustomError>::Ok(())
                },
            )?;
            assert!(output.bytes().is_empty());
            assert_eq!(target, U256::ZERO);
            Ok(())
        })
    }

    #[test]
    fn downstream_typed_error_reverts_with_exact_bytes() -> eyre::Result<()> {
        let error = CustomTypedError {
            code: U256::from(9),
        };
        let result = typed::view(ITestDispatch::getCall { value: U256::ZERO }, |_| {
            core::result::Result::<U256, _>::Err(CustomError::Typed(error.clone()))
        });
        assert!(matches!(
            result,
            Err(PrecompileError::Revert(bytes)) if bytes == error.abi_encode()
        ));
        Ok(())
    }

    #[test]
    fn tempo_error_behavior_is_preserved_through_extension_trait() -> eyre::Result<()> {
        let error = CustomError::Tempo(TempoPrecompileError::OutOfGas)
            .into_precompile_result()
            .unwrap_err();
        assert!(matches!(
            error,
            PrecompileError::Halt(PrecompileHalt::OutOfGas)
        ));

        let error = CustomError::Tempo(TempoPrecompileError::Fatal("boom".into()))
            .into_precompile_result()
            .unwrap_err();
        assert!(matches!(error, PrecompileError::Fatal(message) if message.to_string() == "boom"));
        Ok(())
    }

    #[test]
    fn dispatch_limits_abi_decoder_memory() -> eyre::Result<()> {
        let mut calldata = ITestMemoryDispatch::setValuesCall::SELECTOR.to_vec();
        calldata.extend(B256::with_last_byte(32).0);
        calldata.extend(U256::from(ABI_DECODER_MEMORY_LIMIT as u64).to_be_bytes::<32>());

        let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T1);
        let output = StorageCtx::enter(&mut storage, || {
            dispatch!(
                &calldata,
                |call| match call {
                    ITestMemoryDispatch::ITestMemoryDispatchCalls {
                        setValues(_) => Ok(evm2::precompile::PrecompileOutput::new(Bytes::new())),
                    }
                }
            )
        });

        assert!(crate::test_util::revert_bytes(&output).is_empty());
        Ok(())
    }

    #[test]
    fn dispatch_rejects_calldata_shorter_than_interface() -> eyre::Result<()> {
        // The offset points back at itself, so lenient decoding reads an empty array.
        let mut calldata = ITestMemoryDispatch::setValuesCall::SELECTOR.to_vec();
        calldata.extend([0u8; 32]);
        let config = abi_decoder_config_for_spec(TempoHardfork::T10);
        assert!(
            ITestMemoryDispatch::setValuesCall::abi_decode_with_config(&calldata, config)?
                .values
                .is_empty()
        );

        let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T10);
        let output = StorageCtx::enter(&mut storage, || {
            dispatch!(
                &calldata,
                |call| match call {
                    ITestMemoryDispatch::ITestMemoryDispatchCalls {
                        setValues(_) => Ok(evm2::precompile::PrecompileOutput::new(Bytes::new())),
                    }
                }
            )
        });

        assert!(crate::test_util::revert_bytes(&output).is_empty());
        Ok(())
    }
}
