//! The swap a transaction opens with, judged against quoting it on the state before the
//! transaction.

use invariants_core::{Effects, Frame, Outcome, check, ensure, view_from};

use super::{IStablecoinDEX, STABLECOIN_DEX_ADDRESS};
use crate::{Check, Checked, Observe, ObserveError, Ran, Step, StepChecked, TempoHardfork, Views};

pub const QUOTE: &str = "TEMPO-DEX-QUOTE";

/// How quoting the swap a transaction opens with ended on one state, `None` when nothing answered
/// it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Quote(pub Option<Outcome>);

impl Observe for Quote {
    type At<'a> = &'a Frame;

    /// Quotes the swap `frame` calls at its target, as its caller. A frame calling no swap has no
    /// quote.
    fn observe<V: Views>(views: &mut V, frame: &Frame) -> Result<Self, ObserveError<V::Error>> {
        let (from, to) = (frame.caller, frame.target);
        let outcome = match Swap::of(frame) {
            Some(Swap::In(swap)) => view_from(
                views,
                from,
                to,
                IStablecoinDEX::quoteSwapExactAmountInCall {
                    tokenIn: swap.tokenIn,
                    tokenOut: swap.tokenOut,
                    amountIn: swap.amountIn,
                },
            )?,
            Some(Swap::Out(swap)) => view_from(
                views,
                from,
                to,
                IStablecoinDEX::quoteSwapExactAmountOutCall {
                    tokenIn: swap.tokenIn,
                    tokenOut: swap.tokenOut,
                    amountOut: swap.amountOut,
                },
            )?,
            None => None,
        };
        Ok(Self(outcome))
    }
}

impl Checked<TempoHardfork> for Quote {
    const CHECKS: &'static [Check<Self>] = &[];
}

/// A swap's call into the DEX.
enum Swap {
    In(IStablecoinDEX::swapExactAmountInCall),
    Out(IStablecoinDEX::swapExactAmountOutCall),
}

impl Swap {
    fn of(frame: &Frame) -> Option<Self> {
        frame
            .decode()
            .map(Self::In)
            .or_else(|| frame.decode().map(Self::Out))
    }

    /// The amount the swap or its quote ending in `outcome` names (both return it alike): what it
    /// pays out for an exact amount in, or takes in for an exact amount out.
    fn amount(&self, outcome: &Outcome) -> Option<u128> {
        match self {
            Self::In(_) => outcome.returns::<IStablecoinDEX::swapExactAmountInCall>(),
            Self::Out(_) => outcome.returns::<IStablecoinDEX::swapExactAmountOutCall>(),
        }
    }
}

/// The transaction's first call, when it swaps on the DEX: nothing before it in the transaction
/// changed the books it swaps on.
pub(crate) fn opening_swap(effects: &Effects<Ran>) -> Option<&Frame> {
    let frame = effects.calls.as_ref()?.first()?;
    (frame.enters(STABLECOIN_DEX_ADDRESS) && Swap::of(frame).is_some()).then_some(frame)
}

pub const STEP_CHECKS: &[Check<Step<Quote, Ran>>] = &[check! {
    id: QUOTE,
    doc: "A swap a transaction opens with pays out, for an exact amount in, or takes in, for an exact amount out, exactly what quoting it before the transaction returns, and runs out of liquidity only where that quote reverts.",
    covers: ["TEMPO-DEX7"],
    over: |step: &Step<Quote, Ran>| opening_swap(step),
    judge: |step, frame| {
        let quote = step.pre.0.as_ref()?;
        let swap = Swap::of(frame)?;
        let quoted = swap.amount(quote);
        match &frame.outcome {
            Outcome::Return(_) => {
                let swapped = swap.amount(&frame.outcome);
                ensure!(
                    swapped.is_some() && swapped == quoted,
                    "swapped {swapped:?} though quoting it {quote}"
                )
            }
            outcome => {
                let out_of_liquidity = matches!(
                    outcome.revert::<IStablecoinDEX::IStablecoinDEXErrors>(),
                    Some(IStablecoinDEX::IStablecoinDEXErrors::InsufficientLiquidity(_))
                );
                ensure!(
                    !out_of_liquidity || quoted.is_none(),
                    "ran out of liquidity though quoting it {quote}"
                )
            }
        }
    },
}];

impl StepChecked<Ran, TempoHardfork> for Quote {
    const STEP_CHECKS: &'static [Check<Step<Self, Ran>>] = STEP_CHECKS;
}

#[cfg(test)]
mod tests {
    use std::{borrow::Cow, sync::Arc};

    use alloy_primitives::Address;
    use alloy_sol_types::{SolCall, SolError};
    use tempo_contracts::precompiles::PATH_USD_ADDRESS;

    use super::*;
    use crate::Report;

    const SWAPPER: Address = Address::repeat_byte(0x11);

    fn swap_in() -> IStablecoinDEX::swapExactAmountInCall {
        IStablecoinDEX::swapExactAmountInCall {
            tokenIn: PATH_USD_ADDRESS,
            tokenOut: Address::with_last_byte(1) | PATH_USD_ADDRESS,
            amountIn: 100,
            minAmountOut: 0,
        }
    }

    fn returned(amount: u128) -> Outcome {
        Outcome::Return(IStablecoinDEX::swapExactAmountInCall::abi_encode_returns(&amount).into())
    }

    fn reverted(error: impl SolError) -> Outcome {
        Outcome::Revert(error.abi_encode().into())
    }

    /// The checks a step breaks whose first call, to `first`, is a swap ending in `swapped`,
    /// quoted before the step as `quote`, and whose second is a swap paying 7.
    fn fired(first: Address, swapped: Outcome, quote: Option<Outcome>) -> Vec<Cow<'static, str>> {
        let effects = Effects {
            changes: Vec::new(),
            logs: Vec::new(),
            calls: None,
            ran: Ran::PreBlock,
        }
        .call(SWAPPER, first, &swap_in(), swapped)
        .call(SWAPPER, STABLECOIN_DEX_ADDRESS, &swap_in(), returned(7));
        let step = Step::new(Quote(quote), Quote(None), Arc::new(effects));
        let mut report = Report::default();
        report.run(STEP_CHECKS, &step, None::<&TempoHardfork>);
        report.violations.into_iter().map(|v| v.id).collect()
    }

    #[test]
    fn an_opening_swap_breaks_its_quote_where_they_disagree() {
        let dex = STABLECOIN_DEX_ADDRESS;
        let dry = || reverted(IStablecoinDEX::InsufficientLiquidity {});
        assert_eq!(fired(dex, returned(9), Some(returned(9))), [] as [&str; 0]);
        assert_eq!(fired(dex, returned(9), Some(returned(8))), [QUOTE]);
        assert_eq!(fired(dex, returned(9), Some(dry())), [QUOTE]);
        assert_eq!(fired(dex, dry(), Some(returned(9))), [QUOTE]);
        assert_eq!(fired(dex, dry(), Some(dry())), [] as [&str; 0]);
        // A swap reverting for another reason, such as the swapper's balance, may have a quote.
        let unfunded = reverted(IStablecoinDEX::InsufficientBalance {});
        assert_eq!(fired(dex, unfunded, Some(returned(9))), [] as [&str; 0]);
        assert_eq!(
            fired(dex, Outcome::Halt, Some(returned(9))),
            [] as [&str; 0]
        );
        assert_eq!(fired(dex, returned(9), None), [] as [&str; 0]);
        // A swap after another call may swap on books that call changed.
        let other = Address::repeat_byte(0x22);
        assert_eq!(
            fired(other, returned(9), Some(returned(8))),
            [] as [&str; 0]
        );
    }
}
