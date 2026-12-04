//! TIP-20 factory deployment and view invariants, including TIP-1026 7-arg `createToken`.

use std::{collections::BTreeMap, fmt};

use alloy_primitives::{Address, B256, KECCAK256_EMPTY};
use alloy_sol_types::{SolCall, SolEvent};
use invariants_core::{Frame, check};
use tempo_contracts::precompiles::{
    ITIP20::LogoURIUpdated,
    ITIP20Factory::{TokenCreated, getTokenAddressCall, isTIP20Call},
    TIP20_FACTORY_ADDRESS, createTokenCall, createTokenWithLogoCall,
};
use tempo_precompiles::{
    tip20::{TIP20Token, USD_CURRENCY},
    tip20_factory::compute_tip20_address,
};
use tempo_primitives::is_tip20_prefix;

use super::{MAX_METADATA_BYTES, is_valid_logo_uri, read_string};
use crate::{Check, Checked, TempoHardfork, Verdict, model::Reader, storage::Diff};

pub const FACTORY_CREATE: &str = "TEMPO-TIP20-FACTORY-CREATE";
pub const FACTORY_VIEWS: &str = "TEMPO-TIP20-FACTORY-VIEWS";

/// Reserved TIP-20 address IDs (0..1024) cannot be deployed via factory `createToken`.
const RESERVED_SIZE: u64 = 1024;

/// Checks committed TIP-20 factory `createToken`, `getTokenAddress` and `isTIP20` calls in `diff`.
pub(crate) fn check<R: Reader>(reader: &mut R, diff: &Diff) {
    if diff.calls.is_none() || diff.ran.tx().is_none() {
        return;
    }
    let frames: Vec<&Frame> = diff
        .calls_to(TIP20_FACTORY_ADDRESS)
        .filter(|frame| frame.committed)
        .collect();
    let total_token_created = diff
        .logs_from(TIP20_FACTORY_ADDRESS)
        .filter(|log| TokenCreated::decode_log_data(&log.data).is_ok())
        .count();
    if frames.is_empty() && total_token_created == 0 {
        return;
    }

    let mut creates = Vec::new();
    let mut views = Vec::new();
    // Maps each token created earlier in the step to its currency and the log index it completed at.
    let mut created_in_step: BTreeMap<Address, (String, usize)> = BTreeMap::new();

    for &frame in &frames {
        let Some(sel) = frame
            .input
            .get(..4)
            .and_then(|s| <[u8; 4]>::try_from(s).ok())
        else {
            continue;
        };
        match sel {
            createTokenCall::SELECTOR => {
                let Some(c) = frame.decode::<createTokenCall>() else {
                    continue;
                };
                let args = CreateArgs {
                    caller: frame.caller,
                    name: c.name,
                    symbol: c.symbol,
                    currency: c.currency,
                    quote_token: c.quoteToken,
                    admin: c.admin,
                    salt: c.salt,
                    logo_uri: None,
                    returned: frame.outcome.returns::<createTokenCall>(),
                };
                creates.push(check_create(
                    reader,
                    diff,
                    frame,
                    args,
                    &mut created_in_step,
                ));
            }
            createTokenWithLogoCall::SELECTOR => {
                let Some(c) = frame.decode::<createTokenWithLogoCall>() else {
                    continue;
                };
                let args = CreateArgs {
                    caller: frame.caller,
                    name: c.name,
                    symbol: c.symbol,
                    currency: c.currency,
                    quote_token: c.quoteToken,
                    admin: c.admin,
                    salt: c.salt,
                    logo_uri: Some(c.logoURI),
                    returned: frame.outcome.returns::<createTokenWithLogoCall>(),
                };
                creates.push(check_create(
                    reader,
                    diff,
                    frame,
                    args,
                    &mut created_in_step,
                ));
            }
            getTokenAddressCall::SELECTOR => {
                let Some(c) = frame.decode::<getTokenAddressCall>() else {
                    continue;
                };
                let returned = frame.outcome.returns::<getTokenAddressCall>();
                let (expected, lower) = compute_tip20_address(c.sender, c.salt);
                let error = if lower < RESERVED_SIZE {
                    Some(format!("getTokenAddress returned reserved id {lower}"))
                } else if returned != Some(expected) {
                    Some(format!(
                        "getTokenAddress returned {returned:?}, expected {expected}"
                    ))
                } else {
                    None
                };
                views.push(FactoryView {
                    function: "getTokenAddress",
                    error,
                });
            }
            isTIP20Call::SELECTOR => {
                let Some(c) = frame.decode::<isTIP20Call>() else {
                    continue;
                };
                let returned = frame.outcome.returns::<isTIP20Call>();
                let expected = if !is_tip20_prefix(c.token) {
                    Some(false)
                } else if let Some(&(_, created_end)) = created_in_step.get(&c.token) {
                    Some(frame.logs.start >= created_end)
                } else {
                    reader.leaf(c.token).and_then(|leaf| {
                        let before = leaf.before.code_hash != KECCAK256_EMPTY;
                        let after = leaf.after.code_hash != KECCAK256_EMPTY;
                        (before == after).then_some(after)
                    })
                };
                if let Some(expected) = expected {
                    let error = (returned != Some(expected)).then(|| {
                        format!(
                            "isTIP20({}) returned {returned:?}, expected {expected}",
                            c.token
                        )
                    });
                    views.push(FactoryView {
                        function: "isTIP20",
                        error,
                    });
                }
            }
            _ => {}
        }
    }

    if total_token_created != creates.len() {
        creates.push(CreateCall {
            caller: Address::ZERO,
            error: Some(format!(
                "step emitted {total_token_created} TokenCreated events for {} createToken calls",
                creates.len()
            )),
        });
    }
    if creates.is_empty() && views.is_empty() {
        return;
    }
    reader.run(CHECKS, &FactoryStep { creates, views });
}

/// Committed TIP-20 factory calls in one step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FactoryStep {
    creates: Vec<CreateCall>,
    views: Vec<FactoryView>,
}

impl fmt::Display for FactoryStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "factory={TIP20_FACTORY_ADDRESS}")
    }
}

/// TIP-20 factory creation and view invariants.
pub const CHECKS: &[Check<FactoryStep>] = &[
    check! {
        id: FACTORY_CREATE,
        doc: "Each committed `createToken` deploys to `compute_tip20_address(caller, salt)` outside the reserved range at an empty address with a valid deployed quote token (USD for USD tokens), emits `TokenCreated`, initializes metadata, and for the 7-arg overload sets and announces a valid `logoURI`.",
        covers: [
            "TEMPO-FAC1",
            "TEMPO-FAC2",
            "TEMPO-FAC3",
            "TEMPO-FAC4",
            "TEMPO-FAC5",
            "TEMPO-FAC6",
            "TEMPO-FAC7",
            "TEMPO-FAC8",
            "TEMPO-FAC11",
            "TEMPO-FAC12",
        ],
        over: |f: &FactoryStep| &f.creates,
        judge: |_, call| {
            if let Some(err) = &call.error {
                return Some(Verdict::Broken(err.clone()));
            }
            Some(Verdict::Holds)
        },
    },
    check! {
        id: FACTORY_VIEWS,
        doc: "Committed `getTokenAddress(sender, salt)` calls return `compute_tip20_address(sender, salt)` outside the reserved range, and `isTIP20(token)` matches whether `token` has the TIP-20 prefix and deployed code.",
        covers: ["TEMPO-FAC8", "TEMPO-FAC9", "TEMPO-FAC10"],
        over: |f: &FactoryStep| &f.views,
        judge: |_, view| {
            if let Some(err) = &view.error {
                return Some(Verdict::Broken(err.clone()));
            }
            Some(Verdict::Holds)
        },
    },
];

impl Checked<TempoHardfork> for FactoryStep {
    const CHECKS: &'static [Check<Self>] = CHECKS;
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CreateCall {
    caller: Address,
    error: Option<String>,
}

impl fmt::Display for CreateCall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} called createToken", self.caller)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FactoryView {
    function: &'static str,
    error: Option<String>,
}

impl fmt::Display for FactoryView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.function)
    }
}

struct CreateArgs {
    caller: Address,
    name: String,
    symbol: String,
    currency: String,
    quote_token: Address,
    admin: Address,
    salt: B256,
    logo_uri: Option<String>,
    returned: Option<Address>,
}

fn check_create<R: Reader>(
    reader: &mut R,
    diff: &Diff,
    frame: &Frame,
    args: CreateArgs,
    created_in_step: &mut BTreeMap<Address, (String, usize)>,
) -> CreateCall {
    let (expected, lower) = compute_tip20_address(args.caller, args.salt);
    let logs = diff.logs.get(frame.logs.clone()).unwrap_or_default();
    let mut error = None;

    if !is_tip20_prefix(expected) {
        error = Some(format!("derived address {expected} lacks TIP-20 prefix"));
    } else if lower < RESERVED_SIZE {
        error = Some(format!("createToken deployed reserved id {lower}"));
    } else if args.returned != Some(expected) {
        error = Some(format!(
            "createToken returned {:?}, expected {expected}",
            args.returned
        ));
    } else if created_in_step.contains_key(&expected) {
        error = Some(format!("duplicate createToken deployment at {expected}"));
    } else if let Some(leaf) = reader.leaf(expected) {
        if leaf.before.code_hash != KECCAK256_EMPTY {
            error = Some(format!("createToken overwrote existing token {expected}"));
        } else if leaf.after.code_hash == KECCAK256_EMPTY {
            error = Some(format!("created token {expected} has empty code hash"));
        }
    }

    if error.is_none() {
        if !is_tip20_prefix(args.quote_token) {
            error = Some(format!("quoteToken {} is not a TIP-20", args.quote_token));
        } else if !created_in_step.contains_key(&args.quote_token)
            && let Some(quote_leaf) = reader.leaf(args.quote_token)
            && quote_leaf.before.code_hash == KECCAK256_EMPTY
        {
            error = Some(format!("quoteToken {} was not deployed", args.quote_token));
        }
    }

    if error.is_none() && args.currency == USD_CURRENCY {
        let quote_currency = created_in_step
            .get(&args.quote_token)
            .map(|(currency, _)| currency.clone())
            .or_else(|| {
                let quote = TIP20Token::from_address_unchecked(args.quote_token);
                read_string(reader, &quote.currency, MAX_METADATA_BYTES)
            });
        if let Some(quote_currency) = quote_currency
            && quote_currency != USD_CURRENCY
        {
            error = Some(format!(
                "USD token deployed with non-USD quote currency {quote_currency}"
            ));
        }
    }

    if error.is_none() {
        let created_events: Vec<TokenCreated> = logs
            .iter()
            .filter(|log| log.address == TIP20_FACTORY_ADDRESS)
            .filter_map(|log| TokenCreated::decode_log_data(&log.data).ok())
            .collect();
        let expected_event = TokenCreated {
            token: expected,
            name: args.name.clone(),
            symbol: args.symbol.clone(),
            currency: args.currency.clone(),
            quoteToken: args.quote_token,
            admin: args.admin,
            salt: args.salt,
        };
        if created_events != [expected_event] {
            error = Some("createToken did not emit matching TokenCreated event".to_string());
        }
    }

    if error.is_none() {
        let token = TIP20Token::from_address_unchecked(expected);
        if let Some(stored) = read_string(reader, &token.name, MAX_METADATA_BYTES)
            && stored != args.name
        {
            error = Some(format!("stored name {stored:?} != {:?}", args.name));
        } else if let Some(stored) = read_string(reader, &token.symbol, MAX_METADATA_BYTES)
            && stored != args.symbol
        {
            error = Some(format!("stored symbol {stored:?} != {:?}", args.symbol));
        } else if let Some(stored) = read_string(reader, &token.currency, MAX_METADATA_BYTES)
            && stored != args.currency
        {
            error = Some(format!("stored currency {stored:?} != {:?}", args.currency));
        }
    }

    if error.is_none()
        && let Some(logo_uri) = &args.logo_uri
    {
        let logo_events: Vec<LogoURIUpdated> = logs
            .iter()
            .filter(|log| log.address == expected)
            .filter_map(|log| LogoURIUpdated::decode_log_data(&log.data).ok())
            .collect();
        if !is_valid_logo_uri(logo_uri) {
            error = Some("createTokenWithLogo accepted invalid logoURI".to_string());
        } else if logo_uri.is_empty() {
            if !logo_events.is_empty() {
                error = Some("empty logoURI emitted LogoURIUpdated".to_string());
            }
        } else {
            let expected_logo = LogoURIUpdated {
                updater: args.caller,
                newLogoURI: logo_uri.clone(),
            };
            if logo_events != [expected_logo] {
                error =
                    Some("createTokenWithLogo did not emit matching LogoURIUpdated".to_string());
            }
        }
    }

    created_in_step.insert(expected, (args.currency, frame.logs.end));
    CreateCall {
        caller: args.caller,
        error,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::b256;

    /// TEMPO-1026-2: legacy 6-arg `createToken` selector and `TokenCreated` topic0 are unchanged.
    #[test]
    fn tip1026_legacy_abi_constants_are_unchanged() {
        assert_eq!(createTokenCall::SELECTOR, [0x68, 0x13, 0x04, 0x45]);
        assert_eq!(
            TokenCreated::SIGNATURE_HASH,
            b256!("44f7b8011db3e3647a530b4ff635726de5fafc8fa8ad10f0f31c0eb9dd52fc65")
        );
    }
}
