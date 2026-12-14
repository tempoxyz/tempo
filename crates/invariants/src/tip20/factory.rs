//! TIP-20 factory deployment and view invariants, including TIP-1026 7-arg `createToken`.

use std::{collections::BTreeMap, fmt};

use alloy_primitives::{Address, B256, KECCAK256_EMPTY};
use alloy_sol_types::{SolCall, SolEvent};
use invariants_core::{Frame, check};
use tempo_contracts::precompiles::{
    ITIP20::{LogoURIUpdated, setLogoURICall},
    ITIP20Factory::{TokenCreated, getTokenAddressCall, isTIP20Call},
    TIP20_FACTORY_ADDRESS, createTokenCall, createTokenWithLogoCall,
};
use tempo_precompiles::{
    storage::bytes_like::BytesLikeHandler,
    tip20::{TIP20Token, USD_CURRENCY},
    tip20_factory::compute_tip20_address,
};
use tempo_primitives::is_tip20_prefix;

use super::{
    CallCheck, MAX_METADATA_BYTES, ReadString, events, frame_logs, is_valid_logo_uri, read_string,
    selector, verdict,
};
use crate::{Check, Checked, TempoHardfork, model::Reader, storage::Diff};

pub const FACTORY_CREATE: &str = "TEMPO-TIP20-FACTORY-CREATE";
pub const FACTORY_VIEWS: &str = "TEMPO-TIP20-FACTORY-VIEWS";

/// Reserved TIP-20 address IDs (0..1024) cannot be deployed via factory `createToken`.
const RESERVED_SIZE: u64 = 1024;

/// Checks committed TIP-20 factory `createToken`, `getTokenAddress` and `isTIP20` calls in `diff`.
pub(crate) fn check<R: Reader>(reader: &mut R, diff: &Diff) {
    if !reader.is_precompile(&TIP20_FACTORY_ADDRESS)
        || diff.calls.is_none()
        || diff.ran.tx().is_none()
    {
        return;
    }
    let total_token_created = diff
        .logs_from(TIP20_FACTORY_ADDRESS)
        .filter(|log| TokenCreated::decode_log_data(&log.data).is_ok())
        .count();

    let mut creates = Vec::new();
    let mut views = Vec::new();
    // Maps each token created earlier in the step to its currency and completion log index.
    let mut created_in_step: BTreeMap<Address, (String, usize)> = BTreeMap::new();

    for frame in diff.calls_to(TIP20_FACTORY_ADDRESS).filter(|f| f.committed) {
        let Some(sel) = selector(frame) else {
            continue;
        };
        match sel {
            createTokenCall::SELECTOR => {
                if let Some(c) = frame.decode::<createTokenCall>() {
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
            }
            createTokenWithLogoCall::SELECTOR => {
                if let Some(c) = frame.decode::<createTokenWithLogoCall>() {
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
            }
            getTokenAddressCall::SELECTOR => {
                if let Some(c) = frame.decode::<getTokenAddressCall>() {
                    let returned = frame.outcome.returns::<getTokenAddressCall>();
                    let (expected, lower) = compute_tip20_address(c.sender, c.salt);
                    let result = if lower < RESERVED_SIZE {
                        Err(format!("getTokenAddress returned reserved id {lower}"))
                    } else if returned != Some(expected) {
                        Err(format!(
                            "getTokenAddress returned {returned:?}, expected {expected}"
                        ))
                    } else {
                        Ok(())
                    };
                    views.push(FactoryView {
                        function: "getTokenAddress",
                        result,
                    });
                }
            }
            isTIP20Call::SELECTOR => {
                if let Some(c) = frame.decode::<isTIP20Call>() {
                    let returned = frame.outcome.returns::<isTIP20Call>();
                    let expected = if !is_tip20_prefix(c.token) {
                        Some(false)
                    } else if let Some(&(_, created_end)) = created_in_step.get(&c.token) {
                        Some(frame.logs.start >= created_end)
                    } else {
                        reader.account(c.token).and_then(|account| {
                            let before = account.before.code_hash != KECCAK256_EMPTY;
                            let after = account.after.code_hash != KECCAK256_EMPTY;
                            (before == after).then_some(after)
                        })
                    };
                    if let Some(expected) = expected {
                        let result = if returned == Some(expected) {
                            Ok(())
                        } else {
                            Err(format!(
                                "isTIP20({}) returned {returned:?}, expected {expected}",
                                c.token
                            ))
                        };
                        views.push(FactoryView {
                            function: "isTIP20",
                            result,
                        });
                    }
                }
            }
            _ => {}
        }
    }

    if total_token_created != creates.len() {
        creates.push(CallCheck {
            caller: Address::ZERO,
            function: "createToken",
            result: Err(format!(
                "step emitted {total_token_created} TokenCreated events for {} createToken calls",
                creates.len()
            )),
        });
    }
    if !creates.is_empty() || !views.is_empty() {
        reader.run(CHECKS, &FactoryStep { creates, views });
    }
}

/// Committed TIP-20 factory calls in one step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FactoryStep {
    creates: Vec<CallCheck>,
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
        judge: |_, call| verdict(&call.result),
    },
    check! {
        id: FACTORY_VIEWS,
        doc: "Committed `getTokenAddress(sender, salt)` calls return `compute_tip20_address(sender, salt)` outside the reserved range, and `isTIP20(token)` matches whether `token` has the TIP-20 prefix and deployed code.",
        covers: ["TEMPO-FAC8", "TEMPO-FAC9", "TEMPO-FAC10"],
        over: |f: &FactoryStep| &f.views,
        judge: |_, view| verdict(&view.result),
    },
];

impl Checked<TempoHardfork> for FactoryStep {
    const CHECKS: &'static [Check<Self>] = CHECKS;
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FactoryView {
    function: &'static str,
    result: Result<(), String>,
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

fn check_stored_string<R: Reader>(
    reader: &mut R,
    field: &BytesLikeHandler<String>,
    max_len: usize,
    label: &str,
    expected: &str,
) -> Result<(), String> {
    match read_string(reader, field, Some(max_len)) {
        ReadString::Ok(stored) if stored != expected => {
            Err(format!("stored {label} {stored:?} != {expected:?}"))
        }
        ReadString::Invalid(reason) => Err(format!("stored {label} invalid: {reason}")),
        ReadString::Ok(_) | ReadString::Missing => Ok(()),
    }
}

fn check_create<R: Reader>(
    reader: &mut R,
    diff: &Diff,
    frame: &Frame,
    args: CreateArgs,
    created_in_step: &mut BTreeMap<Address, (String, usize)>,
) -> CallCheck {
    let (expected, lower) = compute_tip20_address(args.caller, args.salt);
    let result = validate_create(reader, diff, frame, &args, expected, lower, created_in_step);
    created_in_step.insert(expected, (args.currency, frame.logs.end));
    CallCheck {
        caller: args.caller,
        function: "createToken",
        result,
    }
}

fn validate_create<R: Reader>(
    reader: &mut R,
    diff: &Diff,
    frame: &Frame,
    args: &CreateArgs,
    expected: Address,
    lower: u64,
    created_in_step: &BTreeMap<Address, (String, usize)>,
) -> Result<(), String> {
    if !is_tip20_prefix(expected) {
        return Err(format!("derived address {expected} lacks TIP-20 prefix"));
    }
    if lower < RESERVED_SIZE {
        return Err(format!("createToken deployed reserved id {lower}"));
    }
    if args.returned != Some(expected) {
        return Err(format!(
            "createToken returned {:?}, expected {expected}",
            args.returned
        ));
    }
    if created_in_step.contains_key(&expected) {
        return Err(format!("duplicate createToken deployment at {expected}"));
    }
    if let Some(account) = reader.account(expected) {
        if account.before.code_hash != KECCAK256_EMPTY {
            return Err(format!("createToken overwrote existing token {expected}"));
        }
        if account.after.code_hash == KECCAK256_EMPTY {
            return Err(format!("created token {expected} has empty code hash"));
        }
    }
    if !is_tip20_prefix(args.quote_token) {
        return Err(format!("quoteToken {} is not a TIP-20", args.quote_token));
    }
    if !created_in_step.contains_key(&args.quote_token)
        && let Some(quote_account) = reader.account(args.quote_token)
        && quote_account.before.code_hash == KECCAK256_EMPTY
    {
        return Err(format!("quoteToken {} was not deployed", args.quote_token));
    }
    if args.currency == USD_CURRENCY {
        let quote_currency = created_in_step
            .get(&args.quote_token)
            .map(|(currency, _)| currency.as_str());
        let owned = if quote_currency.is_none() {
            let quote = TIP20Token::from_address_unchecked(args.quote_token);
            match read_string(reader, &quote.currency, Some(MAX_METADATA_BYTES)) {
                ReadString::Ok(c) => Some(c),
                ReadString::Missing | ReadString::Invalid(_) => None,
            }
        } else {
            None
        };
        if let Some(c) = quote_currency.or(owned.as_deref())
            && c != USD_CURRENCY
        {
            return Err(format!(
                "USD token deployed with non-USD quote currency {c}"
            ));
        }
    }

    let logs = frame_logs(diff, frame);
    let mut created_events = events::<TokenCreated>(logs, TIP20_FACTORY_ADDRESS);
    let expected_event = TokenCreated {
        token: expected,
        name: args.name.clone(),
        symbol: args.symbol.clone(),
        currency: args.currency.clone(),
        quoteToken: args.quote_token,
        admin: args.admin,
        salt: args.salt,
    };
    if created_events.next() != Some(expected_event) || created_events.next().is_some() {
        return Err("createToken did not emit matching TokenCreated event".to_string());
    }

    let token = TIP20Token::from_address_unchecked(expected);
    check_stored_string(reader, &token.name, MAX_METADATA_BYTES, "name", &args.name)?;
    check_stored_string(
        reader,
        &token.symbol,
        MAX_METADATA_BYTES,
        "symbol",
        &args.symbol,
    )?;
    check_stored_string(
        reader,
        &token.currency,
        MAX_METADATA_BYTES,
        "currency",
        &args.currency,
    )?;

    if let Some(logo_uri) = &args.logo_uri {
        let mut logo_events = events::<LogoURIUpdated>(logs, expected);
        if !is_valid_logo_uri(logo_uri) {
            return Err("createTokenWithLogo accepted invalid logoURI".to_string());
        }
        if logo_uri.is_empty() {
            if logo_events.next().is_some() {
                return Err("empty logoURI emitted LogoURIUpdated".to_string());
            }
        } else {
            let expected_logo = LogoURIUpdated {
                updater: args.caller,
                newLogoURI: logo_uri.clone(),
            };
            if logo_events.next() != Some(expected_logo) || logo_events.next().is_some() {
                return Err("createTokenWithLogo did not emit matching LogoURIUpdated".to_string());
            }
        }
    }

    let logo_updated_later = diff.calls_to(expected).any(|f| {
        f.committed
            && f.logs.start >= frame.logs.end
            && selector(f) == Some(setLogoURICall::SELECTOR)
    });
    if !logo_updated_later {
        check_stored_string(
            reader,
            &token.logo_uri,
            TIP20Token::MAX_LOGO_URI_BYTES,
            "logoURI",
            args.logo_uri.as_deref().unwrap_or(""),
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Ran,
        tip20::tests::{MemReader, insert_string},
        tx,
    };
    use alloy_primitives::{Bytes, Log, address, b256};
    use invariants_core::{Effects, Outcome, Report};
    use std::sync::Arc;
    use tempo_contracts::precompiles::PATH_USD_ADDRESS;
    use tempo_precompiles::storage::slot_keys::SlotKeys;
    use test_case::test_case;

    /// TEMPO-1026-2: legacy 6-arg `createToken` selector and `TokenCreated` topic0 are unchanged.
    #[test]
    fn tip1026_legacy_abi_constants_are_unchanged() {
        assert_eq!(createTokenCall::SELECTOR, [0x68, 0x13, 0x04, 0x45]);
        assert_eq!(
            TokenCreated::SIGNATURE_HASH,
            b256!("44f7b8011db3e3647a530b4ff635726de5fafc8fa8ad10f0f31c0eb9dd52fc65")
        );
    }

    #[test_case("" => 1 ; "announced logoURI not persisted")]
    #[test_case("https://example.com/logo.png" => 0 ; "persisted logoURI matches calldata")]
    fn create_token_with_logo_verifies_stored_logo_uri(stored_logo: &str) -> u64 {
        let caller = address!("00000000000000000000000000000000000000aa");
        let salt = b256!("0000000000000000000000000000000000000000000000000000000000000001");
        let (expected, _) = compute_tip20_address(caller, salt);
        let logo = "https://example.com/logo.png".to_string();
        let call = createTokenWithLogoCall {
            name: "Demo".into(),
            symbol: "DMO".into(),
            currency: "USD".into(),
            quoteToken: PATH_USD_ADDRESS,
            admin: caller,
            salt,
            logoURI: logo.clone(),
        };
        let mut effects = Effects {
            changes: Vec::new(),
            logs: Vec::new(),
            calls: None,
            ran: Ran::Tx(tx::tests::tx(21_000, 21_000)),
        }
        .call(
            caller,
            TIP20_FACTORY_ADDRESS,
            &call,
            Outcome::Return(Bytes::from(expected.into_word().0)),
        );
        effects.logs = vec![
            Log {
                address: TIP20_FACTORY_ADDRESS,
                data: TokenCreated {
                    token: expected,
                    name: "Demo".into(),
                    symbol: "DMO".into(),
                    currency: "USD".into(),
                    quoteToken: PATH_USD_ADDRESS,
                    admin: caller,
                    salt,
                }
                .encode_log_data(),
            },
            Log {
                address: expected,
                data: LogoURIUpdated {
                    updater: caller,
                    newLogoURI: logo,
                }
                .encode_log_data(),
            },
        ];
        effects.calls.as_mut().unwrap()[0].logs = 0..2;

        let mut storage = BTreeMap::new();
        let quote = TIP20Token::from_address_unchecked(PATH_USD_ADDRESS);
        insert_string(
            &mut storage,
            PATH_USD_ADDRESS,
            quote.currency.base_slot(),
            "USD",
        );
        let token = TIP20Token::from_address_unchecked(expected);
        insert_string(&mut storage, expected, token.name.base_slot(), "Demo");
        insert_string(&mut storage, expected, token.symbol.base_slot(), "DMO");
        insert_string(&mut storage, expected, token.currency.base_slot(), "USD");
        insert_string(
            &mut storage,
            expected,
            token.logo_uri.base_slot(),
            stored_logo,
        );

        let diff = Diff::new(Arc::new(effects), &SlotKeys::default(), |_| true);
        let mut reader = MemReader {
            storage,
            report: Report::default(),
            spec: TempoHardfork::T15,
            is_zone: false,
        };
        check(&mut reader, &diff);
        assert_eq!(reader.report.counts[FACTORY_CREATE].armed, 1);
        reader.report.counts[FACTORY_CREATE].fired
    }

    #[test]
    fn skips_calls_when_factory_precompile_is_absent() {
        let effects = Effects {
            changes: Vec::new(),
            logs: Vec::new(),
            calls: None,
            ran: Ran::Tx(tx::tests::tx(21_000, 21_000)),
        }
        .call(
            address!("00000000000000000000000000000000000000aa"),
            TIP20_FACTORY_ADDRESS,
            &isTIP20Call {
                token: PATH_USD_ADDRESS,
            },
            Outcome::Return(Bytes::new()),
        );
        let diff = Diff::new(Arc::new(effects), &SlotKeys::default(), |_| true);
        let mut reader = MemReader {
            storage: BTreeMap::new(),
            report: Report::default(),
            spec: TempoHardfork::T15,
            is_zone: true,
        };
        check(&mut reader, &diff);
        assert!(!reader.report.counts.contains_key(FACTORY_VIEWS));
    }
}
