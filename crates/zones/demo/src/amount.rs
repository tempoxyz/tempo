//! The two tokens, and their amounts as decimal strings in whole tokens.

use alloy::primitives::U256;
use serde::Serialize;

use crate::cast::Person;

/// A token of the demo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Token {
    /// The stock Acme Corp issues.
    #[serde(rename = "ACME")]
    Acme,
    /// The deposit token First Bank issues.
    #[serde(rename = "dUSD")]
    Dusd,
}

impl Token {
    /// Both tokens, in the order the page shows them.
    pub const ALL: [Self; 2] = [Self::Acme, Self::Dusd];

    /// Name of the token in the demo. It stays the same when the issuer changes the symbol.
    pub const fn id(self) -> &'static str {
        match self {
            Self::Acme => "ACME",
            Self::Dusd => "dUSD",
        }
    }

    /// Decimals the token is created with.
    pub const fn decimals(self) -> u8 {
        match self {
            Self::Acme => 18,
            Self::Dusd => 6,
        }
    }

    /// Who issues the token.
    pub const fn issuer(self) -> Person {
        match self {
            Self::Acme => Person::Acme,
            Self::Dusd => Person::Bank,
        }
    }

    /// `amount` whole tokens in base units.
    pub fn units(self, amount: u64) -> U256 {
        U256::from(amount) * scale(self.decimals())
    }

    /// `units` base units in whole tokens.
    pub fn format(self, units: U256) -> String {
        format_amount(units, self.decimals())
    }
}

/// `units` base units with `decimals` in whole tokens, without separators and without trailing
/// zeros.
pub fn format_amount(units: U256, decimals: u8) -> String {
    let (whole, part) = units.div_rem(scale(decimals));
    if part.is_zero() {
        return whole.to_string();
    }
    let part = format!("{:0>width$}", part.to_string(), width = decimals.into());
    format!("{whole}.{}", part.trim_end_matches('0'))
}

/// `amount` with a comma between groups of three digits, for sentences.
pub fn with_separators(amount: &str) -> String {
    let (whole, part) = amount
        .split_once('.')
        .map_or((amount, None), |(whole, part)| (whole, Some(part)));
    let mut text = String::with_capacity(amount.len() + whole.len() / 3);
    for (index, digit) in whole.chars().enumerate() {
        if index > 0 && (whole.len() - index).is_multiple_of(3) {
            text.push(',');
        }
        text.push(digit);
    }
    if let Some(part) = part {
        text.push('.');
        text.push_str(part);
    }
    text
}

/// Base units of one whole token.
fn scale(decimals: u8) -> U256 {
    U256::from(10).pow(U256::from(decimals))
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_case::test_case;

    #[test_case(0, 6, "0"; "zero")]
    #[test_case(1, 6, "0.000001"; "one base unit")]
    #[test_case(9_600_000, 6, "9.6"; "no trailing zeros")]
    #[test_case(1_684_010_000_000, 6, "1684010"; "whole amount keeps its zeros")]
    #[test_case(1_615_969_600_000, 6, "1615969.6"; "large amount")]
    #[test_case(4_000_000_000_000_000_000, 18, "4"; "multiplier")]
    #[test_case(1_000_000_000_000_000_001, 18, "1.000000000000000001"; "18 decimals")]
    #[test_case(7, 0, "7"; "no decimals")]
    fn formats_amounts(units: u128, decimals: u8, expected: &str) {
        assert_eq!(format_amount(U256::from(units), decimals), expected);
    }

    #[test_case("40", "40")]
    #[test_case("1000", "1,000")]
    #[test_case("1615969.6", "1,615,969.6")]
    #[test_case("100000", "100,000")]
    #[test_case("0.0001", "0.0001")]
    fn separates_thousands(amount: &str, expected: &str) {
        assert_eq!(with_separators(amount), expected);
    }

    #[test_case(Token::Acme, 40)]
    #[test_case(Token::Dusd, 3_000_000)]
    fn units_and_format_agree(token: Token, amount: u64) {
        assert_eq!(token.format(token.units(amount)), amount.to_string());
    }
}
