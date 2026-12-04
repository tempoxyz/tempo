#!/usr/bin/env python3
"""Unit tests for scripts/check_rust_style_diff.py."""

import unittest

from check_rust_style_diff import check_file


class RustStyleDiffTests(unittest.TestCase):
    def test_clean_code_has_zero_violations(self) -> None:
        src = """use rand_08 as rand_08;
use std::fmt::Write as _;

/// Returns the inner value or an eyre error.
#[expect(clippy::too_many_arguments, reason = "protocol entrypoint")]
pub fn ok(x: Option<u64>) -> Result<u64, MyError> {
    let v = x.ok_or_eyre("missing")?;
    Ok(v)
}

impl core::error::Error for MyError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unwrap_allowed_in_tests_and_exact_err_assert() {
        let x: Option<u64> = Some(1);
        assert_eq!(x.unwrap(), 1);
        let res: Result<u64, MyError> = Err(MyError::Empty);
        assert_eq!(res, Err(MyError::Empty));
    }
}
"""
        self.assertEqual(check_file("crates/foo/src/lib.rs", src), [])

    def test_catches_all_banned_patterns(self) -> None:
        src = """use alloy_primitives::Address as Addr;

#[cfg(feature = "serde")]
use serde::Serialize;

#[allow(clippy::type_complexity)]
pub fn bad(x: Option<u64>, mut slice: &[u8]) -> Result<u64, String> {
    use std::collections::HashMap;
    let _ = x.ok_or_else(|| eyre::eyre!("nope"));
    let y = x.unwrap();
    let _ = client.raw_request::<_, serde_json::Value>("eth_blockNumber", ());
    let _v = Foo::decode(&mut slice)?;
    if !slice.is_empty() {
        return Err("trailing".into());
    }
    Ok(y)
}

#[cfg(feature = "std")]
impl std::error::Error for MyError {}

#[cfg(test)]
mod tests {
    #[test]
    fn missing_super_and_bare_is_err() {
        assert!(foo().is_err());
    }
}
"""
        rules = {v.rule for v in check_file("crates/foo/src/lib.rs", src)}
        expected = {
            "no-use-as-alias",
            "no-cfg-feature-use",
            "no-allow-attr",
            "no-result-string",
            "no-fn-local-use",
            "no-ok-or-else-eyre",
            "no-unwrap-in-prod",
            "no-raw-request-json-value",
            "test-mod-uses-super",
            "prefer-rlp-decode-exact",
            "no-bare-is-err-assert",
            "use-core-error",
            "pub-item-doc-comment",
        }
        self.assertEqual(rules, expected)

    def test_ignores_comments_and_strings(self) -> None:
        src = """// #[allow(dead_code)] x.unwrap() Result<u64, String>
/// Doc comment for msg.
pub fn msg() -> &'static str {
    "x.unwrap() ok_or_else(|| eyre!())"
}
"""
        self.assertEqual(check_file("crates/foo/src/lib.rs", src), [])


if __name__ == "__main__":
    unittest.main()
