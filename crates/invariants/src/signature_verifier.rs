//! TIP-1020 SignatureVerifier precompile invariants over traced `recover` and `verify` calls.

use std::fmt;

use alloy_primitives::{Address, B256, Bytes, U256, uint};
use alloy_sol_types::{SolCall, SolInterface};
use invariants_core::{Effects, Outcome, check, ensure};
use tempo_contracts::precompiles::{
    ISignatureVerifier::{ISignatureVerifierCalls, recoverCall, verifyCall},
    SignatureVerifierError,
};
use tempo_precompiles::{
    SIGNATURE_VERIFIER_ADDRESS, dispatch::abi_decoder_config_for_spec,
    signature_verifier::MAX_CALLDATA_LEN,
};
use tempo_primitives::{
    MAX_WEBAUTHN_SIGNATURE_LENGTH, P256_SIGNATURE_LENGTH, SECP256K1_SIGNATURE_LENGTH,
    transaction::tt_signature::{
        P256N_HALF, PrimitiveSignature, SIGNATURE_TYPE_KEYCHAIN, SIGNATURE_TYPE_KEYCHAIN_V2,
        SIGNATURE_TYPE_P256, SIGNATURE_TYPE_WEBAUTHN,
    },
};

use crate::{
    Check, Ran, TempoHardfork, Verdict,
    model::{Reader, Scope},
};

pub const VERIFY: &str = "TEMPO-SV-VERIFY";
pub const LOW_S: &str = "TEMPO-SV-LOW-S";
pub const SIZE: &str = "TEMPO-SV-SIZE";
pub const REVERT: &str = "TEMPO-SV-REVERT";
pub const TYPE: &str = "TEMPO-SV-TYPE";
pub const KEYCHAIN_REJECT: &str = "TEMPO-SV-KEYCHAIN-REJECT";

const SECP256K1N_HALF: U256 =
    uint!(0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0_U256);

/// Checks traced `recover` and `verify` calls when the chain runs `SignatureVerifier`.
pub(crate) fn check<R: Reader>(reader: &mut R, scope: &Scope<'_>) {
    let Some(diff) = scope.diff else {
        return;
    };
    if !reader.is_precompile(&SIGNATURE_VERIFIER_ADDRESS) {
        return;
    }
    let calls = Calls::from_effects(diff, reader.spec());
    if !calls.0.is_empty() {
        reader.run(CHECKS, &calls);
    }
}

/// Traced `recover` and `verify` calls parsed once for the step's hardfork.
pub struct Calls(Vec<TracedCall>);

impl Calls {
    fn from_effects(effects: &Effects<Ran>, spec: TempoHardfork) -> Self {
        let config = abi_decoder_config_for_spec(spec);
        let calls = effects
            .calls_to(SIGNATURE_VERIFIER_ADDRESS)
            .filter(|frame| !matches!(frame.outcome, Outcome::Halt))
            .filter_map(|frame| {
                let method = match *frame.input.first_chunk::<4>()? {
                    recoverCall::SELECTOR => "recover",
                    verifyCall::SELECTOR => "verify",
                    _ => return None,
                };
                let call = if frame.input.len() > MAX_CALLDATA_LEN {
                    Call::Oversized
                } else {
                    match ISignatureVerifierCalls::abi_decode_with_config(&frame.input, config) {
                        Ok(ISignatureVerifierCalls::recover(c)) => {
                            Some((None, c.hash, c.signature))
                        }
                        Ok(ISignatureVerifierCalls::verify(c)) => {
                            Some((Some(c.signer), c.hash, c.signature))
                        }
                        _ => None,
                    }
                    .map_or(Call::MalformedAbi, |(signer, hash, signature)| {
                        Call::Decoded {
                            signer,
                            expected: PrimitiveSignature::from_bytes(&signature)
                                .map_err(|_| SignatureVerifierError::invalid_format())
                                .and_then(|sig| {
                                    sig.recover_signer(&hash)
                                        .map_err(|_| SignatureVerifierError::invalid_signature())
                                }),
                            signature,
                        }
                    })
                };
                Some(TracedCall {
                    method,
                    call,
                    outcome: frame.outcome.clone(),
                })
            })
            .collect();
        Self(calls)
    }
}

struct TracedCall {
    method: &'static str,
    call: Call,
    outcome: Outcome,
}

impl fmt::Display for TracedCall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SignatureVerifier::{}", self.method)
    }
}

enum Call {
    Oversized,
    MalformedAbi,
    Decoded {
        signer: Option<Address>,
        signature: Bytes,
        expected: Result<Address, SignatureVerifierError>,
    },
}

/// Traced `recover` and `verify` calls into the SignatureVerifier precompile.
pub const CHECKS: &[Check<Calls>] = &[
    check! {
        id: VERIFY,
        doc: "A valid Tempo signature recovers to the same signer as transaction validation, and `verify` returns whether that signer matches.",
        tip: "TIP-1020",
        covers: ["SV1"],
        since: TempoHardfork::T3,
        over: |calls: &Calls| calls.0.iter(),
        judge: |_, c| {
            let Call::Decoded {
                signer,
                expected: Ok(expected),
                ..
            } = &c.call
            else {
                return None;
            };
            match signer {
                None => ensure!(
                    matches!(&c.outcome, Outcome::Return(raw) if raw.as_ref() == expected.into_word().as_slice()),
                    "recover expected {expected}, got {}",
                    c.outcome
                ),
                Some(signer) => {
                    let want = expected == signer;
                    let word = B256::left_padding_from(&[u8::from(want)]);
                    ensure!(
                        matches!(&c.outcome, Outcome::Return(raw) if raw.as_ref() == word.as_slice()),
                        "verify({signer}) expected {want} (recovered {expected}), got {}",
                        c.outcome
                    )
                }
            }
        },
    },
    check! {
        id: LOW_S,
        doc: "Signatures with high `s` (`s > n/2`) for secp256k1, P256 or WebAuthn revert on both `recover` and `verify`.",
        tip: "TIP-1020",
        covers: ["SV2"],
        since: TempoHardfork::T3,
        over: |calls: &Calls| calls.0.iter(),
        judge: |_, c| {
            let Call::Decoded { signature, .. } = &c.call else {
                return None;
            };
            let high_s = match signature.as_ref() {
                sig if sig.len() == SECP256K1_SIGNATURE_LENGTH => {
                    U256::from_be_slice(&sig[32..64]) > SECP256K1N_HALF
                }
                [SIGNATURE_TYPE_P256, rest @ ..] if rest.len() == P256_SIGNATURE_LENGTH => {
                    U256::from_be_slice(&rest[32..64]) > P256N_HALF
                }
                [SIGNATURE_TYPE_WEBAUTHN, rest @ ..]
                    if (128..=MAX_WEBAUTHN_SIGNATURE_LENGTH).contains(&rest.len()) =>
                {
                    let s = rest.len() - 96;
                    U256::from_be_slice(&rest[s..s + 32]) > P256N_HALF
                }
                _ => false,
            };
            if !high_s {
                return None;
            }
            ensure!(
                matches!(c.outcome, Outcome::Revert(_)),
                "accepted high-s signature: {}",
                c.outcome
            )
        },
    },
    check! {
        id: SIZE,
        doc: "Wrong-sized signatures, empty signatures and oversized calldata revert with `InvalidFormat`.",
        tip: "TIP-1020",
        covers: ["SV3"],
        since: TempoHardfork::T3,
        over: |calls: &Calls| calls.0.iter(),
        judge: |_, c| {
            let bad_size = match &c.call {
                Call::Oversized => true,
                Call::MalformedAbi => false,
                Call::Decoded { signature, .. } => match signature.as_ref() {
                    [] | [_] => true,
                    sig if sig.len() == SECP256K1_SIGNATURE_LENGTH => false,
                    [SIGNATURE_TYPE_P256, rest @ ..] => rest.len() != P256_SIGNATURE_LENGTH,
                    [SIGNATURE_TYPE_WEBAUTHN, rest @ ..] => {
                        !(128..=MAX_WEBAUTHN_SIGNATURE_LENGTH).contains(&rest.len())
                    }
                    _ => false,
                },
            };
            if !bad_size {
                return None;
            }
            ensure_error(&c.outcome, SignatureVerifierError::invalid_format())
        },
    },
    check! {
        id: REVERT,
        doc: "Invalid signatures revert with `InvalidFormat` or `InvalidSignature`, never returning a signer or an unknown error.",
        tip: "TIP-1020",
        covers: ["SV4"],
        since: TempoHardfork::T3,
        over: |calls: &Calls| calls.0.iter(),
        judge: |_, c| match &c.call {
            Call::Oversized => ensure_error(&c.outcome, SignatureVerifierError::invalid_format()),
            Call::MalformedAbi => matches!(c.outcome, Outcome::Return(_)).then(|| {
                Verdict::Broken(format!("malformed ABI call returned: {}", c.outcome))
            }),
            Call::Decoded { expected: Err(want), .. } => ensure_error(&c.outcome, want.clone()),
            Call::Decoded { expected: Ok(_), .. } => matches!(c.outcome, Outcome::Revert(_)).then(|| {
                match c.outcome.revert::<SignatureVerifierError>() {
                    Some(_) => Verdict::Holds,
                    None => Verdict::Broken(format!("reverted with unexpected error: {}", c.outcome)),
                }
            }),
        },
    },
    check! {
        id: TYPE,
        doc: "Non-65-byte signatures with an unknown type prefix revert with `InvalidFormat`.",
        tip: "TIP-1020",
        covers: ["SV6"],
        since: TempoHardfork::T3,
        over: |calls: &Calls| calls.0.iter(),
        judge: |_, c| match &c.call {
            Call::Decoded { signature, .. }
                if signature.len() != SECP256K1_SIGNATURE_LENGTH
                    && signature.first().is_some_and(|&t| {
                        !matches!(
                            t,
                            SIGNATURE_TYPE_P256
                                | SIGNATURE_TYPE_WEBAUTHN
                                | SIGNATURE_TYPE_KEYCHAIN
                                | SIGNATURE_TYPE_KEYCHAIN_V2
                        )
                    }) =>
            {
                ensure_error(&c.outcome, SignatureVerifierError::invalid_format())
            }
            _ => None,
        },
    },
    check! {
        id: KEYCHAIN_REJECT,
        doc: "Non-65-byte signatures with a keychain prefix (`0x03` or `0x04`) revert with `InvalidFormat` on `recover` and `verify`.",
        tip: "TIP-1020",
        covers: ["SV7"],
        since: TempoHardfork::T3,
        over: |calls: &Calls| calls.0.iter(),
        judge: |_, c| match &c.call {
            Call::Decoded { signature, .. }
                if signature.len() != SECP256K1_SIGNATURE_LENGTH
                    && matches!(
                        signature.first().copied(),
                        Some(SIGNATURE_TYPE_KEYCHAIN | SIGNATURE_TYPE_KEYCHAIN_V2)
                    ) =>
            {
                ensure_error(&c.outcome, SignatureVerifierError::invalid_format())
            }
            _ => None,
        },
    },
];

fn ensure_error(outcome: &Outcome, want: SignatureVerifierError) -> Option<Verdict> {
    ensure!(
        outcome.revert::<SignatureVerifierError>().as_ref() == Some(&want),
        "expected {want:?}, got {outcome}"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    use invariants_core::{CallKind, Frame, Report};
    use test_case::test_case;

    const HASH: B256 = B256::repeat_byte(0xAA);

    fn valid_secp256k1() -> (Vec<u8>, Address) {
        let mut sig = vec![0u8; 65];
        sig[31] = 1;
        sig[63] = 1;
        sig[64] = 27;
        let signer = PrimitiveSignature::from_bytes(&sig)
            .unwrap()
            .recover_signer(&HASH)
            .unwrap();
        (sig, signer)
    }

    fn judge_at(id: &str, input: Bytes, outcome: Outcome, spec: TempoHardfork) -> (u64, u64) {
        let effects = Effects {
            changes: Vec::new(),
            logs: Vec::new(),
            calls: Some(vec![Frame {
                parent: None,
                kind: CallKind::StaticCall,
                caller: Address::repeat_byte(0x01),
                target: SIGNATURE_VERIFIER_ADDRESS,
                input,
                value: U256::ZERO,
                committed: outcome.succeeded(),
                outcome,
                logs: 0..0,
            }]),
            ran: Ran::PreBlock,
        };
        let mut report = Report::default();
        report.run(CHECKS, &Calls::from_effects(&effects, spec), Some(&spec));
        let c = report.counts[id];
        (c.armed, c.fired)
    }

    fn judge(id: &str, input: Bytes, outcome: Outcome) -> (u64, u64) {
        judge_at(id, input, outcome, TempoHardfork::T3)
    }

    fn recover_cd(sig: Vec<u8>) -> Bytes {
        recoverCall {
            hash: HASH,
            signature: sig.into(),
        }
        .abi_encode()
        .into()
    }

    fn invalid_format() -> Outcome {
        Outcome::Revert(SignatureVerifierError::invalid_format().abi_encode().into())
    }

    fn invalid_signature() -> Outcome {
        Outcome::Revert(
            SignatureVerifierError::invalid_signature()
                .abi_encode()
                .into(),
        )
    }

    #[test]
    fn recover_and_verify_match_transaction_validation() {
        let (mut sig, signer) = valid_secp256k1();
        let ok_recover = Outcome::Return(recoverCall::abi_encode_returns(&signer).into());
        let wrong_recover =
            Outcome::Return(recoverCall::abi_encode_returns(&Address::repeat_byte(0xEE)).into());
        let mut dirty_recover = recoverCall::abi_encode_returns(&signer);
        dirty_recover[0] = 1;

        let cd = recover_cd(sig.clone());
        assert_eq!(judge(VERIFY, cd.clone(), ok_recover.clone()), (1, 0));
        assert_eq!(judge(VERIFY, cd.clone(), wrong_recover), (1, 1));
        assert_eq!(
            judge(VERIFY, cd.clone(), Outcome::Return(dirty_recover.into())),
            (1, 1)
        );
        assert_eq!(judge(VERIFY, cd, Outcome::Halt), (0, 0));

        sig[64] = 0;
        assert_eq!(judge(VERIFY, recover_cd(sig.clone()), ok_recover), (1, 0));

        let verify_cd = |s| {
            Bytes::from(
                verifyCall {
                    signer: s,
                    hash: HASH,
                    signature: sig.clone().into(),
                }
                .abi_encode(),
            )
        };
        let ret_true = Outcome::Return(verifyCall::abi_encode_returns(&true).into());
        let ret_false = Outcome::Return(verifyCall::abi_encode_returns(&false).into());
        let mut non_canonical_bool = [0u8; 32];
        non_canonical_bool[31] = 2;

        assert_eq!(judge(VERIFY, verify_cd(signer), ret_true.clone()), (1, 0));
        assert_eq!(judge(VERIFY, verify_cd(signer), ret_false.clone()), (1, 1));
        assert_eq!(
            judge(
                VERIFY,
                verify_cd(signer),
                Outcome::Return(non_canonical_bool.into()),
            ),
            (1, 1)
        );
        assert_eq!(
            judge(VERIFY, verify_cd(Address::repeat_byte(0xEE)), ret_false),
            (1, 0)
        );
        assert_eq!(
            judge(VERIFY, verify_cd(Address::repeat_byte(0xEE)), ret_true),
            (1, 1)
        );
    }

    #[test_case(LOW_S, [vec![1; 32], (SECP256K1N_HALF + U256::ONE).to_be_bytes::<32>().to_vec(), vec![27]].concat(), invalid_signature() => (1, 0) ; "secp high s")]
    #[test_case(LOW_S, [vec![SIGNATURE_TYPE_P256], vec![1; 32], (P256N_HALF + U256::ONE).to_be_bytes::<32>().to_vec(), vec![1; 65]].concat(), invalid_signature() => (1, 0) ; "p256 high s")]
    #[test_case(LOW_S, [vec![SIGNATURE_TYPE_WEBAUTHN], vec![1; 40], vec![1; 32], (P256N_HALF + U256::ONE).to_be_bytes::<32>().to_vec(), vec![1; 64]].concat(), invalid_signature() => (1, 0) ; "webauthn high s")]
    #[test_case(LOW_S, [vec![1; 32], (SECP256K1N_HALF + U256::ONE).to_be_bytes::<32>().to_vec(), vec![27]].concat(), Outcome::Return(recoverCall::abi_encode_returns(&Address::ZERO).into()) => (1, 1) ; "high s accepted breaks")]
    #[test_case(SIZE, vec![], invalid_format() => (1, 0) ; "empty sig")]
    #[test_case(SIZE, [vec![SIGNATURE_TYPE_P256], vec![0; 128]].concat(), invalid_format() => (1, 0) ; "p256 bad size")]
    #[test_case(SIZE, [vec![SIGNATURE_TYPE_WEBAUTHN], vec![0; 127]].concat(), invalid_format() => (1, 0) ; "webauthn too short")]
    #[test_case(SIZE, vec![], invalid_signature() => (1, 1) ; "bad size wrong error breaks")]
    #[test_case(TYPE, [vec![0x05], vec![1; 65]].concat(), invalid_format() => (1, 0) ; "unknown type")]
    #[test_case(TYPE, [vec![0x05], vec![1; 64]].concat(), invalid_format() => (0, 0) ; "65 bytes is secp not unknown type")]
    #[test_case(KEYCHAIN_REJECT, [vec![SIGNATURE_TYPE_KEYCHAIN], vec![1; 85]].concat(), invalid_format() => (1, 0) ; "keychain v1")]
    #[test_case(KEYCHAIN_REJECT, [vec![SIGNATURE_TYPE_KEYCHAIN_V2], vec![1; 150]].concat(), invalid_format() => (1, 0) ; "keychain v2")]
    #[test_case(KEYCHAIN_REJECT, [vec![SIGNATURE_TYPE_KEYCHAIN], vec![1; 64]].concat(), invalid_format() => (0, 0) ; "65 bytes is secp not keychain")]
    #[test_case(REVERT, vec![0; 65], invalid_signature() => (1, 0) ; "garbage secp reverts invalid signature")]
    #[test_case(REVERT, vec![0; 65], Outcome::Return(recoverCall::abi_encode_returns(&Address::ZERO).into()) => (1, 1) ; "garbage secp returning zero breaks")]
    #[test_case(REVERT, vec![0; 65], Outcome::Revert(Bytes::new()) => (1, 1) ; "garbage secp empty revert breaks")]
    #[test_case(REVERT, valid_secp256k1().0, invalid_signature() => (1, 0) ; "valid sig known revert holds")]
    #[test_case(REVERT, valid_secp256k1().0, Outcome::Revert(Bytes::from_static(&[0xde, 0xad])) => (1, 1) ; "valid sig unknown revert breaks")]
    fn rejection_checks_judge_inputs_and_errors(
        id: &str,
        sig: Vec<u8>,
        outcome: Outcome,
    ) -> (u64, u64) {
        judge(id, recover_cd(sig), outcome)
    }

    #[test]
    fn calldata_bounds_strict_abi_and_gating() {
        let mut oversized = recoverCall::SELECTOR.to_vec();
        oversized.resize(MAX_CALLDATA_LEN + 1, 0);
        let oversized = Bytes::from(oversized);
        for id in [SIZE, REVERT] {
            assert_eq!(judge(id, oversized.clone(), invalid_format()), (1, 0));
            assert_eq!(judge(id, oversized.clone(), invalid_signature()), (1, 1));
        }
        assert_eq!(
            judge_at(SIZE, oversized, invalid_signature(), TempoHardfork::T2),
            (0, 0)
        );

        // Interior ABI gap: malformed at T11/T12, empty signature at T3.
        let gapped = Bytes::from(
            [
                recoverCall::SELECTOR.as_slice(),
                &[0xaa; 32],
                &U256::from(0x60).to_be_bytes::<32>(),
                &[0u8; 32],
                &[0u8; 32],
            ]
            .concat(),
        );
        for spec in [TempoHardfork::T11, TempoHardfork::T12] {
            assert_eq!(
                judge_at(SIZE, gapped.clone(), Outcome::Revert(Bytes::new()), spec),
                (0, 0)
            );
            assert_eq!(
                judge_at(REVERT, gapped.clone(), Outcome::Revert(Bytes::new()), spec),
                (0, 0)
            );
            assert_eq!(
                judge_at(REVERT, gapped.clone(), Outcome::Return(Bytes::new()), spec),
                (1, 1)
            );
        }
        assert_eq!(
            judge_at(SIZE, gapped.clone(), invalid_format(), TempoHardfork::T3),
            (1, 0)
        );
        assert_eq!(
            judge_at(
                SIZE,
                gapped,
                Outcome::Revert(Bytes::new()),
                TempoHardfork::T3
            ),
            (1, 1)
        );

        // Short recover calldata fails SolInterface::MIN_DATA_LENGTH even before T11.
        let short = Bytes::from(
            [
                recoverCall::SELECTOR.as_slice(),
                &[0xaa; 32],
                &U256::from(0x40).to_be_bytes::<32>(),
            ]
            .concat(),
        );
        assert_eq!(
            judge_at(
                SIZE,
                short.clone(),
                Outcome::Revert(Bytes::new()),
                TempoHardfork::T3
            ),
            (0, 0)
        );
        assert_eq!(
            judge_at(
                REVERT,
                short.clone(),
                Outcome::Revert(Bytes::new()),
                TempoHardfork::T3
            ),
            (0, 0)
        );
        assert_eq!(
            judge_at(
                REVERT,
                short,
                Outcome::Return(Bytes::new()),
                TempoHardfork::T3
            ),
            (1, 1)
        );
    }
}
