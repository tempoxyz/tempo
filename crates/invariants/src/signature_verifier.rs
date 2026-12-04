//! TIP-1020 SignatureVerifier precompile invariants judged over traced `recover` and `verify` calls.

use alloy_primitives::{Address, B256, Bytes, U256, uint};
use alloy_sol_types::SolCall;
use invariants_core::{Frame, Outcome, check, ensure};
use tempo_contracts::precompiles::{
    ISignatureVerifier::{recoverCall, verifyCall},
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

use crate::{Check, TempoHardfork, Verdict, storage::Diff};

pub const VERIFY: &str = "TEMPO-SV-VERIFY";
pub const LOW_S: &str = "TEMPO-SV-LOW-S";
pub const SIZE: &str = "TEMPO-SV-SIZE";
pub const REVERT: &str = "TEMPO-SV-REVERT";
pub const TYPE: &str = "TEMPO-SV-TYPE";
pub const KEYCHAIN_REJECT: &str = "TEMPO-SV-KEYCHAIN-REJECT";

/// Half the secp256k1 curve order (`n / 2`), the upper bound on canonical low `s` values.
const SECP256K1N_HALF: U256 =
    uint!(0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0_U256);

/// Traced `recover` and `verify` calls into the SignatureVerifier precompile.
pub const CHECKS: &[Check<Diff>] = &[
    check! {
        id: VERIFY,
        doc: "A valid Tempo signature recovers to the same signer as transaction validation, and `verify` returns whether that signer matches.",
        tip: "TIP-1020",
        covers: ["SV1"],
        since: TempoHardfork::T3,
        over: |diff: &Diff| sv_frames(diff),
        judge: |diff, frame| {
            let Call::Decoded { signer, hash, signature } = parse_call(frame, diff.spec())? else {
                return None;
            };
            let expected = PrimitiveSignature::from_bytes(&signature)
                .ok()?
                .recover_signer(&hash)
                .ok()?;
            match signer {
                None => ensure!(
                    matches!(
                        &frame.outcome,
                        Outcome::Return(raw)
                            if raw.as_ref() == recoverCall::abi_encode_returns(&expected).as_slice()
                    ),
                    "recover expected {expected}, got {}",
                    frame.outcome
                ),
                Some(signer) => {
                    let want = expected == signer;
                    ensure!(
                        matches!(
                            &frame.outcome,
                            Outcome::Return(raw)
                                if raw.as_ref() == verifyCall::abi_encode_returns(&want).as_slice()
                        ),
                        "verify({signer}) expected {want} (recovered {expected}), got {}",
                        frame.outcome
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
        over: |diff: &Diff| sv_frames(diff),
        judge: |diff, frame| {
            let Call::Decoded { signature, .. } = parse_call(frame, diff.spec())? else {
                return None;
            };
            if !has_high_s(&signature) {
                return None;
            }
            ensure!(
                matches!(frame.outcome, Outcome::Revert(_)),
                "accepted high-s signature: {}",
                frame.outcome
            )
        },
    },
    check! {
        id: SIZE,
        doc: "Wrong-sized signatures, empty signatures and oversized calldata revert with `InvalidFormat`.",
        tip: "TIP-1020",
        covers: ["SV3"],
        since: TempoHardfork::T3,
        over: |diff: &Diff| sv_frames(diff),
        judge: |diff, frame| {
            let bad_size = match parse_call(frame, diff.spec())? {
                Call::Oversized => true,
                Call::Decoded { signature, .. } => has_invalid_size(&signature),
                Call::MalformedAbi => false,
            };
            if !bad_size {
                return None;
            }
            ensure_error(&frame.outcome, SignatureVerifierError::invalid_format())
        },
    },
    check! {
        id: REVERT,
        doc: "Invalid signatures revert with `InvalidFormat` or `InvalidSignature`, never returning a signer or an unknown error.",
        tip: "TIP-1020",
        covers: ["SV4"],
        since: TempoHardfork::T3,
        over: |diff: &Diff| sv_frames(diff),
        judge: |diff, frame| match parse_call(frame, diff.spec())? {
            Call::Oversized => ensure_error(&frame.outcome, SignatureVerifierError::invalid_format()),
            Call::MalformedAbi => matches!(frame.outcome, Outcome::Return(_)).then(|| {
                Verdict::Broken(format!("malformed ABI call returned: {}", frame.outcome))
            }),
            Call::Decoded { hash, signature, .. } => match PrimitiveSignature::from_bytes(&signature) {
                Err(_) => ensure_error(&frame.outcome, SignatureVerifierError::invalid_format()),
                Ok(parsed) => match parsed.recover_signer(&hash) {
                    Err(_) => {
                        ensure_error(&frame.outcome, SignatureVerifierError::invalid_signature())
                    }
                    Ok(_) => matches!(frame.outcome, Outcome::Revert(_)).then(|| {
                        match frame.outcome.revert::<SignatureVerifierError>() {
                            Some(_) => Verdict::Holds,
                            None => Verdict::Broken(format!(
                                "reverted with unexpected error: {}",
                                frame.outcome
                            )),
                        }
                    }),
                },
            },
        },
    },
    check! {
        id: TYPE,
        doc: "Non-65-byte signatures with an unknown type prefix revert with `InvalidFormat`.",
        tip: "TIP-1020",
        covers: ["SV6"],
        since: TempoHardfork::T3,
        over: |diff: &Diff| sv_frames(diff),
        judge: |diff, frame| {
            let Call::Decoded { signature, .. } = parse_call(frame, diff.spec())? else {
                return None;
            };
            if !has_unknown_type(&signature) {
                return None;
            }
            ensure_error(&frame.outcome, SignatureVerifierError::invalid_format())
        },
    },
    check! {
        id: KEYCHAIN_REJECT,
        doc: "Non-65-byte signatures with a keychain prefix (`0x03` or `0x04`) revert with `InvalidFormat` on `recover` and `verify`.",
        tip: "TIP-1020",
        covers: ["SV7"],
        since: TempoHardfork::T3,
        over: |diff: &Diff| sv_frames(diff),
        judge: |diff, frame| {
            let Call::Decoded { signature, .. } = parse_call(frame, diff.spec())? else {
                return None;
            };
            if !has_keychain_prefix(&signature) {
                return None;
            }
            ensure_error(&frame.outcome, SignatureVerifierError::invalid_format())
        },
    },
];

/// Decoded `recover` or `verify` input, or why it stopped before signature verification.
enum Call {
    Oversized,
    MalformedAbi,
    Decoded {
        signer: Option<Address>,
        hash: B256,
        signature: Bytes,
    },
}

/// Frames that called `recover` or `verify` on the SignatureVerifier precompile.
fn sv_frames(diff: &Diff) -> impl Iterator<Item = &Frame> {
    diff.precompile_calls(SIGNATURE_VERIFIER_ADDRESS)
        .filter(|frame| {
            matches!(
                frame.input.first_chunk::<4>(),
                Some(&recoverCall::SELECTOR | &verifyCall::SELECTOR)
            )
        })
}

/// Classifies `frame`'s input using the hardfork's ABI decoder configuration, skipping halted
/// calls.
fn parse_call(frame: &Frame, spec: TempoHardfork) -> Option<Call> {
    if matches!(frame.outcome, Outcome::Halt) {
        return None;
    }
    if frame.input.len() > MAX_CALLDATA_LEN {
        return Some(Call::Oversized);
    }
    let config = abi_decoder_config_for_spec(spec);
    let decoded = match *frame.input.first_chunk::<4>()? {
        recoverCall::SELECTOR => recoverCall::abi_decode_with_config(&frame.input, config)
            .ok()
            .map(|c| (None, c.hash, c.signature)),
        verifyCall::SELECTOR => verifyCall::abi_decode_with_config(&frame.input, config)
            .ok()
            .map(|c| (Some(c.signer), c.hash, c.signature)),
        _ => return None,
    };
    let Some((signer, hash, signature)) = decoded else {
        return Some(Call::MalformedAbi);
    };
    Some(Call::Decoded {
        signer,
        hash,
        signature,
    })
}

fn ensure_error(outcome: &Outcome, want: SignatureVerifierError) -> Option<Verdict> {
    ensure!(
        outcome.revert::<SignatureVerifierError>().as_ref() == Some(&want),
        "expected {want:?}, got {outcome}"
    )
}

/// Whether `sig` has a high `s` (`s > n/2`) at its type's `s` offset.
fn has_high_s(sig: &[u8]) -> bool {
    if sig.len() == SECP256K1_SIGNATURE_LENGTH {
        return U256::from_be_slice(&sig[32..64]) > SECP256K1N_HALF;
    }
    match sig.first().copied() {
        Some(SIGNATURE_TYPE_P256) if sig.len() == 1 + P256_SIGNATURE_LENGTH => {
            U256::from_be_slice(&sig[33..65]) > P256N_HALF
        }
        Some(SIGNATURE_TYPE_WEBAUTHN)
            if (1 + 128..=1 + MAX_WEBAUTHN_SIGNATURE_LENGTH).contains(&sig.len()) =>
        {
            let s_start = sig.len() - 96;
            U256::from_be_slice(&sig[s_start..s_start + 32]) > P256N_HALF
        }
        _ => false,
    }
}

/// Whether `sig` fails the TIP-1020 length bounds for its type.
fn has_invalid_size(sig: &[u8]) -> bool {
    match sig {
        [] | [_] => true,
        [..] if sig.len() == SECP256K1_SIGNATURE_LENGTH => false,
        [SIGNATURE_TYPE_P256, rest @ ..] => rest.len() != P256_SIGNATURE_LENGTH,
        [SIGNATURE_TYPE_WEBAUTHN, rest @ ..] => {
            !(128..=MAX_WEBAUTHN_SIGNATURE_LENGTH).contains(&rest.len())
        }
        _ => false,
    }
}

/// Whether `sig` is non-65-byte with an unknown leading type byte.
fn has_unknown_type(sig: &[u8]) -> bool {
    sig.len() != SECP256K1_SIGNATURE_LENGTH
        && sig.first().is_some_and(|&t| {
            !matches!(
                t,
                SIGNATURE_TYPE_P256
                    | SIGNATURE_TYPE_WEBAUTHN
                    | SIGNATURE_TYPE_KEYCHAIN
                    | SIGNATURE_TYPE_KEYCHAIN_V2
            )
        })
}

/// Whether `sig` is non-65-byte with a Keychain prefix (`0x03` or `0x04`).
fn has_keychain_prefix(sig: &[u8]) -> bool {
    sig.len() != SECP256K1_SIGNATURE_LENGTH
        && matches!(
            sig.first().copied(),
            Some(SIGNATURE_TYPE_KEYCHAIN | SIGNATURE_TYPE_KEYCHAIN_V2)
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    use alloy_sol_types::SolInterface;
    use invariants_core::{CallKind, Effects, Report};
    use tempo_precompiles::storage::slot_keys::SlotKeys;
    use test_case::test_case;

    use crate::Ran;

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

    fn diff_with_spec(input: Bytes, outcome: Outcome, active: bool, spec: TempoHardfork) -> Diff {
        let frame = Frame {
            parent: None,
            kind: CallKind::StaticCall,
            caller: Address::repeat_byte(0x01),
            target: SIGNATURE_VERIFIER_ADDRESS,
            input,
            value: U256::ZERO,
            committed: outcome.succeeded(),
            outcome,
            logs: 0..0,
        };
        Diff::new(
            Effects {
                changes: Vec::new(),
                logs: Vec::new(),
                calls: Some(vec![frame]),
                ran: Ran::PreBlock,
            },
            &SlotKeys::default(),
            move |_| active,
            spec,
        )
    }

    fn diff_with(input: Bytes, outcome: Outcome) -> Diff {
        diff_with_spec(input, outcome, true, TempoHardfork::T3)
    }

    fn judge_at(id: &str, input: Bytes, outcome: Outcome, spec: TempoHardfork) -> (u64, u64) {
        let mut report = Report::default();
        report.run(
            CHECKS,
            &diff_with_spec(input, outcome, true, spec),
            Some(&spec),
        );
        let counts = report.counts[id];
        (counts.armed, counts.fired)
    }

    fn judge(id: &str, input: Bytes, outcome: Outcome) -> (u64, u64) {
        judge_at(id, input, outcome, TempoHardfork::T3)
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

        let cd = recoverCall {
            hash: HASH,
            signature: sig.clone().into(),
        }
        .abi_encode();
        assert_eq!(judge(VERIFY, cd.clone().into(), ok_recover.clone()), (1, 0));
        assert_eq!(judge(VERIFY, cd.clone().into(), wrong_recover), (1, 1));
        let mut dirty_recover = recoverCall::abi_encode_returns(&signer);
        dirty_recover[0] = 1;
        assert_eq!(
            judge(
                VERIFY,
                cd.clone().into(),
                Outcome::Return(dirty_recover.into()),
            ),
            (1, 1)
        );
        assert_eq!(judge(VERIFY, cd.into(), Outcome::Halt), (0, 0));

        // Raw v = 0 is accepted just like v = 27.
        sig[64] = 0;
        let raw_cd = recoverCall {
            hash: HASH,
            signature: sig.clone().into(),
        }
        .abi_encode();
        assert_eq!(judge(VERIFY, raw_cd.into(), ok_recover), (1, 0));

        // verify returns true for the signer and false for anyone else.
        let v_ok = verifyCall {
            signer,
            hash: HASH,
            signature: sig.clone().into(),
        }
        .abi_encode();
        let v_other = verifyCall {
            signer: Address::repeat_byte(0xEE),
            hash: HASH,
            signature: sig.into(),
        }
        .abi_encode();
        let ret_true = Outcome::Return(verifyCall::abi_encode_returns(&true).into());
        let ret_false = Outcome::Return(verifyCall::abi_encode_returns(&false).into());
        assert_eq!(judge(VERIFY, v_ok.clone().into(), ret_true.clone()), (1, 0));
        assert_eq!(
            judge(VERIFY, v_ok.clone().into(), ret_false.clone()),
            (1, 1)
        );
        let mut non_canonical_bool = [0u8; 32];
        non_canonical_bool[31] = 2;
        assert_eq!(
            judge(
                VERIFY,
                v_ok.into(),
                Outcome::Return(non_canonical_bool.into()),
            ),
            (1, 1)
        );
        assert_eq!(judge(VERIFY, v_other.clone().into(), ret_false), (1, 0));
        assert_eq!(judge(VERIFY, v_other.into(), ret_true), (1, 1));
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
    fn rejection_checks_judge_inputs_and_errors(
        id: &str,
        sig: Vec<u8>,
        outcome: Outcome,
    ) -> (u64, u64) {
        let cd = recoverCall {
            hash: HASH,
            signature: sig.into(),
        }
        .abi_encode();
        judge(id, cd.into(), outcome)
    }

    #[test]
    fn oversized_calldata_and_fork_gating() {
        let mut oversized = recoverCall::SELECTOR.to_vec();
        oversized.resize(MAX_CALLDATA_LEN + 1, 0);
        assert_eq!(
            judge(SIZE, oversized.clone().into(), invalid_format()),
            (1, 0)
        );
        assert_eq!(
            judge(SIZE, oversized.clone().into(), invalid_signature()),
            (1, 1)
        );

        // Checks do not run before T3, when SignatureVerifier is not registered.
        let mut report = Report::default();
        report.run(
            CHECKS,
            &diff_with(oversized.clone().into(), invalid_signature()),
            Some(&TempoHardfork::T2),
        );
        assert!(report.violations.is_empty());
        assert_eq!(report.counts[SIZE].armed, 0);

        // Oversized calldata is also checked by REVERT.
        assert_eq!(
            judge(REVERT, oversized.clone().into(), invalid_format()),
            (1, 0)
        );
        assert_eq!(
            judge(REVERT, oversized.clone().into(), invalid_signature()),
            (1, 1)
        );

        // Chains that do not run SignatureVerifier as a precompile (such as Zones at T13) must not
        // arm any check even when the fork is >= T3 and the codeless address returns empty success.
        let mut inactive_report = Report::default();
        inactive_report.run(
            CHECKS,
            &diff_with_spec(
                oversized.into(),
                Outcome::Return(Bytes::new()),
                false,
                TempoHardfork::T13,
            ),
            Some(&TempoHardfork::T13),
        );
        assert!(inactive_report.violations.is_empty());
        for check in CHECKS {
            assert_eq!(inactive_report.counts[check.id].armed, 0, "{}", check.id);
        }
    }

    #[test]
    fn strict_abi_gap_reverts_match_dispatch_across_hardforks() {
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

        // From T11 (including T12, which allows trailing bytes but still rejects interior gaps),
        // strict ABI dispatch rejects the gap with an empty revert before signature parsing.
        for spec in [TempoHardfork::T11, TempoHardfork::T12] {
            assert_eq!(
                judge_at(SIZE, gapped.clone(), Outcome::Revert(Bytes::new()), spec),
                (0, 0),
                "{spec:?}"
            );
            assert_eq!(
                judge_at(REVERT, gapped.clone(), Outcome::Revert(Bytes::new()), spec),
                (0, 0),
                "{spec:?}"
            );
            assert_eq!(
                judge_at(REVERT, gapped.clone(), Outcome::Return(Bytes::new()), spec),
                (1, 1),
                "{spec:?}"
            );
        }

        // Before T11, lenient ABI decoding accepts the gap as an empty signature.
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
    }

    #[test_case(
        [recoverCall::SELECTOR.as_slice(), &[0xff; 8]].concat().into(),
        Outcome::Return(Bytes::new())
        => (1, 1) ; "malformed abi returning breaks"
    )]
    #[test_case(
        [recoverCall::SELECTOR.as_slice(), &[0xff; 8]].concat().into(),
        Outcome::Revert(Bytes::new())
        => (0, 0) ; "malformed abi reverting is unarmed"
    )]
    #[test_case(
        recoverCall { hash: HASH, signature: valid_secp256k1().0.into() }.abi_encode().into(),
        invalid_signature()
        => (1, 0) ; "valid sig reverting with known error holds"
    )]
    #[test_case(
        recoverCall { hash: HASH, signature: valid_secp256k1().0.into() }.abi_encode().into(),
        Outcome::Revert(Bytes::from_static(&[0xde, 0xad]))
        => (1, 1) ; "valid sig reverting with unknown error breaks"
    )]
    fn revert_check_edge_branches(input: Bytes, outcome: Outcome) -> (u64, u64) {
        judge(REVERT, input, outcome)
    }
}
