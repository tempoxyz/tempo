---
tempo-primitives: minor
tempo-alloy: minor
---

Allowed TIP-1190 SLH-DSA-SHAKE-128s (`0x06`) fee payer signatures on `0x76` transactions from T15. `TempoTransaction::fee_payer_signature` and `TempoTransactionRequest::fee_payer_signature` are now `Option<FeePayerSignature>` (`Secp256k1` or `SlhDsa128s`), and `FEE_PAYER_SIGNATURE_MARKER` is a `FeePayerSignature`; request setters take `impl Into<FeePayerSignature>`. A secp256k1 fee payer keeps its RLP list encoding `[y_parity, r, s]`; a `0x06` fee payer is the RLP byte string `0x06 || public_key || signature`. A `0x06` fee payer adds its full verification gas (128,000 plus calldata) to intrinsic gas and counts toward the builder's per-block SLH-DSA verification cap.
