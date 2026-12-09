# Tempo Fuzz Harness

A stateless Tempo block executor, built as a cdylib for differential fuzzing
and for replaying blocks taken from a node. The input and outcome types and
their contracts are in [`tempo-fuzz-types`](../fuzz-types); the executor is
[`tempo-fuzz-engine`](../fuzz-engine)'s, which
[`zone-fuzz-harness`](../zones/fuzz-harness) runs on a zone.

```bash
cargo build -p tempo-fuzz-harness --release
cargo bench -p tempo-fuzz-harness --bench execute
```

The library exports four C ABI functions:

- `tempo_fuzz_execute_with_result_v1`: a bincode `TempoHarnessInput` in, a
  bincode `TempoHarnessOutcome` out.
- `tempo_fuzz_capabilities_v1`: the harness's bincode
  `TempoHarnessCapabilities`, so a runner that loads several revisions can
  generate inputs all of them support.
- `tempo_fuzz_enable_mock_crypto_v1`: makes every check also accept mock
  signatures, if no input ran yet, returning the mock format's version, or 0
  when mocks stay off.
- `tempo_fuzz_last_rejection_v1`: why the last input this thread executed
  stopped short, as UTF-8 (empty when every block applied): which check
  rejected it, where the outcome's `ErrorClass` says only that it was.
