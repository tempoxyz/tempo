# Integration checks

Apply the `compat` label to an open, same-repository PR to test its head against
the released node. Reapply it after pushing changes. Nightly and release builds
run automatically. [integration-list](https://github.com/tempoxyz/integration-list)
owns the protocol manifests and runs the tests on isolated GitHub-hosted runners.

## Build a signed bundle

After Docker Build publishes the node and xtask images for a commit, run

```sh
gh workflow run integration-bundle.yml --ref main -f sha="$(git rev-parse HEAD)" -f hardfork=T15
```

The workflow checks both image revisions, generates a ten-account dev genesis
and builds Forge against the selected Tempo commit and its Reth and Alloy pins.
The v1.19.4 baseline needs an older Foundry revision for its signature types.
Recheck both Forge builds when updating the baseline or either Foundry pin.

Use the signed `ghcr.io/tempoxyz/tempo-integration@sha256:…` digest from the
run summary. For local checks against historical blocks, see
[watching contracts](../crates/corpus/src/exec/shadow/README.md#watching-contracts).
