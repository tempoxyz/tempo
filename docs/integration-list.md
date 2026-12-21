# Integration checks

Apply the `compat` label to an open, same-repository PR to build its images
and request a check against the release. Reapply it after pushing changes.
PR, nightly and release checks require the external [workflows](https://github.com/tempoxyz/workflows)
pipeline to consume the build event and dispatch tests in
[integration-list](https://github.com/tempoxyz/integration-list).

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
