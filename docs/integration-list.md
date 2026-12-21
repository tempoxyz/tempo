# Ecosystem compatibility

The public registry lives in [tempoxyz/integration-list](https://github.com/tempoxyz/integration-list). Keep protocol
manifests, checkouts, commands and test artifacts out of this repository.
The trusted controller in `tempoxyz/workflows` reads only pinned manifests
and GitHub job conclusions. Its runbook is `specs/ecosystem.md`.

## Candidate bundles

Once Docker Build has published the node and xtask images, Argo dispatches
`ecosystem-bundle.yml` on main with the full Tempo SHA and reviewed hardfork.
For a manual build use

```sh
gh workflow run ecosystem-bundle.yml --ref main -f sha="$(git rev-parse HEAD)" -f hardfork=T15
```

The build verifies both image revisions, generates a ten-account development
genesis with no validator keys, and compiles Forge with the requested SDK.
It uses upstream Foundry because the old tempo-foundry branch requires the
removed `tempo-revm` crate. Keep the two Foundry pins in the workflow reviewed.
The v1.19.4 baseline uses an earlier revision compatible with its signature
types. Recheck both lanes when moving either pin or the released node.

`.github/scripts/pin-ecosystem-forge.py` reads Reth and Alloy versions from
the requested Tempo lockfile. The workflow verifies the resolved Git sources
and the selected Tempo network before signing. It publishes the bundle as
`ghcr.io/tempoxyz/tempo-ecosystem`. The job summary contains the digest to
share. Use the digest for all tests. The image labels record the full
revision, node digest, hardfork and Foundry commit.

## Running checks

Nightly and release-candidate Docker build events start the suite. Apply
`compat` to an open, same-repository PR to request an advisory build and run.
The Docker workflow resolves the PR head and publishes the extra corpus image.
Reapply the label after updating the PR to test the new revision.

For local replay against an available corpus, see the
[shadow replay guide](../crates/corpus/src/exec/shadow/README.md).
The `tempo-ecosystem` workflow scans chains with registered addresses.
An absent account in that window means there is no evidence for the protocol.
The independent `tempo-shadow-replay` release gate always checks both mainnet
and Moderato with `--fail-on-findings`. Gas snapshots and deploy scripts run on isolated
GitHub-hosted runners in the registry.
