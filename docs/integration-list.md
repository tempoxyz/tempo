# Integration checks

Apply `compat` to an open, same-repo PR. It pins the current commit, so reapply after pushing.
The label uses the same membership and write checks as `/docker`. Its builds
use separate `compat-sha-<full SHA>` tags and report status on the PR.
[Workflows](https://github.com/tempoxyz/workflows) dispatches RPC scripts and
advisory Forge tests separately in [integration-list](https://github.com/tempoxyz/integration-list).
Forge uses pinned upstream releases and does not execute the PR's code.

Build a signed RPC bundle from attested node and xtask images with

```sh
gh workflow run integration-bundle.yml --ref main -f sha="$(git rev-parse HEAD)" -f hardfork=T15
```

For a PR, add `-f compat=true` to verify the Docker build's signed record of
the PR SHA and both digests. Use the bundle digest from the run summary.
Require both the Cosign annotation `compat=false` and the image label
`xyz.tempo.compat=false` for releases. Only advisory PR candidates use `true`.

See [watching contracts](../crates/corpus/src/exec/shadow/README.md#watching-contracts) for local replay.
