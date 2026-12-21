# Integration checks

Apply `compat` to an open, same-repo PR and reapply after pushing.
[Workflows](https://github.com/tempoxyz/workflows) dispatches RPC scripts and
advisory Forge tests separately in [integration-list](https://github.com/tempoxyz/integration-list).
Forge uses pinned upstream releases and does not execute the PR's code.

Once Docker Build publishes the node and xtask images, build a signed RPC bundle with

```sh
gh workflow run integration-bundle.yml --ref main -f sha="$(git rev-parse HEAD)" -f hardfork=T15
```

Use the digest from the run summary. See [watching contracts](../crates/corpus/src/exec/shadow/README.md#watching-contracts) for local replay.
