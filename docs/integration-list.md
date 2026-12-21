# Integration checks

Apply `compat` to an open, same-repo PR to request a comparison with the release.
Reapply after pushing. PR, nightly and release checks need [workflows](https://github.com/tempoxyz/workflows)
to dispatch tests in [integration-list](https://github.com/tempoxyz/integration-list).

You can build a signed bundle directly once Docker Build publishes the node and xtask images.

```sh
gh workflow run integration-bundle.yml --ref main -f sha="$(git rev-parse HEAD)" -f hardfork=T15
```

Use the digest from the run summary. When changing the baseline or Foundry pins,
test both builds. Tempo v1.19.4 requires an older Forge for its signature types.

See [watching contracts](../crates/corpus/src/exec/shadow/README.md#watching-contracts) for local replay.
