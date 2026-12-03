#!/usr/bin/env bash
# Verify every image a zone verifier PCR entry accepts against the image itself.
# Usage: verify-zone-verifier-pcrs.sh [path/to/pcrs.json]
# Requires docker, jq and GH_TOKEN with read access to tempoxyz/tempo. For each accepted image:
# - the commit exists on tempoxyz/tempo main and is the image's OCI revision;
# - the image's own nitro-cli measures its EIF with its listed PCRs;
# - the image's Nitro PCR labels match both its listed PCRs and the measured EIF.
# - the image is a pinned prover digest and the commit a full tempoxyz/tempo commit URL.
# PCR formats are enforced by the parser in crates/chainspec/src/zone_verifier.rs.
set -euo pipefail

pcrs=${1:-crates/chainspec/src/zone_verifier/pcrs.json}
eif_path=/opt/tempo-zone-prover/tempo-zone-prover.eif

count=$(jq -er '[.[].nitroV1[]] | length' "$pcrs")
echo "Verifying $count accepted images from $pcrs"
failed=0

while read -r -u 3 entry; do
  field() { jq -er --arg key "$1" '.[$key]' <<<"$entry"; }
  fork=$(field fork)
  image=$(field image)
  commit=$(field commit)
  sha=${commit##*/}
  expected=$(jq -cS '.pcrs' <<<"$entry")
  indexes=$(jq -c '.pcrs | keys' <<<"$entry")
  fail() { echo "::error title=$fork PCRs::$*"; failed=1; }
  echo "::group::$fork: $image"

  [[ "$image" =~ ^ghcr\.io/tempoxyz/tempo-zone-prover@sha256:[0-9a-f]{64}$ ]] ||
    fail "image '$image' is not a ghcr.io/tempoxyz/tempo-zone-prover digest"
  [[ "$commit" =~ ^https://github\.com/tempoxyz/tempo/commit/[0-9a-f]{40}$ ]] ||
    fail "commit '$commit' is not a full tempoxyz/tempo commit URL"

  # `behind` or `identical` means the commit is an ancestor of main.
  status=$(gh api "repos/tempoxyz/tempo/compare/main...$sha" --jq .status 2>/dev/null || echo missing)
  case "$status" in
    behind | identical) ;;
    *) fail "commit $sha is not on tempoxyz/tempo main (compare status: $status)" ;;
  esac

  docker pull --quiet --platform linux/amd64 "$image" >/dev/null
  labels=$(docker image inspect --format '{{json .Config.Labels}}' "$image")
  revision=$(jq -r '.["org.opencontainers.image.revision"] // ""' <<<"$labels")
  source=$(jq -r '.["org.opencontainers.image.source"] // ""' <<<"$labels")
  [[ "$revision" == "$sha" ]] || fail "image revision is '$revision', expected $sha"
  [[ "$source" == https://github.com/tempoxyz/tempo ]] || fail "image source is '$source'"
  label_pcrs=$(jq -cS --argjson indexes "$indexes" \
    '. as $l | $indexes | map({key: ., value: $l["xyz.tempo.zone-prover.nitro.pcr\(.)"]}) | from_entries' <<<"$labels")
  [[ "$label_pcrs" == "$expected" ]] || fail "image PCR labels $label_pcrs differ from $expected"

  # The prover image ships nitro-cli alongside the EIF it measures.
  measured=$(docker run --rm --platform linux/amd64 --entrypoint nitro-cli "$image" \
    describe-eif --eif-path "$eif_path" |
    jq -cS --argjson indexes "$indexes" \
      '.Measurements as $m | $indexes | map({key: ., value: $m["PCR\(.)"]}) | from_entries')
  [[ "$measured" == "$expected" ]] || fail "EIF measures $measured, expected $expected"
  # The labels are what operators and dev-platform read, so they must describe the shipped EIF.
  [[ "$label_pcrs" == "$measured" ]] || fail "image PCR labels $label_pcrs differ from EIF measurements $measured"

  echo "::endgroup::"
done 3< <(jq -c '.[] | .hardfork as $fork | .nitroV1[] | {fork: $fork} + .' "$pcrs")

exit "$failed"
