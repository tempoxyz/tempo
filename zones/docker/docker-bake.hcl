variable "VERGEN_GIT_SHA" {
  default = ""
}

variable "VERGEN_GIT_SHA_SHORT" {
  default = ""
}

variable "SOURCE_DATE_EPOCH" {
  default = ""
}

variable "GIT_SHA" {
  default = ""
}

variable "VERSION" {
  default = "dev"
}

# Suffix for the Cargo registry, git and sccache cache-mount IDs. Pull requests
# and the merge queue leave it empty and share warm cache mounts. Every other
# run sets a fresh random value, so it starts from empty mounts that no earlier
# build wrote to (no-cache does not reset cache mounts).
variable "CACHE_SCOPE" {
  default = ""
}

variable "PROVER_EIF_CONTEXT" {
  default = "./target/tempo-zone-prover-eif"
}

group "default" {
  targets = ["tempo-zone", "tempo-zone-xtask", "tempo-zone-prover-utils"]
}

group "prover-eif-inputs" {
  targets = ["tempo-zone-prover-enclave", "tempo-zone-prover-eif-builder"]
}

target "docker-metadata" {}

# Base image with all dependencies pre-compiled
target "chef" {
  dockerfile = "zones/docker/Dockerfile.chef"
  context = "."
  platforms = ["linux/amd64"]
  args = {
    RUST_PROFILE = "profiling"
    RUST_FEATURES = "jemalloc"
    CACHE_FAMILY = "node${CACHE_SCOPE}"
    RUST_BINARIES = "tempo-zone tempo-zone-xtask"
  }
}

target "prover-chef" {
  dockerfile = "zones/docker/Dockerfile.chef"
  context = "."
  platforms = ["linux/amd64"]
  args = {
    RUST_PROFILE = "release"
    RUST_FEATURES = ""
    CACHE_FAMILY = "prover${CACHE_SCOPE}"
    RUST_BINARIES = "tempo-zone-prover-utils tempo-zone-prover-enclave"
  }
}

# Utilities and enclave share the same release dependency graph.
# Keep its layer and cache mounts reusable across both consumers.
target "_common" {
  dockerfile = "zones/docker/Dockerfile"
  context = "."
  contexts = {
    chef = "target:chef"
  }
  args = {
    CHEF_IMAGE = "chef"
    RUST_PROFILE = "profiling"
    CACHE_FAMILY = "node${CACHE_SCOPE}"
    VERGEN_GIT_SHA = "${VERGEN_GIT_SHA}"
    VERGEN_GIT_SHA_SHORT = "${VERGEN_GIT_SHA_SHORT}"
  }
  platforms = ["linux/amd64"]
}

target "tempo-zone" {
  inherits = ["docker-metadata"]
  dockerfile = "zones/docker/Dockerfile.reproducible"
  context = "."
  target = "tempo-zone-reproducible"
  args = {
    SOURCE_DATE_EPOCH = "${SOURCE_DATE_EPOCH}"
    GIT_SHA = "${GIT_SHA}"
    VERSION = "${VERSION}"
  }
  # Static so the Depot candidate and the clean rebuild keep the same image ID.
  labels = {
    "org.opencontainers.image.description" = "Production tempo-zone image verified against an independent clean image build."
    "org.opencontainers.image.source" = "https://github.com/tempoxyz/tempo"
    "org.opencontainers.image.url" = "https://github.com/tempoxyz/tempo"
    "org.opencontainers.image.revision" = "${GIT_SHA}"
    "org.opencontainers.image.licenses" = "Apache-2.0"
    "org.tempoxyz.reproducible.verification-scope" = "tempo-zone-image-id"
  }
  platforms = ["linux/amd64"]
}

# Non-production candidate image for the manual reproducible-image verification
# workflow. The production target above uses the same binary build contract.
target "tempo-zone-reproducible" {
  dockerfile = "zones/docker/Dockerfile.reproducible"
  context = "."
  target = "tempo-zone-reproducible"
  args = {
    SOURCE_DATE_EPOCH = "${SOURCE_DATE_EPOCH}"
    GIT_SHA = "${GIT_SHA}"
    VERSION = "${VERSION}"
  }
  labels = {
    "org.opencontainers.image.description" = "Non-production reproducible candidate image; verification covers /usr/local/bin/tempo-zone only."
    "org.tempoxyz.reproducible.verification-scope" = "tempo-zone-binary"
  }
  platforms = ["linux/amd64"]
}

target "tempo-zone-prover-enclave" {
  dockerfile = "zones/docker/Dockerfile.prover-package"
  context = "."
  contexts = {
    prover-binary = "target:tempo-zone-prover-compiled"
  }
  args = {
    SOURCE_DATE_EPOCH = "${SOURCE_DATE_EPOCH}"
  }
  platforms = ["linux/amd64"]
}

target "tempo-zone-prover-utils" {
  inherits = ["docker-metadata"]
  dockerfile = "zones/docker/Dockerfile.prover-utils"
  context = "."
  contexts = {
    chef = "target:prover-chef"
  }
  args = {
    CHEF_IMAGE = "chef"
    RUST_PROFILE = "release"
    CACHE_FAMILY = "prover${CACHE_SCOPE}"
  }
  platforms = ["linux/amd64"]
}

# Build a matched Nitro guest kernel and NSM module from AWS's bootstrap recipe, overriding only
# its Linux version. Keep both pinned: changing either changes the EIF kernel and its PCRs.
target "nitro-enclaves-kernel" {
  context = "https://github.com/aws/aws-nitro-enclaves-sdk-bootstrap.git#f718dea60a9d9bb8b8682fd852ad793912f3c5db"
  dockerfile-inline = <<EOT
FROM nixos/nix:2.21.4@sha256:91b689f94a101aa67f95034dffd9a4858e85d0946f67c64dd65ed241644454b9 AS build
WORKDIR /build
COPY . .
RUN nix-build -E '(import ./. { }).kernel.overrideAttrs (old: { \
  version = "6.6.166"; \
  src = old.src.override { \
    rev = "v6.6.166"; \
    sha256 = "sha256-I3pwwFljJSjq72im1IhM/apj6yQYinc08+5aDQrcWjg="; \
  }; \
})'

FROM scratch
COPY --from=build /build/result/ /blobs/
EOT
  platforms = ["linux/amd64"]
}

target "tempo-zone-prover-eif-builder" {
  dockerfile = "zones/docker/Dockerfile.prover-eif-builder"
  context = "."
  contexts = {
    nitro-kernel = "target:nitro-enclaves-kernel"
  }
  platforms = ["linux/amd64"]
}

# The EIF is generated from tempo-zone-prover-enclave before this target is
# built because Nitro CLI requires access to a local Docker image store.
target "tempo-zone-prover" {
  inherits = ["docker-metadata"]
  dockerfile = "zones/docker/Dockerfile.prover-host"
  context = "."
  contexts = {
    prover-eif = "${PROVER_EIF_CONTEXT}"
  }
  platforms = ["linux/amd64"]
}

target "tempo-zone-xtask" {
  inherits = ["_common", "docker-metadata"]
  target = "tempo-zone-xtask"
}

# tempo-zone with the corpus and fuzz features, for corpus capture, replay and fuzzing jobs.
# Not reproducible and never a production image.
target "tempo-zone-fuzz" {
  inherits = ["_common", "docker-metadata"]
  target = "tempo-zone"
  args = {
    RUST_FEATURES = "jemalloc,corpus,fuzz"
  }
}

# Export the canonical executable before the deferred genesis is available.
target "tempo-zone-prover-compiled" {
  dockerfile = "zones/docker/Dockerfile.reproducible"
  context = "."
  target = "prover-artifacts"
  args = {
    SOURCE_DATE_EPOCH = "${SOURCE_DATE_EPOCH}"
    GIT_SHA = "${GIT_SHA}"
    VERSION = "${VERSION}"
  }
  platforms = ["linux/amd64"]
  output = ["type=cacheonly"]
}
