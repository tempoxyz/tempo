ARG CHEF_IMAGE=chef

FROM ${CHEF_IMAGE} AS builder

ARG TARGETARCH
ARG RUST_PROFILE=profiling
ARG RUST_FEATURES="asm-keccak,jemalloc,otlp"
ARG VERGEN_GIT_SHA
ARG VERGEN_GIT_SHA_SHORT
ARG EXTRA_RUSTFLAGS=""
# Applied to linux/amd64 builds only, and requires AVX-512 hosts. x86-64-v4 enables faster keccak
# and other vectorized paths; it lacks AES-NI, PCLMULQDQ and ADX, which rocksdb's crc32c needs.
# Cargo runs with an explicit --target so these flags reach only the shipped binaries, not build
# scripts or proc-macros, which run on the build host.
ARG AMD64_RUSTFLAGS="-C target-cpu=x86-64-v4 -C target-feature=+aes,+pclmulqdq,+adx"

# .cargo/config.toml makes smolgen idempotent by default; images keep the real build timestamp.
ENV VERGEN_IDEMPOTENT=0

COPY . .

# Build ALL binaries in one pass - they share compiled artifacts
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked,id=cargo-registry-${TARGETARCH} \
    --mount=type=cache,target=/usr/local/cargo/git,sharing=locked,id=cargo-git-${TARGETARCH} \
    --mount=type=cache,target=$SCCACHE_DIR,sharing=locked,id=sccache-${TARGETARCH} \
    case "${TARGETARCH}" in \
        amd64) TARGET=x86_64-unknown-linux-gnu CPU_RUSTFLAGS="${AMD64_RUSTFLAGS}" ;; \
        arm64) TARGET=aarch64-unknown-linux-gnu CPU_RUSTFLAGS="" ;; \
        *) echo "unsupported TARGETARCH: ${TARGETARCH}" >&2; exit 1 ;; \
    esac && \
    RUSTFLAGS="-C link-arg=-fuse-ld=mold ${CPU_RUSTFLAGS} ${EXTRA_RUSTFLAGS}" \
    cargo build --target "${TARGET}" --profile ${RUST_PROFILE} \
        --bin tempo --features "${RUST_FEATURES},localnet" \
        --bin tempo-localnet --features "${RUST_FEATURES},localnet" \
        --bin tempo-xtask && \
    mkdir -p /app/out && \
    cp "target/${TARGET}/${RUST_PROFILE}/tempo" \
        "target/${TARGET}/${RUST_PROFILE}/tempo-localnet" \
        "target/${TARGET}/${RUST_PROFILE}/tempo-xtask" \
        /app/out/

# Reuse the regular build artifacts, enabling custom PCRs only for the devnet binary.
FROM builder AS devnet-builder
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked,id=cargo-registry-${TARGETARCH} \
    --mount=type=cache,target=/usr/local/cargo/git,sharing=locked,id=cargo-git-${TARGETARCH} \
    --mount=type=cache,target=$SCCACHE_DIR,sharing=locked,id=sccache-${TARGETARCH} \
    case "${TARGETARCH}" in \
        amd64) TARGET=x86_64-unknown-linux-gnu CPU_RUSTFLAGS="${AMD64_RUSTFLAGS}" ;; \
        arm64) TARGET=aarch64-unknown-linux-gnu CPU_RUSTFLAGS="" ;; \
        *) echo "unsupported TARGETARCH: ${TARGETARCH}" >&2; exit 1 ;; \
    esac && \
    RUSTFLAGS="-C link-arg=-fuse-ld=mold ${CPU_RUSTFLAGS} ${EXTRA_RUSTFLAGS}" \
    cargo build --target "${TARGET}" --profile ${RUST_PROFILE} \
        --bin tempo --features "${RUST_FEATURES},localnet,custom-pcrs" && \
    mkdir -p /app/out-devnet && \
    cp "target/${TARGET}/${RUST_PROFILE}/tempo" /app/out-devnet/

FROM debian:bookworm-slim@sha256:7ff6ba31527b9e336162fa061746c366c4b2032f4d2cff2078bea43f78efe3f8 AS base

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /data

# tempo
FROM base AS tempo
ARG RUST_PROFILE=profiling
COPY --from=builder /app/out/tempo /usr/local/bin/tempo
ENTRYPOINT ["/usr/local/bin/tempo"]

# tempo-devnet
FROM base AS tempo-devnet
ARG RUST_PROFILE=profiling
COPY --from=devnet-builder /app/out-devnet/tempo /usr/local/bin/tempo
ENTRYPOINT ["/usr/local/bin/tempo"]

# tempo-localnet
FROM base AS tempo-localnet
ARG RUST_PROFILE=profiling
COPY --from=builder /app/out/tempo /usr/local/bin/tempo
COPY --from=builder /app/out/tempo-localnet /usr/local/bin/tempo-localnet
EXPOSE 8545
# Let any UID write the data directory; new volumes inherit this mode.
RUN chmod 1777 /data
VOLUME ["/data"]
# Give non-root users a writable home for caches; root is unaffected.
ENV HOME=/data
HEALTHCHECK --interval=2s --timeout=2s --start-period=120s --retries=5 CMD ["/usr/local/bin/tempo-localnet", "--health"]
ENTRYPOINT ["/usr/local/bin/tempo-localnet"]

# tempo-xtask
FROM base AS tempo-xtask
ARG RUST_PROFILE=profiling
COPY --from=builder /app/out/tempo-xtask /usr/local/bin/tempo-xtask
ENTRYPOINT ["/usr/local/bin/tempo-xtask"]
