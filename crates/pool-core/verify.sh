#!/bin/bash
# Runs Verus on the crate. Needs cargo-verus (release 0.2026.12.20) on PATH.
cd "$(dirname "$0")" && cargo verus focus -- --no-cheating "$@"
