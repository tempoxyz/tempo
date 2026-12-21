#!/bin/bash
# Runs Verus on the crate source. Needs verus (release 0.2026.12.20) on PATH.
cd "$(dirname "$0")" && verus --crate-type=lib "$@" src/lib.rs
