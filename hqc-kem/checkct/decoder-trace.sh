#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export LC_ALL=C CARGO_PROFILE_RELEASE_DEBUG=1

# Cargo appends the release test binary and its arguments after the final --.
# Key 15 flags one Reed-Solomon position. Keys 0, 1, and 2 flag none.
runner="cargo-ctverify callgrind --function hqc_kem::code::code_decode --cases HQC_CHECKCT_KEY=0,1,2,15 --"
cargo test --locked --release --features kem,pkcs8 --test kat \
    --config "target.$(rustc --print host-tuple).runner = '$runner'" \
    -- --exact --ignored checkct_hqc128_decoder
