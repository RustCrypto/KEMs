#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
target=${1:?expected an embedded Rust target}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Build the guest against the repository lockfile and release profile.
cargo build --locked --release --lib --no-default-features -p ml-kem \
    --target "$target" --target-dir "$work"
libs="$work/$target/release"
deps=()
while IFS= read -r -d '' rlib; do
    deps+=("-Ldependency=${rlib%/*}")
done < <(find "$libs" -name '*.rlib' -print0)
rustc --edition=2024 --target "$target" -Dwarnings -Copt-level=3 -Cpanic=abort \
    -Clink-arg=--entry=import_dk -Clink-arg=--undefined=import_ek \
    "${deps[@]}" --extern "ml_kem=$libs/libml_kem.rlib" tests/stack/import.rs -o "$work/import"

# Use the Unicorn version in the runner's lockfile even if a system copy exists.
UNICORN_NO_PKG_CONFIG=1 cargo run --locked --release --manifest-path tests/stack/Cargo.toml -- "$work/import"
