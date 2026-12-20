#!/usr/bin/env bash
# The Arm Cortex-M3 TRM documents operand-dependent timing for UMULL, SMULL,
# UMLAL and SMLAL. Ordinary MUL and MLA have fixed latency on this core.
set -euo pipefail

cd "$(dirname "$0")/../.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export CARGO_TARGET_DIR="$work/target"
target=thumbv7m-none-eabi
host=$(rustc -vV | sed -n 's/^host: //p')
objdump="$(rustc --print sysroot)/lib/rustlib/$host/bin/llvm-objdump"

# Emit both the consumer transforms and the reusable arithmetic lanes. The v0 mangling lets LLVM
# demangle the Rust symbol names.
cargo_args=(--locked --release --lib --no-default-features --target "$target")
rustc_args=(-Ctarget-cpu=cortex-m3 -Ccodegen-units=1 -Clink-dead-code -Csymbol-mangling-version=v0)
for crate in ml-kem module-lattice; do
    cargo rustc -p "$crate" "${cargo_args[@]}" -- "${rustc_args[@]}" --emit="obj=$work/$crate.o"
done
"$objdump" -d --demangle --no-show-raw-insn "$work/ml-kem.o" "$work/module-lattice.o" > "$work/library.asm"

# Inspect coefficient arithmetic. Table constructors may multiply public parameters.
echo 'Checking ML-KEM Montgomery arithmetic for Cortex-M3'
sed -En -e '/^[[:xdigit:]]+ <ml_kem::algebra::montgomery::/,/^$/p' \
        -e '/^[[:xdigit:]]+ <module_lattice::montgomery::.*<ml_kem::algebra::BaseField/,/^$/p' \
        -e '/^[[:xdigit:]]+ <<i[0-9]+ as module_lattice::montgomery::Lane>::/,/^$/p' \
        "$work/library.asm" > "$work/kem-and-lanes.asm"
for symbol in ntt ntt_inverse; do
    if ! grep -Fq "<ml_kem::algebra::montgomery::$symbol>:" "$work/kem-and-lanes.asm"; then
        echo "Missing ML-KEM $symbol in Cortex-M3 disassembly" >&2
        exit 1
    fi
done
listings=("$work/kem-and-lanes.asm")

# Check the linked ML-DSA transforms, including any out-of-line helpers.
grep -Fq '<<i32 as module_lattice::montgomery::Lane>::' "$work/library.asm"
echo 'Checking the ML-DSA forward NTT, inverse NTT and dot product'
libs="$CARGO_TARGET_DIR/$target/release"
# Cargo versions use different layouts for transitive dependencies.
search_paths=()
while IFS= read -r -d '' rlib; do
    search_paths+=("-Ldependency=${rlib%/*}")
done < <(find "$libs" -name '*.rlib' -print0)
rustc --edition=2024 --target "$target" -Ctarget-cpu=cortex-m3 -Copt-level=3 -Cpanic=abort \
    -Clink-arg=--entry=cortex_m3_dsa "${search_paths[@]}" \
    --extern "module_lattice=$libs/libmodule_lattice.rlib" \
    checkct/cortex-m3/ml_dsa.rs -o "$work/ml-dsa"
"$objdump" -d --demangle --no-show-raw-insn "$work/ml-dsa" > "$work/ml-dsa.asm"
grep -Fq '<cortex_m3_dsa>:' "$work/ml-dsa.asm"
listings+=("$work/ml-dsa.asm")

# Objdump may print a condition code or width suffix after a Thumb mnemonic.
long_multiply='(umull|smull|umlal|smlal)(eq|ne|hs|cs|lo|cc|mi|pl|vs|vc|hi|ls|ge|lt|gt|le|al)?(\.[nw])?'
if grep -EHi -m 4 "^[[:space:]]*[[:xdigit:]]+:[[:space:]]+$long_multiply[[:space:]]" "${listings[@]}"; then
    echo 'Operand-dependent Cortex-M3 long multiply in Montgomery arithmetic' >&2
    exit 1
fi
