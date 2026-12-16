#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export LC_ALL=C CARGO_PROFILE_RELEASE_DEBUG=1

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
binary=$(cargo test --release --features kem,pkcs8 --test kat --no-run --message-format=json-render-diagnostics |
    jq -r 'select(.reason == "compiler-artifact" and .target.name == "kat" and .executable != null) | .executable')
if [[ ! -x "$binary" ]]; then
    echo "Could not locate the KAT test executable" >&2
    exit 1
fi

# The decoder flags one Reed-Solomon position with key 15 and none with keys 0, 1 and 2.
comparison_keys=(1 2 15)
for key in 0 "${comparison_keys[@]}"; do
    HQC_CHECKCT_KEY="$key" valgrind --quiet --tool=callgrind \
        --collect-atstart=no --toggle-collect=hqc_kem::code::code_decode \
        --dump-instr=yes --dump-line=no --compress-pos=no --compress-strings=no \
        --callgrind-out-file="$tmp/profile" "$binary" --exact --ignored checkct_hqc128_decoder

    # Count executions of each instruction in this ELF. A calls= record is
    # followed by the inclusive cost of the callee, already counted separately.
    awk -v binary="$binary" '
        /^ob=/ { own = substr($0, 4) == binary }
        /^summary:/ { total = $2 }
        /^calls=/ { getline; next }
        own && $1 ~ /^0x[[:xdigit:]]+$/ && NF == 2 && $2 ~ /^[0-9]+$/ && $2 > 0 {
            count[$1] += $2
        }
        END {
            if (!total || !length(count)) {
                print "Callgrind collected no decoder instructions" > "/dev/stderr"
                exit 1
            }
            for (pc in count) print pc, count[pc]
        }
    ' "$tmp/profile" | sort > "$tmp/key-$key"
done

status=0
for key in "${comparison_keys[@]}"; do
    diff -u --label "KAT key 0" --label "KAT key $key" "$tmp/key-0" "$tmp/key-$key" |
        sed -n '1,40p' || status=1
done
exit "$status"
