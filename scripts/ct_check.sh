#!/usr/bin/env bash
# Side-channel and cross-implementation gate for dycrpt's ML-KEM code.
# Background and results: docs/CONSTANT_TIME_REVIEW_2026_12_24.md.
#
#   1. No hardware division in the compiled lattice code, on x86-64 and arm64,
#      at every optimisation level (scripts/ct_division_scan.py).
#   2. No branch or memory address that depends on a secret, under Valgrind,
#      with and without overflow checks (tools/ct-check, x86-64 only).
#   3. Same results as libcrux-ml-kem, an independent, formally verified
#      implementation, on random inputs (tools/ct-check, needs Rust >= 1.88).
#
# Environment: CT_LEVELS (default "0 1 2 3 s z"), CT_ROUNDS (default 20000),
# CT_ORACLE_TOOLCHAIN (default "stable"), CT_SKIP_ARM64=1 to scan x86-64 only.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LEVELS="${CT_LEVELS:-0 1 2 3 s z}"
ROUNDS="${CT_ROUNDS:-20000}"
ORACLE="${CT_ORACLE_TOOLCHAIN:-stable}"
TOOL="$ROOT/tools/ct-check"
WORK="${CARGO_TARGET_DIR:-$ROOT/target}-ct"
FAILED=()

stage() { printf '\n== %s\n' "$1"; }

stage "1. hardware division in src/primitives/mlkem_inc.rs"
targets=(x86_64-unknown-linux-gnu)
[[ "${CT_SKIP_ARM64:-0}" == 1 ]] || targets+=(aarch64-linux-android)
# shellcheck disable=SC2086
python3 "$ROOT/scripts/ct_division_scan.py" --watch src/primitives/mlkem_inc.rs \
  --targets "${targets[@]}" --levels $LEVELS --target-dir "$WORK/scan" \
  || FAILED+=("division")

stage "2. secret-dependent branches and addresses (Valgrind)"
if [[ "$(uname -m)" != x86_64 ]] || ! command -v valgrind >/dev/null; then
  echo "skipped: needs valgrind on x86-64"
  FAILED+=("valgrind not run")
else
  for checks in true false; do
    for level in $LEVELS; do
      dir="$WORK/vg/o$level-checks-$checks"
      (cd "$TOOL" && CARGO_TARGET_DIR="$dir" CARGO_PROFILE_RELEASE_OPT_LEVEL="$level" \
        CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS="$checks" \
        cargo build -q --locked --release --bin ct_valgrind)
      for case in encaps decaps keygen; do
        log="$dir/$case.valgrind.txt"
        valgrind --error-limit=no --num-callers=40 \
          --suppressions="$TOOL/public-matrix.supp" \
          "$dir/release/ct_valgrind" "$case" >"$log" 2>&1 || true
        if verdict="$(python3 "$TOOL/classify.py" "$dir/release/ct_valgrind" "$log")"; then
          printf 'ok   %-6s -O%-2s overflow-checks=%s\n' "$case" "$level" "$checks"
        else
          printf 'FAIL %-6s -O%-2s overflow-checks=%s\n%s\n' "$case" "$level" "$checks" "$verdict"
          FAILED+=("valgrind $case -O$level checks=$checks")
        fi
      done
    done
  done
fi

stage "3. comparison with libcrux-ml-kem, $ROUNDS rounds"
(cd "$TOOL" && CARGO_TARGET_DIR="$WORK/oracle" cargo "+$ORACLE" run -q --locked --release \
  --features crosscheck --bin mlkem_crosscheck -- "$ROUNDS") || FAILED+=("crosscheck")

if (( ${#FAILED[@]} > 0 )); then
  printf '\nCONSTANT-TIME CHECK FAIL:\n'
  printf ' - %s\n' "${FAILED[@]}"
  exit 1
fi
printf '\nCONSTANT-TIME CHECK PASS\n'
