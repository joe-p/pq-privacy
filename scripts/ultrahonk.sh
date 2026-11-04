#!/usr/bin/env bash
#
# Build and prove the Noir circuits with Barretenberg's UltraHonk backend.
#
# This is an alternative to the ProveKit pipeline. It does not modify or depend
# on ProveKit artifacts; it only uses the ACIR/witness files produced by Nargo.
#
# Usage:
#   ./scripts/ultrahonk.sh [all|build|prove|verify|solidity|avm|avm-split|avm-staged|clean] [package ...]
#
# If no package is given, every binary package in circuit/ is used.
#
# Environment:
#   BB_BIN             Barretenberg binary (default: bb)
#   BB_VERIFIER_TARGET evm | evm-no-zk | noir-recursive | noir-recursive-no-zk
#                      | noir-rollup | noir-rollup-no-zk | starknet | starknet-no-zk
#                      (default: evm, so proofs match the generated Solidity verifier)
#   OUT_DIR            output directory (default: artifacts/ultrahonk)
#   PUYA_SOL_BIN       puya-sol binary (default: ../../other/puya-sol/build/puya-sol)
#   PUYA_BIN           puya backend (default: ../../other/puya-sol/puya/.venv/bin/puya)
#
# Examples:
#   ./scripts/ultrahonk.sh all
#   ./scripts/ultrahonk.sh prove spend_2x2
#   ./scripts/ultrahonk.sh verify deposit
#   ./scripts/ultrahonk.sh solidity deposit
#   ./scripts/ultrahonk.sh avm deposit
#   ./scripts/ultrahonk.sh avm-split deposit
#   ./scripts/ultrahonk.sh avm-staged deposit
#   BB_VERIFIER_TARGET=noir-recursive ./scripts/ultrahonk.sh prove spend_2x2
#
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CIRCUIT_DIR="$ROOT/circuit"
OUT_DIR="${OUT_DIR:-$ROOT/artifacts/ultrahonk}"
BB_BIN="${BB_BIN:-bb}"
BB_VERIFIER_TARGET="${BB_VERIFIER_TARGET:-evm}"
PUYA_SOL_BIN="${PUYA_SOL_BIN:-$ROOT/../../other/puya-sol/build/puya-sol}"
PUYA_BIN="${PUYA_BIN:-$ROOT/../../other/puya-sol/puya/.venv/bin/puya}"
AVM_MAX_PROGRAM_BYTES=16384

# bbup installs to ~/.bb without necessarily updating the current shell's PATH.
if [ "$BB_BIN" = "bb" ] && ! command -v bb >/dev/null 2>&1 && [ -x "$HOME/.bb/bb" ]; then
  BB_BIN="$HOME/.bb/bb"
fi

usage() {
  sed -n '2,30p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

die() {
  echo "error: $*" >&2
  exit 1
}

require_tools() {
  command -v "$BB_BIN" >/dev/null 2>&1 \
    || die "Barretenberg '$BB_BIN' not found. Install a matching version with: bbup -v 6.0.0"
  command -v nargo >/dev/null 2>&1 \
    || die "nargo not found. Install the Noir toolchain, e.g. with noirup."
}

# Print the names of all binary packages in circuit/.
default_packages() {
  local manifest name kind
  for manifest in "$CIRCUIT_DIR"/*/Nargo.toml; do
    [ -f "$manifest" ] || continue
    name="$(awk -F'"' '/^name[[:space:]]*=/{print $2; exit}' "$manifest")"
    kind="$(awk -F'"' '/^type[[:space:]]*=/{print $2; exit}' "$manifest")"
    [ -n "$name" ] && [ "$kind" = "bin" ] && echo "$name"
  done
}

# Resolve the requested packages, defaulting to every binary package.
resolve_packages() {
  if [ "$#" -gt 0 ]; then
    printf '%s\n' "$@"
  else
    default_packages
  fi
}

package_dir() {
  echo "$OUT_DIR/$1"
}

build_one() {
  local pkg="$1"
  echo "==> compile + witness: $pkg"
  (
    cd "$CIRCUIT_DIR"
    nargo compile --package "$pkg"
    nargo execute --package "$pkg"
  )
}

ensure_vk() {
  local pkg="$1" dir
  dir="$(package_dir "$pkg")"
  mkdir -p "$dir"
  echo "==> verification key: $pkg"
  (
    cd "$CIRCUIT_DIR"
    "$BB_BIN" write_vk \
      --verifier_target "$BB_VERIFIER_TARGET" \
      -b "target/$pkg.json" \
      -o "$dir"
  )
}

prove_one() {
  local pkg="$1" dir
  dir="$(package_dir "$pkg")"
  build_one "$pkg"
  ensure_vk "$pkg"
  echo "==> prove: $pkg"
  (
    cd "$CIRCUIT_DIR"
    "$BB_BIN" prove \
      --verifier_target "$BB_VERIFIER_TARGET" \
      -b "target/$pkg.json" \
      -w "target/$pkg.gz" \
      -k "$dir/vk" \
      -o "$dir"
  )
}

verify_one() {
  local pkg="$1" dir
  dir="$(package_dir "$pkg")"
  [ -f "$dir/proof" ] || die "no proof for '$pkg' (run: $0 prove $pkg)"
  echo "==> verify: $pkg"
  "$BB_BIN" verify \
    --verifier_target "$BB_VERIFIER_TARGET" \
    -k "$dir/vk" \
    -p "$dir/proof" \
    -i "$dir/public_inputs"
}

solidity_one() {
  local pkg="$1" dir
  dir="$(package_dir "$pkg")"
  case "$BB_VERIFIER_TARGET" in
    evm|evm-no-zk) ;;
    *)
      echo "==> Solidity verifier skipped for $pkg: target '$BB_VERIFIER_TARGET' is not EVM-compatible" >&2
      return 0
      ;;
  esac
  ensure_vk "$pkg"
  echo "==> Solidity verifier: $pkg"
  "$BB_BIN" write_solidity_verifier \
    --verifier_target "$BB_VERIFIER_TARGET" \
    -k "$dir/vk" \
    -o "$dir/Verifier.sol"
}

check_avm_sizes() {
  local dir="$1" file size
  for file in "$dir"/*.approval.bin; do
    [ -f "$file" ] || continue
    size="$(wc -c < "$file")"
    echo "==> AVM program $(basename "$file"): $size bytes"
    if [ "$size" -gt "$AVM_MAX_PROGRAM_BYTES" ]; then
      echo "warning: $(basename "$file") is $size bytes, over the $AVM_MAX_PROGRAM_BYTES-byte AVM limit" >&2
    fi
  done
}

require_puya() {
  [ -x "$PUYA_SOL_BIN" ] \
    || die "puya-sol not found at '$PUYA_SOL_BIN'. Set PUYA_SOL_BIN or build ../../other/puya-sol."
  [ -x "$PUYA_BIN" ] \
    || die "puya not found at '$PUYA_BIN'. Set PUYA_BIN or run 'uv sync --frozen' in ../../other/puya-sol/puya."
}

avm_one() {
  local pkg="$1" base dir
  base="$(package_dir "$pkg")"
  dir="$base/avm"

  require_puya
  solidity_one "$pkg"
  [ -f "$base/Verifier.sol" ] \
    || die "no Solidity verifier for '$pkg' (AVM compilation currently requires BB_VERIFIER_TARGET=evm)"

  mkdir -p "$dir"
  echo "==> AVM compile: $pkg"
  "$PUYA_SOL_BIN" \
    --source "$base/Verifier.sol" \
    --output-dir "$dir" \
    --puya-path "$PUYA_BIN" \
    --no-output-logs

  check_avm_sizes "$dir"
}

avm_split_one() {
  local pkg="$1" base dir status
  base="$(package_dir "$pkg")"
  dir="$base/avm-split"

  require_puya
  solidity_one "$pkg"
  [ -f "$base/Verifier.sol" ] \
    || die "no Solidity verifier for '$pkg' (AVM compilation currently requires BB_VERIFIER_TARGET=evm)"

  mkdir -p "$dir"
  python3 "$ROOT/scripts/split_honk_verifier.py" \
    "$base/Verifier.sol" \
    "$base/Verifier.split.sol"

  echo "==> AVM compile (split verifier): $pkg"
  set +e
  "$PUYA_SOL_BIN" \
    --source "$base/Verifier.split.sol" \
    --output-dir "$dir" \
    --puya-path "$PUYA_BIN" \
    --delegatable \
    --link-library RelationsLib \
    --link-library ZKTranscriptLib \
    --no-output-logs
  status=$?
  set -e

  if [ "$status" -eq 139 ]; then
    die "puya-sol crashed in --delegatable. This build has a known dynamic-array codec bug; apply scripts/patches/puya-sol-avm-split.patch to ../../other/puya-sol and rebuild. See README."
  elif [ "$status" -ne 0 ]; then
    die "puya-sol failed with exit code $status"
  fi

  check_avm_sizes "$dir"
}

# Libraries the staged verifier links into their own apps.
AVM_STAGED_LIBRARIES=(AvmLoadLib AvmSumcheckLib AvmRelationsLib AvmShpleminiLib AvmConsistencyLib AvmMsmLib)
# 4 KiB scratch slots of EVM memory per app call. The proof stage holds the
# parsed proof (12 KiB) and the transcript at once; the default 5 is too few.
AVM_STAGED_MEMORY_SLOTS=12
# Opcode budget each verifier stage requests up front (op-up inner calls).
# Measured for LOG_N 16 with 6 sumcheck rounds, 80 consistency terms and 20
# MSM points per call, plus ~10% headroom. A group can pool about 185k.
AVM_STAGED_BUDGETS=(
  verifyLoad:150000
  verifyTranscript:110000
  'verifySumcheckRounds(uint256):125000'
  verifySumcheckRelations:60000
  verifyShpleminiPrepare:165000
  'verifyConsistency(uint256):145000'
  'verifyMsm(uint256):150000'
  verifyFinalize:50000
)

avm_staged_one() {
  local pkg="$1" base dir status lib
  base="$(package_dir "$pkg")"
  dir="$base/avm-staged"

  require_puya
  solidity_one "$pkg"
  [ -f "$base/Verifier.sol" ] \
    || die "no Solidity verifier for '$pkg' (AVM compilation currently requires BB_VERIFIER_TARGET=evm)"

  rm -rf "$dir"
  mkdir -p "$dir"
  python3 "$ROOT/scripts/avm_honk_verifier.py" \
    "$base/Verifier.sol" \
    "$base/Verifier.avm.sol"

  local link_args=() budget
  for lib in "${AVM_STAGED_LIBRARIES[@]}"; do
    link_args+=(--link-library "$lib")
  done
  for budget in "${AVM_STAGED_BUDGETS[@]}"; do
    link_args+=(--ensure-budget "$budget")
  done

  echo "==> AVM compile (staged verifier): $pkg"
  set +e
  "$PUYA_SOL_BIN" \
    --source "$base/Verifier.avm.sol" \
    --output-dir "$dir" \
    --puya-path "$PUYA_BIN" \
    --delegatable \
    "${link_args[@]}" \
    --evm-memory-slots "$AVM_STAGED_MEMORY_SLOTS" \
    --no-output-logs
  status=$?
  set -e

  if [ "$status" -eq 139 ]; then
    die "puya-sol crashed in --delegatable. Apply scripts/patches/puya-sol-avm-split.patch to ../../other/puya-sol and rebuild. See README."
  elif [ "$status" -ne 0 ]; then
    die "puya-sol failed with exit code $status"
  fi

  check_avm_sizes "$dir"
}

clean_one() {
  local pkg="$1" dir
  dir="$(package_dir "$pkg")"
  rm -rf "$dir"
}

main() {
  local command="${1:-all}"
  [ "$#" -gt 0 ] && shift

  case "$command" in
    -h|--help|help)
      usage
      return 0
      ;;
  esac

  require_tools

  local packages
  mapfile -t packages < <(resolve_packages "$@")
  [ "${#packages[@]}" -gt 0 ] || die "no binary packages found in $CIRCUIT_DIR"

  case "$command" in
    all)
      for pkg in "${packages[@]}"; do
        prove_one "$pkg"
        verify_one "$pkg"
        solidity_one "$pkg"
      done
      ;;
    build)
      for pkg in "${packages[@]}"; do
        build_one "$pkg"
      done
      ;;
    prove)
      for pkg in "${packages[@]}"; do
        prove_one "$pkg"
      done
      ;;
    verify)
      for pkg in "${packages[@]}"; do
        verify_one "$pkg"
      done
      ;;
    solidity)
      for pkg in "${packages[@]}"; do
        solidity_one "$pkg"
      done
      ;;
    avm)
      for pkg in "${packages[@]}"; do
        avm_one "$pkg"
      done
      ;;
    avm-split)
      for pkg in "${packages[@]}"; do
        avm_split_one "$pkg"
      done
      ;;
    avm-staged)
      for pkg in "${packages[@]}"; do
        avm_staged_one "$pkg"
      done
      ;;
    clean)
      for pkg in "${packages[@]}"; do
        clean_one "$pkg"
      done
      ;;
    *)
      usage >&2
      die "unknown command '$command'"
      ;;
  esac
}

main "$@"
