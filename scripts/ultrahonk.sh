#!/usr/bin/env bash
#
# Build and prove the Noir circuits with Barretenberg's UltraHonk backend.
#
# This is an alternative to the ProveKit pipeline. It does not modify or depend
# on ProveKit artifacts; it only uses the ACIR/witness files produced by Nargo.
#
# Usage:
#   ./scripts/ultrahonk.sh [all|build|prove|verify|solidity|clean] [package ...]
#
# If no package is given, every binary package in circuit/ is used.
#
# Environment:
#   BB_BIN             Barretenberg binary (default: bb)
#   BB_VERIFIER_TARGET evm | evm-no-zk | noir-recursive | noir-recursive-no-zk
#                      | noir-rollup | noir-rollup-no-zk | starknet | starknet-no-zk
#                      (default: evm, so proofs match the generated Solidity verifier)
#   OUT_DIR            output directory (default: artifacts/ultrahonk)
#
# Examples:
#   ./scripts/ultrahonk.sh all
#   ./scripts/ultrahonk.sh prove spend_2x2
#   ./scripts/ultrahonk.sh verify deposit
#   ./scripts/ultrahonk.sh solidity deposit
#   BB_VERIFIER_TARGET=noir-recursive ./scripts/ultrahonk.sh prove spend_2x2
#
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CIRCUIT_DIR="$ROOT/circuit"
OUT_DIR="${OUT_DIR:-$ROOT/artifacts/ultrahonk}"
BB_BIN="${BB_BIN:-bb}"
BB_VERIFIER_TARGET="${BB_VERIFIER_TARGET:-evm}"

# bbup installs to ~/.bb without necessarily updating the current shell's PATH.
if [ "$BB_BIN" = "bb" ] && ! command -v bb >/dev/null 2>&1 && [ -x "$HOME/.bb/bb" ]; then
  BB_BIN="$HOME/.bb/bb"
fi

usage() {
  sed -n '2,26p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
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
