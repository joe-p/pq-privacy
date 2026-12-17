#!/usr/bin/env bash
# Build sgx-app for Fortanix EDP, launch it on real SGX hardware with the
# host-side storage shim, and run the ProveKit verify+sign test against it.
#
# Usage:
#   mise run test:sgx:enclave
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

# setup-sgx-host.sh adds the user to the sgx group, but the current login
# session may predate that change. Re-exec under `sg sgx` automatically.
if [[ ! -r /dev/sgx_enclave || ! -w /dev/sgx_enclave ]]; then
  if [[ "${PQ_SGX_IN_GROUP:-0}" != "1" ]] && sg sgx -c true 2>/dev/null; then
    echo "==> /dev/sgx_enclave needs the 'sgx' group; re-running under 'sg sgx'"
    exec sg sgx -c "PQ_SGX_IN_GROUP=1 $(printf '%q ' "$REPO_ROOT/scripts/test-sgx-enclave.sh" "$@")"
  fi
  if [[ ! -e /dev/sgx_enclave ]]; then
    echo "ERROR: /dev/sgx_enclave is missing." >&2
    echo "       Run ./scripts/setup-sgx-host.sh and check 'dmesg | grep -i sgx'." >&2
  else
    echo "ERROR: cannot open /dev/sgx_enclave for reading/writing." >&2
    echo "       Add your user to the 'sgx' group, then start a new login session" >&2
    echo "       or run: sg sgx -c 'mise run test:sgx:enclave'" >&2
  fi
  exit 1
fi

# Same Fortanix EDP build environment as the `build:sgx` mise task.
: "${CC_x86_64_fortanix_unknown_sgx:=clang}"
: "${AR_x86_64_fortanix_unknown_sgx:=ar}"
default_cflags="-isystem/usr/include/x86_64-linux-gnu -isystem/usr/include -D__INTEL_LLVM_COMPILER=1 -DSYCL_LANGUAGE_VERSION=1 -mlvi-hardening -mllvm -x86-experimental-lvi-inline-asm-hardening"
: "${CFLAGS_x86_64_fortanix_unknown_sgx:=$default_cflags}"
export CC_x86_64_fortanix_unknown_sgx AR_x86_64_fortanix_unknown_sgx CFLAGS_x86_64_fortanix_unknown_sgx

missing=()
for tool in cargo rustup clang ftxsgx-elf2sgxs ftxsgx-runner sgxs-sign openssl provekit-cli python3; do
  command -v "$tool" >/dev/null 2>&1 || missing+=("$tool")
done
if (( ${#missing[@]} )); then
  echo "ERROR: missing required tools: ${missing[*]}" >&2
  echo "       Run ./scripts/setup-sgx-host.sh first." >&2
  exit 1
fi

if ! rustup target list --installed --toolchain nightly-2026-12-01 2>/dev/null \
  | grep -qx 'x86_64-fortanix-unknown-sgx'; then
  echo "ERROR: rust target x86_64-fortanix-unknown-sgx is not installed for nightly-2026-12-01." >&2
  echo "       Run ./scripts/setup-sgx-host.sh first." >&2
  exit 1
fi

echo "==> Building sgx-app for x86_64-fortanix-unknown-sgx (release)"
cargo +nightly-2026-12-01 build -p sgx-app --bin sgx-app --release --target x86_64-fortanix-unknown-sgx

echo "==> Building host-side storage shim"
cargo build -p sgx-app --bin storage-shim

work="$(mktemp -d "${TMPDIR:-/tmp}/pq-privacy-sgx-enclave.XXXXXX")"
shim_pid=""
enclave_pid=""
cleanup() {
  local status=$?
  if [[ -n "$enclave_pid" ]]; then
    kill "$enclave_pid" 2>/dev/null || true
  fi
  if [[ -n "$shim_pid" ]]; then
    kill "$shim_pid" 2>/dev/null || true
  fi
  wait 2>/dev/null || true
  if (( status != 0 )); then
    echo "--- storage shim log ---" >&2
    cat "$work/storage-shim.log" >&2 2>/dev/null || true
    echo "--- enclave log ---" >&2
    cat "$work/enclave.log" >&2 2>/dev/null || true
    echo "--- temp state kept at $work ---" >&2
  else
    rm -rf "$work"
  fi
  return "$status"
}
trap cleanup EXIT

free_port() {
  python3 - <<'PY'
import socket

with socket.socket() as sock:
    sock.bind(("127.0.0.1", 0))
    print(sock.getsockname()[1])
PY
}

wait_for_port() {
  local port="$1" pid="$2" what="$3"
  for _ in $(seq 1 100); do
    if python3 - "$port" <<'PY' 2>/dev/null
import socket
import sys

sock = socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=0.2)
sock.close()
PY
    then
      return 0
    fi
    if ! kill -0 "$pid" 2>/dev/null; then
      echo "ERROR: $what exited before listening on 127.0.0.1:$port" >&2
      return 1
    fi
    sleep 0.1
  done
  echo "ERROR: timed out waiting for $what on 127.0.0.1:$port" >&2
  return 1
}

elf="target/x86_64-fortanix-unknown-sgx/release/sgx-app"

echo "==> Converting and signing the enclave with a temporary key"
# Enclave layout from [package.metadata.fortanix-sgx] in sgx-app/Cargo.toml.
ftxsgx-elf2sgxs "$elf" \
  --heap-size 0x10000000 \
  --stack-size 0x800000 \
  --threads 4 \
  -o "$work/sgx-app.sgxs"
openssl genrsa -3 3072 > "$work/enclave-signing-key.pem" 2>/dev/null
sgxs-sign --key "$work/enclave-signing-key.pem" "$work/sgx-app.sgxs" "$work/sgx-app.sig"

storage_port="$(free_port)"
listen_port="$(free_port)"
while [[ "$listen_port" == "$storage_port" ]]; do
  listen_port="$(free_port)"
done

echo "==> Starting host storage shim on 127.0.0.1:$storage_port"
target/debug/storage-shim \
  --listen "127.0.0.1:$storage_port" \
  --file "$work/sealed-state" \
  >"$work/storage-shim.log" 2>&1 &
shim_pid=$!
wait_for_port "$storage_port" "$shim_pid" "storage shim"

echo "==> Launching sgx-app in a real SGX enclave on 127.0.0.1:$listen_port"
ftxsgx-runner \
  --signature "file=$work/sgx-app.sig" \
  "$work/sgx-app.sgxs" \
  -- --listen "127.0.0.1:$listen_port" --storage "127.0.0.1:$storage_port" \
  >"$work/enclave.log" 2>&1 &
enclave_pid=$!
wait_for_port "$listen_port" "$enclave_pid" "enclave"

echo "==> Running the ProveKit verify+sign test against the enclave"
SGX_ENCLAVE_ADDR="127.0.0.1:$listen_port" \
  cargo test -p sgx-app test_provekit_verify_then_sign_real_enclave -- --ignored --nocapture

if [[ ! -s "$work/sealed-state" ]]; then
  echo "ERROR: the enclave did not persist sealed state through the host shim" >&2
  exit 1
fi

echo "OK: sgx-app verified a ProveKit proof inside a real SGX enclave and signed the attestation."
