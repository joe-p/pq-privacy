#!/usr/bin/env bash
# Prepare an x86_64 Linux machine with Intel SGX (FLC) to build and run
# sgx-app. Safe to re-run; every step is idempotent.
#
# Usage:
#   ./scripts/setup-sgx-host.sh            # install/configure
#   ./scripts/setup-sgx-host.sh --dry-run  # print what would happen
#
# Requires sudo rights (for apt, usermod, groupadd). Does NOT generate an
# enclave signing key and does NOT run the enclave.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET_USER="${SUDO_USER:-$USER}"
SGX_TOOLCHAIN="nightly-2026-12-01"
SGX_TARGET="x86_64-fortanix-unknown-sgx"

DRY_RUN=0
case "${1:-}" in
  --dry-run) DRY_RUN=1 ;;
  "" ) ;;
  *) echo "usage: $0 [--dry-run]" >&2; exit 2 ;;
esac

say()  { printf '\n==> %s\n' "$*"; }
run()  { printf '    $ %s\n' "$*"; (( DRY_RUN )) || "$@"; }
srun() { printf '    $ sudo %s\n' "$*"; (( DRY_RUN )) || sudo "$@"; }

# ---------------------------------------------------------------------------
# 1. Read-only preflight: hardware, kernel driver, devices
# ---------------------------------------------------------------------------
say "Checking SGX hardware and kernel driver"
if [[ "$(uname -m)" != "x86_64" ]]; then
  echo "ERROR: sgx-app's SGX target only exists for x86_64 (got $(uname -m))." >&2
  exit 1
fi

if ! grep -qw sgx /proc/cpuinfo; then
  echo "ERROR: CPU does not advertise SGX. Enable SGX in BIOS/VM hypervisor." >&2
  exit 1
fi

if grep -qw sgx_lc /proc/cpuinfo; then
  echo "    SGX present, flexible launch control (FLC) present."
  echo "    -> AESM/aesmd is NOT required to launch production enclaves."
else
  echo "    WARNING: SGX present but no sgx_lc (FLC) CPU flag."
  echo "    Production (non-debug) enclaves will need Intel AESM for launch tokens:"
  echo "      https://edp.fortanix.com/docs/installation/guide/#install-aesm-service"
  echo "    Debug enclaves still work without AESM."
fi

if [[ -e /dev/sgx_enclave ]]; then
  echo "    /dev/sgx_enclave present: $(ls -l /dev/sgx_enclave)"
else
  echo "ERROR: /dev/sgx_enclave is missing." >&2
  echo "       The in-kernel SGX driver (Linux >= 5.11) is not loaded or SGX is" >&2
  echo "       disabled in BIOS/firmware. Check 'dmesg | grep -i sgx'." >&2
  exit 1
fi

# ---------------------------------------------------------------------------
# 2. sgx group access
# ---------------------------------------------------------------------------
say "Ensuring user '$TARGET_USER' can open /dev/sgx_enclave"
if ! getent group sgx >/dev/null; then
  srun groupadd --system sgx
fi
if ! id -nG "$TARGET_USER" | tr ' ' '\n' | grep -qx sgx; then
  srun usermod -aG sgx "$TARGET_USER"
  echo "    Will add / added '$TARGET_USER' to group 'sgx'."
else
  echo "    '$TARGET_USER' is already in group 'sgx'."
fi

if [[ ! -r /dev/sgx_enclave && ! -w /dev/sgx_enclave ]]; then
  # Device may not be group-owned by sgx on some images; fix with a udev rule.
  if [[ "$(stat -c '%G' /dev/sgx_enclave)" != "sgx" ]]; then
    echo "    /dev/sgx_enclave is not group 'sgx'; installing udev rule."
    rule='KERNEL=="sgx_enclave", GROUP="sgx", MODE="0660"'
    if (( DRY_RUN )); then
      echo "    would write /etc/udev/rules.d/60-sgx.rules: $rule"
    else
      echo "$rule" | sudo tee /etc/udev/rules.d/60-sgx.rules >/dev/null
      sudo udevadm control --reload-rules
      sudo udevadm trigger --subsystem-match=misc
    fi
  fi
fi

# ---------------------------------------------------------------------------
# 3. Host build dependencies (clang + glibc headers for the SGX target)
# ---------------------------------------------------------------------------
say "Installing host build dependencies"
APT_PKGS=(build-essential clang libc6-dev pkg-config libssl-dev protobuf-compiler)
missing=()
for pkg in "${APT_PKGS[@]}"; do
  dpkg -s "$pkg" >/dev/null 2>&1 || missing+=("$pkg")
done
if (( ${#missing[@]} )); then
  srun apt-get update
  srun apt-get install -y "${missing[@]}"
else
  echo "    All apt packages already installed: ${APT_PKGS[*]}"
fi

# ---------------------------------------------------------------------------
# 4. Rust nightly toolchain + Fortanix EDP target
# ---------------------------------------------------------------------------
say "Installing Rust toolchain $SGX_TOOLCHAIN with $SGX_TARGET"
if ! command -v rustup >/dev/null 2>&1; then
  echo "ERROR: rustup not found; install Rust via https://rustup.rs first." >&2
  exit 1
fi
run rustup toolchain install "$SGX_TOOLCHAIN" --target "$SGX_TARGET"

# ---------------------------------------------------------------------------
# 5. Fortanix EDP tools (ftxsgx-runner*, ftxsgx-elf2sgxs, sgxs-sign, sgx-detect)
# ---------------------------------------------------------------------------
say "Installing fortanix-sgx-tools and sgxs-tools"
need_edp=0
for bin in ftxsgx-runner-cargo ftxsgx-runner ftxsgx-elf2sgxs sgxs-sign sgx-detect; do
  command -v "$bin" >/dev/null 2>&1 || need_edp=1
done
if (( need_edp )); then
  run cargo install fortanix-sgx-tools sgxs-tools
else
  echo "    Already installed."
fi

# ---------------------------------------------------------------------------
# 6. Repo tooling (provekit-cli 1.0.3 pinned in mise.toml)
# ---------------------------------------------------------------------------
say "Installing pinned project tools (provekit-cli 1.0.3)"
if command -v mise >/dev/null 2>&1; then
  ( cd "$REPO_ROOT" && run mise install )
elif ! command -v provekit-cli >/dev/null 2>&1; then
  run cargo install provekit-cli --version '=1.0.3' --locked
else
  echo "    provekit-cli already on PATH."
fi

# ---------------------------------------------------------------------------
# 7. Verify SGX setup
# ---------------------------------------------------------------------------
say "Verifying SGX setup"
if command -v sgx-detect >/dev/null 2>&1; then
  if id -nG | tr ' ' '\n' | grep -qx sgx; then
    run sgx-detect || true
  else
    echo "    New group membership is not active in this shell yet."
    echo "    To check now:  sg sgx -c \"$(command -v sgx-detect)\""
    echo "    Or log out/in (or 'newgrp sgx') and run: sgx-detect"
    if (( ! DRY_RUN )); then
      sg sgx -c "$(command -v sgx-detect)" || true
    fi
  fi
else
  if (( DRY_RUN )); then
    echo "    (would run sgx-detect after install)"
  else
    echo "    sgx-detect not found (install failed?); skipping."
  fi
fi

cat <<'EOF'

===========================================================================
Setup done. Next steps
===========================================================================
1. If you were just added to the 'sgx' group, start a new login session
   (or run `newgrp sgx`) so /dev/sgx_enclave is readable.

2. Run the host-side sealed-state storage shim (one terminal):
     cargo run -p sgx-app --bin storage-shim -- --file .sgx-sealed-state

3. Build + launch sgx-app in an enclave on hardware (another terminal):
     mise run build:sgx
     mise run run:sgx -- --listen 0.0.0.0:8080 --storage 127.0.0.1:9100
   `run:sgx` uses ftxsgx-runner-cargo with a fresh signer and the enclave
   layout from [package.metadata.fortanix-sgx] in sgx-app/Cargo.toml.

4. For a persistent signed production enclave (after `mise run build:sgx`):
     ELF=target/x86_64-fortanix-unknown-sgx/release/sgx-app
     ftxsgx-elf2sgxs "$ELF" --heap-size 0x10000000 --stack-size 0x800000 --threads 4
     openssl genrsa -3 3072 > enclave-signing-key.pem   # once; keep it safe
     sgxs-sign --key enclave-signing-key.pem "$ELF.sgxs" "$ELF.sig"
     ftxsgx-runner "$ELF.sgxs" --listen 0.0.0.0:8080 --storage 127.0.0.1:9100
   Note: MRENCLAVE is bound to the signed binary, so any rebuild changes the
   enclave's signing identity and invalidates the old sealed state.

5. Proof-backed SGX tests:
     mise run test:sgx:provekit   # host build with mock SGX backend
     mise run test:sgx:enclave    # real SGX enclave (needs the setup above)

   Optional (contract/UltraHonk e2e, not needed for sgx-app):
     bbup -v 6.0.0
     cd algorand && pnpm install
     algokit localnet start
===========================================================================
EOF
