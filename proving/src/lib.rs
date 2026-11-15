//! Unified prove/verify library for the privacy-pool Noir circuits.
//!
//! Two backends are available:
//!
//! - [`BackendKind::UltraHonk`] uses the [`ultrahonk`] pipeline (`nargo` + `bb`).
//! - [`BackendKind::ProveKit`] uses ProveKit's prover/verifier and the
//!   `provekit-cli` key-preparation command.
//!
//! Both expose the same [`Backend::prove`], [`Backend::verify`], and
//! [`Backend::public_inputs`] API, so callers can select a backend with
//! [`BackendKind`] or the `PROVING_BACKEND` environment variable.

mod artifacts;
mod backend;
mod pk;
mod public_inputs;
mod toolchain;
mod uh;

pub use {
    artifacts::Artifacts,
    backend::{Backend, BackendKind},
    pk::ProveKitBackend,
    public_inputs::{expected_public_inputs, format_field_elements, read_public_inputs},
    toolchain::ToolchainStatus,
    uh::UltraHonkBackend,
    ultrahonk::{discover_packages, repo_root, select_packages, Package, VerificationRejected},
};
