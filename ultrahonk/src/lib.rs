pub mod packages;
pub mod pipeline;
pub mod toolchain;
mod verification;

pub use packages::{discover_packages, select_packages, Package};
pub use pipeline::{Artifacts, Pipeline};
pub use toolchain::{Toolchain, ToolchainStatus, EXPECTED_BB_VERSION, EXPECTED_NARGO_VERSION};
pub use verification::VerificationRejected;

use {
    anyhow::{Context, Result},
    std::path::{Path, PathBuf},
};

/// Absolute path to the repository root.
///
/// The `ultrahonk` crate lives at `<root>/ultrahonk`, so its manifest
/// directory's parent is the root regardless of the current working directory.
pub fn repo_root() -> Result<PathBuf> {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map(Path::to_path_buf)
        .context("ultrahonk crate is not inside the repository root")
}
