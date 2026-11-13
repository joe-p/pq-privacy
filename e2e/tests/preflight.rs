use e2e::{preflight, ToolchainStatus};

#[test]
fn ultra_honk_toolchain_preflight() {
    let status = preflight().expect("reading UltraHonk toolchain configuration");

    match &status {
        ToolchainStatus::Ready => {}
        ToolchainStatus::Missing { .. } => {
            eprintln!("skipping UltraHonk e2e preflight: {status}");
        }
        ToolchainStatus::VersionMismatch { .. } => {
            panic!("{status}");
        }
    }
}
