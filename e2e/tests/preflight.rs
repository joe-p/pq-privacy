use e2e::{BackendKind, ToolchainStatus};

#[test]
fn ultra_honk_toolchain_preflight() {
    check(BackendKind::UltraHonk);
}

#[test]
fn provekit_toolchain_preflight() {
    check(BackendKind::ProveKit);
}

fn check(kind: BackendKind) {
    let status = e2e::preflight(kind).expect("reading toolchain configuration");

    match &status {
        ToolchainStatus::Ready => {}
        ToolchainStatus::Missing { .. } => {
            eprintln!("skipping {kind} e2e preflight: {status}");
        }
        ToolchainStatus::VersionMismatch { .. } => {
            panic!("{status}");
        }
    }
}
