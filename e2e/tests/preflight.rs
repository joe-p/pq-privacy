use e2e::{BackendKind, ContractStatus, ToolchainStatus};

#[test]
fn ultra_honk_toolchain_preflight() {
    check(BackendKind::UltraHonk);
}

#[test]
fn provekit_toolchain_preflight() {
    check(BackendKind::ProveKit);
}

#[test]
fn contract_toolchain_preflight() {
    let status = e2e::contract_preflight();
    match &status {
        ContractStatus::Ready => {}
        _ => eprintln!("skipping contract e2e preflight: {status}"),
    }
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
