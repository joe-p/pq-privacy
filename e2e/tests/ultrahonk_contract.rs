use e2e::{serialized, BackendKind, ContractVerifier, NativeVerifier, Verifier};
use std::process::Command;

const BACKEND: BackendKind = BackendKind::UltraHonk;

struct Verifiers {
    native: NativeVerifier,
    contract: ContractVerifier,
}

impl Verifiers {
    fn new() -> Self {
        Self {
            native: NativeVerifier::new(BACKEND),
            contract: ContractVerifier::discover().unwrap_or_else(|status| panic!("{status}")),
        }
    }

    fn all(&self) -> [&dyn Verifier; 2] {
        [&self.native, &self.contract]
    }
}

#[test]
#[ignore = "requires bb, nargo, Node deps, and LocalNet; run `mise run test:zk:algorand`"]
fn deposit_positive() {
    serialized(|| {
        let verifiers = Verifiers::new();
        e2e::positive_with(BACKEND, "deposit", &verifiers.all())
            .expect("deposit on-chain prove/verify");
    });
}

#[test]
#[ignore = "requires bb, nargo, Node deps, and LocalNet; run `mise run test:zk:algorand`"]
fn deposit_tampered_proof_rejected() {
    serialized(|| {
        let verifiers = Verifiers::new();
        e2e::tampered_proof_with(BACKEND, "deposit", &verifiers.all(), "SumcheckFailed")
            .expect("deposit tampered proof rejection");
    });
}

#[test]
#[ignore = "requires bb, nargo, Node deps, and LocalNet; run `mise run test:zk:algorand`"]
fn deposit_tampered_public_inputs_rejected() {
    serialized(|| {
        let verifiers = Verifiers::new();
        e2e::tampered_public_inputs_with(BACKEND, "deposit", &verifiers.all(), "SumcheckFailed")
            .expect("deposit tampered public-input rejection");
    });
}

#[test]
#[ignore = "requires bb, nargo, Node deps, and LocalNet; run `mise run test:zk:algorand`"]
fn deposit_wrong_vk_rejected() {
    serialized(|| {
        let verifiers = Verifiers::new();
        e2e::wrong_vk_with(
            BACKEND,
            "deposit",
            "spend_2x2",
            &verifiers.all(),
            "ProofLengthWrong",
        )
        .expect("deposit wrong verification-key rejection");
    });
}

#[test]
#[ignore = "requires bb, nargo, Node deps, and LocalNet; run `mise run test:zk:algorand`"]
fn deposit_mutated_vk_rejected() {
    serialized(|| {
        let verifiers = Verifiers::new();
        e2e::mutated_vk_with(BACKEND, "deposit", &verifiers.all(), "SumcheckFailed")
            .expect("deposit mutated verification-key rejection");
    });
}

#[test]
#[ignore = "requires bb, nargo, Node deps, and LocalNet; run `mise run test:zk:algorand`"]
fn spend_positive() {
    serialized(|| {
        let verifiers = Verifiers::new();
        e2e::positive_with(BACKEND, "spend_2x2", &verifiers.all())
            .expect("spend on-chain prove/verify");
    });
}

#[test]
#[ignore = "requires bb, nargo, Node deps, and LocalNet; run `mise run test:zk:algorand`"]
fn spend_tampered_proof_rejected() {
    serialized(|| {
        let verifiers = Verifiers::new();
        e2e::tampered_proof_with(BACKEND, "spend_2x2", &verifiers.all(), "SumcheckFailed")
            .expect("spend tampered proof rejection");
    });
}

#[test]
#[ignore = "requires bb, nargo, Node deps, and LocalNet; run `mise run test:zk:algorand`"]
fn spend_tampered_public_inputs_rejected() {
    serialized(|| {
        let verifiers = Verifiers::new();
        e2e::tampered_public_inputs_with(BACKEND, "spend_2x2", &verifiers.all(), "SumcheckFailed")
            .expect("spend tampered public-input rejection");
    });
}

#[test]
#[ignore = "requires bb, nargo, Node deps, and LocalNet; run `mise run test:zk:algorand`"]
fn spend_wrong_vk_rejected() {
    serialized(|| {
        let verifiers = Verifiers::new();
        e2e::wrong_vk_with(
            BACKEND,
            "spend_2x2",
            "withdraw",
            &verifiers.all(),
            "PublicInputsLengthWrong",
        )
        .expect("spend wrong verification-key rejection");
    });
}

#[test]
#[ignore = "requires bb, nargo, Node deps, and LocalNet; run `mise run test:zk:algorand`"]
fn spend_mutated_vk_rejected() {
    serialized(|| {
        let verifiers = Verifiers::new();
        e2e::mutated_vk_with(BACKEND, "spend_2x2", &verifiers.all(), "SumcheckFailed")
            .expect("spend mutated verification-key rejection");
    });
}

#[test]
#[ignore = "requires bb, nargo, Node deps, and LocalNet; run `mise run test:zk:algorand`"]
fn withdraw_positive() {
    serialized(|| {
        let verifiers = Verifiers::new();
        e2e::positive_with(BACKEND, "withdraw", &verifiers.all())
            .expect("withdraw on-chain prove/verify");
    });
}

#[test]
#[ignore = "requires bb, nargo, Node deps, and LocalNet; run `mise run test:zk:algorand`"]
fn withdraw_tampered_proof_rejected() {
    serialized(|| {
        let verifiers = Verifiers::new();
        e2e::tampered_proof_with(BACKEND, "withdraw", &verifiers.all(), "SumcheckFailed")
            .expect("withdraw tampered proof rejection");
    });
}

#[test]
#[ignore = "requires bb, nargo, Node deps, and LocalNet; run `mise run test:zk:algorand`"]
fn withdraw_tampered_public_inputs_rejected() {
    serialized(|| {
        let verifiers = Verifiers::new();
        e2e::tampered_public_inputs_with(BACKEND, "withdraw", &verifiers.all(), "SumcheckFailed")
            .expect("withdraw tampered public-input rejection");
    });
}

#[test]
#[ignore = "requires bb, nargo, Node deps, and LocalNet; run `mise run test:zk:algorand`"]
fn withdraw_wrong_vk_rejected() {
    serialized(|| {
        let verifiers = Verifiers::new();
        e2e::wrong_vk_with(
            BACKEND,
            "withdraw",
            "deposit",
            &verifiers.all(),
            "ProofLengthWrong",
        )
        .expect("withdraw wrong verification-key rejection");
    });
}

#[test]
#[ignore = "requires bb, nargo, Node deps, and LocalNet; run `mise run test:zk:algorand`"]
fn withdraw_mutated_vk_rejected() {
    serialized(|| {
        let verifiers = Verifiers::new();
        e2e::mutated_vk_with(BACKEND, "withdraw", &verifiers.all(), "SumcheckFailed")
            .expect("withdraw mutated verification-key rejection");
    });
}

/// Prove with the TypeScript SDK, then verify the resulting proof on chain.
///
/// The other contract tests prove with nargo/bb and feed those artifacts to the
/// SDK through `bin/verify-proof.ts`; these prove with bb.js WASM instead.
fn sdk_prove(package_name: &str) -> proving::Artifacts {
    let root = e2e::repo_root().expect("repository root");
    let tsx = root.join("algorand/node_modules/.bin/tsx");
    let script = root.join("algorand/sdk/bin/prove.ts");
    let input = root.join("circuit").join(package_name).join("Prover.toml");
    let out_dir = root.join("target/e2e-sdk").join(package_name);

    let _ = std::fs::remove_dir_all(&out_dir);
    std::fs::create_dir_all(&out_dir).expect("creating SDK output directory");

    let output = Command::new(&tsx)
        .arg(&script)
        .arg(package_name)
        .arg(&input)
        .arg(&out_dir)
        .output()
        .expect("running the SDK prover");
    assert!(
        output.status.success(),
        "SDK prover failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    proving::Artifacts {
        package: package_name.to_string(),
        acir: root.join(format!("algorand/sdk/circuits/{package_name}/artifact.json")),
        witness: input,
        vk: out_dir.join("vk"),
        proof: out_dir.join("proof"),
        public_inputs: Some(out_dir.join("public_inputs")),
        prover_key: None,
    }
}

fn sdk_proof_accepted(package_name: &str) {
    let contract = ContractVerifier::discover().unwrap_or_else(|status| panic!("{status}"));
    let artifacts = sdk_prove(package_name);
    contract
        .verify(&artifacts)
        .unwrap_or_else(|error| panic!("SDK {package_name} proof rejection: {error}"));
}

#[test]
#[ignore = "requires bb, nargo, Node deps, and LocalNet; run `mise run test:zk:algorand`"]
fn sdk_deposit_accepted() {
    serialized(|| sdk_proof_accepted("deposit"));
}

#[test]
#[ignore = "requires bb, nargo, Node deps, and LocalNet; run `mise run test:zk:algorand`"]
fn sdk_spend_accepted() {
    serialized(|| sdk_proof_accepted("spend_2x2"));
}
