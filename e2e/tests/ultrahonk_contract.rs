use e2e::{serialized, BackendKind, ContractVerifier, NativeVerifier, Verifier};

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
