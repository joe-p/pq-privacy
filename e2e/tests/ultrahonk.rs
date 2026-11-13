use e2e::{serialized, BackendKind};

const BACKEND: BackendKind = BackendKind::UltraHonk;

#[test]
#[ignore = "requires bb and nargo; run `mise run test:zk:ultrahonk`"]
fn deposit_prove_verify() {
    serialized(|| e2e::positive(BACKEND, "deposit").expect("deposit prove/verify"));
}

#[test]
#[ignore = "requires bb and nargo; run `mise run test:zk:ultrahonk`"]
fn spend_prove_verify() {
    serialized(|| e2e::positive(BACKEND, "spend_2x2").expect("spend prove/verify"));
}

#[test]
#[ignore = "requires bb and nargo; run `mise run test:zk:ultrahonk`"]
fn withdraw_prove_verify() {
    serialized(|| e2e::positive(BACKEND, "withdraw").expect("withdraw prove/verify"));
}

#[test]
#[ignore = "requires bb and nargo; run `mise run test:zk:ultrahonk`"]
fn deposit_tampered_proof_rejected() {
    serialized(|| e2e::tampered_proof(BACKEND, "deposit").expect("tampered proof rejection"));
}

#[test]
#[ignore = "requires bb and nargo; run `mise run test:zk:ultrahonk`"]
fn deposit_tampered_public_inputs_rejected() {
    serialized(|| {
        e2e::tampered_public_inputs(BACKEND, "deposit").expect("tampered public-input rejection")
    });
}

#[test]
#[ignore = "requires bb and nargo; run `mise run test:zk:ultrahonk`"]
fn deposit_tampered_vk_rejected() {
    serialized(|| {
        e2e::tampered_vk(BACKEND, "deposit").expect("tampered verification-key rejection")
    });
}

#[test]
#[ignore = "requires bb and nargo; run `mise run test:zk:ultrahonk`"]
fn spend_invalid_witness_rejected() {
    serialized(|| e2e::invalid_spend_witness(BACKEND).expect("spend invalid-witness rejection"));
}

#[test]
#[ignore = "requires bb and nargo; run `mise run test:zk:ultrahonk`"]
fn deposit_invalid_witness_rejected() {
    serialized(|| {
        e2e::invalid_deposit_witness(BACKEND).expect("deposit invalid-witness rejection")
    });
}
