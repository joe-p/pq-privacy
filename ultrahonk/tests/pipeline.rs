#![cfg(unix)]

use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};
use ultrahonk::{Package, Pipeline, Toolchain, VerificationRejected};

static NEXT: AtomicU64 = AtomicU64::new(0);

struct Fixture {
    dir: PathBuf,
    pipeline: Pipeline,
}

impl Fixture {
    fn new(script: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "pq-privacy-pipeline-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();
        let bb = dir.join("bb");
        fs::write(&bb, format!("#!/bin/sh\n{script}\n")).unwrap();
        fs::set_permissions(&bb, fs::Permissions::from_mode(0o700)).unwrap();
        let pipeline = Pipeline::new(
            Toolchain {
                bb,
                nargo: "unused".into(),
                verifier_target: "evm".into(),
            },
            dir.clone(),
            dir.join("out"),
        );
        for name in ["vk", "proof", "public_inputs"] {
            fs::write(dir.join(name), b"fixture").unwrap();
        }
        Self { dir, pipeline }
    }

    fn verify(&self) -> anyhow::Result<()> {
        self.pipeline.verify_paths(
            &self.dir.join("vk"),
            &self.dir.join("proof"),
            &self.dir.join("public_inputs"),
        )
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn explicit_verification_diagnostics_are_rejections() {
    for reason in [
        "Proof verification failed (mem: 7 MiB)",
        "Proof verification failed: invalid proof size. Expected 274, got 238",
        "Deserialized point is not on the curve",
        "  Reason  : OinkVerifier: num_public_inputs mismatch with VK",
    ] {
        let fixture = Fixture::new(&format!("echo '{reason}' >&2\nexit 1"));
        assert!(fixture.verify().unwrap_err().is::<VerificationRejected>());
    }
}

#[test]
fn operational_errors_are_not_rejections() {
    for script in [
        "echo 'Proof verification failed' >&2\nexit 127",
        "echo 'Unable to open file: permission denied' >&2\nexit 1",
        "echo 'unknown verifier failure' >&2\nexit 1",
        "echo 'Proof verification failed to start: permission denied' >&2\nexit 1",
        "echo 'Proof verification failed' >&2\nkill -ABRT $$",
    ] {
        let fixture = Fixture::new(script);
        let error = fixture.verify().unwrap_err();
        assert!(!error.is::<VerificationRejected>(), "{error:#}");
    }
}

#[test]
fn spawn_and_missing_artifact_errors_are_not_rejections() {
    let fixture = Fixture::new("exit 0");
    fs::remove_file(&fixture.pipeline.toolchain.bb).unwrap();
    assert!(!fixture.verify().unwrap_err().is::<VerificationRejected>());
    fs::remove_file(fixture.dir.join("proof")).unwrap();
    assert!(!fixture.verify().unwrap_err().is::<VerificationRejected>());
}

#[test]
fn successful_verifier_is_accepted() {
    assert!(Fixture::new("exit 0").verify().is_ok());
}

#[test]
fn output_directories_isolate_acir_and_witnesses() {
    let fixture = Fixture::new("exit 0");
    let package = Package {
        name: "deposit".into(),
        dir: fixture.dir.clone(),
        manifest: fixture.dir.join("Nargo.toml"),
    };
    let first = fixture.pipeline.artifacts(&package);
    let second_pipeline = fixture
        .pipeline
        .clone()
        .with_out_dir(fixture.dir.join("other"));
    let second = second_pipeline.artifacts(&package);
    assert_ne!(first.acir, second.acir);
    assert_ne!(first.witness, second.witness);
    assert!(first.acir.starts_with(&fixture.pipeline.out_dir));
    assert!(first.witness.starts_with(&fixture.pipeline.out_dir));
}
