use {
    anyhow::{bail, Context, Result},
    proving::{expected_public_inputs, format_field_elements, Artifacts, Backend, Package},
    std::{
        fs,
        panic::{catch_unwind, resume_unwind, AssertUnwindSafe},
        path::{Path, PathBuf},
        sync::{
            atomic::{AtomicU64, Ordering},
            Mutex,
        },
    },
    toml::Value as TomlValue,
};

mod verifier;

pub use {
    proving::{repo_root, BackendKind, ToolchainStatus},
    verifier::{
        ContractStatus, ContractVerifier, NativeVerifier, Receipt, Verifier, VerifierKind,
        VerifyError,
    },
};

static SERIAL: Mutex<()> = Mutex::new(());
static RUN_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Serialize the heavy proving tests without requiring `--test-threads=1`.
pub fn serialized<T>(f: impl FnOnce() -> T) -> T {
    let _guard = SERIAL
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    f()
}

/// An isolated output directory under `target/e2e`, removed on success and
/// kept for inspection on failure.
pub struct RunDir {
    path: PathBuf,
    keep: bool,
}

impl RunDir {
    pub fn new(name: &str) -> Result<Self> {
        let base = repo_root()?.join("target/e2e");
        fs::create_dir_all(&base)
            .map_err(|error| anyhow::anyhow!("creating {}: {error}", base.display()))?;

        let id = RUN_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = base.join(format!("{name}-{}-{id}", std::process::id()));
        fs::create_dir_all(&path)
            .map_err(|error| anyhow::anyhow!("creating {}: {error}", path.display()))?;

        Ok(Self { path, keep: false })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn keep(mut self) -> PathBuf {
        self.keep = true;
        self.path.clone()
    }
}

impl Drop for RunDir {
    fn drop(&mut self) {
        if !self.keep {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

/// Run `f` in an isolated directory, keeping the artifacts if it fails or panics.
pub fn with_run_dir<T>(name: &str, f: impl FnOnce(&Path) -> Result<T>) -> Result<T> {
    let run_dir = RunDir::new(name)?;
    let result = catch_unwind(AssertUnwindSafe(|| f(run_dir.path())));

    match result {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(error)) => {
            let kept = run_dir.keep();
            eprintln!("e2e artifacts kept at {}", kept.display());
            Err(error)
        }
        Err(payload) => {
            let kept = run_dir.keep();
            eprintln!("e2e artifacts kept at {}", kept.display());
            resume_unwind(payload)
        }
    }
}

/// Check the toolchain without failing when the binaries are absent.
pub fn preflight(kind: BackendKind) -> Result<ToolchainStatus> {
    Ok(Backend::from_kind(kind)?.check())
}

/// Return a checked backend, failing if a required binary is missing or
/// mis-versioned.
pub fn ensure_toolchain(kind: BackendKind) -> Result<()> {
    Backend::from_kind(kind)?.ensure_toolchain()
}

/// Check every prerequisite for the on-chain contract verifier.
pub fn contract_preflight() -> ContractStatus {
    match ContractVerifier::discover() {
        Ok(verifier) => verifier.check(),
        Err(status) => status,
    }
}

/// Return an error unless the on-chain contract verifier is ready.
pub fn ensure_contract() -> Result<()> {
    let status = contract_preflight();
    if status.is_ready() {
        Ok(())
    } else {
        Err(anyhow::anyhow!("{status}"))
    }
}

fn backend_for(kind: BackendKind, out_dir: &Path) -> Result<Backend> {
    let backend = Backend::from_kind(kind)?;
    backend.ensure_toolchain()?;
    Ok(backend.with_out_dir(out_dir.to_path_buf()))
}

/// Build, prove, verify, and check the public-input layout for one circuit.
pub fn positive(kind: BackendKind, package_name: &str) -> Result<()> {
    positive_with(kind, package_name, &[&NativeVerifier::new(kind)])
}

/// Build, prove, check the public-input layout, and verify with every verifier.
pub fn positive_with(
    kind: BackendKind,
    package_name: &str,
    verifiers: &[&dyn Verifier],
) -> Result<()> {
    with_run_dir(&format!("{kind}-{package_name}"), |out_dir| {
        let backend = backend_for(kind, out_dir)?;
        let package = backend.find_package(package_name)?;

        let artifacts = backend.prove(&package, None)?;
        assert_public_inputs(&package, &artifacts, &backend)?;

        let receipts = expect_accepted(verifiers, &artifacts, "proof")?;
        for (verifier, receipt) in verifiers.iter().zip(receipts) {
            if verifier.kind() == VerifierKind::Contract {
                match receipt.round {
                    Some(round) if round > 0 => {}
                    Some(round) => bail!(
                        "contract verifier returned confirmed round {round} for {package_name}"
                    ),
                    None => {
                        bail!("contract verifier returned no confirmed round for {package_name}")
                    }
                }
            }
        }

        Ok(())
    })
}

/// Prove a circuit, then check that a tampered proof is rejected.
pub fn tampered_proof(kind: BackendKind, package_name: &str) -> Result<()> {
    negative_with(
        kind,
        package_name,
        "tampered-proof",
        &[&NativeVerifier::new(kind)],
        None,
        "tampered proof",
        |backend, artifacts, _out_dir| {
            if let Backend::ProveKit(backend) = backend {
                return backend.tamper_proof(artifacts);
            }
            let tampered = tamper_file(&artifacts.proof, "proof.tampered")?;
            Ok(Artifacts {
                proof: tampered,
                ..artifacts.clone()
            })
        },
    )
}

/// Prove a circuit, then check that a tampered public-input file is rejected.
pub fn tampered_public_inputs(kind: BackendKind, package_name: &str) -> Result<()> {
    negative_with(
        kind,
        package_name,
        "tampered-public-inputs",
        &[&NativeVerifier::new(kind)],
        None,
        "tampered public inputs",
        |backend, artifacts, _out_dir| backend.tamper_public_inputs(artifacts),
    )
}

/// Prove a circuit, then check that a tampered verification key is rejected.
pub fn tampered_vk(kind: BackendKind, package_name: &str) -> Result<()> {
    negative_with(
        kind,
        package_name,
        "tampered-vk",
        &[&NativeVerifier::new(kind)],
        None,
        "tampered verification key",
        |backend, artifacts, _out_dir| {
            if let Backend::ProveKit(backend) = backend {
                return backend.tamper_vk(artifacts);
            }
            let tampered = tamper_file(&artifacts.vk, "verifier.tampered")?;
            Ok(Artifacts {
                vk: tampered,
                ..artifacts.clone()
            })
        },
    )
}

/// Prove a circuit, then check that every verifier rejects a proof with a
/// bit flipped in the W1 commitment (proof field element 10).
pub fn tampered_proof_with(
    kind: BackendKind,
    package_name: &str,
    verifiers: &[&dyn Verifier],
    expected_contract_reason: &str,
) -> Result<()> {
    negative_with(
        kind,
        package_name,
        "contract-tampered-proof",
        verifiers,
        Some(expected_contract_reason),
        "tampered proof",
        |_backend, artifacts, _out_dir| {
            let tampered = tamper_field_element(&artifacts.proof, 10, "proof.tampered")?;
            Ok(Artifacts {
                proof: tampered,
                ..artifacts.clone()
            })
        },
    )
}

/// Prove a circuit, then check that every verifier rejects a public-input file
/// with a bit flipped in its first field element.
pub fn tampered_public_inputs_with(
    kind: BackendKind,
    package_name: &str,
    verifiers: &[&dyn Verifier],
    expected_contract_reason: &str,
) -> Result<()> {
    negative_with(
        kind,
        package_name,
        "contract-tampered-public-inputs",
        verifiers,
        Some(expected_contract_reason),
        "tampered public inputs",
        |_backend, artifacts, _out_dir| {
            let public_inputs = artifacts
                .public_inputs
                .as_deref()
                .context("UltraHonk artifacts have no public-input file")?;
            let tampered = tamper_field_element(public_inputs, 0, "public_inputs.tampered")?;
            Ok(Artifacts {
                public_inputs: Some(tampered),
                ..artifacts.clone()
            })
        },
    )
}

/// Prove a circuit, then check that every verifier rejects a verification key
/// with a bit flipped in its first commitment.
pub fn mutated_vk_with(
    kind: BackendKind,
    package_name: &str,
    verifiers: &[&dyn Verifier],
    expected_contract_reason: &str,
) -> Result<()> {
    negative_with(
        kind,
        package_name,
        "contract-mutated-vk",
        verifiers,
        Some(expected_contract_reason),
        "mutated verification key",
        |_backend, artifacts, _out_dir| {
            let tampered = tamper_vk_commitment(&artifacts.vk, "verifier.tampered")?;
            Ok(Artifacts {
                vk: tampered,
                ..artifacts.clone()
            })
        },
    )
}

/// Prove a circuit, then check that every verifier rejects its proof under a
/// different circuit's verification key.
pub fn wrong_vk_with(
    kind: BackendKind,
    package_name: &str,
    wrong_package_name: &str,
    verifiers: &[&dyn Verifier],
    expected_contract_reason: &str,
) -> Result<()> {
    negative_with(
        kind,
        package_name,
        &format!("wrong-vk-{wrong_package_name}"),
        verifiers,
        Some(expected_contract_reason),
        "wrong verification key",
        |backend, artifacts, _out_dir| {
            let wrong_package = backend.find_package(wrong_package_name)?;
            let prepared = backend.prepare(&wrong_package, None)?;
            Ok(Artifacts {
                vk: prepared.vk,
                ..artifacts.clone()
            })
        },
    )
}

/// A spend whose input and output amounts do not balance.
pub fn invalid_spend_witness(kind: BackendKind) -> Result<()> {
    invalid_witness(
        kind,
        "spend_2x2",
        witness_error_message(kind, "input and output values do not balance"),
        |witness| {
            witness
                .as_table_mut()
                .context("witness is not a table")?
                .insert("fee".to_string(), TomlValue::Integer(6));
            Ok(())
        },
    )
}

/// A deposit whose public amount does not match the note commitment.
pub fn invalid_deposit_witness(kind: BackendKind) -> Result<()> {
    invalid_witness(
        kind,
        "deposit",
        witness_error_message(kind, "deposit amount mismatch"),
        |witness| {
            witness
                .as_table_mut()
                .context("witness is not a table")?
                .insert("deposit_amount".to_string(), TomlValue::Integer(26));
            Ok(())
        },
    )
}

/// UltraHonk's `nargo execute` prints the Noir assertion message. ProveKit's
/// witness generator currently only surfaces the generic assertion failure.
fn witness_error_message(kind: BackendKind, noir_message: &str) -> &str {
    match kind {
        BackendKind::UltraHonk => noir_message,
        BackendKind::ProveKit => "Failed assertion",
    }
}

/// Copy a circuit's witness to a temporary TOML, mutate it, and require the
/// backend to reject it.
pub fn invalid_witness(
    kind: BackendKind,
    package_name: &str,
    expected_message: &str,
    mutation: impl FnOnce(&mut TomlValue) -> Result<()>,
) -> Result<()> {
    with_run_dir(
        &format!("{kind}-{package_name}-invalid-witness"),
        |out_dir| {
            let backend = backend_for(kind, out_dir)?;
            let package = backend.find_package(package_name)?;

            let source = package.prover_toml();
            let text = fs::read_to_string(&source)
                .with_context(|| format!("reading {}", source.display()))?;
            let mut witness: TomlValue =
                toml::from_str(&text).with_context(|| format!("parsing {}", source.display()))?;
            mutation(&mut witness)?;

            let invalid = out_dir.join("invalid.toml");
            fs::write(&invalid, toml::to_string(&witness)?)
                .with_context(|| format!("writing {}", invalid.display()))?;

            match backend.prove(&package, Some(&invalid)) {
                Ok(_) => bail!("invalid witness for {package_name} was accepted"),
                Err(error) => {
                    let raised = format!("{error:#}");
                    if !raised.contains(expected_message) {
                        bail!(
                            "invalid witness failed for the wrong reason; expected {expected_message:?}:\n{raised}"
                        );
                    }
                    Ok(())
                }
            }
        },
    )
}

fn proved(
    kind: BackendKind,
    package_name: &str,
    out_dir: &Path,
) -> Result<(Backend, Package, Artifacts)> {
    let backend = backend_for(kind, out_dir)?;
    let package = backend.find_package(package_name)?;
    let artifacts = backend.prove(&package, None)?;
    backend.verify(&artifacts)?;
    Ok((backend, package, artifacts))
}

fn negative_with(
    kind: BackendKind,
    package_name: &str,
    run_name: &str,
    verifiers: &[&dyn Verifier],
    expected_contract_reason: Option<&str>,
    what: &str,
    mutate: impl FnOnce(&Backend, &Artifacts, &Path) -> Result<Artifacts>,
) -> Result<()> {
    with_run_dir(&format!("{kind}-{package_name}-{run_name}"), |out_dir| {
        let (backend, _package, artifacts) = proved(kind, package_name, out_dir)?;
        let tampered = mutate(&backend, &artifacts, out_dir)?;
        expect_rejected(verifiers, &tampered, expected_contract_reason, what)
    })
}

fn expect_accepted(
    verifiers: &[&dyn Verifier],
    artifacts: &Artifacts,
    what: &str,
) -> Result<Vec<Receipt>> {
    let mut receipts = Vec::with_capacity(verifiers.len());

    for verifier in verifiers {
        match verifier.verify(artifacts) {
            Ok(receipt) => receipts.push(receipt),
            Err(VerifyError::Rejected { reason }) => {
                bail!("{what} was rejected by {}: {reason}", verifier.kind())
            }
            Err(VerifyError::Infrastructure { message }) => {
                bail!(
                    "{what}: {} infrastructure failure: {message}",
                    verifier.kind()
                )
            }
        }
    }

    Ok(receipts)
}

fn expect_rejected(
    verifiers: &[&dyn Verifier],
    artifacts: &Artifacts,
    expected_contract_reason: Option<&str>,
    what: &str,
) -> Result<()> {
    for verifier in verifiers {
        match verifier.verify(artifacts) {
            Ok(_) => bail!("{what} was accepted by {}", verifier.kind()),
            Err(VerifyError::Rejected { reason }) => {
                if verifier.kind() == VerifierKind::Contract {
                    let expected = expected_contract_reason
                        .context("contract rejection has no expected reason")?;
                    if !reason.contains(expected) {
                        bail!(
                            "{what} was rejected by {} for the wrong reason; expected {expected:?}: {reason}",
                            verifier.kind()
                        );
                    }
                }
            }
            Err(VerifyError::Infrastructure { message }) => {
                bail!(
                    "{what}: {} infrastructure failure: {message}",
                    verifier.kind()
                )
            }
        }
    }

    Ok(())
}

fn tamper_file(path: &Path, new_name: &str) -> Result<PathBuf> {
    let mut bytes =
        fs::read(path).map_err(|error| anyhow::anyhow!("reading {}: {error}", path.display()))?;
    if bytes.is_empty() {
        bail!("cannot tamper with empty file {}", path.display());
    }

    let index = bytes.len() / 2;
    bytes[index] ^= 0x01;

    write_tampered(path, new_name, &bytes)
}

fn tamper_field_element(path: &Path, element_index: usize, new_name: &str) -> Result<PathBuf> {
    let mut bytes =
        fs::read(path).map_err(|error| anyhow::anyhow!("reading {}: {error}", path.display()))?;
    let offset = element_index
        .checked_mul(32)
        .context("field element index overflow")?;
    let end = offset
        .checked_add(32)
        .context("field element index overflow")?;
    if end > bytes.len() {
        bail!(
            "{} has {} bytes, too short for field element {element_index}",
            path.display(),
            bytes.len()
        );
    }

    bytes[end - 1] ^= 0x01;

    write_tampered(path, new_name, &bytes)
}

fn tamper_vk_commitment(path: &Path, new_name: &str) -> Result<PathBuf> {
    let mut bytes =
        fs::read(path).map_err(|error| anyhow::anyhow!("reading {}: {error}", path.display()))?;
    // Three 32-byte header field elements, then the first commitment's x
    // coordinate.
    let offset = 3 * 32 + 31;
    if offset >= bytes.len() {
        bail!(
            "{} has {} bytes, too short for a verification key commitment",
            path.display(),
            bytes.len()
        );
    }

    bytes[offset] ^= 0x01;

    write_tampered(path, new_name, &bytes)
}

fn write_tampered(path: &Path, new_name: &str, bytes: &[u8]) -> Result<PathBuf> {
    let name = match path.extension().and_then(|extension| extension.to_str()) {
        Some(extension) => format!("{new_name}.{extension}"),
        None => new_name.to_string(),
    };
    let out = path.with_file_name(name);
    fs::write(&out, bytes)
        .map_err(|error| anyhow::anyhow!("writing {}: {error}", out.display()))?;
    Ok(out)
}

/// Compare the backend's public inputs with the ACIR ABI and the witness TOML.
pub fn assert_public_inputs(
    package: &Package,
    artifacts: &Artifacts,
    backend: &Backend,
) -> Result<()> {
    let expected = expected_public_inputs(&package.prover_toml(), &artifacts.acir)?;
    let actual = backend.public_inputs(artifacts)?;

    if actual == expected {
        return Ok(());
    }

    let mismatch = actual
        .iter()
        .zip(&expected)
        .position(|(actual, expected)| actual != expected);

    bail!(
        "public inputs mismatch for {} ({} expected, {} actual, first mismatch at {:?})\nexpected: {}\nactual:   {}",
        package.name,
        expected.len(),
        actual.len(),
        mismatch,
        format_field_elements(&expected),
        format_field_elements(&actual),
    )
}
