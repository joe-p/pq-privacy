use {
    crate::{artifacts::Artifacts, toolchain::ToolchainStatus},
    anyhow::{bail, Context, Result},
    ark_ff::{BigInteger, One, PrimeField},
    provekit_common::{
        file::{read, write},
        FieldElement, NoirProof, Prover, Verifier,
    },
    provekit_prover::Prove,
    provekit_verifier::Verify,
    std::{
        env,
        ffi::OsString,
        path::{Path, PathBuf},
        process::Command,
    },
    ultrahonk::{Package, VerificationRejected},
};

/// ProveKit backend backed by the `provekit-cli` toolchain plus the ProveKit
/// Rust prover/verifier crates.
#[derive(Debug, Clone)]
pub struct ProveKitBackend {
    cli: PathBuf,
    circuit_dir: PathBuf,
    out_dir: PathBuf,
}

impl ProveKitBackend {
    pub fn from_env() -> Result<Self> {
        let root = ultrahonk::repo_root()?;
        let circuit_dir = root.join("circuit");
        let out_dir = match env::var_os("OUT_DIR") {
            Some(value) => {
                let path = PathBuf::from(value);
                if path.is_absolute() {
                    path
                } else {
                    env::current_dir()?.join(path)
                }
            }
            None => root.join("artifacts/provekit"),
        };
        let cli = resolve_tool(
            env::var_os("PROVEKIT_CLI_BIN").or_else(|| env::var_os("PROVEKIT_BIN")),
            "provekit-cli",
            home_fallback(".cargo/bin/provekit-cli"),
        );

        Ok(Self {
            cli,
            circuit_dir,
            out_dir,
        })
    }

    pub fn with_out_dir(mut self, out_dir: PathBuf) -> Self {
        self.out_dir = out_dir;
        self
    }

    pub fn circuit_dir(&self) -> &Path {
        &self.circuit_dir
    }

    pub fn check(&self) -> ToolchainStatus {
        match Command::new(&self.cli).arg("help").output() {
            Ok(output) if output.status.success() => ToolchainStatus::Ready,
            Ok(output) => ToolchainStatus::Missing {
                backend: crate::BackendKind::ProveKit,
                tool: "provekit-cli",
                install: format!(
                    "`{} help` failed with {}. Install ProveKit CLI 1.0.3 with:\n\
                     cargo install provekit-cli --version '=1.0.3' --locked",
                    self.cli.display(),
                    output.status
                ),
            },
            Err(error) => ToolchainStatus::Missing {
                backend: crate::BackendKind::ProveKit,
                tool: "provekit-cli",
                install: format!(
                    "Could not run `{} help`: {error}. Install ProveKit CLI 1.0.3 with:\n\
                     cargo install provekit-cli --version '=1.0.3' --locked",
                    self.cli.display()
                ),
            },
        }
    }

    pub fn artifacts(&self, package: &Package) -> Artifacts {
        let out = self.out_dir.join(&package.name);
        Artifacts {
            package: package.name.clone(),
            acir: self
                .out_dir
                .join("target")
                .join(format!("{}.json", package.name)),
            witness: package.prover_toml(),
            vk: out.join("verifier.pkv"),
            proof: out.join("proof.np"),
            public_inputs: None,
            prover_key: Some(out.join("prover.pkp")),
        }
    }

    /// Compile the package and write its ProveKit prover and verifier keys.
    ///
    /// The input witness is not executed during key preparation.
    pub fn prepare(&self, package: &Package, _input: Option<&Path>) -> Result<Artifacts> {
        let artifacts = self.artifacts(package);
        let prover_key = artifacts
            .prover_key
            .as_deref()
            .context("ProveKit artifacts have no prover key")?;
        let out = prover_key
            .parent()
            .context("prover key has no parent directory")?;
        std::fs::create_dir_all(out)
            .with_context(|| format!("creating output directory {}", out.display()))?;

        self.run_cli(&[
            "prepare".to_string(),
            ".".to_string(),
            "--package".to_string(),
            package.name.clone(),
            "--target-dir".to_string(),
            path_arg(&self.out_dir.join("target"))?,
            "-p".to_string(),
            path_arg(prover_key)?,
            "-v".to_string(),
            path_arg(&artifacts.vk)?,
        ])?;

        Ok(artifacts)
    }

    /// Prove with prover keys prepared by [`prepare`](Self::prepare).
    pub fn prove_prepared(&self, package: &Package, input: Option<&Path>) -> Result<Artifacts> {
        let mut artifacts = self.artifacts(package);
        let prover_key = artifacts
            .prover_key
            .as_deref()
            .context("ProveKit artifacts have no prover key")?;
        let witness = input.unwrap_or(artifacts.witness.as_path());

        let prover: Prover = read(prover_key)
            .with_context(|| format!("reading prover key {}", prover_key.display()))?;
        let proof = prover
            .prove_with_toml(witness)
            .with_context(|| format!("proving with {}", witness.display()))?;
        write(&proof, &artifacts.proof)
            .with_context(|| format!("writing proof to {}", artifacts.proof.display()))?;

        artifacts.witness = witness.to_path_buf();
        Ok(artifacts)
    }

    pub fn prove(&self, package: &Package, input: Option<&Path>) -> Result<Artifacts> {
        self.prepare(package, input)?;
        self.prove_prepared(package, input)
    }

    pub fn verify(&self, artifacts: &Artifacts) -> Result<()> {
        for path in [&artifacts.vk, &artifacts.proof] {
            if !path.is_file() {
                bail!("missing artifact {}", path.display());
            }
        }

        let mut verifier: Verifier = read(&artifacts.vk)
            .with_context(|| format!("reading verifier key {}", artifacts.vk.display()))?;
        let proof: NoirProof = read(&artifacts.proof)
            .with_context(|| format!("reading proof {}", artifacts.proof.display()))?;
        verifier
            .verify(&proof)
            .map_err(|error| VerificationRejected::new(format!("{error:#}")).into())
    }

    /// Mutate the decoded transcript so rejection exercises verification, not
    /// compression or postcard decoding.
    pub fn tamper_proof(&self, artifacts: &Artifacts) -> Result<Artifacts> {
        let mut proof: NoirProof = read(&artifacts.proof)?;
        let transcript = &mut proof.whir_r1cs_proof.narg_string;
        let index = transcript.len() / 2;
        let byte = transcript
            .get_mut(index)
            .context("proof has an empty transcript")?;
        *byte ^= 1;
        let path = artifacts.proof.with_file_name("proof.tampered.np");
        write(&proof, &path)?;
        Ok(Artifacts {
            proof: path,
            ..artifacts.clone()
        })
    }

    /// Change the key's transcript binding while keeping it deserializable.
    pub fn tamper_vk(&self, artifacts: &Artifacts) -> Result<Artifacts> {
        let mut verifier: Verifier = read(&artifacts.vk)?;
        let scheme = verifier
            .whir_for_witness
            .as_mut()
            .context("key has no WHIR scheme")?;
        scheme.r1cs_hash[0] ^= 1;
        let path = artifacts.vk.with_file_name("verifier.tampered.pkv");
        write(&verifier, &path)?;
        Ok(Artifacts {
            vk: path,
            ..artifacts.clone()
        })
    }

    pub fn public_inputs(&self, artifacts: &Artifacts) -> Result<Vec<[u8; 32]>> {
        let proof: NoirProof = read(&artifacts.proof)
            .with_context(|| format!("reading proof {}", artifacts.proof.display()))?;
        Ok(proof
            .public_inputs
            .0
            .iter()
            .map(field_element_bytes)
            .collect())
    }

    pub fn tamper_public_inputs(&self, artifacts: &Artifacts) -> Result<Artifacts> {
        let mut proof: NoirProof = read(&artifacts.proof)
            .with_context(|| format!("reading proof {}", artifacts.proof.display()))?;
        let first = proof
            .public_inputs
            .0
            .first_mut()
            .context("cannot tamper with a proof that has no public inputs")?;
        *first += FieldElement::one();

        let tampered = artifacts
            .proof
            .with_file_name("proof.tampered-public-inputs.np");
        write(&proof, &tampered)
            .with_context(|| format!("writing tampered proof to {}", tampered.display()))?;
        Ok(Artifacts {
            proof: tampered,
            ..artifacts.clone()
        })
    }

    fn run_cli(&self, args: &[String]) -> Result<()> {
        let mut command = Command::new(&self.cli);
        command.current_dir(&self.circuit_dir).args(args);
        let display = format!("{command:?}");
        let output = command
            .output()
            .with_context(|| format!("failed to run provekit-cli: {display}"))?;

        if !output.status.success() {
            bail!(
                "provekit-cli command failed: {display}\nstatus: {}\nstdout:\n{}\nstderr:\n{}",
                output.status,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr),
            );
        }
        Ok(())
    }
}

fn field_element_bytes(value: &FieldElement) -> [u8; 32] {
    let bytes = value.into_bigint().to_bytes_be();
    debug_assert!(bytes.len() <= 32);
    let mut element = [0u8; 32];
    element[32 - bytes.len()..].copy_from_slice(&bytes);
    element
}

fn resolve_tool(explicit: Option<OsString>, default: &str, fallback: Option<PathBuf>) -> PathBuf {
    if let Some(value) = explicit {
        return PathBuf::from(value);
    }
    if Command::new(default).arg("help").output().is_ok() {
        return PathBuf::from(default);
    }
    if let Some(fallback) = fallback {
        if fallback.is_file() {
            return fallback;
        }
    }
    PathBuf::from(default)
}

fn home_fallback(relative: &str) -> Option<PathBuf> {
    env::var_os("HOME").map(|home| Path::new(&home).join(relative))
}

fn path_arg(path: &Path) -> Result<String> {
    path.to_str()
        .map(ToOwned::to_owned)
        .with_context(|| format!("path is not valid UTF-8: {}", path.display()))
}
