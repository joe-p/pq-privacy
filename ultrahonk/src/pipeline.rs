use {
    anyhow::{bail, Context, Result},
    std::{
        env, fs,
        path::{Path, PathBuf},
        process::{Command, Output},
    },
};

use crate::{
    packages::{self, Package},
    toolchain::Toolchain,
    VerificationRejected,
};

/// Files produced by a successful `prove` run.
#[derive(Debug, Clone)]
pub struct Artifacts {
    pub acir: PathBuf,
    pub witness: PathBuf,
    pub vk: PathBuf,
    pub proof: PathBuf,
    pub public_inputs: PathBuf,
}

/// The shared UltraHonk pipeline used by the CLI and the e2e tests.
#[derive(Debug, Clone)]
pub struct Pipeline {
    pub toolchain: Toolchain,
    pub circuit_dir: PathBuf,
    pub out_dir: PathBuf,
}

impl Pipeline {
    pub fn new(toolchain: Toolchain, circuit_dir: PathBuf, out_dir: PathBuf) -> Self {
        Self {
            toolchain,
            circuit_dir,
            out_dir,
        }
    }

    /// Build a pipeline from the repository layout and the environment.
    ///
    /// `OUT_DIR` is resolved against the current directory when relative. It
    /// defaults to `artifacts/ultrahonk` at the repository root.
    pub fn from_env() -> Result<Self> {
        let root = crate::repo_root()?;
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
            None => root.join("artifacts/ultrahonk"),
        };

        Ok(Self::new(Toolchain::from_env()?, circuit_dir, out_dir))
    }

    pub fn with_out_dir(mut self, out_dir: PathBuf) -> Self {
        self.out_dir = out_dir;
        self
    }

    pub fn discover_packages(&self) -> Result<Vec<Package>> {
        packages::discover_packages(&self.circuit_dir)
    }

    pub fn select_packages(&self, names: &[String]) -> Result<Vec<Package>> {
        let all = self.discover_packages()?;
        packages::select_packages(&all, names)
    }

    /// Paths of all files associated with `package`.
    pub fn artifacts(&self, package: &Package) -> Artifacts {
        let target = self.target_dir();
        let out = self.out_dir.join(&package.name);
        Artifacts {
            acir: target.join(format!("{}.json", package.name)),
            witness: target.join(format!("{}.gz", package.name)),
            vk: out.join("vk"),
            proof: out.join("proof"),
            public_inputs: out.join("public_inputs"),
        }
    }

    /// Keep compiler caches and execution witnesses alongside this run's proofs.
    pub fn target_dir(&self) -> PathBuf {
        self.out_dir.join("target")
    }

    /// Compile the package.
    pub fn compile(&self, package: &Package) -> Result<()> {
        self.run_nargo(&[
            "compile".to_string(),
            "--package".to_string(),
            package.name.clone(),
        ])
    }

    /// Execute a compiled package to generate its witness.
    pub fn execute(&self, package: &Package, input: Option<&Path>) -> Result<()> {
        let mut execute = vec![
            "execute".to_string(),
            "--package".to_string(),
            package.name.clone(),
        ];
        if let Some(input) = input {
            let input = validate_input(input)?;
            execute.push("--prover-name".to_string());
            execute.push(prover_stem(&input)?);
        }
        self.run_nargo(&execute)
    }

    /// Compile the package and execute it to generate the witness.
    pub fn build(&self, package: &Package, input: Option<&Path>) -> Result<()> {
        self.compile(package)?;
        self.execute(package, input)
    }

    /// Write the verification key for a compiled package.
    pub fn write_vk(&self, package: &Package) -> Result<()> {
        let artifacts = self.artifacts(package);
        let out = artifacts
            .vk
            .parent()
            .context("verification key has no parent directory")?;
        fs::create_dir_all(out)
            .with_context(|| format!("creating output directory {}", out.display()))?;

        self.run_bb(&[
            "write_vk".to_string(),
            "--verifier_target".to_string(),
            self.toolchain.verifier_target.clone(),
            "-b".to_string(),
            path_arg(&artifacts.acir)?,
            "-o".to_string(),
            path_arg(out)?,
        ])
    }

    /// Build, write the verification key, and prove.
    pub fn prove(&self, package: &Package, input: Option<&Path>) -> Result<Artifacts> {
        self.build(package, input)?;
        self.write_vk(package)?;
        self.prove_only(package)
    }

    /// Prove using an existing ACIR artifact, witness, and verification key.
    pub fn prove_only(&self, package: &Package) -> Result<Artifacts> {
        let artifacts = self.artifacts(package);
        let out = artifacts
            .proof
            .parent()
            .context("proof has no parent directory")?;

        self.run_bb(&[
            "prove".to_string(),
            "--verifier_target".to_string(),
            self.toolchain.verifier_target.clone(),
            "-b".to_string(),
            path_arg(&artifacts.acir)?,
            "-w".to_string(),
            path_arg(&artifacts.witness)?,
            "-k".to_string(),
            path_arg(&artifacts.vk)?,
            "-o".to_string(),
            path_arg(out)?,
        ])?;

        Ok(artifacts)
    }

    /// Verify the artifacts written for `package`.
    pub fn verify(&self, package: &Package) -> Result<()> {
        let artifacts = self.artifacts(package);
        self.verify_paths(&artifacts.vk, &artifacts.proof, &artifacts.public_inputs)
    }

    /// Verify an explicit verification key, proof, and public-input file.
    ///
    /// This is used by the e2e negative tests to pass tampered artifacts.
    pub fn verify_paths(&self, vk: &Path, proof: &Path, public_inputs: &Path) -> Result<()> {
        for path in [vk, proof, public_inputs] {
            if !path.is_file() {
                bail!("missing artifact {}", path.display());
            }
        }

        let mut command = Command::new(&self.toolchain.bb);
        command.current_dir(&self.circuit_dir).args([
            "verify".to_string(),
            "--verifier_target".to_string(),
            self.toolchain.verifier_target.clone(),
            "-k".to_string(),
            path_arg(vk)?,
            "-p".to_string(),
            path_arg(proof)?,
            "-i".to_string(),
            path_arg(public_inputs)?,
        ]);
        let display = format!("{command:?}");
        let output = command
            .output()
            .with_context(|| format!("running {display}"))?;
        check_verification_output(&output, &display)
    }

    fn run_nargo(&self, args: &[String]) -> Result<()> {
        let mut command = Command::new(&self.toolchain.nargo);
        command
            .current_dir(&self.circuit_dir)
            .arg("--target-dir")
            .arg(self.target_dir())
            .args(args);
        run_output(command, "nargo")
    }

    fn run_bb(&self, args: &[String]) -> Result<()> {
        let mut command = Command::new(&self.toolchain.bb);
        command.current_dir(&self.circuit_dir).args(args);
        run_output(command, "bb")
    }
}

fn run_output(mut command: Command, label: &str) -> Result<()> {
    let display = format!("{command:?}");
    let output = command
        .output()
        .with_context(|| format!("failed to run {label} command: {display}"))?;

    if !output.status.success() {
        bail!(
            "{label} command failed: {display}\nstatus: {}\nstdout:\n{}\nstderr:\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }
    Ok(())
}

/// bb 6.0.0 uses exit code 1 for both rejection and operational errors. Only
/// known verification diagnostics count as rejection; unknown failures and
/// signals must fail the test as infrastructure errors.
fn check_verification_output(output: &Output, command: &str) -> Result<()> {
    if output.status.success() {
        return Ok(());
    }

    let diagnostics = format!(
        "stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let rejected = output.status.code() == Some(1)
        && diagnostics.lines().any(|line| {
            line == "Proof verification failed"
                || line.starts_with("Proof verification failed (mem: ")
                || line.starts_with("Proof verification failed: invalid proof size. ")
                || line == "Deserialized point is not on the curve"
                || line.trim() == "Reason  : OinkVerifier: num_public_inputs mismatch with VK"
        });
    if rejected {
        return Err(VerificationRejected::new(diagnostics).into());
    }

    bail!(
        "bb verification command failed: {command}\nstatus: {}\n{diagnostics}",
        output.status
    )
}

fn validate_input(input: &Path) -> Result<PathBuf> {
    let input = fs::canonicalize(input)
        .with_context(|| format!("reading input witness {}", input.display()))?;
    if input.extension().and_then(|extension| extension.to_str()) != Some("toml") {
        bail!(
            "--input must point to a .toml file, got {}",
            input.display()
        );
    }
    Ok(input)
}

fn prover_stem(input: &Path) -> Result<String> {
    let path = input
        .to_str()
        .context("input witness path is not valid UTF-8")?;
    Ok(path.strip_suffix(".toml").unwrap_or(path).to_string())
}

fn path_arg(path: &Path) -> Result<String> {
    path.to_str()
        .map(ToOwned::to_owned)
        .with_context(|| format!("path is not valid UTF-8: {}", path.display()))
}
