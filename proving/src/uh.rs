use {
    crate::{artifacts::Artifacts, public_inputs::read_public_inputs, toolchain::ToolchainStatus},
    anyhow::{bail, Result},
    std::path::{Path, PathBuf},
    ultrahonk::{Package, Pipeline},
};

/// UltraHonk backend backed by the existing `ultrahonk` pipeline.
#[derive(Debug, Clone)]
pub struct UltraHonkBackend {
    pipeline: ultrahonk::Pipeline,
}

impl UltraHonkBackend {
    pub fn from_env() -> Result<Self> {
        Ok(Self {
            pipeline: Pipeline::from_env()?,
        })
    }

    pub fn with_out_dir(mut self, out_dir: std::path::PathBuf) -> Self {
        self.pipeline = self.pipeline.with_out_dir(out_dir);
        self
    }

    pub fn circuit_dir(&self) -> &Path {
        &self.pipeline.circuit_dir
    }

    pub fn check(&self) -> ToolchainStatus {
        ToolchainStatus::from_ultrahonk(self.pipeline.toolchain.check())
    }

    pub fn artifacts(&self, package: &Package) -> Artifacts {
        let artifacts = self.pipeline.artifacts(package);
        Artifacts {
            package: package.name.clone(),
            acir: artifacts.acir,
            witness: artifacts.witness,
            vk: artifacts.vk,
            proof: artifacts.proof,
            public_inputs: Some(artifacts.public_inputs),
            prover_key: None,
        }
    }

    /// Compile the package and write the verification key.
    ///
    /// This is the expensive setup step that is not part of the timed proving
    /// benchmark.
    pub fn prepare(&self, package: &Package, _input: Option<&Path>) -> Result<Artifacts> {
        self.pipeline.compile(package)?;
        self.pipeline.write_vk(package)?;
        Ok(self.artifacts(package))
    }

    /// Execute the witness and prove with the prepared ACIR artifact and key.
    pub fn prove_prepared(&self, package: &Package, input: Option<&Path>) -> Result<Artifacts> {
        self.pipeline.execute(package, input)?;
        self.pipeline.prove_only(package)?;
        Ok(self.artifacts_for_input(package, input))
    }

    pub fn prove(&self, package: &Package, input: Option<&Path>) -> Result<Artifacts> {
        self.prepare(package, input)?;
        self.prove_prepared(package, input)
    }

    fn artifacts_for_input(&self, package: &Package, input: Option<&Path>) -> Artifacts {
        let mut artifacts = self.artifacts(package);
        if let Some(input) = input {
            artifacts.witness = input.to_path_buf();
        }
        artifacts
    }

    pub fn verify(&self, artifacts: &Artifacts) -> Result<()> {
        let public_inputs = artifacts
            .public_inputs
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("UltraHonk artifacts have no public-input file"))?;
        self.pipeline
            .verify_paths(&artifacts.vk, &artifacts.proof, public_inputs)
    }

    pub fn public_inputs(&self, artifacts: &Artifacts) -> Result<Vec<[u8; 32]>> {
        let public_inputs = artifacts
            .public_inputs
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("UltraHonk artifacts have no public-input file"))?;
        read_public_inputs(public_inputs)
    }

    pub fn tamper_public_inputs(&self, artifacts: &Artifacts) -> Result<Artifacts> {
        let public_inputs = artifacts
            .public_inputs
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("UltraHonk artifacts have no public-input file"))?;
        let tampered = tamper_file(public_inputs, "public_inputs.tampered")?;
        Ok(Artifacts {
            public_inputs: Some(tampered),
            ..artifacts.clone()
        })
    }
}

fn tamper_file(path: &Path, new_name: &str) -> Result<PathBuf> {
    let mut bytes = std::fs::read(path)
        .map_err(|error| anyhow::anyhow!("reading {}: {error}", path.display()))?;
    if bytes.is_empty() {
        bail!("cannot tamper with empty file {}", path.display());
    }
    let index = bytes.len() / 2;
    bytes[index] ^= 0x01;
    let out = path.with_file_name(new_name);
    std::fs::write(&out, bytes)
        .map_err(|error| anyhow::anyhow!("writing {}: {error}", out.display()))?;
    Ok(out)
}
