use {
    crate::{artifacts::Artifacts, pk::ProveKitBackend, uh::UltraHonkBackend},
    anyhow::{bail, Context, Result},
    std::{env, fmt, path::Path},
    ultrahonk::Package,
};

/// The proving system used to build and verify proofs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendKind {
    UltraHonk,
    ProveKit,
}

impl BackendKind {
    pub const ALL: [BackendKind; 2] = [Self::UltraHonk, Self::ProveKit];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UltraHonk => "ultrahonk",
            Self::ProveKit => "provekit",
        }
    }

    /// Read `PROVING_BACKEND`, defaulting to UltraHonk.
    pub fn from_env() -> Result<Self> {
        match env::var("PROVING_BACKEND") {
            Ok(value) => value
                .parse()
                .with_context(|| format!("invalid PROVING_BACKEND={value:?}")),
            Err(env::VarError::NotPresent) => Ok(Self::UltraHonk),
            Err(error) => Err(error).context("reading PROVING_BACKEND"),
        }
    }
}

impl std::str::FromStr for BackendKind {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "ultrahonk" | "ultra-honk" | "uh" => Ok(Self::UltraHonk),
            "provekit" | "prove-kit" | "pk" => Ok(Self::ProveKit),
            other => {
                bail!("unknown proving backend {other:?}; expected one of: ultrahonk, provekit")
            }
        }
    }
}

impl fmt::Display for BackendKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A unified proving backend. Both variants expose the same prove, verify, and
/// public-input operations so tests and applications can switch backends with a
/// single value.
#[derive(Debug, Clone)]
pub enum Backend {
    UltraHonk(UltraHonkBackend),
    ProveKit(ProveKitBackend),
}

impl Backend {
    pub fn from_kind(kind: BackendKind) -> anyhow::Result<Self> {
        match kind {
            BackendKind::UltraHonk => Ok(Self::UltraHonk(UltraHonkBackend::from_env()?)),
            BackendKind::ProveKit => Ok(Self::ProveKit(ProveKitBackend::from_env()?)),
        }
    }

    pub fn from_env() -> anyhow::Result<Self> {
        Self::from_kind(BackendKind::from_env()?)
    }

    pub fn kind(&self) -> BackendKind {
        match self {
            Self::UltraHonk(_) => BackendKind::UltraHonk,
            Self::ProveKit(_) => BackendKind::ProveKit,
        }
    }

    pub fn name(&self) -> &'static str {
        self.kind().as_str()
    }

    pub fn with_out_dir(self, out_dir: std::path::PathBuf) -> Self {
        match self {
            Self::UltraHonk(backend) => Self::UltraHonk(backend.with_out_dir(out_dir)),
            Self::ProveKit(backend) => Self::ProveKit(backend.with_out_dir(out_dir)),
        }
    }

    pub fn circuit_dir(&self) -> &std::path::Path {
        match self {
            Self::UltraHonk(backend) => backend.circuit_dir(),
            Self::ProveKit(backend) => backend.circuit_dir(),
        }
    }

    pub fn check(&self) -> crate::ToolchainStatus {
        match self {
            Self::UltraHonk(backend) => backend.check(),
            Self::ProveKit(backend) => backend.check(),
        }
    }

    pub fn ensure_toolchain(&self) -> anyhow::Result<()> {
        let status = self.check();
        if status.is_ready() {
            Ok(())
        } else {
            Err(status.into())
        }
    }

    pub fn discover_packages(&self) -> Result<Vec<Package>> {
        ultrahonk::discover_packages(self.circuit_dir())
    }

    pub fn find_package(&self, name: &str) -> Result<Package> {
        self.discover_packages()?
            .into_iter()
            .find(|package| package.name == name)
            .ok_or_else(|| anyhow::anyhow!("unknown package '{name}'"))
    }

    pub fn artifacts(&self, package: &Package) -> Artifacts {
        match self {
            Self::UltraHonk(backend) => backend.artifacts(package),
            Self::ProveKit(backend) => backend.artifacts(package),
        }
    }

    /// Compile the package, execute the witness, and write its keys.
    ///
    /// This setup is intentionally separate from [`prove_prepared`](Self::prove_prepared)
    /// so benchmarks can exclude compilation and key generation from proving time.
    pub fn prepare(&self, package: &Package, input: Option<&Path>) -> anyhow::Result<Artifacts> {
        match self {
            Self::UltraHonk(backend) => backend.prepare(package, input),
            Self::ProveKit(backend) => backend.prepare(package, input),
        }
    }

    /// Prove using artifacts written by [`prepare`](Self::prepare).
    pub fn prove_prepared(
        &self,
        package: &Package,
        input: Option<&Path>,
    ) -> anyhow::Result<Artifacts> {
        match self {
            Self::UltraHonk(backend) => backend.prove_prepared(package, input),
            Self::ProveKit(backend) => backend.prove_prepared(package, input),
        }
    }

    pub fn prove(&self, package: &Package, input: Option<&Path>) -> anyhow::Result<Artifacts> {
        self.prepare(package, input)?;
        self.prove_prepared(package, input)
    }

    pub fn verify(&self, artifacts: &Artifacts) -> anyhow::Result<()> {
        match self {
            Self::UltraHonk(backend) => backend.verify(artifacts),
            Self::ProveKit(backend) => backend.verify(artifacts),
        }
    }

    pub fn public_inputs(&self, artifacts: &Artifacts) -> anyhow::Result<Vec<[u8; 32]>> {
        match self {
            Self::UltraHonk(backend) => backend.public_inputs(artifacts),
            Self::ProveKit(backend) => backend.public_inputs(artifacts),
        }
    }

    pub fn tamper_public_inputs(&self, artifacts: &Artifacts) -> anyhow::Result<Artifacts> {
        match self {
            Self::UltraHonk(backend) => backend.tamper_public_inputs(artifacts),
            Self::ProveKit(backend) => backend.tamper_public_inputs(artifacts),
        }
    }
}
