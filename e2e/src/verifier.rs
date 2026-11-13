use {
    crate::{repo_root, Artifacts, Backend, BackendKind},
    serde_json::Value,
    std::{fmt, path::PathBuf, process::Command},
};

/// Which kind of verifier produced a result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifierKind {
    Native,
    Contract,
}

impl VerifierKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::Contract => "contract",
        }
    }
}

impl fmt::Display for VerifierKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Evidence returned when a verifier accepts a proof.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Receipt {
    /// The confirmed round, when the verifier submits a transaction.
    pub round: Option<u64>,
    /// The verifier address, when the verifier is an on-chain program.
    pub address: Option<String>,
}

/// A verification failure, split so tests can tell a rejected proof from a
/// broken verifier or unavailable node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyError {
    /// The verifier ran and rejected the proof.
    Rejected { reason: String },
    /// The verifier could not run, or the chain/node was unavailable.
    Infrastructure { message: String },
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected { reason } => write!(f, "proof rejected: {reason}"),
            Self::Infrastructure { message } => {
                write!(f, "verification infrastructure failure: {message}")
            }
        }
    }
}

impl std::error::Error for VerifyError {}

/// A proof verifier. Proving remains the job of [`Backend`].
pub trait Verifier {
    fn kind(&self) -> VerifierKind;
    fn verify(&self, artifacts: &Artifacts) -> Result<Receipt, VerifyError>;
}

/// Verify locally with the existing `bb`/ProveKit backend.
#[derive(Debug, Clone)]
pub struct NativeVerifier {
    kind: BackendKind,
}

impl NativeVerifier {
    pub fn new(kind: BackendKind) -> Self {
        Self { kind }
    }
}

impl Verifier for NativeVerifier {
    fn kind(&self) -> VerifierKind {
        VerifierKind::Native
    }

    fn verify(&self, artifacts: &Artifacts) -> Result<Receipt, VerifyError> {
        ensure_files(artifacts)?;

        let backend = Backend::from_kind(self.kind).map_err(infrastructure)?;
        backend.ensure_toolchain().map_err(infrastructure)?;

        native_result(backend.verify(artifacts))
    }
}

fn native_result(result: anyhow::Result<()>) -> Result<Receipt, VerifyError> {
    match result {
        Ok(()) => Ok(Receipt::default()),
        Err(error) if error.is::<proving::VerificationRejected>() => Err(VerifyError::Rejected {
            reason: format!("{error:#}"),
        }),
        Err(error) => Err(infrastructure(format!("{error:#}"))),
    }
}

/// Verify on Algorand by executing the `HonkVerifier` logic sig against LocalNet.
#[derive(Debug, Clone)]
pub struct ContractVerifier {
    tsx: PathBuf,
    script: PathBuf,
}

impl ContractVerifier {
    /// Locate the checked-in CLI and the `tsx` binary.
    ///
    /// The CLI itself checks the contract artifacts and LocalNet.
    pub fn discover() -> Result<Self, ContractStatus> {
        let root = repo_root().map_err(|error| ContractStatus::Unavailable {
            service: "repository".to_string(),
            reason: format!("{error:#}"),
        })?;

        let script = root.join("algorand/bin/verify-proof.ts");
        if !script.is_file() {
            return Err(ContractStatus::Missing {
                tool: "algorand/bin/verify-proof.ts".to_string(),
                install: "restore the contract verification CLI".to_string(),
            });
        }

        let tsx = root.join("algorand/node_modules/.bin/tsx");
        if !tsx.is_file() {
            return Err(ContractStatus::Missing {
                tool: "tsx".to_string(),
                install: "run `pnpm install` in algorand/".to_string(),
            });
        }

        Ok(Self { tsx, script })
    }

    /// Check every prerequisite for contract verification.
    pub fn check(&self) -> ContractStatus {
        if !command_succeeds("node", &["--version"]) {
            return ContractStatus::Missing {
                tool: "node".to_string(),
                install: "install Node 22.11 or newer and ensure it is on PATH".to_string(),
            };
        }

        let output = match Command::new(&self.tsx)
            .arg(&self.script)
            .arg("--preflight")
            .output()
        {
            Ok(output) => output,
            Err(error) => {
                return ContractStatus::Unavailable {
                    service: "tsx".to_string(),
                    reason: format!("{error}"),
                };
            }
        };

        let value = match serde_json::from_slice::<Value>(&output.stdout) {
            Ok(value) => value,
            Err(error) => {
                return ContractStatus::Unavailable {
                    service: "preflight".to_string(),
                    reason: format!(
                        "{error}; stdout: {}; stderr: {}",
                        String::from_utf8_lossy(&output.stdout),
                        String::from_utf8_lossy(&output.stderr),
                    ),
                };
            }
        };

        match value.get("status").and_then(Value::as_str) {
            Some("ready") => ContractStatus::Ready,
            Some("missing") => ContractStatus::Missing {
                tool: value
                    .get("tool")
                    .and_then(Value::as_str)
                    .unwrap_or("contract artifact")
                    .to_string(),
                install: value
                    .get("install")
                    .and_then(Value::as_str)
                    .unwrap_or("run the contract build step")
                    .to_string(),
            },
            Some("unavailable") => ContractStatus::Unavailable {
                service: value
                    .get("service")
                    .and_then(Value::as_str)
                    .unwrap_or("contract service")
                    .to_string(),
                reason: value
                    .get("reason")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown error")
                    .to_string(),
            },
            _ => ContractStatus::Unavailable {
                service: "preflight".to_string(),
                reason: format!("unexpected preflight output: {value}"),
            },
        }
    }
}

impl Verifier for ContractVerifier {
    fn kind(&self) -> VerifierKind {
        VerifierKind::Contract
    }

    fn verify(&self, artifacts: &Artifacts) -> Result<Receipt, VerifyError> {
        ensure_files(artifacts)?;

        let public_inputs =
            artifacts
                .public_inputs
                .as_ref()
                .ok_or_else(|| VerifyError::Infrastructure {
                    message: "contract verification requires a public-input file".to_string(),
                })?;

        let output = Command::new(&self.tsx)
            .arg(&self.script)
            .arg(&artifacts.vk)
            .arg(&artifacts.proof)
            .arg(public_inputs)
            .output()
            .map_err(|error| VerifyError::Infrastructure {
                message: format!("running {}: {error}", self.tsx.display()),
            })?;

        let value = match serde_json::from_slice::<Value>(&output.stdout) {
            Ok(value) => value,
            Err(error) => {
                return Err(VerifyError::Infrastructure {
                    message: format!(
                        "parsing contract verifier output: {error}; stdout: {}; stderr: {}",
                        String::from_utf8_lossy(&output.stdout),
                        String::from_utf8_lossy(&output.stderr),
                    ),
                });
            }
        };

        match (
            output.status.code(),
            value.get("status").and_then(Value::as_str),
        ) {
            (Some(0), Some("accepted")) => {
                let round = value.get("round").and_then(Value::as_u64).ok_or_else(|| {
                    VerifyError::Infrastructure {
                        message: "contract verifier accepted the proof without a confirmed round"
                            .to_string(),
                    }
                })?;
                let address = value
                    .get("address")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned);
                Ok(Receipt {
                    round: Some(round),
                    address,
                })
            }
            (Some(1), Some("rejected")) => {
                let reason = value
                    .get("reason")
                    .and_then(Value::as_str)
                    .unwrap_or("rejected")
                    .to_string();
                Err(VerifyError::Rejected { reason })
            }
            _ => {
                let message = value
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("contract verifier failed");
                Err(VerifyError::Infrastructure {
                    message: format!(
                        "{message}; stdout: {}; stderr: {}",
                        String::from_utf8_lossy(&output.stdout),
                        String::from_utf8_lossy(&output.stderr),
                    ),
                })
            }
        }
    }
}

/// Result of checking the contract verifier's prerequisites.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContractStatus {
    Ready,
    Missing { tool: String, install: String },
    Unavailable { service: String, reason: String },
}

impl ContractStatus {
    pub fn is_ready(&self) -> bool {
        matches!(self, Self::Ready)
    }
}

impl fmt::Display for ContractStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ready => f.write_str("contract verifier ready"),
            Self::Missing { tool, install } => write!(f, "{tool} not found. {install}"),
            Self::Unavailable { service, reason } => {
                write!(f, "{service} is unavailable: {reason}")
            }
        }
    }
}

impl std::error::Error for ContractStatus {}

fn ensure_files(artifacts: &Artifacts) -> Result<(), VerifyError> {
    for (label, path) in [
        ("verification key", Some(&artifacts.vk)),
        ("proof", Some(&artifacts.proof)),
        ("public inputs", artifacts.public_inputs.as_ref()),
    ] {
        if let Some(path) = path {
            if !path.is_file() {
                return Err(VerifyError::Infrastructure {
                    message: format!("missing {label} at {}", path.display()),
                });
            }
        }
    }
    Ok(())
}

fn command_succeeds(program: &str, args: &[&str]) -> bool {
    Command::new(program)
        .args(args)
        .output()
        .map(|output| output.status.success())
        .unwrap_or(false)
}

fn infrastructure(error: impl fmt::Display) -> VerifyError {
    VerifyError::Infrastructure {
        message: error.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_errors_require_explicit_rejection() {
        assert!(native_result(Ok(())).is_ok());
        let rejection = anyhow::Error::new(proving::VerificationRejected::new("invalid proof"))
            .context("backend verification");
        assert!(matches!(
            native_result(Err(rejection)),
            Err(VerifyError::Rejected { .. })
        ));

        for message in [
            "process exited with 127",
            "permission denied",
            "invalid postcard data",
        ] {
            assert!(matches!(
                native_result(Err(anyhow::anyhow!(message))),
                Err(VerifyError::Infrastructure { .. })
            ));
        }
    }
}
