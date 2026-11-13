use {
    anyhow::Result,
    std::{
        env,
        ffi::OsString,
        path::{Path, PathBuf},
        process::Command,
    },
};

pub const EXPECTED_BB_VERSION: &str = "6.0.0";
pub const EXPECTED_NARGO_VERSION: &str = "1.0.0";

/// The external tools the UltraHonk pipeline shells out to.
#[derive(Debug, Clone)]
pub struct Toolchain {
    pub bb: PathBuf,
    pub nargo: PathBuf,
    pub verifier_target: String,
}

/// Result of checking the external tools before a pipeline run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolchainStatus {
    Ready,
    Missing {
        tool: &'static str,
        install: &'static str,
    },
    VersionMismatch {
        tool: &'static str,
        expected: &'static str,
        found: String,
    },
}

impl ToolchainStatus {
    pub fn is_ready(&self) -> bool {
        matches!(self, Self::Ready)
    }
}

impl std::fmt::Display for ToolchainStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ready => write!(f, "UltraHonk toolchain ready"),
            Self::Missing { tool, install } => {
                write!(f, "{tool} not found. {install}")
            }
            Self::VersionMismatch {
                tool,
                expected,
                found,
            } => write!(
                f,
                "{tool} version {found} found, but {expected} is required. \
                 Install {expected} or set ULTRAHONK_ALLOW_UNPINNED=1 to bypass the version check."
            ),
        }
    }
}

impl std::error::Error for ToolchainStatus {}

impl Toolchain {
    /// Resolve tool paths from the environment, without checking them.
    pub fn from_env() -> Result<Self> {
        let bb = resolve_tool(env::var_os("BB_BIN"), "bb", home_fallback(".bb/bb"));
        let nargo = resolve_tool(
            env::var_os("NARGO_BIN"),
            "nargo",
            home_fallback(".nargo/bin/nargo"),
        );
        let verifier_target = env::var("BB_VERIFIER_TARGET").unwrap_or_else(|_| "evm".to_string());

        Ok(Self {
            bb,
            nargo,
            verifier_target,
        })
    }

    /// Check that both tools exist and match the pinned versions.
    ///
    /// `ULTRAHONK_ALLOW_UNPINNED=1` skips the version comparison but still
    /// requires the binaries to exist.
    pub fn check(&self) -> ToolchainStatus {
        let allow_unpinned = env::var("ULTRAHONK_ALLOW_UNPINNED").as_deref() == Ok("1");

        let bb_output = match version_output(&self.bb) {
            Some(output) => output,
            None => {
                return ToolchainStatus::Missing {
                    tool: "bb",
                    install: "Install Barretenberg 6.0.0 with: bbup -v 6.0.0",
                };
            }
        };
        let nargo_output = match version_output(&self.nargo) {
            Some(output) => output,
            None => {
                return ToolchainStatus::Missing {
                    tool: "nargo",
                    install: "Install nargo 1.0.0 with noirup, then ensure it is on PATH.",
                };
            }
        };

        if allow_unpinned {
            return ToolchainStatus::Ready;
        }

        if let Some(found) = first_version(&bb_output) {
            if found != EXPECTED_BB_VERSION {
                return ToolchainStatus::VersionMismatch {
                    tool: "bb",
                    expected: EXPECTED_BB_VERSION,
                    found,
                };
            }
        } else {
            return ToolchainStatus::VersionMismatch {
                tool: "bb",
                expected: EXPECTED_BB_VERSION,
                found: format!("unrecognized version output: {bb_output:?}"),
            };
        }

        if let Some(found) = first_version(&nargo_output) {
            if found != EXPECTED_NARGO_VERSION {
                return ToolchainStatus::VersionMismatch {
                    tool: "nargo",
                    expected: EXPECTED_NARGO_VERSION,
                    found,
                };
            }
        } else {
            return ToolchainStatus::VersionMismatch {
                tool: "nargo",
                expected: EXPECTED_NARGO_VERSION,
                found: format!("unrecognized version output: {nargo_output:?}"),
            };
        }

        ToolchainStatus::Ready
    }

    /// Return an error if the toolchain is missing or does not match.
    pub fn ensure_ready(&self) -> Result<()> {
        let status = self.check();
        if status.is_ready() {
            Ok(())
        } else {
            Err(status.into())
        }
    }
}

fn resolve_tool(explicit: Option<OsString>, default: &str, fallback: Option<PathBuf>) -> PathBuf {
    if let Some(value) = explicit {
        return PathBuf::from(value);
    }
    if command_exists(default) {
        return PathBuf::from(default);
    }
    if let Some(fallback) = fallback {
        if fallback.is_file() {
            return fallback;
        }
    }
    PathBuf::from(default)
}

fn command_exists(name: &str) -> bool {
    Command::new(name).arg("--version").output().is_ok()
}

fn home_fallback(relative: &str) -> Option<PathBuf> {
    env::var_os("HOME").map(|home| Path::new(&home).join(relative))
}

fn version_output(binary: &Path) -> Option<String> {
    let output = Command::new(binary).arg("--version").output().ok()?;
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.push('\n');
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    Some(text)
}

/// Find the first `major.minor.patch` token in a version banner.
fn first_version(output: &str) -> Option<String> {
    for token in
        output.split(|c: char| c.is_whitespace() || matches!(c, '=' | '(' | ')' | ',' | ';'))
    {
        let token = token.trim();
        let core = token.split(['+', '-']).next().unwrap_or(token);
        let parts: Vec<_> = core.split('.').collect();
        if parts.len() == 3
            && parts
                .iter()
                .all(|part| !part.is_empty() && part.chars().all(|c| c.is_ascii_digit()))
        {
            return Some(core.to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::first_version;

    #[test]
    fn parses_bb_version_banner() {
        assert_eq!(first_version("6.0.0\n").as_deref(), Some("6.0.0"));
        assert_eq!(
            first_version("Barretenberg 6.0.0 (git abc)").as_deref(),
            Some("6.0.0")
        );
    }

    #[test]
    fn parses_nargo_version_banner() {
        let banner = "nargo version = 1.0.0\nnoirc version = 1.0.0+275d3ab1\n";
        assert_eq!(first_version(banner).as_deref(), Some("1.0.0"));
    }
}
