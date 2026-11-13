use {crate::BackendKind, std::fmt, ultrahonk::ToolchainStatus as UltraHonkToolchainStatus};

/// Result of checking the external tools a backend needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolchainStatus {
    Ready,
    Missing {
        backend: BackendKind,
        tool: &'static str,
        install: String,
    },
    VersionMismatch {
        backend: BackendKind,
        tool: &'static str,
        expected: &'static str,
        found: String,
    },
}

impl ToolchainStatus {
    pub fn is_ready(&self) -> bool {
        matches!(self, Self::Ready)
    }

    pub(crate) fn from_ultrahonk(status: UltraHonkToolchainStatus) -> Self {
        match status {
            UltraHonkToolchainStatus::Ready => Self::Ready,
            UltraHonkToolchainStatus::Missing { tool, install } => Self::Missing {
                backend: BackendKind::UltraHonk,
                tool,
                install: install.to_string(),
            },
            UltraHonkToolchainStatus::VersionMismatch {
                tool,
                expected,
                found,
            } => Self::VersionMismatch {
                backend: BackendKind::UltraHonk,
                tool,
                expected,
                found,
            },
        }
    }
}

impl std::error::Error for ToolchainStatus {}

impl fmt::Display for ToolchainStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ready => write!(f, "toolchain ready"),
            Self::Missing {
                backend,
                tool,
                install,
            } => write!(f, "{}: {tool} not found. {install}", backend.as_str()),
            Self::VersionMismatch {
                backend,
                tool,
                expected,
                found,
            } => write!(
                f,
                "{}: {tool} version {found} found, but {expected} is required",
                backend.as_str()
            ),
        }
    }
}
