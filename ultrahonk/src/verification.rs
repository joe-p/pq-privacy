use std::fmt;

/// An explicit negative verdict from a verifier, rather than a failure to run it.
///
/// Backend APIs return `anyhow::Error`; callers can downcast to this type to
/// distinguish proof rejection from I/O, process, or artifact decoding failures.
#[derive(Debug)]
pub struct VerificationRejected {
    pub reason: String,
}

impl VerificationRejected {
    pub fn new(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
        }
    }
}

impl fmt::Display for VerificationRejected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "proof rejected: {}", self.reason)
    }
}

impl std::error::Error for VerificationRejected {}
