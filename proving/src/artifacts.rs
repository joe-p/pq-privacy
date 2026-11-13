use std::path::PathBuf;

/// Files produced by a proving backend.
///
/// Backends differ in which files they need: UltraHonk writes the public inputs
/// to a separate file, while ProveKit embeds them in the proof.
#[derive(Debug, Clone)]
pub struct Artifacts {
    /// Name of the Noir package these artifacts belong to.
    pub package: String,
    /// Compiled ACIR artifact under the backend output directory's `target/`.
    pub acir: PathBuf,
    /// Witness TOML that was used to generate the proof.
    pub witness: PathBuf,
    /// Verification key (`vk` for UltraHonk, `verifier.pkv` for ProveKit).
    pub vk: PathBuf,
    /// Serialized proof (`proof` for UltraHonk, `proof.np` for ProveKit).
    pub proof: PathBuf,
    /// Public-input file, when the backend stores them separately.
    pub public_inputs: Option<PathBuf>,
    /// ProveKit prover key, unused by UltraHonk.
    pub prover_key: Option<PathBuf>,
}
