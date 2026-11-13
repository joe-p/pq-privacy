use {
    anyhow::{bail, Context, Result},
    serde_json::Value as JsonValue,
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
    ultrahonk::{Artifacts, Package, Pipeline, Toolchain},
};

pub use ultrahonk::{repo_root, ToolchainStatus};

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
        fs::create_dir_all(&base).with_context(|| format!("creating {}", base.display()))?;

        let id = RUN_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = base.join(format!("{name}-{}-{id}", std::process::id()));
        fs::create_dir_all(&path).with_context(|| format!("creating {}", path.display()))?;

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
pub fn preflight() -> Result<ToolchainStatus> {
    let mut toolchain = Toolchain::from_env()?;
    toolchain.verifier_target = "evm".to_string();
    Ok(toolchain.check())
}

/// Return the toolchain, failing if either binary is missing or mis-versioned.
pub fn ensure_toolchain() -> Result<Toolchain> {
    let mut toolchain = Toolchain::from_env()?;
    toolchain.verifier_target = "evm".to_string();
    toolchain.ensure_ready()?;
    Ok(toolchain)
}

fn pipeline_for(out_dir: &Path) -> Result<Pipeline> {
    let mut pipeline = Pipeline::from_env()?;
    pipeline.toolchain.verifier_target = "evm".to_string();
    pipeline.toolchain.ensure_ready()?;
    Ok(pipeline.with_out_dir(out_dir.to_path_buf()))
}

fn find_package(pipeline: &Pipeline, name: &str) -> Result<Package> {
    pipeline
        .discover_packages()?
        .into_iter()
        .find(|package| package.name == name)
        .with_context(|| format!("package '{name}' not found in circuit/"))
}

/// The seam for the future ProveKit backend.
pub trait Backend {
    fn name(&self) -> &'static str;
    fn prove(&self, package: &Package, input: Option<&Path>) -> Result<Artifacts>;
    fn verify(&self, artifacts: &Artifacts) -> Result<()>;
    fn public_inputs(&self, artifacts: &Artifacts) -> Result<Vec<[u8; 32]>>;
}

pub struct UltraHonkBackend {
    pipeline: Pipeline,
}

impl UltraHonkBackend {
    pub fn new(pipeline: Pipeline) -> Self {
        Self { pipeline }
    }
}

impl Backend for UltraHonkBackend {
    fn name(&self) -> &'static str {
        "ultrahonk"
    }

    fn prove(&self, package: &Package, input: Option<&Path>) -> Result<Artifacts> {
        self.pipeline.prove(package, input)
    }

    fn verify(&self, artifacts: &Artifacts) -> Result<()> {
        self.pipeline
            .verify_paths(&artifacts.vk, &artifacts.proof, &artifacts.public_inputs)
    }

    fn public_inputs(&self, artifacts: &Artifacts) -> Result<Vec<[u8; 32]>> {
        read_public_inputs(&artifacts.public_inputs)
    }
}

/// Build, prove, verify, and check the public-input layout for one circuit.
pub fn positive(package_name: &str) -> Result<()> {
    with_run_dir(package_name, |out_dir| {
        let pipeline = pipeline_for(out_dir)?;
        let package = find_package(&pipeline, package_name)?;
        let backend = UltraHonkBackend::new(pipeline);

        let artifacts = backend.prove(&package, None)?;
        backend.verify(&artifacts)?;
        assert_public_inputs(&package, &artifacts, &backend)?;
        Ok(())
    })
}

/// Prove a circuit, then check that a tampered proof is rejected.
pub fn tampered_proof(package_name: &str) -> Result<()> {
    with_run_dir(&format!("{package_name}-tampered-proof"), |out_dir| {
        let (backend, _package, artifacts) = proved(package_name, out_dir)?;
        let tampered = tamper_file(&artifacts.proof, "proof.tampered")?;
        let artifacts = Artifacts {
            proof: tampered,
            ..artifacts
        };
        expect_rejected(&backend, &artifacts, "tampered proof")
    })
}

/// Prove a circuit, then check that tampered public inputs are rejected.
pub fn tampered_public_inputs(package_name: &str) -> Result<()> {
    with_run_dir(
        &format!("{package_name}-tampered-public-inputs"),
        |out_dir| {
            let (backend, _package, artifacts) = proved(package_name, out_dir)?;
            let tampered = tamper_file(&artifacts.public_inputs, "public_inputs.tampered")?;
            let artifacts = Artifacts {
                public_inputs: tampered,
                ..artifacts
            };
            expect_rejected(&backend, &artifacts, "tampered public inputs")
        },
    )
}

/// Prove a circuit, then check that a tampered verification key is rejected.
pub fn tampered_vk(package_name: &str) -> Result<()> {
    with_run_dir(&format!("{package_name}-tampered-vk"), |out_dir| {
        let (backend, _package, artifacts) = proved(package_name, out_dir)?;
        let tampered = tamper_file(&artifacts.vk, "vk.tampered")?;
        let artifacts = Artifacts {
            vk: tampered,
            ..artifacts
        };
        expect_rejected(&backend, &artifacts, "tampered verification key")
    })
}

/// A spend whose input and output amounts do not balance.
pub fn invalid_spend_witness() -> Result<()> {
    invalid_witness(
        "spend_2x2",
        "input and output values do not balance",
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
pub fn invalid_deposit_witness() -> Result<()> {
    invalid_witness("deposit", "deposit amount mismatch", |witness| {
        witness
            .as_table_mut()
            .context("witness is not a table")?
            .insert("deposit_amount".to_string(), TomlValue::Integer(26));
        Ok(())
    })
}

/// Copy a circuit's witness to a temporary TOML, mutate it, and require
/// `nargo execute` to fail with the expected assertion message.
pub fn invalid_witness(
    package_name: &str,
    expected_message: &str,
    mutation: impl FnOnce(&mut TomlValue) -> Result<()>,
) -> Result<()> {
    with_run_dir(&format!("{package_name}-invalid-witness"), |out_dir| {
        let pipeline = pipeline_for(out_dir)?;
        let package = find_package(&pipeline, package_name)?;

        let source = package.prover_toml();
        let text =
            fs::read_to_string(&source).with_context(|| format!("reading {}", source.display()))?;
        let mut witness: TomlValue =
            toml::from_str(&text).with_context(|| format!("parsing {}", source.display()))?;
        mutation(&mut witness)?;

        let invalid = out_dir.join("invalid.toml");
        fs::write(&invalid, toml::to_string(&witness)?)
            .with_context(|| format!("writing {}", invalid.display()))?;

        match pipeline.build(&package, Some(&invalid)) {
            Ok(()) => bail!("invalid witness for {package_name} was accepted"),
            Err(error) => {
                let text = format!("{error:#}");
                if !text.contains(expected_message) {
                    bail!(
                        "invalid witness failed for the wrong reason; expected {expected_message:?}:\n{text}"
                    );
                }
                Ok(())
            }
        }
    })
}

fn proved(package_name: &str, out_dir: &Path) -> Result<(UltraHonkBackend, Package, Artifacts)> {
    let pipeline = pipeline_for(out_dir)?;
    let package = find_package(&pipeline, package_name)?;
    let backend = UltraHonkBackend::new(pipeline);
    let artifacts = backend.prove(&package, None)?;
    backend.verify(&artifacts)?;
    Ok((backend, package, artifacts))
}

fn expect_rejected(backend: &UltraHonkBackend, artifacts: &Artifacts, what: &str) -> Result<()> {
    match backend.verify(artifacts) {
        Ok(()) => bail!("{what} was accepted by verification"),
        Err(_) => Ok(()),
    }
}

fn tamper_file(path: &Path, new_name: &str) -> Result<PathBuf> {
    let mut bytes = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    if bytes.is_empty() {
        bail!("cannot tamper with empty file {}", path.display());
    }

    let index = bytes.len() / 2;
    bytes[index] ^= 0x01;

    let out = path.with_file_name(new_name);
    fs::write(&out, bytes).with_context(|| format!("writing {}", out.display()))?;
    Ok(out)
}

/// Compare `bb`'s public-input file with the ACIR ABI and the witness TOML.
pub fn assert_public_inputs(
    package: &Package,
    artifacts: &Artifacts,
    backend: &impl Backend,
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
        format_words(&expected),
        format_words(&actual),
    )
}

/// Derive the expected public inputs from the ACIR ABI and the witness.
///
/// The ABI lists public parameters in declaration order; arrays are flattened
/// element by element. Each value becomes one 32-byte big-endian word.
pub fn expected_public_inputs(witness_path: &Path, acir_path: &Path) -> Result<Vec<[u8; 32]>> {
    let acir_text = fs::read_to_string(acir_path)
        .with_context(|| format!("reading {}", acir_path.display()))?;
    let acir: JsonValue = serde_json::from_str(&acir_text)
        .with_context(|| format!("parsing {}", acir_path.display()))?;
    let witness_text = fs::read_to_string(witness_path)
        .with_context(|| format!("reading {}", witness_path.display()))?;
    let witness: TomlValue = toml::from_str(&witness_text)
        .with_context(|| format!("parsing {}", witness_path.display()))?;

    let parameters = acir
        .pointer("/abi/parameters")
        .and_then(JsonValue::as_array)
        .context("ACIR artifact has no abi.parameters array")?;

    let mut words = Vec::new();
    for parameter in parameters {
        if parameter.get("visibility").and_then(JsonValue::as_str) != Some("public") {
            continue;
        }

        let name = parameter
            .get("name")
            .and_then(JsonValue::as_str)
            .context("public parameter has no name")?;
        let value = witness.get(name).with_context(|| {
            format!(
                "public parameter '{name}' is missing from {}",
                witness_path.display()
            )
        })?;
        let parameter_type = parameter
            .get("type")
            .with_context(|| format!("public parameter '{name}' has no type"))?;

        flatten_public_value(parameter_type, value, name, &mut words)?;
    }

    Ok(words)
}

fn flatten_public_value(
    parameter_type: &JsonValue,
    value: &TomlValue,
    name: &str,
    words: &mut Vec<[u8; 32]>,
) -> Result<()> {
    match parameter_type.get("kind").and_then(JsonValue::as_str) {
        Some("array") => {
            let length = parameter_type
                .get("length")
                .and_then(JsonValue::as_u64)
                .with_context(|| format!("array '{name}' has no length"))?
                as usize;
            let items = value
                .as_array()
                .with_context(|| format!("public parameter '{name}' is not an array"))?;
            if items.len() != length {
                bail!(
                    "public parameter '{name}' has {} elements, expected {length}",
                    items.len()
                );
            }

            let inner = parameter_type
                .get("type")
                .with_context(|| format!("array '{name}' has no element type"))?;
            for item in items {
                flatten_public_value(inner, item, name, words)?;
            }
            Ok(())
        }
        Some("field") => {
            words.push(parse_field_word(value, name)?);
            Ok(())
        }
        Some("integer") => {
            words.push(parse_integer_word(value, name)?);
            Ok(())
        }
        Some(kind) => bail!("unsupported public parameter type '{kind}' for '{name}'"),
        None => bail!("public parameter '{name}' has no type kind"),
    }
}

fn parse_field_word(value: &TomlValue, name: &str) -> Result<[u8; 32]> {
    let text = value
        .as_str()
        .with_context(|| format!("public field '{name}' must be a hex string"))?;
    parse_hex_word(text).with_context(|| format!("parsing public field '{name}'"))
}

fn parse_hex_word(text: &str) -> Result<[u8; 32]> {
    let digits = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .unwrap_or(text);

    if digits.is_empty() || digits.len() > 64 {
        bail!("expected 1 to 64 hex digits, got {digits:?}");
    }
    if !digits.chars().all(|c| c.is_ascii_hexdigit()) {
        bail!("expected hex digits, got {digits:?}");
    }

    let padded = format!("{digits:0>64}");
    let mut word = [0u8; 32];
    for (index, byte) in word.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&padded[index * 2..index * 2 + 2], 16)?;
    }
    Ok(word)
}

fn parse_integer_word(value: &TomlValue, name: &str) -> Result<[u8; 32]> {
    let number: u128 = match value {
        TomlValue::Integer(value) => u128::try_from(*value)
            .with_context(|| format!("public integer '{name}' is negative"))?,
        TomlValue::String(value) => value
            .parse()
            .with_context(|| format!("parsing public integer '{name}' from {value:?}"))?,
        _ => bail!("public integer '{name}' must be an integer or decimal string"),
    };

    let mut word = [0u8; 32];
    word[16..].copy_from_slice(&number.to_be_bytes());
    Ok(word)
}

fn read_public_inputs(path: &Path) -> Result<Vec<[u8; 32]>> {
    let bytes = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    if bytes.len() % 32 != 0 {
        bail!(
            "{} has {} bytes, which is not a multiple of 32",
            path.display(),
            bytes.len()
        );
    }

    Ok(bytes
        .chunks_exact(32)
        .map(|chunk| <[u8; 32]>::try_from(chunk).expect("chunk is exactly 32 bytes"))
        .collect())
}

fn format_words(words: &[[u8; 32]]) -> String {
    words
        .iter()
        .map(|word| {
            let mut text = String::with_capacity(66);
            text.push_str("0x");
            for byte in word {
                text.push_str(&format!("{byte:02x}"));
            }
            text
        })
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flattens_public_parameters_in_abi_order() {
        let dir = std::env::temp_dir().join(format!(
            "pq-privacy-e2e-public-inputs-{}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("creating temporary directory");

        let acir_path = dir.join("circuit.json");
        let witness_path = dir.join("Prover.toml");

        let acir = r#"{
            "abi": {
                "parameters": [
                    {
                        "name": "private_thing",
                        "visibility": "private",
                        "type": { "kind": "field" }
                    },
                    {
                        "name": "roots",
                        "visibility": "public",
                        "type": {
                            "kind": "array",
                            "length": 2,
                            "type": { "kind": "field" }
                        }
                    },
                    {
                        "name": "amount",
                        "visibility": "public",
                        "type": {
                            "kind": "integer",
                            "sign": "unsigned",
                            "width": 64
                        }
                    },
                    {
                        "name": "recipient",
                        "visibility": "public",
                        "type": {
                            "kind": "array",
                            "length": 2,
                            "type": {
                                "kind": "integer",
                                "sign": "unsigned",
                                "width": 64
                            }
                        }
                    }
                ]
            }
        }"#;
        let witness = r#"
private_thing = "0xdead"
roots = ["0x01", "0x1234"]
amount = 25
recipient = [1234605616436508552, "18364758544493064720"]
"#;

        fs::write(&acir_path, acir).expect("writing ACIR fixture");
        fs::write(&witness_path, witness).expect("writing witness fixture");

        let words = expected_public_inputs(&witness_path, &acir_path)
            .expect("deriving expected public inputs");

        let _ = fs::remove_dir_all(&dir);

        assert_eq!(words.len(), 5);

        // roots[0] = 0x01
        assert_eq!(words[0][31], 0x01);
        // roots[1] = 0x1234
        assert_eq!(&words[1][30..], &[0x12, 0x34]);
        // amount = 25
        assert_eq!(words[2][31], 25);
        // recipient[0] = 0x1122334455667788
        assert_eq!(
            &words[3][24..],
            &[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]
        );
        // recipient[1] = 0xfedcba9876543210, supplied as a decimal string
        assert_eq!(
            &words[4][24..],
            &[0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10]
        );
    }
}
