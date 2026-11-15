//! Produce the ProveKit artifacts an enclave-attested pool test needs.
//!
//! `sgx-app` verifies a ProveKit proof before it signs a statement, so an
//! end-to-end test of the attestation path needs a `verifier.pkv` and a
//! `proof.np` for a statement whose public inputs can also be proven with
//! UltraHonk for the on-chain verifier.
//!
//! This prints one JSON object on stdout: the two artifact paths and the proof's
//! public inputs as 32-byte big-endian field elements, concatenated as hex.
//! Progress and errors go to stderr.
//!
//! Usage:
//!   cargo run -p e2e --bin provekit-artifacts -- \
//!     --package deposit --out DIR [--prover-toml PATH]

use {
    proving::{Backend, BackendKind},
    serde_json::json,
    std::{fmt::Write as _, path::PathBuf, process::ExitCode},
};

struct Options {
    package: String,
    out: PathBuf,
    prover_toml: Option<PathBuf>,
}

fn parse_args() -> anyhow::Result<Options> {
    let mut package = String::from("deposit");
    let mut out = None;
    let mut prover_toml = None;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let mut value = || {
            args.next()
                .ok_or_else(|| anyhow::anyhow!("{arg} needs a value"))
        };
        match arg.as_str() {
            "--package" => package = value()?,
            "--out" => out = Some(PathBuf::from(value()?)),
            "--prover-toml" => prover_toml = Some(PathBuf::from(value()?)),
            "-h" | "--help" => {
                println!(
                    "usage: provekit-artifacts [--package NAME] --out DIR [--prover-toml PATH]"
                );
                std::process::exit(0);
            }
            other => anyhow::bail!("unexpected argument: {other}"),
        }
    }

    Ok(Options {
        package,
        out: out.ok_or_else(|| anyhow::anyhow!("--out is required"))?,
        prover_toml,
    })
}

fn hex(elements: &[[u8; 32]]) -> String {
    let mut out = String::with_capacity(elements.len() * 64);
    for element in elements {
        for byte in element {
            let _ = write!(out, "{byte:02x}");
        }
    }
    out
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("provekit-artifacts: {error:#}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> anyhow::Result<()> {
    let options = parse_args()?;

    let backend = Backend::from_kind(BackendKind::ProveKit)?.with_out_dir(options.out.clone());
    backend.ensure_toolchain()?;

    let package = backend.find_package(&options.package)?;
    let artifacts = backend.prove(&package, options.prover_toml.as_deref())?;
    let public_inputs = backend.public_inputs(&artifacts)?;

    println!(
        "{}",
        json!({
            "package": artifacts.package,
            "verifierKey": artifacts.vk.display().to_string(),
            "proof": artifacts.proof.display().to_string(),
            "witness": artifacts.witness.display().to_string(),
            "publicInputs": hex(&public_inputs),
        })
    );
    Ok(())
}
