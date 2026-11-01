use {
    anyhow::{Context, Result},
    clap::{Parser, Subcommand},
    provekit_common::{
        file::{read, write},
        NoirProof, Prover, Verifier,
    },
    provekit_prover::Prove,
    provekit_verifier::Verify,
    std::path::PathBuf,
};

#[derive(Parser)]
#[command(about = "Prove and verify the Poseidon2 commitment circuit with ProveKit 1.0.3")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Generate a proof from a prover key and a Prover.toml witness file.
    Prove {
        #[arg(long, default_value = "artifacts/commitment.pkp")]
        prover: PathBuf,

        #[arg(long, default_value = "circuit/Prover.toml")]
        input: PathBuf,

        #[arg(long, default_value = "artifacts/proof.np")]
        out: PathBuf,
    },

    /// Verify a proof against a verifier key.
    Verify {
        #[arg(long, default_value = "artifacts/commitment.pkv")]
        verifier: PathBuf,

        #[arg(long, default_value = "artifacts/proof.np")]
        proof: PathBuf,
    },

    /// Print the public inputs embedded in a proof.
    PublicInputs {
        #[arg(long, default_value = "artifacts/proof.np")]
        proof: PathBuf,
    },
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Prove { prover, input, out } => {
            let prover: Prover = read(&prover)
                .with_context(|| format!("reading prover key {}", prover.display()))?;
            let (constraints, witnesses) = prover.size();
            println!("circuit: {constraints} constraints, {witnesses} witnesses");

            let proof = prover
                .prove_with_toml(&input)
                .with_context(|| format!("proving with {}", input.display()))?;

            write(&proof, &out).with_context(|| format!("writing proof to {}", out.display()))?;
            println!("proof written to {}", out.display());
        }
        Command::Verify { verifier, proof } => {
            let mut verifier: Verifier = read(&verifier)
                .with_context(|| format!("reading verifier key {}", verifier.display()))?;
            let proof: NoirProof =
                read(&proof).with_context(|| format!("reading proof {}", proof.display()))?;

            verifier
                .verify(&proof)
                .context("proof verification failed")?;
            println!("proof verified");
        }
        Command::PublicInputs { proof } => {
            let proof: NoirProof =
                read(&proof).with_context(|| format!("reading proof {}", proof.display()))?;

            for (i, value) in proof.public_inputs.0.iter().enumerate() {
                println!("public_inputs[{i}] = {value}");
            }
        }
    }

    Ok(())
}
