mod avm_poseidon2;
mod crypto;
mod witness;

use {
    anyhow::{bail, Context, Result},
    clap::{Parser, Subcommand},
    provekit_common::{
        file::{read, write},
        NoirProof, Prover, Verifier,
    },
    provekit_prover::Prove,
    provekit_verifier::Verify,
    std::{
        path::PathBuf,
        time::{Duration, Instant},
    },
};

#[derive(Parser)]
#[command(
    about = "Prove and verify privacy-pool UTXO spend, deposit, and withdrawal circuits with ProveKit 1.0.3"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Generate a proof from a prover key and a Prover.toml witness file.
    Prove {
        #[arg(long, default_value = "artifacts/utxo.pkp")]
        prover: PathBuf,

        #[arg(long, default_value = "circuit/spend_2x2/Prover.toml")]
        input: PathBuf,

        #[arg(long, default_value = "artifacts/utxo-proof.np")]
        out: PathBuf,
    },

    /// Verify a proof against a verifier key.
    Verify {
        #[arg(long, default_value = "artifacts/utxo.pkv")]
        verifier: PathBuf,

        #[arg(long, default_value = "artifacts/utxo-proof.np")]
        proof: PathBuf,
    },

    /// Print the public inputs embedded in a proof.
    PublicInputs {
        #[arg(long, default_value = "artifacts/utxo-proof.np")]
        proof: PathBuf,
    },

    /// Write the deterministic sample 2-in / 2-out spend witness.
    SampleWitness {
        #[arg(long, default_value = "circuit/spend_2x2/Prover.toml")]
        out: PathBuf,
    },

    /// Write the deterministic sample one-note deposit witness.
    SampleDepositWitness {
        #[arg(long, default_value = "circuit/deposit/Prover.toml")]
        out: PathBuf,
    },

    /// Write the deterministic sample 2-in / 1-out withdrawal witness.
    SampleWithdrawWitness {
        #[arg(long, default_value = "circuit/withdraw/Prover.toml")]
        out: PathBuf,
    },

    /// Benchmark witness generation and proving time.
    Bench {
        #[arg(long, default_value = "artifacts/utxo.pkp")]
        prover: PathBuf,

        #[arg(long, default_value = "circuit/spend_2x2/Prover.toml")]
        input: PathBuf,

        /// Number of measured proving runs.
        #[arg(long, default_value_t = 3)]
        runs: usize,

        /// Number of unmeasured warm-up proving runs.
        #[arg(long, default_value_t = 1)]
        warmup: usize,

        /// Number of Rayon worker threads to use (for example, 1 for single-CPU timing).
        #[arg(long)]
        threads: Option<usize>,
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
        Command::SampleWitness { out } => {
            write_sample_witness(&out, witness::sample_witness_toml())?;
        }
        Command::SampleDepositWitness { out } => {
            write_sample_witness(&out, witness::sample_deposit_witness_toml())?;
        }
        Command::SampleWithdrawWitness { out } => {
            write_sample_witness(&out, witness::sample_withdraw_witness_toml())?;
        }
        Command::Bench {
            prover,
            input,
            runs,
            warmup,
            threads,
        } => bench(&prover, &input, runs, warmup, threads)?,
    }

    Ok(())
}

fn write_sample_witness(out: &std::path::Path, witness: String) -> Result<()> {
    std::fs::write(out, witness)
        .with_context(|| format!("writing witness to {}", out.display()))?;
    println!("sample witness written to {}", out.display());
    Ok(())
}

fn bench(
    prover_path: &std::path::Path,
    input: &std::path::Path,
    runs: usize,
    warmup: usize,
    threads: Option<usize>,
) -> Result<()> {
    if runs == 0 {
        bail!("--runs must be at least 1");
    }

    if let Some(threads) = threads {
        if threads == 0 {
            bail!("--threads must be at least 1");
        }
        rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .build_global()
            .context("configuring Rayon thread pool")?;
    }

    let prover: Prover = read(prover_path)
        .with_context(|| format!("reading prover key {}", prover_path.display()))?;
    let (constraints, witnesses) = prover.size();
    println!("circuit: {constraints} constraints, {witnesses} witnesses");
    println!("benchmark: {warmup} warm-up run(s), {runs} measured run(s); timing prove_with_toml");
    println!("rayon worker threads: {}", rayon::current_num_threads());
    println!("note: key loading is outside the timed region");

    for i in 0..warmup {
        let prover: Prover = read(prover_path)
            .with_context(|| format!("reading prover key {}", prover_path.display()))?;
        let start = Instant::now();
        prover
            .prove_with_toml(input)
            .with_context(|| format!("warm-up proving with {}", input.display()))?;
        println!(
            "warm-up {}/{}: {:.3} s",
            i + 1,
            warmup,
            start.elapsed().as_secs_f64()
        );
    }

    let mut timings = Vec::with_capacity(runs);
    for i in 0..runs {
        let prover: Prover = read(prover_path)
            .with_context(|| format!("reading prover key {}", prover_path.display()))?;
        let start = Instant::now();
        let proof = prover
            .prove_with_toml(input)
            .with_context(|| format!("proving with {}", input.display()))?;
        let elapsed = start.elapsed();
        println!(
            "run {}/{}: {:.3} s ({} public inputs)",
            i + 1,
            runs,
            elapsed.as_secs_f64(),
            proof.public_inputs.0.len()
        );
        timings.push(elapsed);
    }

    timings.sort_unstable();
    let sum: Duration = timings.iter().sum();
    let mean = sum / u32::try_from(timings.len()).unwrap();
    let median = if timings.len() % 2 == 0 {
        let mid = timings.len() / 2;
        (timings[mid - 1] + timings[mid]) / 2
    } else {
        timings[timings.len() / 2]
    };

    println!("prove_with_toml (TOML parsing + witness generation + proving):");
    println!("  min:    {:.3} s", timings[0].as_secs_f64());
    println!("  median: {:.3} s", median.as_secs_f64());
    println!("  mean:   {:.3} s", mean.as_secs_f64());
    println!(
        "  max:    {:.3} s",
        timings[timings.len() - 1].as_secs_f64()
    );

    Ok(())
}
