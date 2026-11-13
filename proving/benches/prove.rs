//! Benchmark proof generation for both proving backends.
//!
//! Run with:
//!
//! ```sh
//! cargo bench -p proving --bench prove -- --runs 5
//! ```
//!
//! Compilation and key generation happen once per backend/package before the
//! timed loop. The timed region covers witness generation plus proof creation.

use {
    anyhow::{bail, Context, Result},
    clap::Parser,
    proving::{select_packages, Backend, BackendKind},
    std::{
        fs,
        path::PathBuf,
        time::{Duration, Instant},
    },
};

#[derive(Parser)]
#[command(about = "Benchmark proof generation with UltraHonk and ProveKit")]
struct Cli {
    /// Backends to benchmark. Defaults to every available backend.
    #[arg(long, value_name = "BACKEND")]
    backend: Vec<String>,

    /// Packages to benchmark. Defaults to every binary package in circuit/.
    #[arg(long, value_name = "PACKAGE")]
    package: Vec<String>,

    /// Number of measured proving runs.
    #[arg(long, default_value_t = 5)]
    runs: usize,

    /// Number of unmeasured warm-up proving runs.
    #[arg(long, default_value_t = 1)]
    warmup: usize,

    /// Output directory for generated keys and proofs.
    #[arg(long, value_name = "DIR")]
    out_dir: Option<PathBuf>,
}

struct Measurement {
    backend: BackendKind,
    package: String,
    min: Duration,
    median: Duration,
    mean: Duration,
    max: Duration,
    proof_bytes: u64,
}

fn main() -> Result<()> {
    let args = std::env::args()
        .skip(1)
        .filter(|argument| argument != "--bench");
    let cli = Cli::parse_from(std::iter::once("prove-bench".to_string()).chain(args));

    if cli.runs == 0 {
        bail!("--runs must be at least 1");
    }

    let explicit_backends = !cli.backend.is_empty();
    let backends = if explicit_backends {
        cli.backend
            .iter()
            .map(|backend| backend.parse())
            .collect::<Result<Vec<BackendKind>>>()?
    } else {
        BackendKind::ALL.to_vec()
    };

    let root = proving::repo_root()?;
    let base_out = match cli.out_dir {
        Some(path) if path.is_absolute() => path,
        Some(path) => std::env::current_dir()?.join(path),
        None => root.join("target/bench/proving"),
    };

    println!(
        "benchmark: {} measured run(s), {} warm-up run(s); timing witness + proof generation",
        cli.runs, cli.warmup
    );
    println!("setup (compile + key generation) is outside the timed region\n");

    let mut measurements = Vec::new();
    for kind in backends {
        let backend = Backend::from_kind(kind)?;
        if let Err(error) = backend.ensure_toolchain() {
            if explicit_backends {
                return Err(error);
            }
            eprintln!("skipping {kind}: {error}\n");
            continue;
        }

        let packages = select_packages(&backend.discover_packages()?, &cli.package)?;
        for package in packages {
            let backend = backend
                .clone()
                .with_out_dir(base_out.join(kind.as_str()).join(&package.name));

            println!("==> benchmark {kind}/{}", package.name);

            let setup_start = Instant::now();
            backend.prepare(&package, None)?;
            println!(
                "    setup: compile + keys, {:.3} s (excluded from timings)",
                setup_start.elapsed().as_secs_f64()
            );

            for _ in 0..cli.warmup {
                backend.prove_prepared(&package, None)?;
            }
            if cli.warmup > 0 {
                println!("    warm-up: {} run(s), excluded from timings", cli.warmup);
            }

            println!("    timed runs (witness + proof):");
            let mut timings = Vec::with_capacity(cli.runs);
            let mut proof_bytes = 0;
            for run in 0..cli.runs {
                let start = Instant::now();
                let artifacts = backend.prove_prepared(&package, None)?;
                let elapsed = start.elapsed();
                proof_bytes = fs::metadata(&artifacts.proof)
                    .with_context(|| format!("reading {}", artifacts.proof.display()))?
                    .len();
                println!(
                    "      run {}/{}: {:.3} s",
                    run + 1,
                    cli.runs,
                    elapsed.as_secs_f64()
                );
                timings.push(elapsed);
            }

            timings.sort_unstable();
            let mean = timings.iter().sum::<Duration>() / u32::try_from(timings.len())?;
            let median = if timings.len() % 2 == 0 {
                let mid = timings.len() / 2;
                (timings[mid - 1] + timings[mid]) / 2
            } else {
                timings[timings.len() / 2]
            };

            measurements.push(Measurement {
                backend: kind,
                package: package.name,
                min: timings[0],
                median,
                mean,
                max: timings[timings.len() - 1],
                proof_bytes,
            });
            println!();
        }
    }

    if measurements.is_empty() {
        bail!(
            "no benchmarks were run; install bb+nargo or provekit-cli, \
             or select an available backend with --backend"
        );
    }

    println!(
        "{:<10} {:<12} {:>10} {:>10} {:>10} {:>10} {:>10}",
        "backend", "package", "min", "median", "mean", "max", "proof"
    );
    for measurement in &measurements {
        println!(
            "{:<10} {:<12} {:>10} {:>10} {:>10} {:>10} {:>10}",
            measurement.backend.as_str(),
            measurement.package,
            seconds(measurement.min),
            seconds(measurement.median),
            seconds(measurement.mean),
            seconds(measurement.max),
            bytes(measurement.proof_bytes),
        );
    }

    Ok(())
}

fn seconds(duration: Duration) -> String {
    format!("{:.3} s", duration.as_secs_f64())
}

fn bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    let bytes = bytes as f64;
    if bytes >= MIB {
        format!("{:.1} MiB", bytes / MIB)
    } else if bytes >= KIB {
        format!("{:.1} KiB", bytes / KIB)
    } else {
        format!("{bytes:.0} B")
    }
}
