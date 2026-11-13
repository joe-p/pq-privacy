use {
    anyhow::{bail, Result},
    clap::{Parser, Subcommand},
    std::path::{Path, PathBuf},
    ultrahonk::{Package, Pipeline},
};

#[derive(Parser)]
#[command(
    version,
    about = "Build, prove, and verify the privacy-pool circuits with Barretenberg's UltraHonk backend"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Compile each circuit and execute it to generate its witness.
    Build {
        /// Packages to build. Defaults to every binary package in circuit/.
        #[arg(value_name = "PACKAGE")]
        packages: Vec<String>,

        /// Witness TOML to execute instead of the package's Prover.toml.
        ///
        /// Only valid when exactly one package is selected.
        #[arg(long, value_name = "FILE.toml")]
        input: Option<PathBuf>,
    },

    /// Build, write a verification key, and prove each circuit.
    Prove {
        /// Packages to prove. Defaults to every binary package in circuit/.
        #[arg(value_name = "PACKAGE")]
        packages: Vec<String>,

        /// Witness TOML to execute instead of the package's Prover.toml.
        ///
        /// Only valid when exactly one package is selected.
        #[arg(long, value_name = "FILE.toml")]
        input: Option<PathBuf>,
    },

    /// Verify the proof written for each circuit.
    Verify {
        /// Packages to verify. Defaults to every binary package in circuit/.
        #[arg(value_name = "PACKAGE")]
        packages: Vec<String>,
    },
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Build { packages, input } => {
            let pipeline = pipeline()?;
            for package in selected(&pipeline, &packages, input.as_deref())? {
                println!("==> compile + witness: {}", package.name);
                pipeline.build(&package, input.as_deref())?;
            }
        }
        Command::Prove { packages, input } => {
            let pipeline = pipeline()?;
            for package in selected(&pipeline, &packages, input.as_deref())? {
                println!("==> compile + witness: {}", package.name);
                pipeline.build(&package, input.as_deref())?;
                println!("==> verification key: {}", package.name);
                pipeline.write_vk(&package)?;
                println!("==> prove: {}", package.name);
                let artifacts = pipeline.prove_only(&package)?;
                println!("proof written to {}", artifacts.proof.display());
            }
        }
        Command::Verify { packages } => {
            let pipeline = pipeline()?;
            for package in selected(&pipeline, &packages, None)? {
                println!("==> verify: {}", package.name);
                pipeline.verify(&package)?;
                println!("proof verified: {}", package.name);
            }
        }
    }

    Ok(())
}

fn pipeline() -> Result<Pipeline> {
    let pipeline = Pipeline::from_env()?;
    pipeline.toolchain.ensure_ready()?;
    Ok(pipeline)
}

fn selected(pipeline: &Pipeline, names: &[String], input: Option<&Path>) -> Result<Vec<Package>> {
    let selected = pipeline.select_packages(names)?;
    if input.is_some() && selected.len() != 1 {
        bail!("--input requires exactly one selected package");
    }
    Ok(selected)
}
