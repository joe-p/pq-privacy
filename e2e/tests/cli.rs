use {
    anyhow::{bail, Context, Result},
    e2e::BackendKind,
    std::process::Command,
};

#[test]
#[ignore = "requires bb and nargo; run `mise run test:zk:ultrahonk`"]
fn deposit_cli_smoke() {
    e2e::serialized(|| {
        e2e::with_run_dir("cli-deposit", |out_dir| {
            e2e::ensure_toolchain(BackendKind::UltraHonk)?;

            let root = e2e::repo_root()?;
            let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());

            let run = |args: &[&str]| -> Result<()> {
                let output = Command::new(&cargo)
                    .current_dir(&root)
                    .args(["run", "-q", "-p", "ultrahonk", "--"])
                    .args(args)
                    .env("OUT_DIR", out_dir)
                    .env("BB_VERIFIER_TARGET", "evm")
                    .output()
                    .with_context(|| format!("running ultrahonk {args:?}"))?;

                if !output.status.success() {
                    bail!(
                        "ultrahonk {args:?} failed with {}\nstdout:\n{}\nstderr:\n{}",
                        output.status,
                        String::from_utf8_lossy(&output.stdout),
                        String::from_utf8_lossy(&output.stderr),
                    );
                }
                Ok(())
            };

            run(&["prove", "deposit"])?;
            run(&["verify", "deposit"])?;
            Ok(())
        })
        .expect("CLI smoke test");
    });
}
