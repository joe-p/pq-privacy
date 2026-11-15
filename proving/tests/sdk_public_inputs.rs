//! Keep the SDK's committed public-input fixtures honest.
//!
//! The SDK trusts bb.js for the public inputs at runtime and compares them with
//! these fixtures in its tests, so the fixtures are derived here, independently,
//! from the ACIR ABI and the sample `Prover.toml` witnesses.
//!
//! Regenerate with:
//!
//! ```sh
//! WRITE_FIXTURES=1 cargo test -p proving --test sdk_public_inputs
//! ```

use {
    anyhow::{Context, Result},
    proving::{discover_packages, expected_public_inputs, repo_root},
};

fn field_element(element: &[u8; 32]) -> String {
    let mut hex = String::from("0x");
    for byte in element {
        hex.push_str(&format!("{byte:02x}"));
    }
    hex
}

#[test]
fn sdk_public_input_fixtures_match() -> Result<()> {
    let root = repo_root()?;
    let fixtures = root.join("algorand/sdk/test/fixtures");
    let write = std::env::var("WRITE_FIXTURES").as_deref() == Ok("1");
    if write {
        std::fs::create_dir_all(&fixtures)
            .with_context(|| format!("creating {}", fixtures.display()))?;
    }

    for package in discover_packages(&root.join("circuit"))? {
        let acir = root.join(format!(
            "algorand/sdk/circuits/{}/artifact.json",
            package.name
        ));
        let elements = expected_public_inputs(&package.prover_toml(), &acir)?;
        let json =
            serde_json::to_string_pretty(&elements.iter().map(field_element).collect::<Vec<_>>())?
                + "\n";

        let path = fixtures.join(format!("{}.json", package.name));
        if write {
            std::fs::write(&path, json).with_context(|| format!("writing {}", path.display()))?;
        } else {
            let committed = std::fs::read_to_string(&path)
                .with_context(|| format!("reading {}", path.display()))?;
            assert_eq!(
                committed,
                json,
                "{} is stale; run `WRITE_FIXTURES=1 cargo test -p proving --test sdk_public_inputs`",
                path.display()
            );
        }
    }

    Ok(())
}
