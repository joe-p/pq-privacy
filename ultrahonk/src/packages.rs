use {
    anyhow::{bail, Context, Result},
    std::{
        fs,
        path::{Path, PathBuf},
    },
};

/// A concrete Noir binary package in `circuit/`.
#[derive(Debug, Clone)]
pub struct Package {
    pub name: String,
    pub dir: PathBuf,
    pub manifest: PathBuf,
}

impl Package {
    pub fn prover_toml(&self) -> PathBuf {
        self.dir.join("Prover.toml")
    }
}

/// Discover every `type = "bin"` package under `circuit_dir`.
pub fn discover_packages(circuit_dir: &Path) -> Result<Vec<Package>> {
    let entries = fs::read_dir(circuit_dir)
        .with_context(|| format!("reading circuit directory {}", circuit_dir.display()))?;

    let mut packages = Vec::new();
    for entry in entries {
        let entry = entry?;
        let dir = entry.path();
        if !dir.is_dir() {
            continue;
        }

        let manifest = dir.join("Nargo.toml");
        if !manifest.is_file() {
            continue;
        }

        let text = fs::read_to_string(&manifest)
            .with_context(|| format!("reading {}", manifest.display()))?;
        let value: toml::Value =
            toml::from_str(&text).with_context(|| format!("parsing {}", manifest.display()))?;
        let package = value
            .get("package")
            .with_context(|| format!("missing [package] table in {}", manifest.display()))?;

        let kind = package
            .get("type")
            .and_then(toml::Value::as_str)
            .unwrap_or("lib");
        if kind != "bin" {
            continue;
        }

        let name = package
            .get("name")
            .and_then(toml::Value::as_str)
            .with_context(|| format!("missing package.name in {}", manifest.display()))?
            .to_string();

        packages.push(Package {
            name,
            dir,
            manifest,
        });
    }

    packages.sort_by(|a, b| a.name.cmp(&b.name));
    if packages.is_empty() {
        bail!("no binary packages found in {}", circuit_dir.display());
    }
    Ok(packages)
}

/// Select the named packages, or every package when `names` is empty.
pub fn select_packages(packages: &[Package], names: &[String]) -> Result<Vec<Package>> {
    if names.is_empty() {
        return Ok(packages.to_vec());
    }

    let mut selected = Vec::with_capacity(names.len());
    for name in names {
        let package = packages
            .iter()
            .find(|package| &package.name == name)
            .with_context(|| format!("unknown package '{name}'"))?;
        selected.push(package.clone());
    }
    Ok(selected)
}
