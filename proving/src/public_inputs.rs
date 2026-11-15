use {
    anyhow::{bail, Context, Result},
    serde_json::Value as JsonValue,
    std::{fs, path::Path},
    toml::Value as TomlValue,
};

/// Derive the expected public inputs from the ACIR ABI and the witness.
///
/// The ABI lists public parameters in declaration order; arrays are flattened
/// element by element. Each value becomes one 32-byte big-endian field element.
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

    let mut elements = Vec::new();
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

        flatten_public_value(parameter_type, value, name, &mut elements)?;
    }

    Ok(elements)
}

/// Read a raw public-input file made of 32-byte big-endian field elements.
pub fn read_public_inputs(path: &Path) -> Result<Vec<[u8; 32]>> {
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

/// Format field elements as `0x`-prefixed big-endian hex for diagnostics.
pub fn format_field_elements(elements: &[[u8; 32]]) -> String {
    elements
        .iter()
        .map(|element| {
            let mut text = String::with_capacity(66);
            text.push_str("0x");
            for byte in element {
                text.push_str(&format!("{byte:02x}"));
            }
            text
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn flatten_public_value(
    parameter_type: &JsonValue,
    value: &TomlValue,
    name: &str,
    elements: &mut Vec<[u8; 32]>,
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
                flatten_public_value(inner, item, name, elements)?;
            }
            Ok(())
        }
        Some("field") => {
            elements.push(parse_field_element(value, name)?);
            Ok(())
        }
        Some("integer") => {
            elements.push(parse_integer_element(value, name)?);
            Ok(())
        }
        Some(kind) => bail!("unsupported public parameter type '{kind}' for '{name}'"),
        None => bail!("public parameter '{name}' has no type kind"),
    }
}

fn parse_field_element(value: &TomlValue, name: &str) -> Result<[u8; 32]> {
    let text = value
        .as_str()
        .with_context(|| format!("public field '{name}' must be a hex string"))?;
    parse_hex_element(text).with_context(|| format!("parsing public field '{name}'"))
}

fn parse_hex_element(text: &str) -> Result<[u8; 32]> {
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
    let mut element = [0u8; 32];
    for (index, byte) in element.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&padded[index * 2..index * 2 + 2], 16)?;
    }
    Ok(element)
}

fn parse_integer_element(value: &TomlValue, name: &str) -> Result<[u8; 32]> {
    let number: u128 = match value {
        TomlValue::Integer(value) => u128::try_from(*value)
            .with_context(|| format!("public integer '{name}' is negative"))?,
        TomlValue::String(value) => value
            .parse()
            .with_context(|| format!("parsing public integer '{name}' from {value:?}"))?,
        _ => bail!("public integer '{name}' must be an integer or decimal string"),
    };

    let mut element = [0u8; 32];
    element[16..].copy_from_slice(&number.to_be_bytes());
    Ok(element)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flattens_public_parameters_in_abi_order() {
        let dir = std::env::temp_dir().join(format!(
            "pq-privacy-proving-public-inputs-{}",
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

        let elements = expected_public_inputs(&witness_path, &acir_path)
            .expect("deriving expected public inputs");

        let _ = fs::remove_dir_all(&dir);

        assert_eq!(elements.len(), 5);

        // roots[0] = 0x01
        assert_eq!(elements[0][31], 0x01);
        // roots[1] = 0x1234
        assert_eq!(&elements[1][30..], &[0x12, 0x34]);
        // amount = 25
        assert_eq!(elements[2][31], 25);
        // recipient[0] = 0x1122334455667788
        assert_eq!(
            &elements[3][24..],
            &[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]
        );
        // recipient[1] = 0xfedcba9876543210, supplied as a decimal string
        assert_eq!(
            &elements[4][24..],
            &[0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10]
        );
    }
}
