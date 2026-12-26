//! `ziggurat:<release>` Modelfile for the local runner (M09 weather).
//!
//! The SYSTEM block is the royal-sealed charter, byte for byte, so `ollama run ziggurat:<release>`
//! speaks under the same constitution the daemon injects. The release, the model name and the
//! file name all come from the charter's own first line, so a v1.0.1 charter can only produce
//! `ziggurat:1.0.1` in `models/ziggurat-1.0.1.Modelfile`. The charter file stays the only prompt
//! source: this file is written from it by `cargo run -p hcc-xtask -- modelfile --from <base>`,
//! only after the charter verifies against the baked seal, and a drift test pins the committed
//! copy. No PARAMETER lines: nothing here is tuned that the operator has not chosen.

use hcc_seal::{SealConstants, SystemCharter};

use crate::XtaskError;

/// Output path for `version`, relative to the workspace root.
pub fn modelfile_path(version: &str) -> String {
    format!("models/ziggurat-{version}.Modelfile")
}

/// The model name for `version`; the cockpit's default Model field.
pub fn model_name(version: &str) -> String {
    format!("ziggurat:{version}")
}

/// This build's Modelfile: the one for its baked charter.
pub fn baked_modelfile_path() -> String {
    modelfile_path(hcc_seal::BAKED_CHARTER_VERSION)
}

/// This build's model name.
pub fn baked_model_name() -> String {
    model_name(hcc_seal::BAKED_CHARTER_VERSION)
}
pub const BASE_MAX: usize = 128;

/// Base model names: 1..=128 of `[A-Za-z0-9._:/-]`, so a name cannot add a Modelfile line.
pub fn base_ok(base: &str) -> bool {
    (1..=BASE_MAX).contains(&base.len())
        && base
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'-'))
}

/// Render the Modelfile. Refuses unless `charter` verifies against `seal` with a royal seal.
pub fn render(
    charter: &[u8],
    seal: Option<&SealConstants>,
    base: &str,
) -> Result<String, XtaskError> {
    if !base_ok(base) {
        return Err(XtaskError::Modelfile(
            "base model must be 1..=128 of [A-Za-z0-9._:/-]",
        ));
    }
    let sealed = SystemCharter::load(charter.to_vec())
        .verify(seal)
        .map_err(|refusal| XtaskError::Seal(refusal.error))?;
    let version = sealed
        .version()
        .ok_or(XtaskError::Modelfile("charter first line names no release"))?;
    let prompt = sealed.verified_prompt();
    if prompt.contains("\"\"\"") {
        return Err(XtaskError::Modelfile(
            "charter contains \"\"\", which would end the SYSTEM block",
        ));
    }
    if prompt.contains('\r') {
        return Err(XtaskError::Modelfile(
            "charter contains CR; it must be LF only",
        ));
    }
    Ok(format!(
        "# {name}: written by `cargo run -p hcc-xtask -- modelfile --from {base}`. Do not edit by hand.\n\
         # SYSTEM is charters/{file} byte for byte: charter_byte_len={} charter_blake3_hex={}\n\
         # The daemon still sends the sealed charter as the system message on every dispatch;\n\
         # this SYSTEM applies when the model is run directly.\n\
         FROM {base}\n\
         SYSTEM \"\"\"{prompt}\"\"\"\n",
        sealed.byte_len(),
        sealed.digest_hex(),
        name = model_name(version),
        file = hcc_seal::charter_file_name(version),
    ))
}

/// The base named on the `FROM` line of a rendered Modelfile.
pub fn from_line(modelfile: &str) -> Option<&str> {
    modelfile.lines().find_map(|l| l.strip_prefix("FROM "))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn root() -> std::path::PathBuf {
        crate::gates::without_dot_dot(&Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join(".."))
    }

    #[test]
    fn committed_modelfile_matches_the_sealed_charter() -> TestResult {
        let root = root();
        let committed = std::fs::read_to_string(root.join(baked_modelfile_path()))?;
        let charter = std::fs::read(root.join(hcc_seal::BAKED_CHARTER_PATH))?;
        let base = from_line(&committed).ok_or("no FROM line")?;
        let rendered = render(&charter, hcc_seal::BAKED_SEAL.as_ref(), base)?;
        assert_eq!(committed, rendered, "regenerate with xtask modelfile");
        let system = rendered
            .split_once("SYSTEM \"\"\"")
            .and_then(|(_, rest)| rest.strip_suffix("\"\"\"\n"))
            .ok_or("no SYSTEM block")?;
        assert_eq!(system.as_bytes(), charter.as_slice());
        Ok(())
    }

    #[test]
    fn refuses_a_charter_that_does_not_verify() -> TestResult {
        let root = root();
        let mut charter = std::fs::read(root.join(hcc_seal::BAKED_CHARTER_PATH))?;
        charter.push(b'\n');
        assert!(matches!(
            render(&charter, hcc_seal::BAKED_SEAL.as_ref(), "cogito:latest"),
            Err(XtaskError::Seal(_))
        ));
        assert!(matches!(
            render(b"anything\n", None, "cogito:latest"),
            Err(XtaskError::Seal(_))
        ));
        Ok(())
    }

    /// The model name, file name and SYSTEM path follow the charter's own first line.
    #[test]
    fn release_names_come_from_the_charter_header() -> TestResult {
        use ed25519_dalek::{Signer, SigningKey};
        let charter = b"ZIGGURAT v1.0.1 SYSTEM CHARTER\ntest body\n";
        let key = SigningKey::from_bytes(blake3::hash(b"modelfile test key").as_bytes());
        let digest = hcc_seal::charter_digest(charter);
        let seal = SealConstants {
            byte_len: charter.len(),
            blake3: digest,
            royal: Some(hcc_seal::RoyalSeal {
                operator_pubkey: key.verifying_key().to_bytes(),
                signature: key.sign(&digest).to_bytes(),
            }),
        };
        let text = render(charter, Some(&seal), "cogito:latest")?;
        assert!(text.starts_with("# ziggurat:1.0.1: written by"));
        assert!(text.contains("# SYSTEM is charters/ZIGGURAT_v1.0.1.txt byte for byte"));
        assert_eq!(modelfile_path("1.0.1"), "models/ziggurat-1.0.1.Modelfile");

        let headless = b"no release header\n";
        let digest = hcc_seal::charter_digest(headless);
        let seal = SealConstants {
            byte_len: headless.len(),
            blake3: digest,
            royal: Some(hcc_seal::RoyalSeal {
                operator_pubkey: key.verifying_key().to_bytes(),
                signature: key.sign(&digest).to_bytes(),
            }),
        };
        assert!(matches!(
            render(headless, Some(&seal), "cogito:latest"),
            Err(XtaskError::Modelfile(_))
        ));
        Ok(())
    }

    #[test]
    fn base_names_cannot_inject_lines() {
        for bad in [
            "",
            "a b",
            "x\nSYSTEM \"\"\"evil\"\"\"",
            "x\"y",
            &"a".repeat(BASE_MAX + 1),
        ] {
            assert!(!base_ok(bad), "{bad:?}");
        }
        for good in ["cogito:latest", "llama3.1:8b", "hf.co/org/model:Q4_K_M"] {
            assert!(base_ok(good), "{good}");
        }
    }
}
