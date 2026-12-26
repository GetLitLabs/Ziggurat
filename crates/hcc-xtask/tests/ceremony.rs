//! Seal ceremony tests. Keys are generated per test in a scratch dir.

use std::path::PathBuf;

use hcc_seal::{charter_digest, digest_hex, STELE_DOMAIN};
use hcc_xtask::{hygiene, keygen, read_hex_file, seal, sign_charter, XtaskError};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const CLEAN: &[u8] = b"ZIGGURAT v9.9.9 SYSTEM CHARTER\nline two\n";

fn scratch(name: &str) -> Result<PathBuf, std::io::Error> {
    let dir = std::env::temp_dir().join(format!("hcc-xtask-{name}-{}", std::process::id()));
    if dir.exists() {
        std::fs::remove_dir_all(&dir)?;
    }
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn is_hygiene(result: Result<(), XtaskError>) -> bool {
    matches!(result, Err(XtaskError::Hygiene(_)))
}

#[test]
fn hygiene_rejects_crlf_bom_and_bad_endings() {
    assert!(hygiene(CLEAN).is_ok());
    assert!(is_hygiene(hygiene(b"line one\r\nline two\r\n")));
    assert!(is_hygiene(hygiene(b"\xef\xbb\xbfline one\n")));
    assert!(is_hygiene(hygiene(b"line one")));
    assert!(is_hygiene(hygiene(b"line one\n\n")));
    assert!(is_hygiene(hygiene(b"\xff\n")));
}

#[test]
fn seal_is_deterministic_and_domain_separated() -> TestResult {
    let first = seal(CLEAN, None)?;
    let second = seal(CLEAN, None)?;
    assert_eq!(first.baked_rs, second.baked_rs);
    assert_eq!(first.byte_len, CLEAN.len());
    assert_eq!(first.digest_hex, digest_hex(&charter_digest(CLEAN)));
    let mut joined = STELE_DOMAIN.to_vec();
    joined.extend_from_slice(CLEAN);
    assert_eq!(first.digest_hex, blake3::hash(&joined).to_hex().as_str());
    assert_ne!(first.digest_hex, first.raw_b3sum_hex);
    assert!(!first.royal);
    assert!(first.baked_rs.contains("royal: None"));
    Ok(())
}

#[test]
fn keygen_sign_seal_round_trip() -> TestResult {
    let dir = scratch("roundtrip")?;
    let pubkey = keygen(&dir)?;
    assert_eq!(read_hex_file::<32>(&dir.join("operator.pub"))?, pubkey);
    let secret = read_hex_file::<32>(&dir.join("operator.key"))?;
    let (signer_pub, signature) = sign_charter(CLEAN, &secret)?;
    assert_eq!(signer_pub, pubkey);
    let report = seal(CLEAN, Some((pubkey, signature)))?;
    assert!(report.royal);
    assert!(report.baked_rs.contains("Some(RoyalSeal {"));
    assert_eq!(
        report.baked_rs,
        seal(CLEAN, Some((pubkey, signature)))?.baked_rs
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir.join("operator.key"))?
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    assert!(
        matches!(keygen(&dir), Err(XtaskError::Io(_))),
        "keygen must not overwrite"
    );
    std::fs::remove_dir_all(&dir)?;
    Ok(())
}

#[test]
fn seal_refuses_signature_over_other_bytes() -> TestResult {
    let dir = scratch("mismatch")?;
    let pubkey = keygen(&dir)?;
    let secret = read_hex_file::<32>(&dir.join("operator.key"))?;
    let (_, signature) = sign_charter(b"a different charter\n", &secret)?;
    assert!(matches!(
        seal(CLEAN, Some((pubkey, signature))),
        Err(XtaskError::Seal(_))
    ));
    std::fs::remove_dir_all(&dir)?;
    Ok(())
}

#[test]
fn krypt_rmk_writes_32_fresh_bytes_and_never_overwrites() -> TestResult {
    let dir = scratch("rmk")?;
    let path = dir.join("keys").join("krypt.rmk");
    hcc_xtask::krypt_rmk(&path)?;
    let first = std::fs::read(&path)?;
    assert_eq!(first.len(), 32);
    assert!(first.iter().any(|&b| b != 0));
    assert!(
        hcc_xtask::krypt_rmk(&path).is_err(),
        "must refuse to overwrite"
    );
    assert_eq!(std::fs::read(&path)?, first);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&path)?.permissions().mode() & 0o777,
            0o600
        );
    }
    let other = dir.join("other.rmk");
    hcc_xtask::krypt_rmk(&other)?;
    assert_ne!(std::fs::read(&other)?, first);
    std::fs::remove_dir_all(&dir)?;
    Ok(())
}

#[test]
fn seal_bakes_the_release_named_on_the_charter_first_line() -> Result<(), XtaskError> {
    let report = seal(CLEAN, None)?;
    assert_eq!(report.version, "9.9.9");
    assert_eq!(report.charter_path, "charters/ZIGGURAT_v9.9.9.txt");
    assert!(report
        .baked_release_rs
        .contains("pub const BAKED_CHARTER_VERSION: &str = \"9.9.9\";\n"));
    assert!(report
        .baked_release_rs
        .contains("pub const BAKED_CHARTER_PATH: &str = \"charters/ZIGGURAT_v9.9.9.txt\";\n"));
    assert!(matches!(
        seal(b"line one\nline two\n", None),
        Err(XtaskError::Usage(_))
    ));
    let path = std::path::Path::new("charters/ZIGGURAT_v9.9.9.txt");
    assert!(hcc_xtask::check_charter_file_name(path, "9.9.9").is_ok());
    assert!(hcc_xtask::check_charter_file_name(path, "9.9.8").is_err());
    assert!(
        hcc_xtask::check_charter_file_name(std::path::Path::new("charter.txt"), "9.9.9").is_err()
    );
    Ok(())
}
