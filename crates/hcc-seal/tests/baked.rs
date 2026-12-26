//! Ties the baked constants to the frozen charter file on disk.

use std::path::Path;

use hcc_seal::{
    charter_file_name, charter_version, SealError, SystemCharter, BAKED_CHARTER_PATH,
    BAKED_CHARTER_VERSION, BAKED_SEAL,
};

fn baked_charter() -> Result<Vec<u8>, std::io::Error> {
    std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(BAKED_CHARTER_PATH),
    )
}

/// `baked_release.rs` must name the charter the seal was made from, and that charter must
/// declare the same release on its first line.
#[test]
fn baked_release_names_the_sealed_charter() -> Result<(), std::io::Error> {
    assert_eq!(
        BAKED_CHARTER_PATH,
        format!("charters/{}", charter_file_name(BAKED_CHARTER_VERSION))
    );
    let bytes = baked_charter()?;
    assert_eq!(charter_version(&bytes), Some(BAKED_CHARTER_VERSION));
    Ok(())
}

#[test]
fn charter_version_reads_only_a_well_formed_header() {
    assert_eq!(
        charter_version(b"ZIGGURAT v1.0.1 SYSTEM CHARTER\nbody\n"),
        Some("1.0.1")
    );
    assert_eq!(charter_version(b"ZIGGURAT v1.0 SYSTEM CHARTER\n"), None);
    assert_eq!(charter_version(b"ZIGGURAT v1.0.0.1 SYSTEM CHARTER\n"), None);
    assert_eq!(charter_version(b"ZIGGURAT v1.0.x SYSTEM CHARTER\n"), None);
    assert_eq!(charter_version(b"ZIGGURAT v1.0.0 SYSTEM CHARTER"), None);
    assert_eq!(charter_version(b" ZIGGURAT v1.0.0 SYSTEM CHARTER\n"), None);
    assert_eq!(charter_version(b"ZIGGURAT v1.0.0 SYSTEM CHARTER\r\n"), None);
}

#[test]
fn baked_seal_matches_charter_file() -> Result<(), std::io::Error> {
    let bytes = baked_charter()?;
    let charter = SystemCharter::load(bytes);
    match BAKED_SEAL {
        None => {
            assert_eq!(
                charter.verify(None).err().map(|r| r.error),
                Some(SealError::NotBaked)
            );
        }
        Some(baked) => {
            assert_eq!(
                charter.byte_len(),
                baked.byte_len,
                "charter length drifted from seal"
            );
            assert_eq!(
                *charter.digest(),
                baked.blake3,
                "charter bytes drifted from seal"
            );
            match (baked.royal, charter.verify(Some(&baked))) {
                (None, outcome) => {
                    assert_eq!(outcome.err().map(|r| r.error), Some(SealError::NoRoyalSeal));
                }
                (Some(_), outcome) => {
                    assert_eq!(
                        outcome.err().map(|r| r.error),
                        None,
                        "royal seal must verify"
                    );
                }
            }
        }
    }
    Ok(())
}
