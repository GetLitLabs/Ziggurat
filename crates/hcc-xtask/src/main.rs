//! `cargo run -p hcc-xtask -- <command>`
//!
//! keygen        [--out-dir keys]
//! sign-charter  <charter> --key keys/operator.key [--out keys/charter.sig]
//! seal-charter  <charter> [--pubkey keys/operator.pub --sig keys/charter.sig]
//! freeze-vendor [--undo]          (vendor/ + local .cargo/config.toml, so cargo runs offline)
//! gates         [--only 2,6,10]   (M11 audit, INDEX §14; exits non-zero unless every selected gate passes)
//! seed          <blueprint.json>   (emit crates/<name>, add workspace member, cargo check; rolls back on failure)
//! charter-version <charter> --vault <eduba_vault.db> [--to-version X.Y.Z]  (M07: move a vault to the newly sealed charter;
//!               the version defaults to, and must equal, the one on the charter's first line)
//! modelfile     --from <base>      (models/ziggurat-<release>.Modelfile from this build's sealed charter)
//! krypt-rmk     [path]             (M03 stratum I: 32 random bytes, default keys/krypt.rmk; never overwrites)
#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use hcc_xtask::{
    hygiene, keygen, read_hex_file, seal, sign_charter, write_new_file, XtaskError,
    BAKED_RELEASE_RS, BAKED_RS,
};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("hcc-xtask: {err}");
            ExitCode::FAILURE
        }
    }
}

fn workspace_root() -> PathBuf {
    hcc_xtask::gates::without_dot_dot(&Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join(".."))
}

fn flag<'a>(args: &'a [String], name: &str) -> Result<Option<&'a str>, XtaskError> {
    match args.iter().position(|a| a == name) {
        None => Ok(None),
        Some(i) => args
            .get(i + 1)
            .map(|v| Some(v.as_str()))
            .ok_or_else(|| XtaskError::Usage(format!("{name} needs a value"))),
    }
}

fn positional(args: &[String]) -> Result<&str, XtaskError> {
    args.get(1)
        .filter(|a| !a.starts_with("--"))
        .map(String::as_str)
        .ok_or_else(|| XtaskError::Usage("missing charter path".into()))
}

fn run(args: &[String]) -> Result<(), XtaskError> {
    match args.first().map(String::as_str) {
        Some("keygen") => {
            let out_dir = PathBuf::from(flag(args, "--out-dir")?.unwrap_or("keys"));
            let pubkey = keygen(&out_dir)?;
            println!("secret key   {}  (mode 0600, never commit)", out_dir.join("operator.key").display());
            println!("public key   {}", out_dir.join("operator.pub").display());
            println!("pubkey_hex   {}", hex::encode(pubkey));
            Ok(())
        }
        Some("sign-charter") => {
            let charter = std::fs::read(positional(args)?)?;
            let key_path = flag(args, "--key")?
                .ok_or_else(|| XtaskError::Usage("--key is required".into()))?;
            let out = PathBuf::from(flag(args, "--out")?.unwrap_or("keys/charter.sig"));
            let secret = zeroize::Zeroizing::new(read_hex_file::<32>(Path::new(key_path))?);
            let (pubkey, signature) = sign_charter(&charter, &secret)?;
            write_new_file(&out, format!("{}\n", hex::encode(signature)).as_bytes())?;
            println!("signed       charter_blake3 with operator key {}", hex::encode(pubkey));
            println!("signature    {}", out.display());
            Ok(())
        }
        Some("seal-charter") => {
            let path = positional(args)?;
            let charter = std::fs::read(path)?;
            let royal = match (flag(args, "--pubkey")?, flag(args, "--sig")?) {
                (Some(p), Some(s)) => Some((
                    read_hex_file::<32>(Path::new(p))?,
                    read_hex_file::<64>(Path::new(s))?,
                )),
                (None, None) => None,
                _ => return Err(XtaskError::Usage("--pubkey and --sig go together".into())),
            };
            let report = seal(&charter, royal)?;
            hcc_xtask::check_charter_file_name(Path::new(path), &report.version)?;
            let root = workspace_root();
            std::fs::write(root.join(BAKED_RS), report.baked_rs.as_bytes())?;
            std::fs::write(root.join(BAKED_RELEASE_RS), report.baked_release_rs.as_bytes())?;
            println!("charter              {path}");
            println!("release              v{}  (from the charter's first line; boots {})", report.version, report.charter_path);
            println!("charter_byte_len     {}", report.byte_len);
            println!("charter_blake3_hex   {}  (BLAKE3(b\"HCC-STELLE-v2\\x00\" || bytes))", report.digest_hex);
            println!("raw_b3sum_hex        {}  (plain b3sum; NOT the seal)", report.raw_b3sum_hex);
            println!(
                "royal_seal           {}",
                if report.royal { "Ed25519 signature verified and baked" } else { "absent (charter stays Unsealed)" }
            );
            println!("wrote                {BAKED_RS}");
            println!("wrote                {BAKED_RELEASE_RS}");
            Ok(())
        }
        Some("hygiene") => {
            let path = positional(args)?;
            hygiene(&std::fs::read(path)?)?;
            println!("{path}: UTF-8, LF only, no BOM, single final newline");
            Ok(())
        }
        Some("freeze-vendor") => {
            let root = workspace_root();
            if args.iter().any(|a| a == "--undo") {
                let removed = hcc_xtask::vendor::undo(&root).map_err(XtaskError::Vendor)?;
                println!(
                    "{}",
                    if removed {
                        "removed .cargo/config.toml; cargo uses the registry again (vendor/ left on disk)"
                    } else {
                        "no freeze-vendor config to remove"
                    }
                );
                return Ok(());
            }
            let report = hcc_xtask::vendor::freeze(&root).map_err(XtaskError::Vendor)?;
            println!("vendored             {} crates into vendor/ (Cargo.lock names {})", report.crates, report.lock_packages);
            println!("wrote                .cargo/config.toml (crates-io -> vendor/)");
            println!("next                 cargo test --workspace --offline");
            Ok(())
        }
        Some("gates") => {
            let selection: Vec<u8> = match flag(args, "--only")? {
                None => hcc_xtask::gates::ALL.to_vec(),
                Some(list) => list
                    .split(',')
                    .map(|g| g.trim().parse::<u8>())
                    .collect::<Result<_, _>>()
                    .map_err(|_| XtaskError::Usage("--only takes gate numbers like 2,6,10".into()))?,
            };
            let root = workspace_root();
            let results = hcc_xtask::gates::run(&root, &selection);
            for result in &results {
                println!("{result}");
            }
            let passed = results.iter().filter(|r| r.pass).count();
            println!("GATES {passed}/{} PASS", results.len());
            if passed == results.len() {
                Ok(())
            } else {
                Err(XtaskError::GatesFailed(results.len() - passed))
            }
        }
        Some("seed") => {
            let path = args
                .get(1)
                .filter(|a| !a.starts_with("--"))
                .ok_or_else(|| XtaskError::Usage("missing blueprint path".into()))?;
            let blueprint = hcc_seed::Blueprint::from_json(&std::fs::read_to_string(path)?)?;
            let report = hcc_seed::seed(&blueprint, &workspace_root())?;
            println!("blueprint            {path}");
            println!("blueprint_blake3     {}", hex::encode(report.emit.blueprint_blake3));
            for (file, hash) in &report.emit.files {
                println!("wrote                {file}  blake3 {}", hex::encode(hash));
            }
            println!("member               {}  (cargo check --offline passed)", report.member);
            Ok(())
        }
        Some("charter-version") => {
            let charter_path = positional(args)?;
            let vault = flag(args, "--vault")?
                .ok_or_else(|| XtaskError::Usage("charter-version needs --vault <eduba_vault.db>".into()))?;
            let bytes = std::fs::read(charter_path)?;
            let declared = hcc_xtask::charter_release(&bytes)?;
            hcc_xtask::check_charter_file_name(Path::new(charter_path), &declared)?;
            let to_version = match flag(args, "--to-version")? {
                None => declared.as_str(),
                Some(v) if v == declared => v,
                Some(v) => {
                    return Err(XtaskError::Usage(format!(
                        "--to-version {v} differs from v{declared} on the charter's first line"
                    )))
                }
            };
            let baked = hcc_seal::BAKED_SEAL;
            let royal = baked
                .and_then(|b| b.royal)
                .ok_or(XtaskError::Seal(hcc_seal::SealError::NoRoyalSeal))?;
            let charter = hcc_seal::SystemCharter::load(bytes)
                .verify(baked.as_ref())
                .map_err(|refusal| XtaskError::Seal(refusal.error))?;
            let mut stele = hcc_iedb_stele::Stele::open(Path::new(vault))
                .map_err(|e| XtaskError::Usage(format!("vault: {e}")))?;
            let row = stele
                .record_charter_version(&charter, &royal, to_version)
                .map_err(|e| XtaskError::Usage(format!("charter-version: {e}")))?;
            let rows = stele
                .verify_chain()
                .map_err(|e| XtaskError::Usage(format!("vault: {e}")))?;
            let lineage = stele
                .lineage()
                .map_err(|e| XtaskError::Usage(format!("vault: {e}")))?;
            println!("stele_id             {}", row.stele_id);
            println!("blake3               {}", hex::encode(row.blake3_digest));
            for epoch in &lineage {
                println!(
                    "charter              v{}  {} bytes  {}  (row {})",
                    epoch.version,
                    epoch.byte_len,
                    hex::encode(epoch.digest),
                    epoch.stele_id
                );
            }
            println!("chain                verified, {rows} row(s)");
            Ok(())
        }
        Some("krypt-rmk") => {
            let path = args.get(1).filter(|a| !a.starts_with("--")).map_or("keys/krypt.rmk", String::as_str);
            hcc_xtask::krypt_rmk(Path::new(path))?;
            println!("wrote                {path}  (32 random bytes; mode 0600 on unix; never commit, keep a private backup)");
            println!("next                 restart hcc-daemon; it loads {path} with --rmk (default keys/krypt.rmk)");
            Ok(())
        }
        Some("modelfile") => {
            use hcc_xtask::modelfile::{baked_model_name, baked_modelfile_path, render};
            let base = flag(args, "--from")?
                .ok_or_else(|| XtaskError::Usage("modelfile --from <installed base model>".into()))?;
            let root = workspace_root();
            let charter = std::fs::read(root.join(hcc_seal::BAKED_CHARTER_PATH))?;
            let text = render(&charter, hcc_seal::BAKED_SEAL.as_ref(), base)?;
            let (path, name) = (baked_modelfile_path(), baked_model_name());
            let target = root.join(&path);
            if let Some(dir) = target.parent() {
                std::fs::create_dir_all(dir)?;
            }
            std::fs::write(&target, text.as_bytes())?;
            println!("charter              {}", hcc_seal::BAKED_CHARTER_PATH);
            println!("wrote                {path}  ({} bytes, FROM {base})", text.len());
            println!("next                 ollama create {name} -f {path}");
            Ok(())
        }
        Some("polymorph") => {
            use hcc_polymorph::{emit, probe, Target};
            let probe = probe()?;
            let target = match (args.get(1).map(String::as_str), args.get(2)) {
                (Some("probe"), None) => {
                    println!("rustc                {}", probe.rustc);
                    println!("host                 {}", probe.host);
                    println!("llvm                 {}", probe.llvm.as_deref().unwrap_or("?"));
                    println!("native cpu           {}", probe.native_cpu.as_deref().unwrap_or("?"));
                    println!("target cpus          {}", probe.target_cpus.len());
                    println!("installed targets    {}", probe.installed_targets.join(", "));
                    let wasm = probe.wasm_targets();
                    println!(
                        "wasm                 {}",
                        if wasm.is_empty() { "none installed (rustup target add wasm32-unknown-unknown needs the network)".to_owned() } else { wasm.join(", ") }
                    );
                    return Ok(());
                }
                (Some("native"), Some(package)) => (
                    package,
                    Target::Native { cpu: args.get(3).map_or("native", String::as_str).to_owned() },
                ),
                (Some("wasm"), Some(package)) => (
                    package,
                    Target::Wasm { triple: args.get(3).map_or("wasm32-unknown-unknown", String::as_str).to_owned() },
                ),
                _ => {
                    return Err(XtaskError::Usage(
                        "polymorph probe | polymorph native <package> [cpu] | polymorph wasm <package> [wasm32 triple]".into(),
                    ))
                }
            };
            let (package, target) = target;
            let report = emit(&workspace_root(), package, &target, &probe)?;
            println!("package              {}", report.package);
            println!("triple               {}", report.triple);
            if let Some(cpu) = &report.resolved_cpu {
                println!("cpu                  {cpu}");
            }
            println!("rustflags            {}", report.rustflags);
            println!("target dir           {}", report.target_dir);
            for artifact in &report.artifacts {
                println!(
                    "artifact             {}  {} bytes  blake3 {}",
                    artifact.path,
                    artifact.bytes,
                    hex::encode(artifact.blake3)
                );
            }
            Ok(())
        }
        _ => Err(XtaskError::Usage(
            "commands: keygen | sign-charter <charter> --key <file> | seal-charter <charter> [--pubkey <file> --sig <file>] | hygiene <charter> | seed <blueprint.json> | gates [--only N,N] | freeze-vendor [--undo] | modelfile --from <base> | charter-version <charter> --vault <db> [--to-version X.Y.Z] | krypt-rmk [path] | polymorph probe|native <pkg> [cpu]|wasm <pkg> [triple]".into(),
        )),
    }
}
