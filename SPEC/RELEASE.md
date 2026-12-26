# Cutting a Ziggurat release (charter bump)

The release a build runs is the version on the first line of the charter it was sealed for
(`ZIGGURAT v<MAJOR.MINOR.PATCH> SYSTEM CHARTER`). `xtask seal-charter` reads it and writes
`crates/hcc-seal/src/baked_release.rs` next to `baked.rs`. Everything else follows from there:

| What | Comes from |
|---|---|
| Daemon `ziggurat_version` (status, health), default `--charter` path | `BAKED_CHARTER_VERSION`, `BAKED_CHARTER_PATH` |
| New stele rows (`version_tag`) and a new vault's genesis | `hcc_iedb_stele::VERSION_TAG` = the baked release |
| `xtask modelfile`: model name, file name, SYSTEM path | the sealed charter's first line: `ziggurat:<release>`, `models/ziggurat-<release>.Modelfile` |
| `genie.prompt.seal` job | the running charter's release |
| `xtask charter-version` | the charter's first line (`--to-version` is optional and must match) |
| Desktop window title, bundle version | the baked release; Cargo `[workspace.package] version` (a test makes them equal) |
| Cockpit title, header and default model | `ziggurat_version` from the daemon that answers |

A charter for release X must be named `charters/ZIGGURAT_vX.txt`; seal-charter refuses any other name.
An existing vault keeps the release its genesis was written under; only `charter-version` moves it.

## Operator ceremony (Windows PowerShell 5.1, repo root `C:\src\Ziggurat`)

Run each block in order. Nothing here touches the live vault until step 7, and step 7 waits for your go.

1. Stop the app and any `hcc-daemon`, then confirm nothing owns the port (no output means free):

   ```powershell
   Get-NetTCPConnection -LocalPort 7749 -State Listen -ErrorAction SilentlyContinue | ForEach-Object { Get-Process -Id $_.OwningProcess | Select-Object Id, Path }
   ```

2. Keep the pre-upgrade pieces together: vault copy, the v1.0.0 daemon exe and the v1.0.0 commit.

   ```powershell
   New-Item -ItemType Directory -Force backups | Out-Null
   Copy-Item eduba_vault.db backups\eduba_vault.pre-1.0.1.db
   Copy-Item "$env:CARGO_TARGET_DIR\debug\hcc-daemon.exe" backups\hcc-daemon-1.0.0.exe
   git rev-parse HEAD | Out-File -Encoding ascii backups\pre-1.0.1.commit.txt
   ```

3. Put the approved charter in place and bump the workspace version (LF kept):

   ```powershell
   Copy-Item <approved file> charters\ZIGGURAT_v1.0.1.txt
   cargo +1.99.0 run --offline -p hcc-xtask -- hygiene charters\ZIGGURAT_v1.0.1.txt
   $t = [IO.File]::ReadAllText("$PWD\Cargo.toml"); [IO.File]::WriteAllText("$PWD\Cargo.toml", $t.Replace('version = "1.0.0"', 'version = "1.0.1"'))
   ```

4. Sign and seal with the existing operator key (same key as genesis), twice, and compare:

   ```powershell
   cargo +1.99.0 run --offline -p hcc-xtask -- sign-charter charters\ZIGGURAT_v1.0.1.txt --key keys\operator.key --out keys\charter-1.0.1.sig
   cargo +1.99.0 run --offline -p hcc-xtask -- seal-charter charters\ZIGGURAT_v1.0.1.txt --pubkey keys\operator.pub --sig keys\charter-1.0.1.sig
   Get-FileHash crates\hcc-seal\src\baked.rs, crates\hcc-seal\src\baked_release.rs
   cargo +1.99.0 run --offline -p hcc-xtask -- seal-charter charters\ZIGGURAT_v1.0.1.txt --pubkey keys\operator.pub --sig keys\charter-1.0.1.sig
   Get-FileHash crates\hcc-seal\src\baked.rs, crates\hcc-seal\src\baked_release.rs
   cargo +1.99.0 run --offline -p hcc-xtask -- modelfile --from cogito:latest
   ```

   The two hash listings must be identical, and `release` must print `v1.0.1`.

5. LEVEL on the sealed candidate:

   ```powershell
   cargo +1.99.0 check --workspace --all-targets --offline
   cargo +1.99.0 clippy --workspace --all-targets --offline -- -D warnings -D clippy::unwrap_used -D clippy::expect_used -D clippy::panic
   cargo +1.99.0 test --workspace --offline --no-fail-fast
   cargo +1.99.0 run --offline -p hcc-xtask -- gates
   ```

6. Rehearse the cutover on a copy (Z06). Each line says what it must show:

   ```powershell
   Copy-Item backups\eduba_vault.pre-1.0.1.db backups\rehearse.db
   cargo +1.99.0 run --offline -p hcc-xtask -- charter-version charters\ZIGGURAT_v1.0.1.txt --vault backups\rehearse.db
   cargo +1.99.0 run --offline -p hcc-xtask -- charter-version charters\ZIGGURAT_v1.0.1.txt --vault backups\rehearse.db
   ```

   The first prints two `charter` lines (v1.0.0, v1.0.1); the second is refused ("already on this charter").
   Then, in a second window, `cargo +1.99.0 run --offline -p hcc-daemon -- --db backups\rehearse.db` must log
   `charter v1.0.1 (2 version(s) in lineage); BATON replayed N trace(s)`, and
   `curl.exe -s http://127.0.0.1:7749/v1/ziggurat/health` must show `"ziggurat_version":"1.0.1"` and the
   `process_id` of that window's daemon. Stop it. `backups\hcc-daemon-1.0.0.exe --db backups\rehearse.db`
   must log "lineage ends at a different charter" (old build refused), and
   `backups\hcc-daemon-1.0.0.exe --db backups\eduba_vault.pre-1.0.1.db` must boot with genesis found (restore works).
   Run the old exe from the repo root so it finds `charters\ZIGGURAT_v1.0.0.txt`.

7. Live cutover, only once you say so: the same `charter-version` line with `--vault eduba_vault.db`.

8. Commit the release: `charters/ZIGGURAT_v1.0.1.txt`, `crates/hcc-seal/src/baked.rs`,
   `crates/hcc-seal/src/baked_release.rs`, `Cargo.toml`, `Cargo.lock`, `models/ziggurat-1.0.1.Modelfile`.
   Never `keys/`. Then `ollama create ziggurat:1.0.1 -f models/ziggurat-1.0.1.Modelfile`.

9. Desktop check: start the app with nothing else on 7749. The window title and cockpit header say v1.0.1
   and the badge is ROYAL_SEAL_LOCKED. If the badge says FOREIGN DAEMON, another process answered on 7749
   (its pid and path are in the red box): stop it and restart the app.

## Cloud rehearsal record (2026-12-26, throwaway key, not the operator's)

Run on the release-wiring branch with a test key standing in for the operator key and the 2026-11-02
draft as `charters/ZIGGURAT_v1.0.1.txt` (draft digest `da99e50f576c206e817d09e8942853babc4d23090d43ff74f3099aa12248c79e`,
4859 bytes, under the test key only). Nothing from it is committed.

- v1.0.0 build: SEALED, genesis created, two jobs and a BATON record written.
- seal-charter on a wrongly named copy: refused. Repeat seal: `baked.rs` and `baked_release.rs` byte-identical.
- v1.0.1 build on the un-migrated vault: SEALED charter, `stele_genesis: false`, jobs held.
- `charter-version --to-version 1.0.2`: refused. Real run: lineage v1.0.0 (row 1) → v1.0.1 (row 6). Repeat: refused.
- v1.0.1 build on the migrated vault: genesis found, 3 traces replayed across both epochs, `genie.prompt.seal`
  reports `ziggurat:1.0.1` and a matching Modelfile, TYPED jobs answer "unimplemented in v1.0.1".
- v1.0.0 build on the migrated vault: refused. v1.0.0 build on the pre-upgrade copy: boots, 3 traces replayed.
- Whole workspace under the v1.0.1 build: 216 tests pass, gates 11/11.

Not covered in the cloud: the operator's real key and vault, Windows, WebView2, the desktop shell's FOREIGN DAEMON
path in a real window, and a wrong-key `charter-version` against a real build (covered by stele unit tests).
