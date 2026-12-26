//! Tauri 2 shell (M12 host). Starts Accordion.be on 127.0.0.1:7749 inside the app, then shows
//! the origami cockpit from `origami/dist`. The webview gets no Tauri commands or permissions:
//! it reads everything over loopback HTTP, so the cockpit sees exactly what any client sees.
#![forbid(unsafe_code)]

use std::process::ExitCode;

use hcc_daemon::{boot_and_serve_with, BootConfig, ZIGGURAT_VERSION};

/// Script the webview runs before the cockpit: this shell's process id and release, so the
/// cockpit can tell whether the daemon answering on 127.0.0.1:7749 is the one started below.
pub fn shell_identity_script(process_id: u32, release: &str) -> String {
    format!(
        "Object.defineProperty(window, \"__ZIGGURAT_SHELL__\", {{ value: Object.freeze({{ process_id: {process_id}, release: \"{release}\" }}), writable: false, configurable: false }});"
    )
}

/// Window title for this build: the release of the charter it was sealed for.
pub fn window_title() -> String {
    format!("Ziggurat v{ZIGGURAT_VERSION}")
}

pub fn run() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let config = match BootConfig::from_args(&args) {
        Ok(config) => config,
        Err(err) => {
            eprintln!("ziggurat: {err}");
            return ExitCode::FAILURE;
        }
    };
    let app = tauri::Builder::default().setup(move |app| {
        // Built here rather than in tauri.conf.json so the title and the shell identity come
        // from the baked release instead of a second hand-kept copy of the version.
        tauri::WebviewWindowBuilder::new(app, "main", tauri::WebviewUrl::App("index.html".into()))
            .title(window_title())
            .inner_size(1280.0, 820.0)
            .min_inner_size(960.0, 600.0)
            .initialization_script(shell_identity_script(std::process::id(), ZIGGURAT_VERSION))
            .build()?;
        eprintln!(
            "ziggurat: shell pid {} release v{ZIGGURAT_VERSION}",
            std::process::id()
        );
        tauri::async_runtime::spawn(async move {
            let log = |line: &str| eprintln!("ziggurat: daemon: {line}");
            if let Err(err) = boot_and_serve_with(&config, log).await {
                // Usually: a standalone hcc-daemon already holds 127.0.0.1:7749. The cockpit
                // sees a different process id on /health and shows FOREIGN DAEMON in red.
                eprintln!("ziggurat: daemon: {err}");
            }
        });
        Ok(())
    });
    match app.run(tauri::generate_context!()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("ziggurat: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn title_and_identity_follow_the_baked_release() {
        assert_eq!(window_title(), format!("Ziggurat v{ZIGGURAT_VERSION}"));
        let script = shell_identity_script(4242, ZIGGURAT_VERSION);
        assert!(script.contains("process_id: 4242"));
        assert!(script.contains(&format!("release: \"{ZIGGURAT_VERSION}\"")));
    }

    /// The bundle version comes from Cargo (tauri.conf.json carries none), and Cargo's must be
    /// the sealed release, so the installer, the window and the daemon name one version.
    #[test]
    fn package_version_is_the_sealed_release() {
        assert_eq!(env!("CARGO_PKG_VERSION"), ZIGGURAT_VERSION);
        let conf = include_str!("../tauri.conf.json");
        assert!(
            !conf.contains("\"version\""),
            "tauri.conf.json must not pin a version"
        );
        assert!(
            !conf.contains("\"title\""),
            "the window title is set from the release"
        );
    }
}
