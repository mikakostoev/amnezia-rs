//! Verified root-helper installation (H3 trust chain), shared by the menu
//! bar UI and the `amnezia helper install` CLI command. Fail-closed: every
//! installer input is sha256-checked against values embedded at build time
//! by `app/make-app.sh`, the bundle signature is verified when bundled, and
//! the root script re-verifies as root before installing anything.

use sha2::{Digest, Sha256};
use std::fs;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

fn sanitize_text(input: &str) -> String {
    input
        .chars()
        .filter(|c| !c.is_control())
        .take(240)
        .collect::<String>()
        .trim()
        .to_string()
}

fn repo_root_from_exe() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let root = exe.ancestors().nth(4)?.to_path_buf();
    if root.join("scripts").join("install-helper.sh").is_file() {
        Some(root)
    } else {
        None
    }
}

/// sha256 hashes of the installer inputs, embedded at build time by
/// `app/make-app.sh` (H3 trust chain). Empty in plain `cargo build` dev
/// builds, in which case installation fails closed (see
/// `verify_install_resources`).
const EMBEDDED_INSTALL_SCRIPT_SHA256: &str = match option_env!("AMNEZIARS_INSTALL_SCRIPT_SHA256") {
    Some(v) => v,
    None => "",
};
const EMBEDDED_HELPER_BINARY_SHA256: &str = match option_env!("AMNEZIARS_HELPER_BINARY_SHA256") {
    Some(v) => v,
    None => "",
};
const EMBEDDED_HELPER_PLIST_SHA256: &str = match option_env!("AMNEZIARS_HELPER_PLIST_SHA256") {
    Some(v) => v,
    None => "",
};

/// Files the root installer will execute/install, and the containing
/// `.app` bundle when running from one.
#[derive(Debug, Clone)]
struct InstallResources {
    script: PathBuf,
    helper: PathBuf,
    plist: PathBuf,
    bundle: Option<PathBuf>,
}

fn sha256_hex_of_file(path: &Path) -> Result<String, String> {
    let mut file =
        fs::File::open(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

/// Fail-closed verification of the installer inputs against the hashes
/// embedded at build time (H3). Empty expected hashes (dev builds not
/// produced by make-app.sh) and any mismatch refuse installation, so a
/// tampered file under ~/Applications or in a repo checkout cannot be
/// executed as root.
fn verify_install_resources(
    resources: &InstallResources,
    expected_script: &str,
    expected_helper: &str,
    expected_plist: &str,
) -> Result<(), String> {
    for (label, path, expected) in [
        ("install script", &resources.script, expected_script),
        ("helper binary", &resources.helper, expected_helper),
        ("plist template", &resources.plist, expected_plist),
    ] {
        if expected.is_empty() {
            return Err(format!(
                "{label} sha256 not embedded in this build - rebuild via app/make-app.sh"
            ));
        }
        let actual = sha256_hex_of_file(path)?;
        if actual != expected {
            return Err(format!(
                "{label} sha256 mismatch (expected {expected}, got {actual}) - refusing to install from tampered files"
            ));
        }
    }
    Ok(())
}

/// Locate installer inputs: inside the signed `.app` bundle
/// (`Contents/Resources`, produced by make-app.sh) when running bundled,
/// otherwise the repo checkout layout (dev fallback, same verification).
fn locate_install_resources() -> Result<InstallResources, String> {
    let exe =
        std::env::current_exe().map_err(|e| format!("cannot locate current executable: {e}"))?;
    if let Some(macos_dir) = exe.parent() {
        if let Some(contents_dir) = macos_dir.parent() {
            if let Some(bundle_dir) = contents_dir.parent() {
                let in_bundle = macos_dir.file_name().map(|n| n == "MacOS").unwrap_or(false)
                    && contents_dir
                        .file_name()
                        .map(|n| n == "Contents")
                        .unwrap_or(false)
                    && bundle_dir.extension().map(|e| e == "app").unwrap_or(false);
                if in_bundle {
                    let resources_dir = contents_dir.join("Resources");
                    let script = resources_dir.join("install-helper.sh");
                    if script.is_file() {
                        return Ok(InstallResources {
                            script,
                            helper: resources_dir.join("utun-helper"),
                            plist: resources_dir.join("dev.amneziars.helper.plist"),
                            bundle: Some(bundle_dir.to_path_buf()),
                        });
                    }
                }
            }
        }
    }
    let root = repo_root_from_exe()
        .ok_or_else(|| "could not locate app bundle or repository root".to_string())?;
    Ok(InstallResources {
        script: root.join("scripts").join("install-helper.sh"),
        helper: root.join("target/release/utun-helper"),
        plist: root.join("helper/launchd/dev.amneziars.helper.plist"),
        bundle: None,
    })
}

fn verify_app_bundle_signature(bundle: &Path) -> Result<(), String> {
    let output = std::process::Command::new("/usr/bin/codesign")
        .args(["--verify", "--strict"])
        .arg(bundle)
        .output()
        .map_err(|e| format!("could not run codesign: {e}"))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(
            "app bundle signature verification failed - refusing to install helper from a tampered bundle"
                .to_string(),
        )
    }
}

fn shell_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn applescript_literal(s: &str) -> Result<String, String> {
    if s.chars().any(|c| c == '\n' || c == '\r' || c.is_control()) {
        return Err("command contains control characters".to_string());
    }
    let escaped = s.replace('\\', "\\\\").replace('"', "\\\"");
    Ok(format!("\"{escaped}\""))
}

fn osascript_install_script(
    resources: &InstallResources,
    uid: u32,
    expected_script_sha256: &str,
    expected_helper_sha256: &str,
    expected_plist_sha256: &str,
) -> Result<String, String> {
    let script = &resources.script;
    if !script.is_file() {
        return Err("install script not found".to_string());
    }
    let helper = &resources.helper;
    let helper_ready = helper.is_file()
        && helper
            .metadata()
            .map(|m| m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false);
    if !helper_ready {
        return Err("helper binary not found (run ./app/make-app.sh first)".to_string());
    }
    let script_str = script
        .to_str()
        .ok_or_else(|| "install script path is not valid UTF-8".to_string())?;
    // The expected hashes travel with the command so the root script
    // re-verifies them as root immediately before installing (H3): a
    // swap between this check and the admin prompt still fails closed.
    let command = format!(
        "/bin/bash {} --as-root --allowed-uid {} --expected-script-sha256 {} --expected-helper-sha256 {} --expected-plist-sha256 {}",
        shell_single_quote(script_str),
        uid,
        expected_script_sha256,
        expected_helper_sha256,
        expected_plist_sha256
    );
    let literal = applescript_literal(&command)?;
    Ok(format!(
        "do shell script {} with administrator privileges",
        literal
    ))
}

pub fn run_admin_install() -> Result<(), String> {
    let resources = locate_install_resources()?;
    verify_install_resources(
        &resources,
        EMBEDDED_INSTALL_SCRIPT_SHA256,
        EMBEDDED_HELPER_BINARY_SHA256,
        EMBEDDED_HELPER_PLIST_SHA256,
    )?;
    if let Some(bundle) = &resources.bundle {
        verify_app_bundle_signature(bundle)?;
    }
    let uid = unsafe { libc::getuid() };
    if uid == 0 {
        return Err("refusing to install helper from a root session".to_string());
    }
    let script = osascript_install_script(
        &resources,
        uid,
        EMBEDDED_INSTALL_SCRIPT_SHA256,
        EMBEDDED_HELPER_BINARY_SHA256,
        EMBEDDED_HELPER_PLIST_SHA256,
    )?;
    let output = std::process::Command::new("/usr/bin/osascript")
        .arg("-e")
        .arg(&script)
        .output()
        .map_err(|e| format!("could not run osascript: {e}"))?;
    if output.status.success() {
        Ok(())
    } else {
        let stderr_raw = String::from_utf8_lossy(&output.stderr);
        if stderr_raw.contains("-128") || stderr_raw.contains("User canceled") {
            return Err("helper installation canceled - press Connect to try again".to_string());
        }
        let stderr = sanitize_text(&stderr_raw);
        if !stderr.is_empty() {
            Err(format!("helper installation failed: {stderr}"))
        } else {
            Err(format!(
                "helper installation failed (osascript exited with {})",
                output.status
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn install_resource_verification_refuses_tampered_files() {
        let dir = std::env::temp_dir().join(format!(
            "amnezia-install-verify-test-{}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        let script = dir.join("install-helper.sh");
        let helper = dir.join("utun-helper");
        let plist = dir.join("dev.amneziars.helper.plist");
        fs::write(&script, "#!/bin/bash\necho original\n").unwrap();
        fs::write(&helper, b"fake-helper-binary").unwrap();
        fs::write(&plist, "<plist>original</plist>").unwrap();
        let resources = InstallResources {
            script: script.clone(),
            helper: helper.clone(),
            plist: plist.clone(),
            bundle: None,
        };
        let hs = sha256_hex_of_file(&script).unwrap();
        let hh = sha256_hex_of_file(&helper).unwrap();
        let hp = sha256_hex_of_file(&plist).unwrap();
        assert_eq!(hs.len(), 64);
        assert!(verify_install_resources(&resources, &hs, &hh, &hp).is_ok());

        // Tamper simulation (H3 acceptance): any changed installer input
        // must refuse installation.
        fs::write(&script, "#!/bin/bash\necho TAMPERED\n").unwrap();
        let err = verify_install_resources(&resources, &hs, &hh, &hp).unwrap_err();
        assert!(err.contains("mismatch"), "unexpected error: {err}");
        assert!(err.contains("install script"), "unexpected error: {err}");
        fs::write(&script, "#!/bin/bash\necho original\n").unwrap();
        fs::write(&helper, b"tampered-helper").unwrap();
        let err = verify_install_resources(&resources, &hs, &hh, &hp).unwrap_err();
        assert!(err.contains("helper binary"), "unexpected error: {err}");

        // Missing embedded hashes (plain cargo dev build) fail closed.
        let err = verify_install_resources(&resources, "", "", "").unwrap_err();
        assert!(err.contains("not embedded"), "unexpected error: {err}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn applescript_escaping_roundtrips_quotes_and_backslashes() {
        let command = "/bin/bash '/Users/example/My Projects/a\"b\\c/install-helper.sh' --as-root --allowed-uid 501";
        let literal = applescript_literal(command).unwrap();
        assert_eq!(
            literal,
            "\"/bin/bash '/Users/example/My Projects/a\\\"b\\\\c/install-helper.sh' --as-root --allowed-uid 501\""
        );
        assert!(applescript_literal("line\nbreak").is_err());
        assert_eq!(shell_single_quote("a'b"), "'a'\\''b'");
    }
}
