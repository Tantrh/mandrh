//! Unsigned UEFI `PE32+` UKI assembly into gitignored `.mn-cache/` (`MN-1.3`).
//!
//! Packs deterministic placeholder sections, verifies the PE image, and signs
//! with `sbsign` only when the tool and operator keys are present.

use crate::fsio;
use crate::pe_uki::{PeArch, UkiAssemblyInput, assemble_uki_pe, parse_and_verify_uki_pe};
use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Live unsigned UKI assembly report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UkiPeAssembleReport {
    pub unsigned_uki_ok: bool,
    pub parse_ok: bool,
    pub wrote_cache: bool,
    pub sbsign_present: bool,
    pub keys_present: bool,
    pub signed_ok: bool,
    pub sbsign_pending: bool,
    pub unsigned_path: String,
    pub all_passed: bool,
}

fn sample_input() -> UkiAssemblyInput {
    UkiAssemblyInput {
        arch: PeArch::Arm64,
        osrel: b"NAME=Mandrh\nID=mandrh\nVERSION_ID=0.0.1\n".to_vec(),
        cmdline: b"ro console=ttyS0 dm-mod.create=verity,root,0,ro".to_vec(),
        uname: b"6.12.0-mandrh".to_vec(),
        linux: b"mandrh-stub-kernel-payload".to_vec(),
        initrd: b"mandrh-initramfs-pcr11-lock".to_vec(),
        pcrpkey: Some(b"mandrh-pcr-pubkey".to_vec()),
    }
}

fn tool_in_path(name: &str) -> bool {
    let Some(path_var) = env::var_os("PATH") else {
        return false;
    };
    env::split_paths(&path_var)
        .any(|dir| dir.join(name).is_file() || dir.join(format!("{name}.exe")).is_file())
}

fn cache_dir(repo_root: &Path) -> PathBuf {
    repo_root.join(".mn-cache/uki")
}

fn key_paths(repo_root: &Path) -> (PathBuf, PathBuf) {
    let dir = repo_root.join(".mn-cache/uki-keys");
    (dir.join("db.key"), dir.join("db.crt"))
}

fn try_sbsign(repo_root: &Path, unsigned: &Path, signed: &Path) -> bool {
    let (key, cert) = key_paths(repo_root);
    Command::new("sbsign")
        .args(["--key"])
        .arg(&key)
        .args(["--cert"])
        .arg(&cert)
        .args(["--output"])
        .arg(signed)
        .arg(unsigned)
        .status()
        .map(|status| status.success() && fsio::is_real_file(signed))
        .unwrap_or(false)
}

/// Assembles an unsigned UKI PE into `.mn-cache/uki/` and signs only when possible.
pub fn run_uki_pe_assemble(repo_root: &Path) -> Result<UkiPeAssembleReport, String> {
    let image =
        assemble_uki_pe(&sample_input()).map_err(|err| format!("assemble failed: {err:?}"))?;
    let parsed = parse_and_verify_uki_pe(&image).map_err(|err| format!("parse failed: {err:?}"))?;
    let parse_ok = parsed.section_count >= 5;
    let out_dir = cache_dir(repo_root);
    let unsigned = out_dir.join("mandrh-unsigned.efi");
    fsio::write_regular_atomic_nofollow(&unsigned, &image, 0o644)?;
    let wrote_cache = fsio::is_real_file(&unsigned);
    let unsigned_uki_ok = parse_ok && wrote_cache && image.starts_with(b"MZ");

    let sbsign_present = tool_in_path("sbsign");
    let (key, cert) = key_paths(repo_root);
    let keys_dir_ok = fsio::reject_symlink_ancestors(&repo_root.join(".mn-cache/uki-keys")).is_ok();
    let keys_present = keys_dir_ok && fsio::is_real_file(&key) && fsio::is_real_file(&cert);
    let signed = out_dir.join("mandrh-slotb.efi");
    let signed_ok = if sbsign_present && keys_present {
        try_sbsign(repo_root, &unsigned, &signed)
    } else {
        false
    };
    let sbsign_pending = !signed_ok;
    Ok(UkiPeAssembleReport {
        unsigned_uki_ok,
        parse_ok,
        wrote_cache,
        sbsign_present,
        keys_present,
        signed_ok,
        sbsign_pending,
        unsigned_path: unsigned.display().to_string(),
        all_passed: unsigned_uki_ok,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn unsigned_uki_assembles_into_scratch_cache() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = env::temp_dir().join(format!("mn-uki-pe-{nanos}"));
        let report = match run_uki_pe_assemble(&root) {
            Ok(r) => r,
            Err(e) => panic!("assemble failed: {e}"),
        };
        assert!(report.unsigned_uki_ok);
        assert!(report.parse_ok);
        assert!(report.wrote_cache);
        assert!(report.sbsign_pending);
        assert!(report.all_passed);
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn unsigned_uki_assemble_refuses_symlinks() -> Result<(), String> {
        use std::os::unix::fs::symlink;

        let root = fsio::create_private_scratch_dir("mn-uki-sym")?;
        let real_dir = root.join("real");
        let cache = root.join(".mn-cache");
        fs::create_dir_all(&real_dir).map_err(|e| e.to_string())?;
        fs::create_dir_all(&cache).map_err(|e| e.to_string())?;
        symlink(&real_dir, cache.join("uki")).map_err(|e| e.to_string())?;
        assert!(run_uki_pe_assemble(&root).is_err());

        fs::remove_file(cache.join("uki")).map_err(|e| e.to_string())?;
        fs::create_dir_all(cache.join("uki")).map_err(|e| e.to_string())?;
        let target = real_dir.join("keep.bin");
        fs::write(&target, b"keep").map_err(|e| e.to_string())?;
        symlink(&target, cache.join("uki/mandrh-unsigned.efi")).map_err(|e| e.to_string())?;
        assert!(run_uki_pe_assemble(&root).is_err());
        assert_eq!(fs::read(&target).ok().as_deref(), Some(&b"keep"[..]));

        let _ = fs::remove_dir_all(&root);
        Ok(())
    }
}
