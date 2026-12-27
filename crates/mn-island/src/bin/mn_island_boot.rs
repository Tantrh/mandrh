//! Emits the pure-Rust ES module loader `boot.js` for `mandrh.dev/play/studio/`.

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let out = args
        .windows(2)
        .find(|w| w[0] == "--out")
        .map_or_else(|| PathBuf::from("boot.js"), |w| PathBuf::from(&w[1]));
    if let Some(parent) = out.parent()
        && !parent.as_os_str().is_empty()
        && let Err(err) = fs::create_dir_all(parent)
    {
        eprintln!("ERR: mkdir {}: {err}", parent.display());
        return ExitCode::FAILURE;
    }
    if let Err(err) = fs::write(&out, mn_island::boot::STUDIO_BOOT_JS) {
        eprintln!("ERR: write {}: {err}", out.display());
        return ExitCode::FAILURE;
    }
    println!(
        "OK: wrote {} ({} B)",
        out.display(),
        mn_island::boot::STUDIO_BOOT_JS.len()
    );
    ExitCode::SUCCESS
}
