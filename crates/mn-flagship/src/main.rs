//! Emits the pure-Rust WebGL2 ES module loader `boot.js` for `mandrh.dev/play/summit/`.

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
    let js = mn_flagship::boot::render_boot_js();
    if let Err(err) = fs::write(&out, &js) {
        eprintln!("ERR: write {}: {err}", out.display());
        return ExitCode::FAILURE;
    }
    println!("OK: wrote {} ({} B)", out.display(), js.len());
    ExitCode::SUCCESS
}
