//! Pure-Rust zero-dependency task runner for `SharbhDev/mandrh`.

mod gates;
mod learn;
mod learn_core;
mod refcheck;
mod refcheck_core;
mod ring0;
#[cfg(test)]
mod sha256;

#[cfg(test)]
pub use learn_core::{unix_o_nofollow, unix_o_nonblock};
mod uki;

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

const BANNED_HYPE: &[&str] = &[
    "next-gen",
    "next-generation",
    "seamless",
    "seamlessly",
    "blazingly",
    "effortlessly",
];

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let repo_root = find_repo_root().unwrap_or_else(|_| PathBuf::from("."));
    let result = dispatch(&repo_root, &args);
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("ERR: {err}");
            ExitCode::FAILURE
        }
    }
}

fn dispatch(repo_root: &Path, args: &[String]) -> Result<(), String> {
    match args {
        [a, b] if a == "docs" && b == "check" => check_docs(repo_root),
        [a, b] if a == "gates" && b == "check" => gates::check(repo_root),
        [a, b] if a == "plan" && b == "check" => check_file_header(repo_root, "plan/README.md"),
        [a, b] if a == "agents" && b == "check" => check_agents(repo_root),
        [a, b] if a == "site" && b == "check" => check_site(repo_root),
        [a, rest @ ..] if a == "learn" => learn::run(repo_root, rest),
        [a] if a == "mn0" => run_mn0_gate(repo_root),
        [a] if a == "mn1" => run_mn1_gate(repo_root),
        [a] if a == "mn2" => run_mn2_gate(repo_root),
        [a] if a == "mn3" => run_mn3_gate(repo_root),
        [a] if a == "uki-check" => gates::check_uki_recipe(repo_root),
        [a] if a == "uki-plan" => print_uki_plan(repo_root, false),
        [a, b] if a == "uki-plan" && b == "--json" => print_uki_plan(repo_root, true),
        [a, b, rest @ ..] if a == "hook" && (b == "pre-commit" || b == "commit-msg") => {
            if b == "pre-commit" {
                check_docs(repo_root)?;
                gates::check(repo_root)?;
            } else if let Some(msg_path) = rest.first() {
                check_commit_msg(Path::new(msg_path))?;
            } else {
                return Err("Missing commit message file path for `hook commit-msg`.".to_owned());
            }
            Ok(())
        }
        [a] if a == "install-hooks" => install_hooks(repo_root),
        _ => Err("Usage: cargo xtask <docs check | gates check | plan check | agents check | site check | learn <subcmd> | mn0 | mn1 | mn2 | mn3 | uki-check | uki-plan [--json] | install-hooks>".to_owned()),
    }
}

fn print_uki_plan(repo_root: &Path, json: bool) -> Result<(), String> {
    let version = fs::read_to_string(repo_root.join("VERSION"))
        .map_err(|e| format!("Failed reading VERSION: {e}"))?
        .trim()
        .to_owned();
    let recipe = uki::load_and_validate_recipe(repo_root)?;
    let plan = uki::build_plan(&recipe, &version, "SlotB");
    if json {
        println!("{}", plan.to_json());
    } else {
        println!(
            "UKI dry-run plan ({}, {}, zero_python={}, tries_left={}):",
            plan.version, plan.slot, plan.zero_python, plan.tries_left
        );
        for (idx, step) in plan.steps.iter().enumerate() {
            println!("  {}. {} {}", idx + 1, step.tool, step.args.join(" "));
        }
    }
    Ok(())
}

fn run_mn1_gate(repo_root: &Path) -> Result<(), String> {
    let test_status = Command::new("cargo")
        .args(["test", "--workspace"])
        .current_dir(repo_root)
        .status()
        .map_err(|e| format!("Failed running cargo test --workspace: {e}"))?;
    if !test_status.success() {
        return Err("MN-1 workspace tests failed.".to_owned());
    }
    let init_out = Command::new("cargo")
        .args(["run", "--quiet", "-p", "mn-cli", "--", "init-sim", "--json"])
        .current_dir(repo_root)
        .output()
        .map_err(|e| format!("Failed running mn init-sim: {e}"))?;
    let init_stdout = String::from_utf8_lossy(&init_out.stdout);
    if !init_out.status.success() || !init_stdout.contains("\"all_passed\":true") {
        return Err(format!("MN-1 init-sim check failed: {init_stdout}"));
    }
    let plan_out = Command::new("cargo")
        .args(["run", "--quiet", "-p", "mn-cli", "--", "uki-plan", "--json"])
        .current_dir(repo_root)
        .output()
        .map_err(|e| format!("Failed running mn uki-plan: {e}"))?;
    let plan_stdout = String::from_utf8_lossy(&plan_out.stdout);
    if !plan_out.status.success()
        || !plan_stdout.contains("\"zero_python\":true")
        || !plan_stdout.contains("mkfs.erofs")
        || !plan_stdout.contains("veritysetup")
        || !plan_stdout.contains("sbsign")
    {
        return Err(format!("MN-1 uki-plan check failed: {plan_stdout}"));
    }
    let doc_out = Command::new("cargo")
        .args(["run", "--quiet", "-p", "mn-cli", "--", "doctor", "--json"])
        .current_dir(repo_root)
        .output()
        .map_err(|e| format!("Failed running mn doctor: {e}"))?;
    let doc_stdout = String::from_utf8_lossy(&doc_out.stdout);
    if !doc_out.status.success()
        || !doc_stdout.contains("\"ok\":true")
        || !doc_stdout.contains("\"init_sim_ok\":true")
    {
        return Err(format!("MN-1 doctor check failed: {doc_stdout}"));
    }
    uki::check_uki_recipe(repo_root)?;
    println!("OK: MN-1.1..MN-1.3 measured sub-gates passed.");
    Ok(())
}

fn run_mn2_gate(repo_root: &Path) -> Result<(), String> {
    let test_status = Command::new("cargo")
        .args(["test", "--workspace"])
        .current_dir(repo_root)
        .status()
        .map_err(|e| format!("Failed running cargo test --workspace: {e}"))?;
    if !test_status.success() {
        return Err("MN-2 workspace tests failed.".to_owned());
    }
    let att_out = Command::new("cargo")
        .args([
            "run",
            "--quiet",
            "-p",
            "mn-cli",
            "--",
            "attest-sim",
            "--json",
        ])
        .current_dir(repo_root)
        .output()
        .map_err(|e| format!("Failed running mn attest-sim: {e}"))?;
    let att_stdout = String::from_utf8_lossy(&att_out.stdout);
    if !att_out.status.success()
        || !att_stdout.contains("\"all_passed\":true")
        || !att_stdout.contains("\"blake3_binding_verified\":true")
    {
        return Err(format!("MN-2 attest-sim check failed: {att_stdout}"));
    }
    let doc_out = Command::new("cargo")
        .args(["run", "--quiet", "-p", "mn-cli", "--", "doctor", "--json"])
        .current_dir(repo_root)
        .output()
        .map_err(|e| format!("Failed running mn doctor: {e}"))?;
    let doc_stdout = String::from_utf8_lossy(&doc_out.stdout);
    if !doc_out.status.success()
        || !doc_stdout.contains("\"ok\":true")
        || !doc_stdout.contains("\"attest_sim_ok\":true")
    {
        return Err(format!("MN-2 doctor check failed: {doc_stdout}"));
    }
    println!("OK: MN-2.1 measured sub-gate passed.");
    Ok(())
}

fn run_mn3_gate(repo_root: &Path) -> Result<(), String> {
    let test_status = Command::new("cargo")
        .args(["test", "--workspace"])
        .current_dir(repo_root)
        .status()
        .map_err(|e| format!("Failed running cargo test --workspace: {e}"))?;
    if !test_status.success() {
        return Err("MN-3 workspace tests failed.".to_owned());
    }
    let ring0_out = Command::new("cargo")
        .args([
            "run",
            "--quiet",
            "-p",
            "mn-cli",
            "--",
            "ring0-sim",
            "--json",
        ])
        .current_dir(repo_root)
        .output()
        .map_err(|e| format!("Failed running mn ring0-sim: {e}"))?;
    let ring0_stdout = String::from_utf8_lossy(&ring0_out.stdout);
    if !ring0_out.status.success()
        || !ring0_stdout.contains("\"all_passed\":true")
        || !ring0_stdout.contains("\"no_std_core_verified\":true")
    {
        return Err(format!("MN-3 ring0-sim check failed: {ring0_stdout}"));
    }
    let doc_out = Command::new("cargo")
        .args(["run", "--quiet", "-p", "mn-cli", "--", "doctor", "--json"])
        .current_dir(repo_root)
        .output()
        .map_err(|e| format!("Failed running mn doctor: {e}"))?;
    let doc_stdout = String::from_utf8_lossy(&doc_out.stdout);
    if !doc_out.status.success()
        || !doc_stdout.contains("\"ok\":true")
        || !doc_stdout.contains("\"ring0_sim_ok\":true")
    {
        return Err(format!("MN-3 doctor check failed: {doc_stdout}"));
    }
    ring0::check_ring0_boundary(repo_root)?;
    println!("OK: MN-3.1 measured sub-gate passed.");
    Ok(())
}

fn run_mn0_gate(repo_root: &Path) -> Result<(), String> {
    let test_status = Command::new("cargo")
        .args(["test", "--workspace"])
        .current_dir(repo_root)
        .status()
        .map_err(|e| format!("Failed running cargo test --workspace: {e}"))?;
    if !test_status.success() {
        return Err("MN-0 workspace tests failed.".to_owned());
    }
    let sim_out = Command::new("cargo")
        .args(["run", "--quiet", "-p", "mn-cli", "--", "sim", "--json"])
        .current_dir(repo_root)
        .output()
        .map_err(|e| format!("Failed running mn sim: {e}"))?;
    let sim_stdout = String::from_utf8_lossy(&sim_out.stdout);
    if !sim_out.status.success() || !sim_stdout.contains("\"all_passed\":true") {
        return Err(format!("MN-0 sim check failed: {sim_stdout}"));
    }
    let doc_out = Command::new("cargo")
        .args(["run", "--quiet", "-p", "mn-cli", "--", "doctor", "--json"])
        .current_dir(repo_root)
        .output()
        .map_err(|e| format!("Failed running mn doctor: {e}"))?;
    let doc_stdout = String::from_utf8_lossy(&doc_out.stdout);
    if !doc_out.status.success() || !doc_stdout.contains("\"ok\":true") {
        return Err(format!("MN-0 doctor check failed: {doc_stdout}"));
    }
    println!("OK: MN-0 measured gate passed.");
    Ok(())
}

fn find_repo_root() -> Result<PathBuf, String> {
    let mut cur = env::current_dir().map_err(|e| format!("current_dir failed: {e}"))?;
    loop {
        if cur.join("VERSION").is_file() && cur.join(".srx/gates.yaml").is_file() {
            return Ok(cur);
        }
        if !cur.pop() {
            return Err("Could not locate Mandrh repository root.".to_owned());
        }
    }
}

fn check_docs(repo_root: &Path) -> Result<(), String> {
    let version = fs::read_to_string(repo_root.join("VERSION"))
        .map_err(|e| format!("Failed reading VERSION: {e}"))?
        .trim()
        .to_owned();
    let dirs = [
        "design",
        "specs",
        "adr",
        "principles",
        "features",
        "dossiers",
        "research",
        "plan",
        "learn",
    ];
    for dir in dirs {
        let path = repo_root.join(dir);
        let entries = fs::read_dir(&path).map_err(|e| format!("Failed reading {dir}: {e}"))?;
        for entry in entries.flatten() {
            let file = entry.path();
            if file.extension().and_then(|e| e.to_str()) != Some("md") {
                continue;
            }
            let rel = file
                .strip_prefix(repo_root)
                .unwrap_or(&file)
                .to_string_lossy();
            let text =
                fs::read_to_string(&file).map_err(|e| format!("Failed reading {rel}: {e}"))?;
            let body = strip_front_matter(&text);
            let top: String = body.lines().take(20).collect::<Vec<_>>().join("\n");
            if !top.contains("ASD-STE100 Issue 9") {
                return Err(format!("{rel} missing 'ASD-STE100 Issue 9' header."));
            }
            if !top.contains(&format!("`{version}`")) {
                return Err(format!("{rel} version does not match VERSION `{version}`."));
            }
            let lower = body.to_lowercase();
            for term in BANNED_HYPE {
                if lower.contains(term) {
                    return Err(format!("{rel} contains banned hype term '{term}'."));
                }
            }
        }
    }
    if repo_root.join(".srx/reference-facts.yaml").is_file() {
        refcheck::check(repo_root).map_err(|errs| errs.join("\n"))?;
    }
    println!(
        "OK: docs check passed (VERSION `{version}`, ASD-STE100 headers, refcheck, zero banned terms)."
    );
    Ok(())
}

fn strip_front_matter(md: &str) -> &str {
    let trimmed = md
        .strip_prefix("---\n")
        .or_else(|| md.strip_prefix("---\r\n"));
    let Some(rest) = trimmed else {
        return md;
    };
    if let Some(pos) = rest.find("\n---\n") {
        &rest[pos + 5..]
    } else if let Some(pos) = rest.find("\n---\r\n") {
        &rest[pos + 6..]
    } else {
        md
    }
}

fn check_commit_msg(path: &Path) -> Result<(), String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("Failed reading commit message '{}': {e}", path.display()))?;
    let has_dco = raw.lines().any(|line| {
        let t = line.trim();
        if let Some(after) = t.strip_prefix("Signed-off-by:") {
            let v = after.trim();
            v.contains('<') && v.contains('>') && v.contains('@')
        } else {
            false
        }
    });
    if !has_dco {
        return Err("commit-msg failed: missing Signed-off-by: trailer.".to_owned());
    }
    Ok(())
}

fn check_file_header(repo_root: &Path, rel: &str) -> Result<(), String> {
    let text = fs::read_to_string(repo_root.join(rel))
        .map_err(|e| format!("Failed reading {rel}: {e}"))?;
    if !text.contains("ASD-STE100 Issue 9") {
        return Err(format!("{rel} missing ASD-STE100 Issue 9 header."));
    }
    println!("OK: plan check passed.");
    Ok(())
}

fn check_agents(repo_root: &Path) -> Result<(), String> {
    let a = fs::read_to_string(repo_root.join("AGENTS.md"))
        .map_err(|e| format!("Failed reading AGENTS.md: {e}"))?;
    let g = fs::read_to_string(repo_root.join("GEMINI.md"))
        .map_err(|e| format!("Failed reading GEMINI.md: {e}"))?;
    if a != g {
        return Err("AGENTS.md and GEMINI.md have drifted.".to_owned());
    }
    if !repo_root.join(".agents/rules/mandrh.md").is_file() {
        return Err("Missing .agents/rules/mandrh.md.".to_owned());
    }
    for door in ["onboard.md", "start.md", "land.md"] {
        let rel = format!(".agents/doors/{door}");
        if !repo_root.join(&rel).is_file() {
            return Err(format!("Missing required front-door '{rel}'."));
        }
    }
    println!("OK: agents check passed (AGENTS.md == GEMINI.md, 3 front-doors present).");
    Ok(())
}

fn check_site(repo_root: &Path) -> Result<(), String> {
    for rel in [
        "crates/mn-site/Cargo.toml",
        "crates/mn-site/assets/nx.css",
        "crates/mn-site/src/nx.rs",
        "brand/assets/mark.svg",
        "brand/themes/mandrh.toml",
    ] {
        if !repo_root.join(rel).is_file() {
            return Err(format!("Missing required site asset '{rel}'."));
        }
    }
    println!("OK: site check passed.");
    Ok(())
}

fn install_hooks(repo_root: &Path) -> Result<(), String> {
    let status = Command::new("git")
        .args(["config", "core.hooksPath", ".githooks"])
        .current_dir(repo_root)
        .status()
        .map_err(|e| format!("Failed running git config: {e}"))?;
    if !status.success() {
        return Err("git config core.hooksPath .githooks failed.".to_owned());
    }
    println!("OK: installed .githooks.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gates_module_rejects_empty_root() {
        let missing = Path::new("/nonexistent-mandrh-test-root");
        assert!(gates::check(missing).is_err());
    }
}
