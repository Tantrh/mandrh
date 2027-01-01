//! Pure-Rust UKI recipe validator and dry-run assembly planner (`MN-1.3`).

use crate::fsio;
use crate::terminal::sanitize_terminal_text;
use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::process::Command;

const MAX_WALK_DEPTH: usize = 64;
const REQUIRED_FORBIDDEN_TOOLS: &[&str] = &["ukify", "mkosi", "python", "python3"];
const REQUIRED_INTEROP_TOOLS: &[&str] = &["mkfs.erofs", "veritysetup", "sbsign"];
const FORBIDDEN_EXTENSIONS: &[&str] = &["py", "uki", "erofs", "iso", "img", "qcow2", "vmlinuz"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InteropTool {
    pub name: String,
    pub license: String,
    pub role: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UkiRecipe {
    pub schema_version: u32,
    pub mode: String,
    pub forbidden_tools: Vec<String>,
    pub interop_tools: Vec<InteropTool>,
    pub proprietary_firmware_default: bool,
    pub pre_boot_pcr11_lock: String,
    pub state_protection: String,
    pub ab_rollback: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UkiStep {
    pub tool: String,
    pub args: Vec<String>,
    pub license: String,
    pub role: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UkiAssemblyPlan {
    pub version: String,
    pub slot: String,
    pub mode: String,
    pub zero_python: bool,
    pub tries_left: u8,
    pub steps: Vec<UkiStep>,
}

fn unquote(raw: &str) -> String {
    let t = raw.trim();
    t.strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| t.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
        .unwrap_or(t)
        .to_owned()
}

pub fn parse_uki_recipe(raw: &str) -> Result<UkiRecipe, String> {
    let mut schema_version: Option<u32> = None;
    let mut mode = String::new();
    let mut forbidden_tools = Vec::new();
    let mut interop_tools: Vec<InteropTool> = Vec::new();
    let mut proprietary_firmware_default: Option<bool> = None;
    let mut pre_boot_pcr11_lock = String::new();
    let mut state_protection = String::new();
    let mut ab_rollback = String::new();

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Section {
        Root,
        ForbiddenTools,
        InteropTools,
    }
    let mut section = Section::Root;
    let mut cur_tool: Option<InteropTool> = None;

    let flush_tool = |cur: &mut Option<InteropTool>, list: &mut Vec<InteropTool>| {
        if let Some(tool) = cur.take() {
            list.push(tool);
        }
    };

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let is_top_level = !line.starts_with(' ') && !line.starts_with('\t');
        if is_top_level {
            flush_tool(&mut cur_tool, &mut interop_tools);
            section = Section::Root;
        }

        match section {
            Section::ForbiddenTools => {
                if let Some(item) = trimmed.strip_prefix('-') {
                    forbidden_tools.push(unquote(item));
                    continue;
                }
                return Err(format!("Unexpected line in forbidden_tools: '{trimmed}'."));
            }
            Section::InteropTools => {
                if let Some(rest) = trimmed.strip_prefix("- name:") {
                    flush_tool(&mut cur_tool, &mut interop_tools);
                    cur_tool = Some(InteropTool {
                        name: unquote(rest),
                        license: String::new(),
                        role: String::new(),
                    });
                    continue;
                }
                if let Some(tool) = cur_tool.as_mut() {
                    if let Some(v) = trimmed.strip_prefix("license:") {
                        tool.license = unquote(v);
                        continue;
                    }
                    if let Some(v) = trimmed.strip_prefix("role:") {
                        tool.role = unquote(v);
                        continue;
                    }
                }
                return Err(format!("Unexpected line in interop_tools: '{trimmed}'."));
            }
            Section::Root => {
                if trimmed == "forbidden_tools:" {
                    section = Section::ForbiddenTools;
                } else if trimmed == "interop_tools:" {
                    section = Section::InteropTools;
                } else if let Some(v) = trimmed.strip_prefix("schema_version:") {
                    let parsed = unquote(v)
                        .parse::<u32>()
                        .map_err(|_| format!("Invalid schema_version '{v}'."))?;
                    schema_version = Some(parsed);
                } else if let Some(v) = trimmed.strip_prefix("mode:") {
                    mode = unquote(v);
                } else if let Some(v) = trimmed.strip_prefix("proprietary_firmware_default:") {
                    match unquote(v).as_str() {
                        "true" => proprietary_firmware_default = Some(true),
                        "false" => proprietary_firmware_default = Some(false),
                        other => {
                            return Err(format!(
                                "Invalid boolean for proprietary_firmware_default: '{other}'."
                            ));
                        }
                    }
                } else if let Some(v) = trimmed.strip_prefix("pre_boot_pcr11_lock:") {
                    pre_boot_pcr11_lock = unquote(v);
                } else if let Some(v) = trimmed.strip_prefix("state_protection:") {
                    state_protection = unquote(v);
                } else if let Some(v) = trimmed.strip_prefix("ab_rollback:") {
                    ab_rollback = unquote(v);
                }
            }
        }
    }
    flush_tool(&mut cur_tool, &mut interop_tools);

    Ok(UkiRecipe {
        schema_version: schema_version
            .ok_or_else(|| "Missing schema_version in .srx/uki-recipe.yaml.".to_owned())?,
        mode,
        forbidden_tools,
        interop_tools,
        proprietary_firmware_default: proprietary_firmware_default.ok_or_else(|| {
            "Missing proprietary_firmware_default in .srx/uki-recipe.yaml.".to_owned()
        })?,
        pre_boot_pcr11_lock,
        state_protection,
        ab_rollback,
    })
}

pub fn validate_uki_recipe(recipe: &UkiRecipe) -> Result<(), String> {
    if recipe.schema_version != 1 {
        return Err(format!(
            "Unsupported UKI recipe schema_version {}; expected 1.",
            recipe.schema_version
        ));
    }
    if recipe.mode != "user_side_assembly" {
        return Err(
            ".srx/uki-recipe.yaml must stay in user_side_assembly mode at 0.0.1.".to_owned(),
        );
    }
    if recipe.proprietary_firmware_default {
        return Err(".srx/uki-recipe.yaml must disable proprietary firmware defaults.".to_owned());
    }
    if recipe.pre_boot_pcr11_lock != "unconditional_success_and_error" {
        return Err(
            ".srx/uki-recipe.yaml must enforce pre_boot_pcr11_lock = unconditional_success_and_error."
                .to_owned(),
        );
    }
    if recipe.state_protection != "dm-crypt+dm-integrity+tpm-nv-monotonic" {
        return Err(
            ".srx/uki-recipe.yaml must enforce dm-crypt+dm-integrity+tpm-nv-monotonic state_protection."
                .to_owned(),
        );
    }
    if !recipe.ab_rollback.contains("tries-left=3")
        || !recipe.ab_rollback.contains("vacuum-into-slot-a-db")
    {
        return Err(
            ".srx/uki-recipe.yaml ab_rollback must include tries-left=3 and vacuum-into-slot-a-db."
                .to_owned(),
        );
    }
    for &tool in REQUIRED_FORBIDDEN_TOOLS {
        if !recipe.forbidden_tools.iter().any(|t| t == tool) {
            return Err(format!(
                ".srx/uki-recipe.yaml forbidden_tools must include '{tool}'."
            ));
        }
    }
    for &req in REQUIRED_INTEROP_TOOLS {
        let Some(entry) = recipe.interop_tools.iter().find(|t| t.name == req) else {
            return Err(format!(
                ".srx/uki-recipe.yaml interop_tools must include '{req}'."
            ));
        };
        if entry.license.is_empty() || entry.role.is_empty() {
            return Err(format!(
                ".srx/uki-recipe.yaml interop tool '{req}' requires explicit license and role."
            ));
        }
    }
    Ok(())
}

pub fn load_and_validate_recipe(repo_root: &Path) -> Result<UkiRecipe, String> {
    let raw = fsio::read_regular_utf8_capped(
        &repo_root.join(".srx/uki-recipe.yaml"),
        fsio::MAX_XTASK_FILE_BYTES,
        ".srx/uki-recipe.yaml",
    )?;
    let recipe = parse_uki_recipe(&raw)?;
    validate_uki_recipe(&recipe)?;
    Ok(recipe)
}

fn tool_in_path(name: &str) -> bool {
    let Some(path_var) = env::var_os("PATH") else {
        return false;
    };
    env::split_paths(&path_var)
        .any(|dir| dir.join(name).is_file() || dir.join(format!("{name}.exe")).is_file())
}

/// Dry-run or execute the zero-Python UKI assembly plan into gitignored `.mn-cache/`.
pub fn assemble(repo_root: &Path, execute: bool, json: bool) -> Result<(), String> {
    let recipe = load_and_validate_recipe(repo_root)?;
    let version = fsio::read_regular_utf8_capped(
        &repo_root.join("VERSION"),
        fsio::MAX_XTASK_FILE_BYTES,
        "VERSION",
    )?
    .trim()
    .to_owned();
    let plan = build_plan(&recipe, &version, "SlotB");
    if !execute {
        if json {
            println!("{}", plan.to_json());
        } else {
            println!(
                "OK: uki-assemble dry-run | version={} | slot={} | zero_python={} | steps={}",
                plan.version,
                plan.slot,
                plan.zero_python,
                plan.steps.len()
            );
        }
        return Ok(());
    }

    let pe = Command::new("cargo")
        .args([
            "run",
            "--quiet",
            "--bin",
            "mn",
            "--",
            "uki-pe-assemble",
            "--json",
        ])
        .current_dir(repo_root)
        .output()
        .map_err(|e| format!("Failed running mn uki-pe-assemble: {e}"))?;
    let pe_stdout = String::from_utf8_lossy(&pe.stdout);
    if !pe.status.success() || !pe_stdout.contains("\"unsigned_uki_ok\":true") {
        return Err(format!(
            "mn uki-pe-assemble failed: {}",
            sanitize_terminal_text(&pe_stdout)
        ));
    }
    let signed_ok = pe_stdout.contains("\"signed_ok\":true");
    let sbsign_pending = !signed_ok;

    let rootfs_dir = repo_root.join(".mn-cache/rootfs");
    let out_dir = repo_root.join(".mn-cache/uki");
    fsio::ensure_safe_dir_nofollow(&out_dir)?;
    let slot_slug = "slotb";
    let rootfs_img = out_dir.join(format!("mandrh-{version}-{slot_slug}.erofs"));
    let verity_img = out_dir.join(format!("mandrh-{version}-{slot_slug}.verity"));
    let mut rootfs_built = false;
    let mut verity_built = false;
    let rootfs_is_real_dir = fs::symlink_metadata(&rootfs_dir)
        .is_ok_and(|meta| !fsio::is_symlink_or_reparse(&meta) && meta.file_type().is_dir());
    if tool_in_path("mkfs.erofs") && rootfs_is_real_dir {
        let mkfs = Command::new("mkfs.erofs")
            .args(["-zlz4hc", "--all-root"])
            .arg(&rootfs_img)
            .arg(&rootfs_dir)
            .status()
            .map_err(|e| format!("Failed running mkfs.erofs: {e}"))?;
        if !mkfs.success() {
            return Err("mkfs.erofs failed.".to_owned());
        }
        rootfs_built = true;
        if tool_in_path("veritysetup") {
            let verity = Command::new("veritysetup")
                .args(["format"])
                .arg(&rootfs_img)
                .arg(&verity_img)
                .arg("--hash=sha256")
                .status()
                .map_err(|e| format!("Failed running veritysetup: {e}"))?;
            if !verity.success() {
                return Err("veritysetup format failed.".to_owned());
            }
            verity_built = true;
        }
    }
    if json {
        let rootfs_esc = json_escape(&rootfs_img.display().to_string());
        let verity_esc = json_escape(&verity_img.display().to_string());
        println!(
            "{{\"executed\":true,\"zero_python\":true,\"unsigned_uki_ok\":true,\"rootfs_built\":{rootfs_built},\"verity_built\":{verity_built},\"rootfs\":\"{rootfs_esc}\",\"verity\":\"{verity_esc}\",\"signed_ok\":{signed_ok},\"sbsign_pending\":{sbsign_pending}}}"
        );
    } else {
        println!(
            "OK: uki-assemble executed | unsigned_uki_ok=true | rootfs_built={rootfs_built} | verity_built={verity_built} | signed_ok={signed_ok} | sbsign_pending={sbsign_pending}"
        );
    }
    Ok(())
}

pub fn check_uki_recipe(repo_root: &Path) -> Result<(), String> {
    let recipe = load_and_validate_recipe(repo_root)?;
    let mut errors = Vec::new();
    scan_forbidden_artifacts(repo_root, repo_root, 0, &mut errors);
    scan_workflows_for_python_uki(repo_root, &mut errors);
    if !errors.is_empty() {
        return Err(errors.join("\n"));
    }
    println!(
        "OK: uki-check passed (mode={}, {} interop tools, zero Python, zero binary images).",
        recipe.mode,
        recipe.interop_tools.len()
    );
    Ok(())
}

fn scan_forbidden_artifacts(root: &Path, dir: &Path, depth: usize, errors: &mut Vec<String>) {
    if depth > MAX_WALK_DEPTH {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if fsio::is_symlink_or_reparse(&meta) {
            continue;
        }
        if meta.file_type().is_dir() {
            if name == ".git" || name == "target" || name == "dist" || name == ".mn-cache" {
                continue;
            }
            scan_forbidden_artifacts(root, &path, depth + 1, errors);
            continue;
        }
        if !meta.file_type().is_file() {
            continue;
        }
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase)
            .unwrap_or_default();
        if FORBIDDEN_EXTENSIONS.contains(&ext.as_str()) {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            errors.push(format!(
                "Forbidden artifact or Python script found: '{rel}'."
            ));
        }
    }
}

fn scan_workflows_for_python_uki(repo_root: &Path, errors: &mut Vec<String>) {
    let wf_dir = repo_root.join(".github/workflows");
    let wf_meta = match fs::symlink_metadata(&wf_dir) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return,
        Err(err) => {
            errors.push(format!("Failed inspecting .github/workflows: {err}"));
            return;
        }
    };
    if fsio::is_symlink_or_reparse(&wf_meta) || !wf_meta.file_type().is_dir() {
        errors.push(".github/workflows must be a real non-symlink directory.".to_owned());
        return;
    }
    let Ok(entries) = fs::read_dir(&wf_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or_default();
        if ext != "yml" && ext != "yaml" {
            continue;
        }
        let rel = path
            .strip_prefix(repo_root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if fsio::is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
            errors.push(format!(
                "Workflow '{rel}' must be a regular non-symlink file."
            ));
            continue;
        }
        let Ok(raw) = fsio::read_regular_utf8_capped(&path, fsio::MAX_XTASK_FILE_BYTES, &rel)
        else {
            continue;
        };
        for (line_idx, line) in raw.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with('#') {
                continue;
            }
            let lower = trimmed.to_ascii_lowercase();
            for tool in ["ukify", "mkosi"] {
                if lower.contains(tool) {
                    errors.push(format!(
                        "Workflow '{rel}' line {} references forbidden tool '{tool}'.",
                        line_idx + 1
                    ));
                }
            }
        }
    }
}

pub fn build_plan(recipe: &UkiRecipe, version: &str, slot: &str) -> UkiAssemblyPlan {
    let slot_slug = slot.to_ascii_lowercase();
    let rootfs_img = format!("out/mandrh-{version}-{slot_slug}.erofs");
    let verity_img = format!("out/mandrh-{version}-{slot_slug}.verity");
    let uki_efi = format!("out/mandrh-{version}-{slot_slug}.efi");

    let lookup = |name: &str| -> (String, String) {
        recipe
            .interop_tools
            .iter()
            .find(|t| t.name == name)
            .map(|t| (t.license.clone(), t.role.clone()))
            .unwrap_or_else(|| ("unknown".to_owned(), "external host tool".to_owned()))
    };

    let (erofs_lic, erofs_role) = lookup("mkfs.erofs");
    let (verity_lic, verity_role) = lookup("veritysetup");
    let (sbsign_lic, sbsign_role) = lookup("sbsign");

    let steps = vec![
        UkiStep {
            tool: "mkfs.erofs".to_owned(),
            args: vec![
                "-zlz4hc".to_owned(),
                "--all-root".to_owned(),
                rootfs_img.clone(),
                "out/rootfs".to_owned(),
            ],
            license: erofs_lic,
            role: erofs_role,
        },
        UkiStep {
            tool: "veritysetup".to_owned(),
            args: vec![
                "format".to_owned(),
                rootfs_img,
                verity_img,
                "--hash=sha256".to_owned(),
            ],
            license: verity_lic,
            role: verity_role,
        },
        UkiStep {
            tool: "sbsign".to_owned(),
            args: vec![
                "--key".to_owned(),
                "<operator-db.key>".to_owned(),
                "--cert".to_owned(),
                "<operator-db.crt>".to_owned(),
                "--output".to_owned(),
                uki_efi,
                "out/mandrh-unsigned.efi".to_owned(),
            ],
            license: sbsign_lic,
            role: sbsign_role,
        },
    ];

    UkiAssemblyPlan {
        version: version.to_owned(),
        slot: slot.to_owned(),
        mode: recipe.mode.clone(),
        zero_python: true,
        tries_left: 3,
        steps,
    }
}

fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

impl UkiAssemblyPlan {
    pub fn to_json(&self) -> String {
        let mut steps_json = String::new();
        for (idx, step) in self.steps.iter().enumerate() {
            if idx > 0 {
                steps_json.push(',');
            }
            let args_json: Vec<String> = step
                .args
                .iter()
                .map(|a| format!("\"{}\"", json_escape(a)))
                .collect();
            let _ = write!(
                steps_json,
                "{{\"tool\":\"{}\",\"args\":[{}],\"license\":\"{}\",\"role\":\"{}\"}}",
                json_escape(&step.tool),
                args_json.join(","),
                json_escape(&step.license),
                json_escape(&step.role),
            );
        }
        format!(
            "{{\"version\":\"{}\",\"slot\":\"{}\",\"mode\":\"{}\",\"zero_python\":{},\"tries_left\":{},\"steps\":[{}]}}",
            json_escape(&self.version),
            json_escape(&self.slot),
            json_escape(&self.mode),
            self.zero_python,
            self.tries_left,
            steps_json
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_RECIPE: &str = r#"
schema_version: 1
mode: "user_side_assembly"
forbidden_tools:
  - "ukify"
  - "mkosi"
  - "python"
  - "python3"
interop_tools:
  - name: "mkfs.erofs"
    license: "GPL-2.0-or-later"
    role: "read-only rootfs image builder"
  - name: "veritysetup"
    license: "GPL-2.0-or-later"
    role: "dm-verity hash tree generator"
  - name: "sbsign"
    license: "GPL-3.0-or-later"
    role: "UEFI Secure Boot UKI signer"
proprietary_firmware_default: false
pre_boot_pcr11_lock: "unconditional_success_and_error"
state_protection: "dm-crypt+dm-integrity+tpm-nv-monotonic"
ab_rollback: "systemd-boot tries-left=3 + vacuum-into-slot-a-db"
"#;

    #[test]
    fn parses_and_validates_default_recipe() -> Result<(), String> {
        let recipe = parse_uki_recipe(SAMPLE_RECIPE)?;
        validate_uki_recipe(&recipe)?;
        assert_eq!(recipe.forbidden_tools.len(), 4);
        assert_eq!(recipe.interop_tools.len(), 3);
        Ok(())
    }

    #[test]
    fn rejects_invalid_mode_firmware_and_missing_python_ban() -> Result<(), String> {
        let mut bad = parse_uki_recipe(SAMPLE_RECIPE)?;
        bad.mode = "hosted_prebuilt".to_owned();
        assert!(validate_uki_recipe(&bad).is_err());

        let mut fw = parse_uki_recipe(SAMPLE_RECIPE)?;
        fw.proprietary_firmware_default = true;
        assert!(validate_uki_recipe(&fw).is_err());

        let mut py = parse_uki_recipe(SAMPLE_RECIPE)?;
        py.forbidden_tools.retain(|t| t != "python3");
        assert!(validate_uki_recipe(&py).is_err());

        let mut no_sign = parse_uki_recipe(SAMPLE_RECIPE)?;
        no_sign.interop_tools.retain(|t| t.name != "sbsign");
        assert!(validate_uki_recipe(&no_sign).is_err());
        Ok(())
    }

    #[test]
    fn builds_deterministic_zero_python_plan_json() -> Result<(), String> {
        let recipe = parse_uki_recipe(SAMPLE_RECIPE)?;
        let plan_a = build_plan(&recipe, "0.0.1", "SlotB");
        let plan_b = build_plan(&recipe, "0.0.1", "SlotB");
        assert_eq!(plan_a, plan_b);
        let json = plan_a.to_json();
        assert!(json.contains("\"zero_python\":true"));
        assert!(json.contains("\"tries_left\":3"));
        assert!(json.contains("\"mkfs.erofs\""));
        assert!(json.contains("\"veritysetup\""));
        assert!(json.contains("\"sbsign\""));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn check_uki_recipe_rejects_symlinks_and_skips_dir_cycles() -> Result<(), String> {
        use std::os::unix::fs::symlink;

        let dir = env::temp_dir().join(format!("mn-xtask-uki-sym-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join(".srx")).map_err(|e| e.to_string())?;
        fs::create_dir_all(dir.join(".github/workflows")).map_err(|e| e.to_string())?;
        let real_recipe = dir.join("real-recipe.yaml");
        fs::write(&real_recipe, SAMPLE_RECIPE).map_err(|e| e.to_string())?;
        let recipe_path = dir.join(".srx/uki-recipe.yaml");
        symlink(&real_recipe, &recipe_path).map_err(|e| e.to_string())?;
        assert!(check_uki_recipe(&dir).is_err());

        fs::remove_file(&recipe_path).map_err(|e| e.to_string())?;
        fs::write(&recipe_path, SAMPLE_RECIPE).map_err(|e| e.to_string())?;
        let real_wf = dir.join("real.yml");
        fs::write(&real_wf, "name: ok\n").map_err(|e| e.to_string())?;
        let wf_link = dir.join(".github/workflows/ci.yml");
        symlink(&real_wf, &wf_link).map_err(|e| e.to_string())?;
        assert!(check_uki_recipe(&dir).is_err());

        fs::remove_file(&wf_link).map_err(|e| e.to_string())?;
        symlink(&dir, dir.join("loop")).map_err(|e| e.to_string())?;
        check_uki_recipe(&dir)?;

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
