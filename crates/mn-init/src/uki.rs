//! Pure-Rust zero-Python `.srx/uki-recipe.yaml` parser and assembly planner (`MN-1.3`).

use crate::{DEFAULT_AB_TRIES, UkSlot};
use std::fmt::Write as _;

const REQUIRED_FORBIDDEN_TOOLS: &[&str] = &["ukify", "mkosi", "python", "python3"];
const REQUIRED_INTEROP_TOOLS: &[&str] = &["mkfs.erofs", "veritysetup", "sbsign"];

/// Typed errors emitted while parsing or validating `.srx/uki-recipe.yaml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UkiError {
    InvalidSchemaVersion(u32),
    InvalidMode,
    ProprietaryFirmwareForbidden,
    InvalidPcr11Policy,
    InvalidStateProtection,
    InvalidAbRollback,
    MissingForbiddenTool(&'static str),
    MissingInteropTool(&'static str),
    MissingToolMetadata,
    MalformedLine,
}

/// Pinned external C tool metadata declared in `.srx/uki-recipe.yaml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UkiInteropTool {
    pub name: String,
    pub license: String,
    pub role: String,
}

/// Validated zero-Python user-side UKI assembly recipe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UkiRecipe {
    pub schema_version: u32,
    pub mode: String,
    pub forbidden_tools: Vec<String>,
    pub interop_tools: Vec<UkiInteropTool>,
    pub proprietary_firmware_default: bool,
    pub pre_boot_pcr11_lock: String,
    pub state_protection: String,
    pub ab_rollback: String,
}

/// One deterministic invocation step inside a [`UkiPlan`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UkiStep {
    pub tool: String,
    pub args: Vec<String>,
    pub license: String,
    pub role: String,
}

/// Complete user-side zero-Python UKI assembly plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UkiPlan {
    pub version: String,
    pub slot: UkSlot,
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

fn slot_label(slot: UkSlot) -> &'static str {
    match slot {
        UkSlot::SlotA => "SlotA",
        UkSlot::SlotB => "SlotB",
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

/// Parses and validates `.srx/uki-recipe.yaml` without external crates.
pub fn parse_and_validate_uki_recipe(raw: &str) -> Result<UkiRecipe, UkiError> {
    let mut schema_version: Option<u32> = None;
    let mut mode = String::new();
    let mut forbidden_tools = Vec::new();
    let mut interop_tools: Vec<UkiInteropTool> = Vec::new();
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
    let mut cur_tool: Option<UkiInteropTool> = None;

    let flush_tool = |cur: &mut Option<UkiInteropTool>, list: &mut Vec<UkiInteropTool>| {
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
                let Some(item) = trimmed.strip_prefix('-') else {
                    return Err(UkiError::MalformedLine);
                };
                forbidden_tools.push(unquote(item));
            }
            Section::InteropTools => {
                if let Some(rest) = trimmed.strip_prefix("- name:") {
                    flush_tool(&mut cur_tool, &mut interop_tools);
                    cur_tool = Some(UkiInteropTool {
                        name: unquote(rest),
                        license: String::new(),
                        role: String::new(),
                    });
                } else if let Some(tool) = cur_tool.as_mut() {
                    if let Some(v) = trimmed.strip_prefix("license:") {
                        tool.license = unquote(v);
                    } else if let Some(v) = trimmed.strip_prefix("role:") {
                        tool.role = unquote(v);
                    } else {
                        return Err(UkiError::MalformedLine);
                    }
                } else {
                    return Err(UkiError::MalformedLine);
                }
            }
            Section::Root => {
                if trimmed == "forbidden_tools:" {
                    section = Section::ForbiddenTools;
                } else if trimmed == "interop_tools:" {
                    section = Section::InteropTools;
                } else if let Some(v) = trimmed.strip_prefix("schema_version:") {
                    let parsed = unquote(v)
                        .parse::<u32>()
                        .map_err(|_| UkiError::InvalidSchemaVersion(0))?;
                    schema_version = Some(parsed);
                } else if let Some(v) = trimmed.strip_prefix("mode:") {
                    mode = unquote(v);
                } else if let Some(v) = trimmed.strip_prefix("proprietary_firmware_default:") {
                    match unquote(v).as_str() {
                        "true" => proprietary_firmware_default = Some(true),
                        "false" => proprietary_firmware_default = Some(false),
                        _ => return Err(UkiError::MalformedLine),
                    }
                } else if let Some(v) = trimmed.strip_prefix("pre_boot_pcr11_lock:") {
                    pre_boot_pcr11_lock = unquote(v);
                } else if let Some(v) = trimmed.strip_prefix("state_protection:") {
                    state_protection = unquote(v);
                } else if let Some(v) = trimmed.strip_prefix("ab_rollback:") {
                    ab_rollback = unquote(v);
                } else {
                    return Err(UkiError::MalformedLine);
                }
            }
        }
    }
    flush_tool(&mut cur_tool, &mut interop_tools);

    let version = schema_version.ok_or(UkiError::InvalidSchemaVersion(0))?;
    if version != 1 {
        return Err(UkiError::InvalidSchemaVersion(version));
    }
    if mode != "user_side_assembly" {
        return Err(UkiError::InvalidMode);
    }
    if proprietary_firmware_default != Some(false) {
        return Err(UkiError::ProprietaryFirmwareForbidden);
    }
    if pre_boot_pcr11_lock != "unconditional_success_and_error" {
        return Err(UkiError::InvalidPcr11Policy);
    }
    if state_protection != "dm-crypt+dm-integrity+tpm-nv-monotonic" {
        return Err(UkiError::InvalidStateProtection);
    }
    if !ab_rollback.contains("tries-left=3") || !ab_rollback.contains("vacuum-into-slot-a-db") {
        return Err(UkiError::InvalidAbRollback);
    }
    for &tool in REQUIRED_FORBIDDEN_TOOLS {
        if !forbidden_tools.iter().any(|t| t == tool) {
            return Err(UkiError::MissingForbiddenTool(tool));
        }
    }
    for &req in REQUIRED_INTEROP_TOOLS {
        let Some(entry) = interop_tools.iter().find(|t| t.name == req) else {
            return Err(UkiError::MissingInteropTool(req));
        };
        if entry.license.is_empty() || entry.role.is_empty() {
            return Err(UkiError::MissingToolMetadata);
        }
    }

    Ok(UkiRecipe {
        schema_version: version,
        mode,
        forbidden_tools,
        interop_tools,
        proprietary_firmware_default: false,
        pre_boot_pcr11_lock,
        state_protection,
        ab_rollback,
    })
}

/// Builds a deterministic three-step user-side zero-Python UKI assembly plan for `slot`.
pub fn build_uki_plan(recipe: &UkiRecipe, version: &str, slot: UkSlot) -> UkiPlan {
    let slot_slug = slot_label(slot).to_ascii_lowercase();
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

    UkiPlan {
        version: version.to_owned(),
        slot,
        mode: recipe.mode.clone(),
        zero_python: true,
        tries_left: DEFAULT_AB_TRIES,
        steps,
    }
}

impl UkiPlan {
    /// Emits canonical JSON describing the zero-Python UKI assembly plan.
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
            slot_label(self.slot),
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
    fn parses_recipe_and_builds_slot_plans() -> Result<(), UkiError> {
        let recipe = parse_and_validate_uki_recipe(SAMPLE_RECIPE)?;
        let plan_b = build_uki_plan(&recipe, "0.0.1", UkSlot::SlotB);
        let plan_a = build_uki_plan(&recipe, "0.0.1", UkSlot::SlotA);
        assert_eq!(plan_b.steps.len(), 3);
        let json_b = plan_b.to_json();
        let json_a = plan_a.to_json();
        assert!(json_b.contains("\"slot\":\"SlotB\""));
        assert!(json_b.contains("mandrh-0.0.1-slotb.efi"));
        assert!(json_b.contains("\"zero_python\":true"));
        assert!(json_b.contains("\"tries_left\":3"));
        assert!(json_a.contains("\"slot\":\"SlotA\""));
        assert!(json_a.contains("mandrh-0.0.1-slota.efi"));
        Ok(())
    }

    #[test]
    fn rejects_policy_violations() {
        assert_eq!(
            parse_and_validate_uki_recipe(
                &SAMPLE_RECIPE.replace("schema_version: 1", "schema_version: 2")
            ),
            Err(UkiError::InvalidSchemaVersion(2))
        );
        assert_eq!(
            parse_and_validate_uki_recipe(
                &SAMPLE_RECIPE.replace("user_side_assembly", "hosted_prebuilt")
            ),
            Err(UkiError::InvalidMode)
        );
        assert_eq!(
            parse_and_validate_uki_recipe(&SAMPLE_RECIPE.replace(
                "proprietary_firmware_default: false",
                "proprietary_firmware_default: true"
            )),
            Err(UkiError::ProprietaryFirmwareForbidden)
        );
        assert_eq!(
            parse_and_validate_uki_recipe(
                &SAMPLE_RECIPE.replace("unconditional_success_and_error", "deferred")
            ),
            Err(UkiError::InvalidPcr11Policy)
        );
        assert_eq!(
            parse_and_validate_uki_recipe(
                &SAMPLE_RECIPE.replace("dm-crypt+dm-integrity+tpm-nv-monotonic", "plain")
            ),
            Err(UkiError::InvalidStateProtection)
        );
        assert_eq!(
            parse_and_validate_uki_recipe(
                &SAMPLE_RECIPE.replace("tries-left=3 + vacuum-into-slot-a-db", "none")
            ),
            Err(UkiError::InvalidAbRollback)
        );
        assert_eq!(
            parse_and_validate_uki_recipe(&SAMPLE_RECIPE.replace("  - \"python3\"\n", "")),
            Err(UkiError::MissingForbiddenTool("python3"))
        );
        assert_eq!(
            parse_and_validate_uki_recipe(&SAMPLE_RECIPE.replace("sbsign", "other")),
            Err(UkiError::MissingInteropTool("sbsign"))
        );
        assert_eq!(
            parse_and_validate_uki_recipe(
                &SAMPLE_RECIPE.replace("UEFI Secure Boot UKI signer", "")
            ),
            Err(UkiError::MissingToolMetadata)
        );
        assert_eq!(
            parse_and_validate_uki_recipe("bogus_line\n"),
            Err(UkiError::MalformedLine)
        );
    }
}
