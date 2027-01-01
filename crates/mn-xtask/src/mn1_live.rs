//! MN-1 live host harness: vacuum, Firecracker probe, TPM, swtpm, dm-crypt, dm-integrity, and PRNG reseed.

use crate::fsio;
use crate::terminal::{is_invisible_or_bidi, sanitize_terminal_text};
use std::fs;
use std::path::Path;
use std::process::Command;

/// Backend that produced a probe result, ordered from weakest to strongest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Backend {
    Model,
    Firmware,
    Hardware,
}

impl Backend {
    /// A probe must declare a live backend. A probe that says nothing is a model.
    fn from_probe(output: &str) -> Self {
        if output.contains("\"backend\":\"hardware\"") {
            Self::Hardware
        } else if output.contains("\"backend\":\"firmware\"") {
            Self::Firmware
        } else {
            Self::Model
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Model => "model",
            Self::Firmware => "firmware",
            Self::Hardware => "hardware",
        }
    }
}

/// One `MN-1` exit condition from `design/roadmap.md`.
#[derive(Clone, Copy, Debug)]
struct Condition {
    name: &'static str,
    observed: bool,
    backend: Backend,
}

impl Condition {
    fn new(name: &'static str, observed: bool, probe: &str) -> Self {
        Self {
            name,
            observed,
            backend: Backend::from_probe(probe),
        }
    }

    fn met(&self) -> bool {
        self.observed && self.backend != Backend::Model
    }
}

/// JSON output of the probes that carry the roadmap conditions.
struct Probes<'a> {
    fc: &'a str,
    tpm: &'a str,
    prng: &'a str,
    dm: &'a str,
    state_nv: &'a str,
    vacuum: &'a str,
}

fn dm_is_live(dm: &str) -> bool {
    dm.contains("\"live_integrity_ok\":true")
        && dm.contains("\"live_crypt_ok\":true")
        && dm.contains("\"live_stack_ok\":true")
}

fn state_nv_is_live(state_nv: &str) -> bool {
    state_nv.contains("\"live_nv_ok\":true")
        && state_nv.contains("\"mount_ok\":true")
        && state_nv.contains("\"rollback_rejected\":true")
}

fn roadmap_conditions(probes: &Probes<'_>) -> [Condition; 6] {
    let mut integrity = Condition::new(
        "dm_integrity_nv_counter",
        dm_is_live(probes.dm) && state_nv_is_live(probes.state_nv),
        probes.dm,
    );
    integrity.backend = integrity.backend.min(Backend::from_probe(probes.state_nv));

    [
        Condition::new(
            "guest_boot",
            probes.fc.contains("\"guest_ready\":true"),
            probes.fc,
        ),
        Condition::new(
            "userfaultfd_restore",
            probes.fc.contains("\"uffd_restore_ok\":true"),
            probes.fc,
        ),
        Condition::new(
            "vmgenid_prng_reseed",
            probes.prng.contains("\"guest_reseed_ok\":true"),
            probes.prng,
        ),
        Condition::new(
            "pcr11_error_lock",
            probes.tpm.contains("\"appliance_error_path_locked\":true"),
            probes.tpm,
        ),
        integrity,
        Condition::new(
            "slot_b_rollback",
            probes.vacuum.contains("\"slot_b_boot_rollback_ok\":true"),
            probes.vacuum,
        ),
    ]
}

/// `MN-1` is measured only when every roadmap condition is met on a live backend.
fn mn1_measured(conditions: &[Condition; 6]) -> bool {
    conditions.iter().all(Condition::met)
}

/// Names in `baseline` that are not live. A baseline lists one probe or condition per line.
fn missing_from_baseline(baseline: &str, observed: &[(&str, bool)]) -> Result<Vec<String>, String> {
    let mut missing = Vec::new();
    let mut listed = 0usize;
    for line in baseline.lines() {
        let name = line.split('#').next().unwrap_or_default().trim();
        if name.is_empty() {
            continue;
        }
        let live = observed
            .iter()
            .find(|(known, _)| *known == name)
            .ok_or_else(|| format!("Unknown name `{name}` in the MN-1 live baseline"))?
            .1;
        listed += 1;
        if !live {
            missing.push(name.to_owned());
        }
    }
    if listed == 0 {
        return Err("The MN-1 live baseline lists no names".to_owned());
    }
    Ok(missing)
}

/// First line of a version report, without characters that would break the JSON receipt.
fn version_line(output: &str) -> String {
    let line: String = output
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or("absent")
        .chars()
        .filter(|c| !c.is_control() && !is_invisible_or_bidi(*c) && *c != '"' && *c != '\\')
        .collect();
    line
}

fn tool_version(program: &str, args: &[&str]) -> String {
    Command::new(program)
        .args(args)
        .output()
        .ok()
        .filter(|out| out.status.success())
        .map_or_else(
            || "absent".to_owned(),
            |out| version_line(&String::from_utf8_lossy(&out.stdout)),
        )
}

/// Versions of the host tools that a live probe calls.
fn tool_versions_json() -> String {
    let tools: [(&str, &str, &[&str]); 6] = [
        ("firecracker", "firecracker", &["--version"]),
        ("swtpm", "swtpm", &["--version"]),
        ("ovmf", "dpkg-query", &["-W", "-f=${Version}", "ovmf"]),
        ("cryptsetup", "cryptsetup", &["--version"]),
        ("integritysetup", "integritysetup", &["--version"]),
        ("sqlite3", "sqlite3", &["--version"]),
    ];
    tools
        .map(|(name, program, args)| format!("\"{name}\":\"{}\"", tool_version(program, args)))
        .join(",")
}

fn guest_image_paths(repo_root: &Path) -> Option<(std::path::PathBuf, std::path::PathBuf)> {
    let kernel = repo_root.join(".mn-cache/fc-guest/hello-vmlinux.bin");
    let rootfs = repo_root.join(".mn-cache/fc-guest/hello-rootfs.ext4");
    let is_regular = |p: &Path| {
        fs::symlink_metadata(p)
            .is_ok_and(|m| !fsio::is_symlink_or_reparse(&m) && m.file_type().is_file())
    };
    if is_regular(&kernel) && is_regular(&rootfs) {
        Some((kernel, rootfs))
    } else {
        None
    }
}

fn can_boot_guest(repo_root: &Path) -> bool {
    cfg!(target_os = "linux")
        && Path::new("/dev/kvm").exists()
        && guest_image_paths(repo_root).is_some()
}

pub fn run(repo_root: &Path, json: bool, baseline: Option<&str>) -> Result<(), String> {
    let vacuum = run_mn(repo_root, "vacuum-check")?;
    let fc = if can_boot_guest(repo_root) {
        let (kernel, rootfs) = guest_image_paths(repo_root)
            .ok_or_else(|| "Guest images disappeared before Firecracker launch".to_owned())?;
        run_mn_args(
            repo_root,
            &[
                "fc-launch",
                "--execute",
                "--kernel",
                kernel.to_str().ok_or("Guest kernel path is not UTF-8")?,
                "--rootfs",
                rootfs.to_str().ok_or("Guest rootfs path is not UTF-8")?,
            ],
        )?
    } else {
        run_mn(repo_root, "fc-launch")?
    };
    let tpm = run_mn(repo_root, "tpm-live-check")?;
    let swtpm = run_mn(repo_root, "swtpm-check")?;
    let dm = run_mn(repo_root, "dm-live-check")?;
    let state_nv = run_mn(repo_root, "state-nv-live-check")?;
    let uki_pe = run_mn(repo_root, "uki-pe-assemble")?;
    let prng = run_mn(repo_root, "prng-reseed-check")?;
    let hw = run_mn(repo_root, "hw-probe")?;

    require_token(&vacuum, "\"all_passed\":true", "vacuum-check")?;
    require_token(&fc, "\"all_passed\":true", "fc-launch")?;
    require_token(&tpm, "\"all_passed\":true", "tpm-live-check")?;
    require_token(&tpm, "\"host_tpm_untouched\":true", "tpm-live-check")?;
    require_token(&swtpm, "\"all_passed\":true", "swtpm-check")?;
    require_token(&swtpm, "\"host_tpm_untouched\":true", "swtpm-check")?;
    require_token(&dm, "\"all_passed\":true", "dm-live-check")?;
    require_token(&state_nv, "\"all_passed\":true", "state-nv-live-check")?;
    require_token(
        &state_nv,
        "\"host_tpm_untouched\":true",
        "state-nv-live-check",
    )?;
    require_token(&uki_pe, "\"all_passed\":true", "uki-pe-assemble")?;
    require_token(&uki_pe, "\"unsigned_uki_ok\":true", "uki-pe-assemble")?;
    require_token(&prng, "\"all_passed\":true", "prng-reseed-check")?;

    let vacuum_live = vacuum.contains("\"live_vacuum_into_ok\":true");
    let swtpm_live = swtpm.contains("\"live_session_ok\":true");
    let swtpm_nv = swtpm.contains("\"live_nv_ok\":true");
    let dm_live = dm_is_live(&dm);
    let state_nv_live = state_nv_is_live(&state_nv);
    let unsigned_uki = uki_pe.contains("\"unsigned_uki_ok\":true");
    let kvm_ready = fc.contains("\"mn1_kvm_ready\":true");
    let conditions = roadmap_conditions(&Probes {
        fc: &fc,
        tpm: &tpm,
        prng: &prng,
        dm: &dm,
        state_nv: &state_nv,
        vacuum: &vacuum,
    });
    let measured = mn1_measured(&conditions);
    let hw_ready = hw.contains("\"mn1_hw_ready\":true");

    if json {
        let tools = tool_versions_json();
        let conditions_json = conditions
            .map(|c| {
                format!(
                    "\"{}\":{{\"ok\":{},\"backend\":\"{}\"}}",
                    c.name,
                    c.observed,
                    c.backend.as_str()
                )
            })
            .join(",");
        println!(
            "{{\"vacuum_ok\":true,\"fc_probe_ok\":true,\"tpm_live_ok\":true,\"swtpm_ok\":true,\"dm_live_ok\":true,\"state_nv_ok\":true,\"uki_pe_ok\":true,\"prng_reseed_ok\":true,\"vacuum_live\":{vacuum_live},\"swtpm_live\":{swtpm_live},\"swtpm_nv\":{swtpm_nv},\"dm_live\":{dm_live},\"state_nv_live\":{state_nv_live},\"unsigned_uki\":{unsigned_uki},\"mn1_hw_ready\":{hw_ready},\"mn1_kvm_ready\":{kvm_ready},\"conditions\":{{{conditions_json}}},\"mn1_measured\":{measured},\"tools\":{{{tools}}}}}"
        );
    } else {
        let unmet = conditions
            .iter()
            .filter(|c| !c.met())
            .map(|c| c.name)
            .collect::<Vec<_>>()
            .join(",");
        println!(
            "OK: MN-1 live harness | vacuum_live={vacuum_live} | swtpm_live={swtpm_live} | swtpm_nv={swtpm_nv} | dm_live={dm_live} | state_nv_live={state_nv_live} | unsigned_uki={unsigned_uki} | mn1_hw_ready={hw_ready} | mn1_kvm_ready={kvm_ready} | unmet=[{unmet}] | mn1_measured={measured}"
        );
    }
    if let Some(path) = baseline {
        let listed = read_baseline_file(repo_root, path)?;
        let mut observed = vec![
            ("vacuum_live", vacuum_live),
            ("swtpm_live", swtpm_live),
            ("swtpm_nv", swtpm_nv),
            ("dm_live", dm_live),
            ("state_nv_live", state_nv_live),
            ("unsigned_uki", unsigned_uki),
            ("mn1_hw_ready", hw_ready),
            ("mn1_kvm_ready", kvm_ready),
            ("mn1_measured", measured),
        ];
        observed.extend(conditions.iter().map(|c| (c.name, c.met())));
        let missing = missing_from_baseline(&listed, &observed)?;
        if !missing.is_empty() {
            return Err(format!("No longer live: {}", missing.join(", ")));
        }
    }
    Ok(())
}

fn read_baseline_file(repo_root: &Path, path: &str) -> Result<String, String> {
    fsio::read_regular_utf8_capped(
        &repo_root.join(path),
        fsio::MAX_XTASK_FILE_BYTES,
        "MN-1 baseline",
    )
}

fn run_mn(repo_root: &Path, subcmd: &str) -> Result<String, String> {
    run_mn_args(repo_root, &[subcmd])
}

fn run_mn_args(repo_root: &Path, args: &[&str]) -> Result<String, String> {
    let subcmd = args.first().copied().unwrap_or("mn");
    let mut cmd_args = vec!["run", "--quiet", "--bin", "mn", "--"];
    cmd_args.extend_from_slice(args);
    cmd_args.push("--json");
    let output = Command::new("cargo")
        .args(&cmd_args)
        .current_dir(repo_root)
        .output()
        .map_err(|e| format!("Failed running mn {subcmd}: {e}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "mn {subcmd} failed: {}{}",
            sanitize_terminal_text(&stdout),
            sanitize_terminal_text(&stderr)
        ));
    }
    Ok(stdout)
}

fn require_token(stdout: &str, token: &str, subcmd: &str) -> Result<(), String> {
    if stdout.contains(token) {
        Ok(())
    } else {
        Err(format!(
            "mn {subcmd} output missing '{token}': {}",
            sanitize_terminal_text(stdout)
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Backend, Probes, missing_from_baseline, mn1_measured, roadmap_conditions, tool_version,
        version_line,
    };

    const NAMES: [&str; 6] = [
        "guest_boot",
        "userfaultfd_restore",
        "vmgenid_prng_reseed",
        "pcr11_error_lock",
        "dm_integrity_nv_counter",
        "slot_b_rollback",
    ];

    fn live(tokens: &str) -> String {
        format!("{{{tokens},\"backend\":\"hardware\"}}")
    }

    struct Outputs([String; 6]);

    impl Outputs {
        fn all_live() -> Self {
            Self([
                live("\"guest_ready\":true,\"uffd_restore_ok\":true"),
                live("\"appliance_error_path_locked\":true"),
                live("\"guest_reseed_ok\":true"),
                live("\"live_integrity_ok\":true,\"live_crypt_ok\":true,\"live_stack_ok\":true"),
                live("\"live_nv_ok\":true,\"mount_ok\":true,\"rollback_rejected\":true"),
                live("\"slot_b_boot_rollback_ok\":true"),
            ])
        }

        fn probes(&self) -> Probes<'_> {
            let [fc, tpm, prng, dm, state_nv, vacuum] = &self.0;
            Probes {
                fc,
                tpm,
                prng,
                dm,
                state_nv,
                vacuum,
            }
        }
    }

    #[test]
    fn measured_when_every_roadmap_condition_is_live() {
        let outputs = Outputs::all_live();
        let conditions = roadmap_conditions(&outputs.probes());
        assert_eq!(conditions.map(|c| c.name), NAMES);
        assert!(mn1_measured(&conditions));
    }

    #[test]
    fn each_condition_is_required_in_the_conjunction() {
        let outputs = Outputs::all_live();
        let all = roadmap_conditions(&outputs.probes());
        for index in 0..all.len() {
            let mut unobserved = all;
            unobserved[index].observed = false;
            assert!(!mn1_measured(&unobserved), "{}", all[index].name);

            let mut modelled = all;
            modelled[index].backend = Backend::Model;
            assert!(!mn1_measured(&modelled), "{}", all[index].name);
        }
    }

    #[test]
    fn a_probe_that_declares_no_backend_is_a_model() {
        let mut outputs = Outputs::all_live();
        outputs.0[4] = outputs.0[4].replace("\"backend\":\"hardware\"", "\"x\":1");
        let conditions = roadmap_conditions(&outputs.probes());
        // The dm and NV counter condition takes the weakest of its two backends.
        assert_eq!(conditions[4].backend, Backend::Model);
        assert!(!mn1_measured(&conditions));
    }

    #[test]
    fn process_liveness_and_host_vacuum_do_not_measure_mn1() {
        let outputs = Outputs([
            "{\"mn1_kvm_ready\":true,\"launched\":true}".to_owned(),
            "{\"software_lock_on_error\":true}".to_owned(),
            "{\"branches_diverge_after_reseed\":true}".to_owned(),
            "{\"live_integrity_ok\":true,\"live_crypt_ok\":true,\"live_stack_ok\":true}".to_owned(),
            "{\"live_nv_ok\":true,\"mount_ok\":true,\"rollback_rejected\":true}".to_owned(),
            "{\"live_vacuum_into_ok\":true,\"slot_b_mutation_restored_ok\":true}".to_owned(),
        ]);
        assert!(!mn1_measured(&roadmap_conditions(&outputs.probes())));
    }

    #[test]
    fn a_baseline_reports_each_probe_that_is_no_longer_live() -> Result<(), String> {
        let observed = [
            ("swtpm_live", true),
            ("dm_live", false),
            ("vacuum_live", false),
        ];
        let baseline = "# comment\n\nswtpm_live\n  dm_live  \nvacuum_live # trailing\n";
        assert_eq!(
            missing_from_baseline(baseline, &observed)?,
            ["dm_live", "vacuum_live"]
        );
        assert!(missing_from_baseline("swtpm_live\n", &observed)?.is_empty());
        Ok(())
    }

    #[test]
    fn a_baseline_with_an_unknown_name_or_no_name_is_an_error() {
        let observed = [("swtpm_live", true)];
        assert!(missing_from_baseline("swtpm_lvie\n", &observed).is_err());
        assert!(missing_from_baseline("# only a comment\n", &observed).is_err());
    }

    #[test]
    fn a_tool_version_is_the_first_output_line_and_safe_for_json() {
        assert_eq!(version_line("sqlite 3.45\n2024\n"), "sqlite 3.45");
        assert_eq!(version_line("a \"b\" \\c\u{7}\u{202E}\u{200B}\n"), "a b c");
        assert_eq!(version_line("\n  \n"), "absent");
        assert_eq!(tool_version("mn-no-such-tool", &["--version"]), "absent");
    }

    #[cfg(unix)]
    #[test]
    fn read_baseline_file_rejects_symlink() -> Result<(), String> {
        use std::os::unix::fs::symlink;

        let dir = std::env::temp_dir().join(format!("mn-xtask-mn1-sym-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let target = dir.join("real.txt");
        let link = dir.join("baseline.txt");
        std::fs::write(&target, "swtpm_live\n").map_err(|e| e.to_string())?;
        symlink(&target, &link).map_err(|e| e.to_string())?;

        assert!(super::read_baseline_file(&dir, "baseline.txt").is_err());
        assert_eq!(super::read_baseline_file(&dir, "real.txt")?, "swtpm_live\n");

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
}
