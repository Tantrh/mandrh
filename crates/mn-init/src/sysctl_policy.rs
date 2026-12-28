//! Immutable Linux kernel `sysctl` hardening profile parser and verifier (`MN-1`).

use crate::sha256::sha256;
use std::collections::BTreeMap;

/// Maximum permitted `sysctl` profile size in bytes.
pub const MAX_SYSCTL_BYTES: usize = 8_192;

/// Maximum permitted number of `sysctl` entries in one profile.
pub const MAX_SYSCTL_ENTRIES: usize = 64;

/// Mandatory kernel hardening `sysctl` keys and exact expected values.
pub const MANDATORY_SYSCTLS: &[(&str, &str)] = &[
    ("fs.protected_hardlinks", "1"),
    ("fs.protected_symlinks", "1"),
    ("fs.suid_dumpable", "0"),
    ("kernel.dmesg_restrict", "1"),
    ("kernel.kexec_load_disabled", "1"),
    ("kernel.kptr_restrict", "2"),
    ("kernel.sysrq", "0"),
    ("kernel.unprivileged_bpf_disabled", "1"),
    ("kernel.yama.ptrace_scope", "3"),
    ("net.core.bpf_jit_harden", "2"),
    ("net.ipv4.ip_forward", "0"),
    ("net.ipv6.conf.all.forwarding", "0"),
    ("vm.swappiness", "0"),
];

/// Forbidden usermode-helper override keys that could spawn host binaries.
pub const FORBIDDEN_HELPER_KEYS: &[&str] = &["kernel.modprobe", "kernel.hotplug"];

/// Validated canonical `sysctl` profile with `SHA-256` measurement digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedSysctlProfile {
    pub entries: BTreeMap<String, String>,
    pub canonical: String,
    pub digest_sha256: [u8; 32],
}

/// Typed errors returned by the `sysctl` profile parser and hardening validator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SysctlError {
    EmptyOrTooLong,
    DisallowedChar,
    MalformedLine,
    InvalidKey,
    DuplicateKey,
    TooManyEntries,
    ForbiddenHelperOverride(&'static str),
    ForbiddenCorePatternPipe,
    MissingMandatoryKey(&'static str),
    WeakenedMandatoryValue(&'static str),
}

/// Conformance report emitted by `mn sysctl-check`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SysctlPolicyReport {
    pub hardened_profile_validates_and_hashes_ok: bool,
    pub duplicate_last_wins_override_rejected: bool,
    pub missing_and_weakened_hardening_rejected: bool,
    pub core_pattern_pipe_and_modprobe_helper_rejected: bool,
    pub traversal_key_and_bidi_char_rejected: bool,
    pub all_passed: bool,
}

fn is_disallowed_char(ch: char) -> bool {
    !ch.is_ascii()
        || (ch.is_ascii_control() && !matches!(ch, '\n' | '\r' | '\t'))
        || matches!(
            ch,
            '\u{061C}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
        )
}

/// Validates a dotted ASCII `sysctl` parameter name without traversal segments.
pub fn validate_sysctl_key(key: &str) -> Result<(), SysctlError> {
    if key.is_empty() || key.len() > 128 || key.starts_with('.') || key.ends_with('.') {
        return Err(SysctlError::InvalidKey);
    }
    if key.contains('/') || key.contains('\\') || key.contains("..") {
        return Err(SysctlError::InvalidKey);
    }
    if !key
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(SysctlError::InvalidKey);
    }
    Ok(())
}

/// Parses and validates a Mandrh immutable `sysctl` hardening profile.
pub fn parse_and_validate_sysctl(raw: &str) -> Result<ValidatedSysctlProfile, SysctlError> {
    if raw.len() > MAX_SYSCTL_BYTES || raw.trim().is_empty() {
        return Err(SysctlError::EmptyOrTooLong);
    }
    if raw.chars().any(is_disallowed_char) {
        return Err(SysctlError::DisallowedChar);
    }

    let mut entries: BTreeMap<String, String> = BTreeMap::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        let Some((key_raw, val_raw)) = trimmed.split_once('=') else {
            return Err(SysctlError::MalformedLine);
        };
        let key = key_raw.trim();
        let val = val_raw.trim();
        validate_sysctl_key(key)?;
        if val.is_empty() {
            return Err(SysctlError::MalformedLine);
        }
        if entries.contains_key(key) {
            return Err(SysctlError::DuplicateKey);
        }
        if entries.len() >= MAX_SYSCTL_ENTRIES {
            return Err(SysctlError::TooManyEntries);
        }
        if let Some(&helper) = FORBIDDEN_HELPER_KEYS.iter().find(|&&h| h == key) {
            return Err(SysctlError::ForbiddenHelperOverride(helper));
        }
        if key == "kernel.core_pattern" && val.starts_with('|') {
            return Err(SysctlError::ForbiddenCorePatternPipe);
        }
        entries.insert(key.to_owned(), val.to_owned());
    }

    for &(req_key, req_val) in MANDATORY_SYSCTLS {
        let Some(actual) = entries.get(req_key) else {
            return Err(SysctlError::MissingMandatoryKey(req_key));
        };
        if actual != req_val {
            return Err(SysctlError::WeakenedMandatoryValue(req_key));
        }
    }

    let mut canonical = String::new();
    for (k, v) in &entries {
        canonical.push_str(k);
        canonical.push('=');
        canonical.push_str(v);
        canonical.push('\n');
    }
    let digest_sha256 = sha256(canonical.as_bytes());
    Ok(ValidatedSysctlProfile {
        entries,
        canonical,
        digest_sha256,
    })
}

const VALID_PROFILE: &str = "\
# Mandrh hardened sysctl profile
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
fs.suid_dumpable = 0
kernel.dmesg_restrict = 1
kernel.kexec_load_disabled = 1
kernel.kptr_restrict = 2
kernel.sysrq = 0
kernel.unprivileged_bpf_disabled = 1
kernel.yama.ptrace_scope = 3
net.core.bpf_jit_harden = 2
net.ipv4.ip_forward = 0
net.ipv6.conf.all.forwarding = 0
vm.swappiness = 0
";

/// Runs the deterministic `MN-1` kernel `sysctl` hardening conformance suite.
pub fn run_sysctl_policy_conformance() -> Result<SysctlPolicyReport, SysctlError> {
    let profile = parse_and_validate_sysctl(VALID_PROFILE)?;
    let hardened_profile_validates_and_hashes_ok = profile.entries.len() == 13
        && profile.canonical.contains("vm.swappiness=0\n")
        && profile.digest_sha256 == sha256(profile.canonical.as_bytes());

    let dup_raw = format!("{VALID_PROFILE}vm.swappiness = 60\n");
    let duplicate_last_wins_override_rejected =
        parse_and_validate_sysctl(&dup_raw) == Err(SysctlError::DuplicateKey);

    let missing_raw = VALID_PROFILE.replace("vm.swappiness = 0\n", "");
    let weakened_raw =
        VALID_PROFILE.replace("kernel.kptr_restrict = 2", "kernel.kptr_restrict = 0");
    let missing_and_weakened_hardening_rejected = parse_and_validate_sysctl(&missing_raw)
        == Err(SysctlError::MissingMandatoryKey("vm.swappiness"))
        && parse_and_validate_sysctl(&weakened_raw)
            == Err(SysctlError::WeakenedMandatoryValue("kernel.kptr_restrict"));

    let pipe_raw = format!("{VALID_PROFILE}kernel.core_pattern = |/bin/evil\n");
    let modprobe_raw = format!("{VALID_PROFILE}kernel.modprobe = /tmp/bad\n");
    let core_pattern_pipe_and_modprobe_helper_rejected = parse_and_validate_sysctl(&pipe_raw)
        == Err(SysctlError::ForbiddenCorePatternPipe)
        && parse_and_validate_sysctl(&modprobe_raw)
            == Err(SysctlError::ForbiddenHelperOverride("kernel.modprobe"));

    let trav_raw = format!("{VALID_PROFILE}kernel/../net.ipv4.ip_forward = 1\n");
    let bidi_raw = format!("{VALID_PROFILE}# \u{202E}hidden\n");
    let traversal_key_and_bidi_char_rejected = parse_and_validate_sysctl(&trav_raw)
        == Err(SysctlError::InvalidKey)
        && parse_and_validate_sysctl(&bidi_raw) == Err(SysctlError::DisallowedChar);

    let all_passed = hardened_profile_validates_and_hashes_ok
        && duplicate_last_wins_override_rejected
        && missing_and_weakened_hardening_rejected
        && core_pattern_pipe_and_modprobe_helper_rejected
        && traversal_key_and_bidi_char_rejected;

    Ok(SysctlPolicyReport {
        hardened_profile_validates_and_hashes_ok,
        duplicate_last_wins_override_rejected,
        missing_and_weakened_hardening_rejected,
        core_pattern_pipe_and_modprobe_helper_rejected,
        traversal_key_and_bidi_char_rejected,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_empty_malformed_and_invalid_keys() {
        assert_eq!(
            parse_and_validate_sysctl("   "),
            Err(SysctlError::EmptyOrTooLong)
        );
        assert_eq!(
            parse_and_validate_sysctl("no_equals_here\n"),
            Err(SysctlError::MalformedLine)
        );
        assert_eq!(
            parse_and_validate_sysctl("vm.swappiness=\n"),
            Err(SysctlError::MalformedLine)
        );
        for bad in ["", ".a", "a.", "a..b", "a/b", "a\\b", "Kernel.Sysrq"] {
            assert_eq!(validate_sysctl_key(bad), Err(SysctlError::InvalidKey));
        }
    }

    #[test]
    fn allows_safe_core_pattern_and_blocks_hotplug() -> Result<(), SysctlError> {
        let with_safe_core = format!("{VALID_PROFILE}kernel.core_pattern = core\n");
        let parsed = parse_and_validate_sysctl(&with_safe_core)?;
        assert_eq!(
            parsed
                .entries
                .get("kernel.core_pattern")
                .map(String::as_str),
            Some("core")
        );

        let with_hotplug = format!("{VALID_PROFILE}kernel.hotplug = /bin/sh\n");
        assert_eq!(
            parse_and_validate_sysctl(&with_hotplug),
            Err(SysctlError::ForbiddenHelperOverride("kernel.hotplug"))
        );
        Ok(())
    }

    #[test]
    fn conformance_suite_passes() -> Result<(), SysctlError> {
        let report = run_sysctl_policy_conformance()?;
        assert!(report.all_passed);
        Ok(())
    }
}
