//! Pure-Rust `systemd-boot` Automatic Boot Assessment (`+tries_left-tries_done`) EFI filename
//! codec, deterministic A/B fallback selector, and hardened `loader.conf` validator (`MN-1.2` / `MN-1.3`).

use crate::{DEFAULT_AB_TRIES, UkSlot};

/// Boot assessment state encoded into a `systemd-boot` UKI filename.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootAssessment {
    Blessed,
    Trial { tries_left: u8, tries_done: u8 },
}

/// Parsed `systemd-boot` UKI entry binding version, A/B slot, and assessment counters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootAssessmentEntry {
    pub version: String,
    pub slot: UkSlot,
    pub assessment: BootAssessment,
}

impl BootAssessmentEntry {
    /// Decrements `tries_left` and increments `tries_done` for trial entries; returns `None` when exhausted.
    pub fn consume_boot_try(&self) -> Option<Self> {
        match self.assessment {
            BootAssessment::Blessed => Some(self.clone()),
            BootAssessment::Trial {
                tries_left,
                tries_done,
            } => {
                if tries_left == 0 {
                    None
                } else {
                    Some(Self {
                        version: self.version.clone(),
                        slot: self.slot,
                        assessment: BootAssessment::Trial {
                            tries_left: tries_left - 1,
                            tries_done: tries_done.saturating_add(1),
                        },
                    })
                }
            }
        }
    }

    /// Promotes a verified entry to `Blessed`, removing any trial counter suffix.
    pub fn bless(&self) -> Self {
        Self {
            version: self.version.clone(),
            slot: self.slot,
            assessment: BootAssessment::Blessed,
        }
    }
}

/// Parsed hardened `systemd-boot` `loader.conf` configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoaderConf {
    pub timeout: u32,
    pub editor_disabled: bool,
    pub default_pattern: String,
    pub console_mode: String,
}

/// Typed errors returned by `systemd-boot` filename parsing, selection, and `loader.conf` checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootEntryError {
    InvalidFilename,
    PathTraversal,
    InvalidSlot,
    InvalidVersion,
    InvalidCounter,
    NoBootableSlot,
    InteractiveEditorForbidden,
    NonZeroTimeoutForbidden,
    AutoEntriesForbidden,
    InvalidLoaderConf,
}

fn validate_version(version: &str) -> Result<(), BootEntryError> {
    if version.is_empty() || version.len() > 32 || version.contains("..") {
        return Err(BootEntryError::InvalidVersion);
    }
    if !version
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(BootEntryError::InvalidVersion);
    }
    Ok(())
}

fn slot_suffix(slot: UkSlot) -> &'static str {
    match slot {
        UkSlot::SlotA => "slota",
        UkSlot::SlotB => "slotb",
    }
}

/// Formats a canonical `systemd-boot` UKI EFI filename with optional `+tries_left-tries_done`.
pub fn format_uki_efi_filename(entry: &BootAssessmentEntry) -> Result<String, BootEntryError> {
    validate_version(&entry.version)?;
    let slot = slot_suffix(entry.slot);
    match entry.assessment {
        BootAssessment::Blessed => Ok(format!("mandrh-{}-{slot}.efi", entry.version)),
        BootAssessment::Trial {
            tries_left,
            tries_done,
        } => Ok(format!(
            "mandrh-{}-{slot}+{tries_left}-{tries_done}.efi",
            entry.version
        )),
    }
}

/// Strictly parses a `systemd-boot` UKI EFI filename, blocking path traversal and bad counters.
pub fn parse_uki_efi_filename(name: &str) -> Result<BootAssessmentEntry, BootEntryError> {
    if name.contains('/')
        || name.contains('\\')
        || name.contains("..")
        || name.contains('\0')
        || name.chars().any(char::is_whitespace)
    {
        return Err(BootEntryError::PathTraversal);
    }
    let stem = name
        .strip_prefix("mandrh-")
        .and_then(|s| s.strip_suffix(".efi"))
        .ok_or(BootEntryError::InvalidFilename)?;

    let (base, assessment) = if let Some((left_part, counter_part)) = stem.split_once('+') {
        let (left_str, done_str) = counter_part
            .split_once('-')
            .ok_or(BootEntryError::InvalidCounter)?;
        if left_str.is_empty()
            || done_str.is_empty()
            || !left_str.bytes().all(|b| b.is_ascii_digit())
            || !done_str.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(BootEntryError::InvalidCounter);
        }
        let tries_left = left_str
            .parse::<u8>()
            .map_err(|_| BootEntryError::InvalidCounter)?;
        let tries_done = done_str
            .parse::<u8>()
            .map_err(|_| BootEntryError::InvalidCounter)?;
        (
            left_part,
            BootAssessment::Trial {
                tries_left,
                tries_done,
            },
        )
    } else {
        (stem, BootAssessment::Blessed)
    };

    let (version, slot) = if let Some(ver) = base.strip_suffix("-slota") {
        (ver, UkSlot::SlotA)
    } else if let Some(ver) = base.strip_suffix("-slotb") {
        (ver, UkSlot::SlotB)
    } else {
        return Err(BootEntryError::InvalidSlot);
    };

    validate_version(version)?;
    Ok(BootAssessmentEntry {
        version: version.to_owned(),
        slot,
        assessment,
    })
}

// Group decimal digits, leaving other bytes as singletons. Compare significant
// digit counts before the digits themselves so even 32-digit runs need no parser.
fn version_parts(version: &str) -> impl Iterator<Item = (u8, usize, &[u8])> {
    version
        .as_bytes()
        .chunk_by(|a, b| a.is_ascii_digit() && b.is_ascii_digit())
        .map(|part| {
            if part[0].is_ascii_digit() {
                let zeros = part.iter().take_while(|&&b| b == b'0').count();
                let digits = &part[zeros..];
                (b'0', digits.len(), digits)
            } else {
                (part[0], 0, part)
            }
        })
}

/// Prefer live trials by remaining tries, then slot B. Blessed entries prefer slot A.
/// Break ties by greatest version (numeric digit runs, then raw spelling).
/// For identical versions, prefer fewer completed attempts.
pub fn select_next_boot_entry(
    entries: &[BootAssessmentEntry],
) -> Result<BootAssessmentEntry, BootEntryError> {
    entries
        .iter()
        .filter_map(|entry| {
            let (left, preferred, done) = match entry.assessment {
                BootAssessment::Trial { tries_left: 0, .. } => return None,
                BootAssessment::Trial {
                    tries_left,
                    tries_done,
                } => (tries_left, entry.slot == UkSlot::SlotB, tries_done),
                BootAssessment::Blessed => (0, entry.slot == UkSlot::SlotA, 0),
            };
            Some(((left, preferred), done, entry))
        })
        .max_by(|(priority_a, done_a, a), (priority_b, done_b, b)| {
            priority_a
                .cmp(priority_b)
                .then_with(|| version_parts(&a.version).cmp(version_parts(&b.version)))
                .then_with(|| a.version.cmp(&b.version))
                .then_with(|| done_b.cmp(done_a))
        })
        .map(|(_, _, entry)| entry.clone())
        .ok_or(BootEntryError::NoBootableSlot)
}

/// Renders the hardened zero-editor, zero-timeout `systemd-boot` `loader.conf`.
pub fn render_hardened_loader_conf() -> String {
    "timeout 0\neditor no\nauto-entries 0\nauto-firmware 0\nconsole-mode keep\ndefault mandrh-*.efi\n"
        .to_owned()
}

/// Parses and validates `loader.conf`, rejecting interactive editors, non-zero timeouts, and auto-entries.
pub fn parse_and_validate_loader_conf(raw: &str) -> Result<LoaderConf, BootEntryError> {
    let mut timeout: Option<u32> = None;
    let mut editor_disabled = false;
    let mut saw_editor = false;
    let mut default_pattern: Option<String> = None;
    let mut console_mode = "keep".to_owned();

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let key = parts.next().ok_or(BootEntryError::InvalidLoaderConf)?;
        let val = parts.next().ok_or(BootEntryError::InvalidLoaderConf)?;
        if parts.next().is_some() {
            return Err(BootEntryError::InvalidLoaderConf);
        }
        match key {
            "timeout" => {
                let parsed = val
                    .parse::<u32>()
                    .map_err(|_| BootEntryError::InvalidLoaderConf)?;
                if parsed != 0 {
                    return Err(BootEntryError::NonZeroTimeoutForbidden);
                }
                timeout = Some(parsed);
            }
            "editor" => {
                saw_editor = true;
                match val.to_ascii_lowercase().as_str() {
                    "no" | "0" | "false" => editor_disabled = true,
                    "yes" | "1" | "true" => return Err(BootEntryError::InteractiveEditorForbidden),
                    _ => return Err(BootEntryError::InvalidLoaderConf),
                }
            }
            "auto-entries" | "auto-firmware" => {
                if !matches!(val.to_ascii_lowercase().as_str(), "0" | "no" | "false") {
                    return Err(BootEntryError::AutoEntriesForbidden);
                }
            }
            "default" => {
                if !val.starts_with("mandrh-") || !val.ends_with(".efi") || val.contains("..") {
                    return Err(BootEntryError::InvalidLoaderConf);
                }
                default_pattern = Some(val.to_owned());
            }
            "console-mode" => {
                console_mode = val.to_owned();
            }
            _ => return Err(BootEntryError::InvalidLoaderConf),
        }
    }

    if !saw_editor || !editor_disabled {
        return Err(BootEntryError::InteractiveEditorForbidden);
    }
    let timeout = timeout.ok_or(BootEntryError::InvalidLoaderConf)?;
    let default_pattern = default_pattern.ok_or(BootEntryError::InvalidLoaderConf)?;
    Ok(LoaderConf {
        timeout,
        editor_disabled,
        default_pattern,
        console_mode,
    })
}

/// Deterministic conformance report for `systemd-boot` A/B boot assessment (`MN-1.2` / `MN-1.3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootEntriesConformanceReport {
    pub filename_codec_round_trip_ok: bool,
    pub trial_exhaustion_falls_back_to_blessed_slot: bool,
    pub bless_strips_trial_counter_ok: bool,
    pub hardened_loader_conf_enforced: bool,
    pub traversal_and_editor_yes_rejected: bool,
    pub all_passed: bool,
}

/// Executes the deterministic `systemd-boot` A/B assessment and `loader.conf` conformance suite.
pub fn run_boot_entries_conformance() -> Result<BootEntriesConformanceReport, BootEntryError> {
    let slot_a = BootAssessmentEntry {
        version: "0.0.1".to_owned(),
        slot: UkSlot::SlotA,
        assessment: BootAssessment::Blessed,
    };
    let slot_b_trial = BootAssessmentEntry {
        version: "0.0.2".to_owned(),
        slot: UkSlot::SlotB,
        assessment: BootAssessment::Trial {
            tries_left: DEFAULT_AB_TRIES,
            tries_done: 0,
        },
    };
    let name_a = format_uki_efi_filename(&slot_a)?;
    let name_b = format_uki_efi_filename(&slot_b_trial)?;
    let filename_codec_round_trip_ok = name_a == "mandrh-0.0.1-slota.efi"
        && name_b == "mandrh-0.0.2-slotb+3-0.efi"
        && parse_uki_efi_filename(&name_a)? == slot_a
        && parse_uki_efi_filename(&name_b)? == slot_b_trial;

    let mut cur = slot_b_trial.clone();
    for _ in 0..DEFAULT_AB_TRIES {
        assert_eq!(
            select_next_boot_entry(&[slot_a.clone(), cur.clone()])?.slot,
            UkSlot::SlotB
        );
        cur = cur
            .consume_boot_try()
            .ok_or(BootEntryError::NoBootableSlot)?;
    }
    let trial_exhaustion_falls_back_to_blessed_slot = cur.consume_boot_try().is_none()
        && select_next_boot_entry(&[slot_a, cur])?.slot == UkSlot::SlotA;

    let blessed_b = slot_b_trial.bless();
    let bless_strips_trial_counter_ok =
        format_uki_efi_filename(&blessed_b)? == "mandrh-0.0.2-slotb.efi";

    let loader_raw = render_hardened_loader_conf();
    let parsed_loader = parse_and_validate_loader_conf(&loader_raw)?;
    let hardened_loader_conf_enforced = parsed_loader.editor_disabled && parsed_loader.timeout == 0;

    let traversal_and_editor_yes_rejected = parse_uki_efi_filename("../mandrh-0.0.1-slota.efi")
        == Err(BootEntryError::PathTraversal)
        && parse_and_validate_loader_conf("timeout 0\neditor yes\ndefault mandrh-*.efi\n")
            == Err(BootEntryError::InteractiveEditorForbidden)
        && parse_and_validate_loader_conf("timeout 5\neditor no\ndefault mandrh-*.efi\n")
            == Err(BootEntryError::NonZeroTimeoutForbidden)
        && parse_and_validate_loader_conf(
            "timeout 0\neditor no\nauto-entries 1\ndefault mandrh-*.efi\n",
        ) == Err(BootEntryError::AutoEntriesForbidden);

    let all_passed = filename_codec_round_trip_ok
        && trial_exhaustion_falls_back_to_blessed_slot
        && bless_strips_trial_counter_ok
        && hardened_loader_conf_enforced
        && traversal_and_editor_yes_rejected;

    Ok(BootEntriesConformanceReport {
        filename_codec_round_trip_ok,
        trial_exhaustion_falls_back_to_blessed_slot,
        bless_strips_trial_counter_ok,
        hardened_loader_conf_enforced,
        traversal_and_editor_yes_rejected,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_filenames_counters_and_no_bootable_slot() {
        assert_eq!(
            parse_uki_efi_filename("ubuntu-6.8.efi"),
            Err(BootEntryError::InvalidFilename)
        );
        assert_eq!(
            parse_uki_efi_filename("mandrh-0.0.1-slotc.efi"),
            Err(BootEntryError::InvalidSlot)
        );
        assert_eq!(
            parse_uki_efi_filename("mandrh-0.0.1-slotb+abc-0.efi"),
            Err(BootEntryError::InvalidCounter)
        );
        let dead_trial = BootAssessmentEntry {
            version: "0.0.2".to_owned(),
            slot: UkSlot::SlotB,
            assessment: BootAssessment::Trial {
                tries_left: 0,
                tries_done: 3,
            },
        };
        assert_eq!(
            select_next_boot_entry(&[dead_trial]),
            Err(BootEntryError::NoBootableSlot)
        );
    }

    #[test]
    fn boot_entries_conformance_passes() -> Result<(), BootEntryError> {
        let report = run_boot_entries_conformance()?;
        assert!(report.all_passed);
        assert!(report.filename_codec_round_trip_ok);
        assert!(report.trial_exhaustion_falls_back_to_blessed_slot);
        assert!(report.bless_strips_trial_counter_ok);
        assert!(report.hardened_loader_conf_enforced);
        assert!(report.traversal_and_editor_yes_rejected);
        Ok(())
    }

    #[test]
    fn boot_selection_is_permutation_invariant() -> Result<(), BootEntryError> {
        // Each row lists the winner first. Exercise both directory orders.
        for (winner, other) in [
            ("0.0.10-slota", "0.0.9-slota"),
            ("0.0.10-slotb+2-1", "0.0.9-slotb+2-0"),
            ("v2.10-slota", "v02.9-slota"),
            ("v2-slota", "v02-slota"),
            ("v1-slotb+2-0", "v1-slotb+2-1"),
            (
                "10000000000000000000000000000000-slota",
                "9999999999999999999999999999999-slota",
            ),
            ("1-slota", "99-slotb"),
            ("1-slotb+1-1", "99-slota+1-0"),
            ("1-slota+2-1", "99-slotb+1-0"),
            ("1-slota+1-1", "99-slota"),
            ("1-slotb", "99-slotb+0-3"),
        ] {
            let expected = parse_uki_efi_filename(&format!("mandrh-{winner}.efi"))?;
            let mut entries = [
                expected.clone(),
                parse_uki_efi_filename(&format!("mandrh-{other}.efi"))?,
            ];
            assert_eq!(select_next_boot_entry(&entries)?, expected);
            entries.reverse();
            assert_eq!(select_next_boot_entry(&entries)?, expected);
        }
        Ok(())
    }
}
