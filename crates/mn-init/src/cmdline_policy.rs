//! Strict Linux kernel command-line parser and hardening policy verifier for Mandrh UKIs (`MN-1`).

use crate::sha256::sha256;
use std::collections::BTreeSet;

/// Maximum permitted kernel command-line length in bytes.
pub const MAX_CMDLINE_BYTES: usize = 2_048;

/// Maximum permitted number of command-line tokens.
pub const MAX_CMDLINE_TOKENS: usize = 64;

/// Mandatory hardening flags and exact expected values on every Mandrh UKI boot.
pub const MANDATORY_FLAGS: &[(&str, Option<&str>)] = &[
    ("ro", None),
    ("lockdown", Some("confidentiality")),
    ("iommu", Some("force")),
    ("init_on_alloc", Some("1")),
    ("init_on_free", Some("1")),
    ("slab_nomerge", None),
    ("pti", Some("on")),
    ("nosmt", None),
    ("module.sig_enforce", Some("1")),
];

/// Forbidden shell, debug, and hardening-bypass command-line keys.
pub const FORBIDDEN_KEYS: &[&str] = &[
    "init",
    "rdinit",
    "rd.break",
    "systemd.debug_shell",
    "systemd.debug-shell",
    "systemd.unit",
    "emergency",
    "single",
    "rescue",
    "debug",
    "nokaslr",
    "nopti",
    "mitigations",
    "kgdboc",
    "kgdbwait",
    "earlyprintk",
    "ignore_loglevel",
    "1",
    "s",
    "S",
];

/// Parsed kernel command-line parameter (`key` or `key=value`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CmdlineParam {
    pub key: String,
    pub value: Option<String>,
}

/// Validated canonical kernel command line with `SHA-256` measurement digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedCmdline {
    pub params: Vec<CmdlineParam>,
    pub canonical: String,
    pub digest_sha256: [u8; 32],
}

/// Typed errors returned by the kernel command-line parser and policy validator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CmdlineError {
    EmptyOrTooLong,
    DisallowedChar,
    UnclosedQuote,
    TooManyTokens,
    InvalidToken,
    ForbiddenToken(&'static str),
    WritableRootForbidden,
    ConflictingOrDuplicateKey,
    WeakenedHardeningValue(&'static str),
    MissingRequiredFlag(&'static str),
}

/// Conformance report emitted by `mn cmdline-check`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CmdlinePolicyReport {
    pub hardened_cmdline_validates_and_canonicalizes_ok: bool,
    pub shell_and_debug_escapes_rejected: bool,
    pub last_wins_override_and_rw_rejected: bool,
    pub missing_mandatory_hardening_rejected: bool,
    pub bidi_ctrl_and_unclosed_quote_rejected: bool,
    pub all_passed: bool,
}

fn is_disallowed_char(ch: char) -> bool {
    !ch.is_ascii()
        || (ch.is_ascii_control() && ch != '\t')
        || matches!(
            ch,
            '\u{061C}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
        )
}

/// Parses a Linux kernel command line while honoring double-quoted parameter values.
pub fn parse_cmdline_tokens(raw: &str) -> Result<Vec<CmdlineParam>, CmdlineError> {
    if raw.len() > MAX_CMDLINE_BYTES || raw.trim().is_empty() {
        return Err(CmdlineError::EmptyOrTooLong);
    }
    if raw.chars().any(is_disallowed_char) {
        return Err(CmdlineError::DisallowedChar);
    }

    let mut tokens: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;

    for ch in raw.chars() {
        match ch {
            '"' => {
                in_quotes = !in_quotes;
                current.push(ch);
            }
            ' ' | '\t' if !in_quotes => {
                if !current.is_empty() {
                    tokens.push(core::mem::take(&mut current));
                    if tokens.len() > MAX_CMDLINE_TOKENS {
                        return Err(CmdlineError::TooManyTokens);
                    }
                }
            }
            _ => current.push(ch),
        }
    }
    if in_quotes {
        return Err(CmdlineError::UnclosedQuote);
    }
    if !current.is_empty() {
        tokens.push(current);
        if tokens.len() > MAX_CMDLINE_TOKENS {
            return Err(CmdlineError::TooManyTokens);
        }
    }

    let mut params = Vec::with_capacity(tokens.len());
    for token in tokens {
        let (key, value) = match token.split_once('=') {
            Some((k, v)) => (k, Some(v.to_owned())),
            None => (token.as_str(), None),
        };
        if key.is_empty() {
            return Err(CmdlineError::InvalidToken);
        }
        params.push(CmdlineParam {
            key: key.to_owned(),
            value,
        });
    }
    Ok(params)
}

/// Validates a kernel command line against Mandrh immutable hardening requirements.
pub fn validate_mandrh_cmdline(raw: &str) -> Result<ValidatedCmdline, CmdlineError> {
    let params = parse_cmdline_tokens(raw)?;
    let mut seen_keys: BTreeSet<String> = BTreeSet::new();

    for param in &params {
        if !seen_keys.insert(param.key.clone()) {
            return Err(CmdlineError::ConflictingOrDuplicateKey);
        }
        if param.key == "rw" {
            return Err(CmdlineError::WritableRootForbidden);
        }
        if let Some(&forbidden) = FORBIDDEN_KEYS.iter().find(|&&k| k == param.key) {
            return Err(CmdlineError::ForbiddenToken(forbidden));
        }
    }

    for &(req_key, req_val) in MANDATORY_FLAGS {
        let Some(found) = params.iter().find(|p| p.key == req_key) else {
            return Err(CmdlineError::MissingRequiredFlag(req_key));
        };
        match req_val {
            Some(expected) => {
                if found.value.as_deref() != Some(expected) {
                    return Err(CmdlineError::WeakenedHardeningValue(req_key));
                }
            }
            None => {
                if found.value.is_some() {
                    return Err(CmdlineError::WeakenedHardeningValue(req_key));
                }
            }
        }
    }

    let mut canonical_parts = Vec::with_capacity(params.len());
    for param in &params {
        match &param.value {
            Some(v) => canonical_parts.push(format!("{}={v}", param.key)),
            None => canonical_parts.push(param.key.clone()),
        }
    }
    let canonical = canonical_parts.join(" ");
    let digest_sha256 = sha256(canonical.as_bytes());
    Ok(ValidatedCmdline {
        params,
        canonical,
        digest_sha256,
    })
}

const VALID_SAMPLE_CMDLINE: &str = "ro lockdown=confidentiality iommu=force init_on_alloc=1 init_on_free=1 slab_nomerge pti=on nosmt module.sig_enforce=1 console=\"ttyS0,115200n8\"";

/// Runs the deterministic `MN-1` kernel command-line hardening conformance suite.
pub fn run_cmdline_policy_conformance() -> Result<CmdlinePolicyReport, CmdlineError> {
    let spaced = format!("  {VALID_SAMPLE_CMDLINE}   ");
    let validated = validate_mandrh_cmdline(&spaced)?;
    let hardened_cmdline_validates_and_canonicalizes_ok = validated.params.len() == 10
        && validated.canonical == VALID_SAMPLE_CMDLINE
        && validated.digest_sha256 == sha256(VALID_SAMPLE_CMDLINE.as_bytes());

    let shell_err = matches!(
        validate_mandrh_cmdline(&format!("{VALID_SAMPLE_CMDLINE} init=/bin/sh")),
        Err(CmdlineError::ForbiddenToken("init"))
    );
    let debug_err = matches!(
        validate_mandrh_cmdline(&format!("{VALID_SAMPLE_CMDLINE} rd.break")),
        Err(CmdlineError::ForbiddenToken("rd.break"))
    );
    let mit_err = matches!(
        validate_mandrh_cmdline(&format!("{VALID_SAMPLE_CMDLINE} mitigations=off")),
        Err(CmdlineError::ForbiddenToken("mitigations"))
    );
    let shell_and_debug_escapes_rejected = shell_err && debug_err && mit_err;

    let override_err = validate_mandrh_cmdline(&format!("{VALID_SAMPLE_CMDLINE} lockdown=none"))
        == Err(CmdlineError::ConflictingOrDuplicateKey);
    let rw_err = validate_mandrh_cmdline(&format!("{VALID_SAMPLE_CMDLINE} rw"))
        == Err(CmdlineError::WritableRootForbidden);
    let last_wins_override_and_rw_rejected = override_err && rw_err;

    let missing_err = validate_mandrh_cmdline(
        "ro lockdown=confidentiality iommu=force init_on_alloc=1 init_on_free=1 slab_nomerge pti=on nosmt",
    ) == Err(CmdlineError::MissingRequiredFlag("module.sig_enforce"));
    let weakened_err = validate_mandrh_cmdline(
        "ro lockdown=integrity iommu=force init_on_alloc=1 init_on_free=1 slab_nomerge pti=on nosmt module.sig_enforce=1",
    ) == Err(CmdlineError::WeakenedHardeningValue("lockdown"));
    let missing_mandatory_hardening_rejected = missing_err && weakened_err;

    let bidi_err = validate_mandrh_cmdline(&format!("{VALID_SAMPLE_CMDLINE} \u{202E}"))
        == Err(CmdlineError::DisallowedChar);
    let ctrl_err = validate_mandrh_cmdline(&format!("{VALID_SAMPLE_CMDLINE}\ninit=/bin/sh"))
        == Err(CmdlineError::DisallowedChar);
    let quote_err = validate_mandrh_cmdline(&format!("{VALID_SAMPLE_CMDLINE} extra=\"unclosed"))
        == Err(CmdlineError::UnclosedQuote);
    let bidi_ctrl_and_unclosed_quote_rejected = bidi_err && ctrl_err && quote_err;

    let all_passed = hardened_cmdline_validates_and_canonicalizes_ok
        && shell_and_debug_escapes_rejected
        && last_wins_override_and_rw_rejected
        && missing_mandatory_hardening_rejected
        && bidi_ctrl_and_unclosed_quote_rejected;

    Ok(CmdlinePolicyReport {
        hardened_cmdline_validates_and_canonicalizes_ok,
        shell_and_debug_escapes_rejected,
        last_wins_override_and_rw_rejected,
        missing_mandatory_hardening_rejected,
        bidi_ctrl_and_unclosed_quote_rejected,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_empty_oversize_empty_key_and_too_many_tokens() {
        assert_eq!(
            parse_cmdline_tokens("   "),
            Err(CmdlineError::EmptyOrTooLong)
        );
        assert_eq!(
            parse_cmdline_tokens(&"a".repeat(MAX_CMDLINE_BYTES + 1)),
            Err(CmdlineError::EmptyOrTooLong)
        );
        assert_eq!(
            parse_cmdline_tokens("=val"),
            Err(CmdlineError::InvalidToken)
        );
        let many = (0..=MAX_CMDLINE_TOKENS)
            .map(|i| format!("k{i}"))
            .collect::<Vec<_>>()
            .join(" ");
        assert_eq!(
            parse_cmdline_tokens(&many),
            Err(CmdlineError::TooManyTokens)
        );
    }

    #[test]
    fn rejects_ro_with_value_and_runlevel_escapes() {
        assert_eq!(
            validate_mandrh_cmdline(
                "ro=0 lockdown=confidentiality iommu=force init_on_alloc=1 init_on_free=1 slab_nomerge pti=on nosmt module.sig_enforce=1"
            ),
            Err(CmdlineError::WeakenedHardeningValue("ro"))
        );
        assert_eq!(
            validate_mandrh_cmdline(&format!("{VALID_SAMPLE_CMDLINE} single")),
            Err(CmdlineError::ForbiddenToken("single"))
        );
    }

    #[test]
    fn conformance_suite_passes() -> Result<(), CmdlineError> {
        let report = run_cmdline_policy_conformance()?;
        assert!(report.all_passed);
        Ok(())
    }
}
