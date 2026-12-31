//! Pure-Rust fail-closed verifier for one-way `sharbh-binaries.lock` manifests.

use crate::sha256::{ct_eq_32, sha256};
use crate::sshsig::{SSHSIG_NAMESPACE_FILE, SshSigError, verify_sshsig_pinned};

/// Canonical upstream repository permitted in `sharbh-binaries.lock`.
pub const EXPECTED_SHARBH_REPO: &str = "https://github.com/Tantrh/sharbh";

/// Headless Sharbh binaries required in every `sharbh-binaries.lock` manifest.
pub const REQUIRED_BINARIES: &[&str] = &[
    "srxd",
    "srx-proxy",
    "srx-jail",
    "srx-pty",
    "srx-llm",
    "srx-agent",
    "srx-lint",
    "srx",
];

/// Library-only Sharbh crates forbidden from appearing as pinned binaries (`MN-ASSURE-04`).
pub const FORBIDDEN_LIBRARY_CRATES: &[&str] = &["srx-onnx", "srx-oracle"];

const ALL_ZERO_SHA256: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// One pinned headless binary entry in `sharbh-binaries.lock`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BinaryPin {
    pub name: String,
    pub role: String,
    pub status: String,
    pub sha256_hex: String,
}

/// Parsed and schema-validated `sharbh-binaries.lock` manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharbhBinariesLock {
    pub schema_version: u32,
    pub sharbh_repo: String,
    pub sharbh_version: String,
    pub channel: String,
    pub allowed_signers: String,
    pub binaries: Vec<BinaryPin>,
}

/// One validated SSHSIG `allowed_signers` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowedSigner {
    pub principals: Vec<String>,
    pub namespaces: Vec<String>,
    pub key_type: String,
    pub key_data: String,
}

/// Typed errors emitted while parsing or verifying `sharbh-binaries.lock` and `allowed_signers`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockError {
    InvalidSchemaVersion(u32),
    InvalidRepoUrl,
    MissingField(&'static str),
    DuplicateField(&'static str),
    UnknownField,
    LibraryCrateForbidden,
    InvalidAllowedSignersPath,
    UnsafeCharacters,
    InvalidSha256Hex,
    DuplicateBinary,
    MissingRequiredBinary(&'static str),
    BinaryNotPinned,
    PendingBinaryBlocked,
    DigestMismatch,
    EmptyAllowedSigners,
    InvalidAllowedSignerLine,
    WeakKeyType,
    PrivateKeyForbidden,
    MissingFileNamespace,
    MissingMandrhPrincipal,
    MissingSignature,
    Signature(SshSigError),
}

const fn is_unsafe_lock_char(c: char) -> bool {
    matches!(
        c,
        '\u{0000}'..='\u{0008}'
            | '\u{000B}'..='\u{000C}'
            | '\u{000E}'..='\u{001F}'
            | '\u{007F}'..='\u{009F}'
            | '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{E0000}'..='\u{E007F}'
            | '\u{E0100}'..='\u{E01EF}'
    )
}

fn is_safe_allowed_signers_path(path: &str) -> bool {
    if path.is_empty() || path.starts_with('/') || path.contains('\\') || path.contains(':') {
        return false;
    }
    !path
        .split('/')
        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
}

fn unquote(raw: &str) -> String {
    let t = raw.trim();
    t.strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| t.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
        .unwrap_or(t)
        .to_owned()
}

fn is_lower_hex_64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn decode_hex_32(hex: &str) -> Result<[u8; 32], LockError> {
    if !is_lower_hex_64(hex) {
        return Err(LockError::InvalidSha256Hex);
    }
    let bytes = hex.as_bytes();
    let mut out = [0u8; 32];
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[idx * 2]).ok_or(LockError::InvalidSha256Hex)?;
        let lo = hex_nibble(bytes[idx * 2 + 1]).ok_or(LockError::InvalidSha256Hex)?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

/// Verifies the detached `SSHSIG` of a lockfile against the pinned signers, then parses it.
///
/// This is the only public loader: a lockfile without a valid pinned signature is refused.
pub fn parse_signed_lockfile(
    raw: &str,
    signature: Option<&str>,
) -> Result<SharbhBinariesLock, LockError> {
    let armor = signature.ok_or(LockError::MissingSignature)?;
    verify_sshsig_pinned(armor, SSHSIG_NAMESPACE_FILE, raw.as_bytes())
        .map_err(LockError::Signature)?;
    parse_and_validate_lockfile(raw)
}

/// Parses and validates the lockfile schema strictly without external crates.
fn parse_and_validate_lockfile(raw: &str) -> Result<SharbhBinariesLock, LockError> {
    if raw.chars().any(is_unsafe_lock_char) {
        return Err(LockError::UnsafeCharacters);
    }
    let mut schema_version: Option<u32> = None;
    let mut sharbh_repo: Option<String> = None;
    let mut sharbh_version: Option<String> = None;
    let mut channel: Option<String> = None;
    let mut allowed_signers: Option<String> = None;
    let mut saw_binaries = false;
    let mut binaries: Vec<BinaryPin> = Vec::new();
    let mut in_binaries = false;
    let mut cur: Option<BinaryPin> = None;
    let mut cur_fields: (bool, bool, bool) = (false, false, false);

    let flush = |slot: &mut Option<BinaryPin>, list: &mut Vec<BinaryPin>| {
        if let Some(pin) = slot.take() {
            list.push(pin);
        }
    };

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let top_level = !line.starts_with(' ') && !line.starts_with('\t');
        if top_level {
            flush(&mut cur, &mut binaries);
            cur_fields = (false, false, false);
            in_binaries = false;
        }

        if in_binaries {
            if let Some(rest) = trimmed.strip_prefix("- name:") {
                flush(&mut cur, &mut binaries);
                cur_fields = (false, false, false);
                cur = Some(BinaryPin {
                    name: unquote(rest),
                    role: String::new(),
                    status: String::new(),
                    sha256_hex: String::new(),
                });
            } else if let Some(pin) = cur.as_mut() {
                if let Some(v) = trimmed.strip_prefix("role:") {
                    if cur_fields.0 {
                        return Err(LockError::DuplicateField("role"));
                    }
                    cur_fields.0 = true;
                    pin.role = unquote(v);
                } else if let Some(v) = trimmed.strip_prefix("status:") {
                    if cur_fields.1 {
                        return Err(LockError::DuplicateField("status"));
                    }
                    cur_fields.1 = true;
                    pin.status = unquote(v);
                } else if let Some(v) = trimmed.strip_prefix("sha256:") {
                    if cur_fields.2 {
                        return Err(LockError::DuplicateField("sha256"));
                    }
                    cur_fields.2 = true;
                    pin.sha256_hex = unquote(v);
                } else {
                    return Err(LockError::UnknownField);
                }
            } else {
                return Err(LockError::UnknownField);
            }
            continue;
        }

        if trimmed == "binaries:" {
            if saw_binaries {
                return Err(LockError::DuplicateField("binaries"));
            }
            saw_binaries = true;
            in_binaries = true;
        } else if let Some(v) = trimmed.strip_prefix("schema_version:") {
            if schema_version.is_some() {
                return Err(LockError::DuplicateField("schema_version"));
            }
            let parsed = unquote(v)
                .parse::<u32>()
                .map_err(|_| LockError::InvalidSchemaVersion(0))?;
            schema_version = Some(parsed);
        } else if let Some(v) = trimmed.strip_prefix("sharbh_repo:") {
            if sharbh_repo.is_some() {
                return Err(LockError::DuplicateField("sharbh_repo"));
            }
            sharbh_repo = Some(unquote(v));
        } else if let Some(v) = trimmed.strip_prefix("sharbh_version:") {
            if sharbh_version.is_some() {
                return Err(LockError::DuplicateField("sharbh_version"));
            }
            sharbh_version = Some(unquote(v));
        } else if let Some(v) = trimmed.strip_prefix("channel:") {
            if channel.is_some() {
                return Err(LockError::DuplicateField("channel"));
            }
            channel = Some(unquote(v));
        } else if let Some(v) = trimmed.strip_prefix("allowed_signers:") {
            if allowed_signers.is_some() {
                return Err(LockError::DuplicateField("allowed_signers"));
            }
            allowed_signers = Some(unquote(v));
        } else {
            return Err(LockError::UnknownField);
        }
    }
    flush(&mut cur, &mut binaries);

    let version = schema_version.ok_or(LockError::MissingField("schema_version"))?;
    if version != 1 {
        return Err(LockError::InvalidSchemaVersion(version));
    }
    let sharbh_repo = sharbh_repo.unwrap_or_default();
    if sharbh_repo != EXPECTED_SHARBH_REPO {
        return Err(LockError::InvalidRepoUrl);
    }
    let sharbh_version = sharbh_version.unwrap_or_default();
    if sharbh_version.is_empty() {
        return Err(LockError::MissingField("sharbh_version"));
    }
    let channel = channel.unwrap_or_default();
    let allowed_signers = allowed_signers.unwrap_or_default();
    if allowed_signers.is_empty() {
        return Err(LockError::MissingField("allowed_signers"));
    }
    if !is_safe_allowed_signers_path(&allowed_signers) {
        return Err(LockError::InvalidAllowedSignersPath);
    }

    for (idx, pin) in binaries.iter().enumerate() {
        if pin.name.is_empty() || pin.role.is_empty() || pin.status.is_empty() {
            return Err(LockError::MissingField("binary_entry"));
        }
        if FORBIDDEN_LIBRARY_CRATES.contains(&pin.name.as_str()) {
            return Err(LockError::LibraryCrateForbidden);
        }
        if !is_lower_hex_64(&pin.sha256_hex) {
            return Err(LockError::InvalidSha256Hex);
        }
        if binaries[idx + 1..]
            .iter()
            .any(|other| other.name == pin.name)
        {
            return Err(LockError::DuplicateBinary);
        }
    }
    for &req in REQUIRED_BINARIES {
        if !binaries.iter().any(|p| p.name == req) {
            return Err(LockError::MissingRequiredBinary(req));
        }
    }

    Ok(SharbhBinariesLock {
        schema_version: version,
        sharbh_repo,
        sharbh_version,
        channel,
        allowed_signers,
        binaries,
    })
}

/// Verifies `bytes` against the pinned `SHA-256` digest for `binary_name`.
/// Fails closed if the binary is absent, marked `pending_*`, or pinned to all zeros.
pub fn verify_binary_bytes(
    lock: &SharbhBinariesLock,
    binary_name: &str,
    bytes: &[u8],
) -> Result<(), LockError> {
    let Some(pin) = lock.binaries.iter().find(|p| p.name == binary_name) else {
        return Err(LockError::BinaryNotPinned);
    };
    if pin.status.starts_with("pending_") || pin.sha256_hex == ALL_ZERO_SHA256 {
        return Err(LockError::PendingBinaryBlocked);
    }
    let expected = decode_hex_32(&pin.sha256_hex)?;
    let actual = sha256(bytes);
    if !ct_eq_32(&expected, &actual) {
        return Err(LockError::DigestMismatch);
    }
    Ok(())
}

/// Returns `(total, pending, pinned)` binary counts for `lock`.
pub fn lockfile_summary(lock: &SharbhBinariesLock) -> (usize, usize, usize) {
    let total = lock.binaries.len();
    let pending = lock
        .binaries
        .iter()
        .filter(|p| p.status.starts_with("pending_") || p.sha256_hex == ALL_ZERO_SHA256)
        .count();
    let pinned = total.saturating_sub(pending);
    (total, pending, pinned)
}

/// Parses and validates `.srx/allowed_signers` for SSHSIG `ssh-ed25519` binary verification.
pub fn parse_and_validate_allowed_signers(raw: &str) -> Result<Vec<AllowedSigner>, LockError> {
    let mut signers = Vec::new();
    let mut has_mandrh_principal = false;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.contains("PRIVATE KEY") {
            return Err(LockError::PrivateKeyForbidden);
        }
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let tokens: Vec<&str> = trimmed.split_ascii_whitespace().collect();
        if tokens.len() < 3 {
            return Err(LockError::InvalidAllowedSignerLine);
        }
        let principals: Vec<String> = tokens[0]
            .split(',')
            .filter(|p| !p.is_empty())
            .map(str::to_owned)
            .collect();
        if principals.is_empty() {
            return Err(LockError::InvalidAllowedSignerLine);
        }
        if principals.iter().any(|p| p == "sarvex@mandrh") {
            has_mandrh_principal = true;
        }

        let key_type = tokens[tokens.len() - 2];
        let key_data = tokens[tokens.len() - 1];
        if key_type != "ssh-ed25519" {
            return Err(LockError::WeakKeyType);
        }
        if key_data.len() < 44
            || !key_data.starts_with("AAAAC3NzaC1lZDI1NTE5")
            || !key_data
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=')
        {
            return Err(LockError::InvalidAllowedSignerLine);
        }

        let mut namespaces = Vec::new();
        for opt in &tokens[1..tokens.len() - 2] {
            if let Some(rest) = opt.strip_prefix("namespaces=") {
                let ns_raw = rest
                    .strip_prefix('"')
                    .and_then(|s| s.strip_suffix('"'))
                    .unwrap_or(rest);
                for ns in ns_raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    namespaces.push(ns.to_owned());
                }
            }
        }
        if !namespaces.iter().any(|ns| ns == "file") {
            return Err(LockError::MissingFileNamespace);
        }

        signers.push(AllowedSigner {
            principals,
            namespaces,
            key_type: key_type.to_owned(),
            key_data: key_data.to_owned(),
        });
    }

    if signers.is_empty() {
        return Err(LockError::EmptyAllowedSigners);
    }
    if !has_mandrh_principal {
        return Err(LockError::MissingMandrhPrincipal);
    }
    Ok(signers)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_SIGNERS: &str = "# Authorized SSH signing keys\nsarvex@sharbh,sarvex@mandrh namespaces=\"file,git\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEho9NXaCEGrhxrVVn6V+h+SkdGWmdD835KFNn+YcHVp\nsarvex@prangri,sarvex@mandrh namespaces=\"file\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIO6oLQQzoAkKedvVeYW6dK36F9UdaPZOJvqZ/GTLkWwu\n";

    const SAMPLE_LOCK: &str = r#"
schema_version: 1
sharbh_repo: "https://github.com/Tantrh/sharbh"
sharbh_version: "0.0.1"
channel: "pre_ga_source_lock"
allowed_signers: ".srx/allowed_signers"
binaries:
  - name: "srxd"
    role: "headless-daemon"
    status: "pending_sharbh_0c"
    sha256: "0000000000000000000000000000000000000000000000000000000000000000"
  - name: "srx-proxy"
    role: "credential-injecting-egress-proxy"
    status: "pending_sharbh_0c"
    sha256: "0000000000000000000000000000000000000000000000000000000000000000"
  - name: "srx-jail"
    role: "os-sandbox-enforcer"
    status: "pending_sharbh_0c"
    sha256: "0000000000000000000000000000000000000000000000000000000000000000"
  - name: "srx-pty"
    role: "pty-session-worker"
    status: "pending_sharbh_0c"
    sha256: "0000000000000000000000000000000000000000000000000000000000000000"
  - name: "srx-llm"
    role: "host-kv-cache-and-inference-router"
    status: "pending_sharbh_0c_infer_soak"
    sha256: "0000000000000000000000000000000000000000000000000000000000000000"
  - name: "srx-agent"
    role: "agent-loop-worker"
    status: "pending_sharbh_0c"
    sha256: "0000000000000000000000000000000000000000000000000000000000000000"
  - name: "srx-lint"
    role: "ste100-and-static-lint-worker"
    status: "pending_sharbh_0c"
    sha256: "0000000000000000000000000000000000000000000000000000000000000000"
  - name: "srx"
    role: "workspace-cli-entrypoint"
    status: "pending_sharbh_0c"
    sha256: "0000000000000000000000000000000000000000000000000000000000000000"
"#;

    #[test]
    fn parses_pre_ga_lockfile_and_blocks_pending_execution() -> Result<(), LockError> {
        let lock = parse_and_validate_lockfile(SAMPLE_LOCK)?;
        assert_eq!(lockfile_summary(&lock), (8, 8, 0));
        assert_eq!(
            verify_binary_bytes(&lock, "srxd", b"abc"),
            Err(LockError::PendingBinaryBlocked)
        );
        assert_eq!(
            verify_binary_bytes(&lock, "missing", b"abc"),
            Err(LockError::BinaryNotPinned)
        );
        Ok(())
    }

    #[test]
    fn verifies_pinned_sha256_and_rejects_tampered_bytes() -> Result<(), LockError> {
        let abc_hex = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let pinned_lock = SAMPLE_LOCK
            .replace("pending_sharbh_0c", "pinned")
            .replace(ALL_ZERO_SHA256, abc_hex);
        let lock = parse_and_validate_lockfile(&pinned_lock)?;
        verify_binary_bytes(&lock, "srxd", b"abc")?;
        assert_eq!(
            verify_binary_bytes(&lock, "srxd", b"abd"),
            Err(LockError::DigestMismatch)
        );
        Ok(())
    }

    #[test]
    fn rejects_bad_repo_hex_duplicate_and_missing_required() {
        assert_eq!(
            parse_and_validate_lockfile(&SAMPLE_LOCK.replace("Tantrh/sharbh", "evil/fork")),
            Err(LockError::InvalidRepoUrl)
        );
        assert_eq!(
            parse_and_validate_lockfile(
                &SAMPLE_LOCK.replace("schema_version: 1", "schema_version: 2")
            ),
            Err(LockError::InvalidSchemaVersion(2))
        );
        assert_eq!(
            parse_and_validate_lockfile(&SAMPLE_LOCK.replace(ALL_ZERO_SHA256, "ABCDEF")),
            Err(LockError::InvalidSha256Hex)
        );
        assert_eq!(
            parse_and_validate_lockfile(&SAMPLE_LOCK.replace("srx-llm", "srx-other")),
            Err(LockError::MissingRequiredBinary("srx-llm"))
        );
        let dup = format!(
            "{SAMPLE_LOCK}  - name: \"srxd\"\n    role: \"dup\"\n    status: \"pending_x\"\n    sha256: \"{ALL_ZERO_SHA256}\"\n"
        );
        assert_eq!(
            parse_and_validate_lockfile(&dup),
            Err(LockError::DuplicateBinary)
        );
    }

    #[test]
    fn parses_valid_allowed_signers_and_rejects_policy_violations() -> Result<(), LockError> {
        let signers = parse_and_validate_allowed_signers(SAMPLE_SIGNERS)?;
        assert_eq!(signers.len(), 2);
        assert!(signers[0].namespaces.iter().any(|ns| ns == "file"));
        assert!(signers[0].principals.iter().any(|p| p == "sarvex@mandrh"));
        assert_eq!(
            parse_and_validate_allowed_signers("# only comments\n\n"),
            Err(LockError::EmptyAllowedSigners)
        );
        assert_eq!(
            parse_and_validate_allowed_signers("-----BEGIN OPENSSH PRIVATE KEY-----\n"),
            Err(LockError::PrivateKeyForbidden)
        );
        assert_eq!(
            parse_and_validate_allowed_signers(&SAMPLE_SIGNERS.replace("ssh-ed25519", "ssh-rsa")),
            Err(LockError::WeakKeyType)
        );
        assert_eq!(
            parse_and_validate_allowed_signers(
                &SAMPLE_SIGNERS.replace("namespaces=\"file,git\"", "namespaces=\"git\"")
            ),
            Err(LockError::MissingFileNamespace)
        );
        assert_eq!(
            parse_and_validate_allowed_signers(
                &SAMPLE_SIGNERS.replace("sarvex@mandrh", "sarvex@other")
            ),
            Err(LockError::MissingMandrhPrincipal)
        );
        assert_eq!(
            parse_and_validate_allowed_signers(&SAMPLE_SIGNERS.replace("AAAAIEho", "$$$$IEho")),
            Err(LockError::InvalidAllowedSignerLine)
        );
        assert_eq!(
            parse_and_validate_allowed_signers("sarvex@mandrh ssh-ed25519"),
            Err(LockError::InvalidAllowedSignerLine)
        );
        Ok(())
    }

    #[test]
    fn mn_assure_04_rejects_library_crates_dup_fields_traversal_and_bidi() -> Result<(), LockError>
    {
        let live = include_str!("../../../sharbh-binaries.lock");
        let parsed = parse_and_validate_lockfile(live)?;
        assert_eq!(parsed.binaries.len(), REQUIRED_BINARIES.len());

        for bad_crate in FORBIDDEN_LIBRARY_CRATES {
            let injected = format!(
                "{SAMPLE_LOCK}  - name: \"{bad_crate}\"\n    role: \"lib\"\n    status: \"pending_x\"\n    sha256: \"{ALL_ZERO_SHA256}\"\n"
            );
            assert_eq!(
                parse_and_validate_lockfile(&injected),
                Err(LockError::LibraryCrateForbidden)
            );
        }
        assert_eq!(
            parse_and_validate_lockfile(&SAMPLE_LOCK.replace(
                "channel: \"pre_ga_source_lock\"",
                "channel: \"pre_ga_source_lock\"\nchannel: \"override\""
            )),
            Err(LockError::DuplicateField("channel"))
        );
        assert_eq!(
            parse_and_validate_lockfile(&SAMPLE_LOCK.replace(
                "role: \"headless-daemon\"",
                "role: \"headless-daemon\"\n    role: \"override\""
            )),
            Err(LockError::DuplicateField("role"))
        );
        assert_eq!(
            parse_and_validate_lockfile(&SAMPLE_LOCK.replace(
                "channel: \"pre_ga_source_lock\"",
                "channel: \"pre_ga_source_lock\"\nextra: \"unexpected\""
            )),
            Err(LockError::UnknownField)
        );
        for bad_path in ["../keys", "/etc/signers", ".srx\\allowed_signers", "a/./b"] {
            assert_eq!(
                parse_and_validate_lockfile(&SAMPLE_LOCK.replace(".srx/allowed_signers", bad_path)),
                Err(LockError::InvalidAllowedSignersPath)
            );
        }
        for bad_ch in ['\u{202E}', '\u{E0041}', '\u{FE00}', '\u{E0100}', '\u{0007}'] {
            let tainted = format!("{SAMPLE_LOCK}# {bad_ch}\n");
            assert_eq!(
                parse_and_validate_lockfile(&tainted),
                Err(LockError::UnsafeCharacters)
            );
        }
        Ok(())
    }

    const COMMITTED_LOCK: &str = include_str!("../../../sharbh-binaries.lock");
    const COMMITTED_SIG: &str = include_str!("../../../sharbh-binaries.lock.sig");

    #[test]
    fn committed_lock_carries_a_pinned_signature() {
        assert!(parse_signed_lockfile(COMMITTED_LOCK, Some(COMMITTED_SIG)).is_ok());
    }

    #[test]
    fn loader_refuses_a_lock_without_a_signature() {
        assert_eq!(
            parse_signed_lockfile(COMMITTED_LOCK, None),
            Err(LockError::MissingSignature)
        );
    }

    #[test]
    fn loader_refuses_a_tampered_lock() {
        let tampered = COMMITTED_LOCK.replacen(ALL_ZERO_SHA256, &"1".repeat(64), 1);
        assert_ne!(tampered, COMMITTED_LOCK);
        assert_eq!(
            parse_signed_lockfile(&tampered, Some(COMMITTED_SIG)),
            Err(LockError::Signature(
                SshSigError::SignatureVerificationFailed
            ))
        );
    }

    #[test]
    fn loader_refuses_a_foreign_signer_and_another_namespace() {
        let foreign = include_str!("testdata/fixture_sha256.sig");
        assert_eq!(
            parse_signed_lockfile(COMMITTED_LOCK, Some(foreign)),
            Err(LockError::Signature(SshSigError::SignerNotAuthorized))
        );
        let commit = include_str!("testdata/signed_commit.sig");
        assert_eq!(
            parse_signed_lockfile(COMMITTED_LOCK, Some(commit)),
            Err(LockError::Signature(SshSigError::InvalidNamespace))
        );
    }
}
