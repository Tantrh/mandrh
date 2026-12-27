//! Pure-Rust fail-closed verifier for one-way `sharbh-binaries.lock` manifests.

use crate::sha256::{ct_eq_32, sha256};

/// Canonical upstream repository permitted in `sharbh-binaries.lock`.
pub const EXPECTED_SHARBH_REPO: &str = "https://github.com/SharbhDev/sharbh";

/// Headless Sharbh binaries required in every `sharbh-binaries.lock` manifest.
pub const REQUIRED_BINARIES: &[&str] = &["srxd", "srx-proxy", "srx-llm"];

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

/// Parses and validates `sharbh-binaries.lock` strictly without external crates.
pub fn parse_and_validate_lockfile(raw: &str) -> Result<SharbhBinariesLock, LockError> {
    let mut schema_version: Option<u32> = None;
    let mut sharbh_repo = String::new();
    let mut sharbh_version = String::new();
    let mut channel = String::new();
    let mut allowed_signers = String::new();
    let mut binaries: Vec<BinaryPin> = Vec::new();
    let mut in_binaries = false;
    let mut cur: Option<BinaryPin> = None;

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
            in_binaries = false;
        }

        if in_binaries {
            if let Some(rest) = trimmed.strip_prefix("- name:") {
                flush(&mut cur, &mut binaries);
                cur = Some(BinaryPin {
                    name: unquote(rest),
                    role: String::new(),
                    status: String::new(),
                    sha256_hex: String::new(),
                });
            } else if let Some(pin) = cur.as_mut() {
                if let Some(v) = trimmed.strip_prefix("role:") {
                    pin.role = unquote(v);
                } else if let Some(v) = trimmed.strip_prefix("status:") {
                    pin.status = unquote(v);
                } else if let Some(v) = trimmed.strip_prefix("sha256:") {
                    pin.sha256_hex = unquote(v);
                }
            }
            continue;
        }

        if trimmed == "binaries:" {
            in_binaries = true;
        } else if let Some(v) = trimmed.strip_prefix("schema_version:") {
            let parsed = unquote(v)
                .parse::<u32>()
                .map_err(|_| LockError::InvalidSchemaVersion(0))?;
            schema_version = Some(parsed);
        } else if let Some(v) = trimmed.strip_prefix("sharbh_repo:") {
            sharbh_repo = unquote(v);
        } else if let Some(v) = trimmed.strip_prefix("sharbh_version:") {
            sharbh_version = unquote(v);
        } else if let Some(v) = trimmed.strip_prefix("channel:") {
            channel = unquote(v);
        } else if let Some(v) = trimmed.strip_prefix("allowed_signers:") {
            allowed_signers = unquote(v);
        }
    }
    flush(&mut cur, &mut binaries);

    let version = schema_version.ok_or(LockError::MissingField("schema_version"))?;
    if version != 1 {
        return Err(LockError::InvalidSchemaVersion(version));
    }
    if sharbh_repo != EXPECTED_SHARBH_REPO {
        return Err(LockError::InvalidRepoUrl);
    }
    if sharbh_version.is_empty() {
        return Err(LockError::MissingField("sharbh_version"));
    }
    if allowed_signers.is_empty() {
        return Err(LockError::MissingField("allowed_signers"));
    }

    for (idx, pin) in binaries.iter().enumerate() {
        if pin.name.is_empty() || pin.role.is_empty() || pin.status.is_empty() {
            return Err(LockError::MissingField("binary_entry"));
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
sharbh_repo: "https://github.com/SharbhDev/sharbh"
sharbh_version: "0.0.1"
channel: "pre_ga_source_lock"
allowed_signers: ".srx/allowed_signers"
binaries:
  - name: "srxd"
    role: "headless-daemon"
    status: "pending_sharbh_0b"
    sha256: "0000000000000000000000000000000000000000000000000000000000000000"
  - name: "srx-proxy"
    role: "credential-injecting-egress-proxy"
    status: "pending_sharbh_0b"
    sha256: "0000000000000000000000000000000000000000000000000000000000000000"
  - name: "srx-llm"
    role: "host-kv-cache-and-inference-router"
    status: "pending_sharbh_local_infer_soak"
    sha256: "0000000000000000000000000000000000000000000000000000000000000000"
"#;

    #[test]
    fn parses_pre_ga_lockfile_and_blocks_pending_execution() -> Result<(), LockError> {
        let lock = parse_and_validate_lockfile(SAMPLE_LOCK)?;
        assert_eq!(lockfile_summary(&lock), (3, 3, 0));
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
            .replace("pending_sharbh_0b", "pinned")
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
            parse_and_validate_lockfile(&SAMPLE_LOCK.replace("SharbhDev/sharbh", "evil/fork")),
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
}
