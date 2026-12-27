//! Offline `.srx-depot/` hardware attestation collateral manifest parser and verifier.

use crate::blake3::{blake3_hash, ct_eq_32};
use crate::{AttestError, CollateralBundle, CollateralVendor};

/// One verified hardware collateral entry inside `.srx-depot/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DepotEntry {
    pub vendor: CollateralVendor,
    pub file: String,
    pub issued_at_secs: u64,
    pub expires_at_secs: u64,
    pub crl_epoch: u64,
    pub blake3_hex: String,
}

fn unquote(raw: &str) -> String {
    let t = raw.trim();
    t.strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| t.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
        .unwrap_or(t)
        .to_owned()
}

fn parse_vendor(raw: &str) -> Result<CollateralVendor, AttestError> {
    match raw {
        "amd_kds" => Ok(CollateralVendor::AmdKds),
        "intel_pcs" => Ok(CollateralVendor::IntelPcs),
        "arm_cca" => Ok(CollateralVendor::ArmCca),
        _ => Err(AttestError::InvalidDepotManifest),
    }
}

fn is_safe_rel_path(path: &str) -> bool {
    !path.is_empty()
        && !path.starts_with('/')
        && !path.starts_with('\\')
        && !path.contains("..")
        && !path
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace() || b == b'\\')
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

fn is_lower_hex_64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn decode_hex_32(hex: &str) -> Result<[u8; 32], AttestError> {
    if !is_lower_hex_64(hex) {
        return Err(AttestError::InvalidDepotManifest);
    }
    let bytes = hex.as_bytes();
    let mut out = [0u8; 32];
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[idx * 2]).ok_or(AttestError::InvalidDepotManifest)?;
        let lo = hex_nibble(bytes[idx * 2 + 1]).ok_or(AttestError::InvalidDepotManifest)?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

#[derive(Default)]
struct RawDepotEntry {
    vendor: Option<CollateralVendor>,
    file: String,
    issued_at_secs: Option<u64>,
    expires_at_secs: Option<u64>,
    crl_epoch: Option<u64>,
    blake3_hex: String,
}

impl RawDepotEntry {
    fn finalize(self) -> Result<DepotEntry, AttestError> {
        let vendor = self.vendor.ok_or(AttestError::InvalidDepotManifest)?;
        if !is_safe_rel_path(&self.file) || !is_lower_hex_64(&self.blake3_hex) {
            return Err(AttestError::InvalidDepotManifest);
        }
        let issued_at_secs = self
            .issued_at_secs
            .ok_or(AttestError::InvalidDepotManifest)?;
        let expires_at_secs = self
            .expires_at_secs
            .ok_or(AttestError::InvalidDepotManifest)?;
        let crl_epoch = self.crl_epoch.ok_or(AttestError::InvalidDepotManifest)?;
        Ok(DepotEntry {
            vendor,
            file: self.file,
            issued_at_secs,
            expires_at_secs,
            crl_epoch,
            blake3_hex: self.blake3_hex,
        })
    }
}

/// Parses and validates an offline `.srx-depot/` collateral manifest with zero external crates.
pub fn parse_depot_manifest(raw: &str) -> Result<Vec<DepotEntry>, AttestError> {
    let mut schema_version: Option<u32> = None;
    let mut in_entries = false;
    let mut entries: Vec<DepotEntry> = Vec::new();
    let mut current: Option<RawDepotEntry> = None;

    let flush =
        |slot: &mut Option<RawDepotEntry>, list: &mut Vec<DepotEntry>| -> Result<(), AttestError> {
            if let Some(item) = slot.take() {
                list.push(item.finalize()?);
            }
            Ok(())
        };

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let top_level = !line.starts_with(' ') && !line.starts_with('\t');
        if top_level {
            flush(&mut current, &mut entries)?;
            in_entries = false;
        }

        if in_entries {
            if let Some(rest) = trimmed.strip_prefix("- vendor:") {
                flush(&mut current, &mut entries)?;
                current = Some(RawDepotEntry {
                    vendor: Some(parse_vendor(&unquote(rest))?),
                    ..RawDepotEntry::default()
                });
            } else if let Some(item) = current.as_mut() {
                if let Some(v) = trimmed.strip_prefix("file:") {
                    item.file = unquote(v);
                } else if let Some(v) = trimmed.strip_prefix("issued_at_secs:") {
                    item.issued_at_secs = Some(
                        unquote(v)
                            .parse::<u64>()
                            .map_err(|_| AttestError::InvalidDepotManifest)?,
                    );
                } else if let Some(v) = trimmed.strip_prefix("expires_at_secs:") {
                    item.expires_at_secs = Some(
                        unquote(v)
                            .parse::<u64>()
                            .map_err(|_| AttestError::InvalidDepotManifest)?,
                    );
                } else if let Some(v) = trimmed.strip_prefix("crl_epoch:") {
                    item.crl_epoch = Some(
                        unquote(v)
                            .parse::<u64>()
                            .map_err(|_| AttestError::InvalidDepotManifest)?,
                    );
                } else if let Some(v) = trimmed.strip_prefix("blake3:") {
                    item.blake3_hex = unquote(v);
                } else {
                    return Err(AttestError::InvalidDepotManifest);
                }
            } else {
                return Err(AttestError::InvalidDepotManifest);
            }
            continue;
        }

        if trimmed == "entries:" {
            in_entries = true;
        } else if let Some(v) = trimmed.strip_prefix("schema_version:") {
            schema_version = Some(
                unquote(v)
                    .parse::<u32>()
                    .map_err(|_| AttestError::InvalidDepotManifest)?,
            );
        } else {
            return Err(AttestError::InvalidDepotManifest);
        }
    }
    flush(&mut current, &mut entries)?;

    if schema_version != Some(1) || entries.is_empty() {
        return Err(AttestError::InvalidDepotManifest);
    }
    for (idx, item) in entries.iter().enumerate() {
        if entries[idx + 1..]
            .iter()
            .any(|other| other.vendor == item.vendor && other.file == item.file)
        {
            return Err(AttestError::InvalidDepotManifest);
        }
    }
    Ok(entries)
}

/// Verifies freshness, monotonic CRL epoch, and `BLAKE3` digest for one collateral payload.
pub fn verify_depot_collateral(
    entry: &DepotEntry,
    payload: &[u8],
    now_secs: u64,
    min_crl_epoch: u64,
) -> Result<CollateralBundle, AttestError> {
    let expected = decode_hex_32(&entry.blake3_hex)?;
    let bundle = CollateralBundle {
        vendor: entry.vendor,
        issued_at_secs: entry.issued_at_secs,
        expires_at_secs: entry.expires_at_secs,
        bundle_blake3: expected,
    };
    bundle.verify_freshness(now_secs)?;
    if entry.crl_epoch < min_crl_epoch {
        return Err(AttestError::CrlEpochRollback {
            bundle: entry.crl_epoch,
            min: min_crl_epoch,
        });
    }
    let actual = blake3_hash(payload);
    if !ct_eq_32(&expected, &actual) {
        return Err(AttestError::CollateralDigestMismatch);
    }
    Ok(bundle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blake3::to_lower_hex_32;

    fn sample_manifest(hex: &str) -> String {
        format!(
            "schema_version: 1\nentries:\n  - vendor: \"amd_kds\"\n    file: \"milan/cek.cert\"\n    issued_at_secs: 100\n    expires_at_secs: 500\n    crl_epoch: 7\n    blake3: \"{hex}\"\n  - vendor: \"intel_pcs\"\n    file: \"tdx/tcb.json\"\n    issued_at_secs: 100\n    expires_at_secs: 500\n    crl_epoch: 8\n    blake3: \"{hex}\"\n  - vendor: \"arm_cca\"\n    file: \"realm/rim.cbor\"\n    issued_at_secs: 100\n    expires_at_secs: 500\n    crl_epoch: 9\n    blake3: \"{hex}\"\n"
        )
    }

    #[test]
    fn parses_all_three_vendors_and_verifies_payload() -> Result<(), AttestError> {
        let payload = b"signed-collateral-bytes";
        let hex = to_lower_hex_32(&blake3_hash(payload));
        let manifest = sample_manifest(&hex);
        let entries = parse_depot_manifest(&manifest)?;
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].vendor, CollateralVendor::AmdKds);
        assert_eq!(entries[1].vendor, CollateralVendor::IntelPcs);
        assert_eq!(entries[2].vendor, CollateralVendor::ArmCca);
        for entry in &entries {
            let bundle = verify_depot_collateral(entry, payload, 250, 7)?;
            assert_eq!(bundle.vendor, entry.vendor);
        }
        assert_eq!(
            verify_depot_collateral(&entries[0], b"tampered", 250, 7),
            Err(AttestError::CollateralDigestMismatch)
        );
        assert_eq!(
            verify_depot_collateral(&entries[0], payload, 250, 8),
            Err(AttestError::CrlEpochRollback { bundle: 7, min: 8 })
        );
        assert_eq!(
            verify_depot_collateral(&entries[0], payload, 500, 7),
            Err(AttestError::CollateralExpired {
                expires_at: 500,
                now: 500
            })
        );
        Ok(())
    }

    #[test]
    fn rejects_traversal_bad_schema_bad_hex_and_duplicates() {
        let hex = "0000000000000000000000000000000000000000000000000000000000000000";
        let good = sample_manifest(hex);
        assert_eq!(
            parse_depot_manifest(&good.replace("schema_version: 1", "schema_version: 2")),
            Err(AttestError::InvalidDepotManifest)
        );
        assert_eq!(
            parse_depot_manifest(&good.replace("milan/cek.cert", "../evil.cert")),
            Err(AttestError::InvalidDepotManifest)
        );
        assert_eq!(
            parse_depot_manifest(&good.replace("milan/cek.cert", "/etc/passwd")),
            Err(AttestError::InvalidDepotManifest)
        );
        assert_eq!(
            parse_depot_manifest(&good.replace("00000000", "ZZZZZZZZ")),
            Err(AttestError::InvalidDepotManifest)
        );
        assert_eq!(
            parse_depot_manifest(
                &good
                    .replace("intel_pcs", "amd_kds")
                    .replace("tdx/tcb.json", "milan/cek.cert")
            ),
            Err(AttestError::InvalidDepotManifest)
        );
        assert_eq!(
            parse_depot_manifest("schema_version: 1\nentries:\n"),
            Err(AttestError::InvalidDepotManifest)
        );
    }
}
