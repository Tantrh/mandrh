//! Pure-Rust UEFI 2.10 `EFI_SIGNATURE_LIST` parser and `PK`/`KEK`/`db`/`dbx` policy (`MN-1`).

use crate::sha256::{ct_eq_32, sha256};

/// Fixed byte width of an `EFI_SIGNATURE_LIST` header.
pub const EFI_SIGNATURE_LIST_HEADER_BYTES: usize = 28;

/// Fixed byte width of an `EFI_GUID`.
pub const EFI_GUID_BYTES: usize = 16;

/// Fixed entry size for `EFI_CERT_SHA256_GUID` (`16 B owner + 32 B SHA-256`).
pub const EFI_SHA256_SIGNATURE_SIZE: u32 = 48;

/// UEFI 2.10 mixed-endian `EFI_CERT_SHA256_GUID` (`C1C41626-504C-4092-ACA9-41F936934328`).
pub const EFI_CERT_SHA256_GUID: [u8; EFI_GUID_BYTES] = [
    0x26, 0x16, 0xC4, 0xC1, 0x4C, 0x50, 0x92, 0x40, 0xAC, 0xA9, 0x41, 0xF9, 0x36, 0x93, 0x43, 0x28,
];

/// UEFI 2.10 mixed-endian `EFI_CERT_X509_GUID` (`A5C059A1-94E4-4AA7-87B5-AB155C2BF072`).
pub const EFI_CERT_X509_GUID: [u8; EFI_GUID_BYTES] = [
    0xA1, 0x59, 0xC0, 0xA5, 0xE4, 0x94, 0xA7, 0x4A, 0x87, 0xB5, 0xAB, 0x15, 0x5C, 0x2B, 0xF0, 0x72,
];

/// UEFI 2.10 mixed-endian `EFI_CERT_SHA1_GUID` (`826CA512-CF10-4AC9-B187-BE01496631BD`, rejected).
pub const EFI_CERT_SHA1_GUID: [u8; EFI_GUID_BYTES] = [
    0x12, 0xA5, 0x6C, 0x82, 0x10, 0xCF, 0xC9, 0x4A, 0xB1, 0x87, 0xBE, 0x01, 0x49, 0x66, 0x31, 0xBD,
];

/// UEFI 2.10 mixed-endian `EFI_CERT_RSA2048_GUID` (`3C5766E8-269C-4E34-AA14-ED776E85B3B6`, rejected).
pub const EFI_CERT_RSA2048_GUID: [u8; EFI_GUID_BYTES] = [
    0xE8, 0x66, 0x57, 0x3C, 0x9C, 0x26, 0x34, 0x4E, 0xAA, 0x14, 0xED, 0x77, 0x6E, 0x85, 0xB3, 0xB6,
];

const ZERO_GUID: [u8; EFI_GUID_BYTES] = [0u8; EFI_GUID_BYTES];

/// Typed errors emitted by `EFI_SIGNATURE_LIST` codecs and Secure Boot policy checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecureBootError {
    TruncatedListHeader,
    InvalidListSize,
    NonZeroHeaderSize,
    InvalidSignatureSize,
    WeakSignatureType,
    UnsupportedSignatureType,
    ZeroOwnerGuid,
    EmptySignatureData,
    TrailingBytes,
    SetupModeEnabled,
    MissingPlatformKey,
    MissingKek,
    ImageRevokedInDbx,
    SignerRevokedInDbx,
    ImageNotTrustedInDb,
    DbxRollbackDetected,
}

/// Supported strong `EFI_SIGNATURE_DATA` entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureEntry {
    Sha256 {
        owner: [u8; EFI_GUID_BYTES],
        digest: [u8; 32],
    },
    X509 {
        owner: [u8; EFI_GUID_BYTES],
        cert_der: Vec<u8>,
    },
}

/// Ordered collection of UEFI Secure Boot signature entries (`PK`, `KEK`, `db`, or `dbx`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SignatureList {
    pub entries: Vec<SignatureEntry>,
}

impl SignatureList {
    /// Creates an empty `SignatureList`.
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Encodes all entries into concatenated canonical `EFI_SIGNATURE_LIST` blocks.
    pub fn encode_esl(&self) -> Result<Vec<u8>, SecureBootError> {
        let mut out = Vec::new();
        let mut sha256_batch: Vec<([u8; EFI_GUID_BYTES], [u8; 32])> = Vec::new();

        for entry in &self.entries {
            match entry {
                SignatureEntry::Sha256 { owner, digest } => {
                    if *owner == ZERO_GUID {
                        return Err(SecureBootError::ZeroOwnerGuid);
                    }
                    sha256_batch.push((*owner, *digest));
                }
                SignatureEntry::X509 { owner, cert_der } => {
                    flush_sha256_batch(&mut out, &mut sha256_batch)?;
                    if *owner == ZERO_GUID {
                        return Err(SecureBootError::ZeroOwnerGuid);
                    }
                    if cert_der.is_empty() {
                        return Err(SecureBootError::EmptySignatureData);
                    }
                    let sig_size = EFI_GUID_BYTES
                        .checked_add(cert_der.len())
                        .and_then(|v| u32::try_from(v).ok())
                        .ok_or(SecureBootError::InvalidSignatureSize)?;
                    let list_size = EFI_SIGNATURE_LIST_HEADER_BYTES
                        .checked_add(sig_size as usize)
                        .and_then(|v| u32::try_from(v).ok())
                        .ok_or(SecureBootError::InvalidListSize)?;
                    write_list_header(&mut out, &EFI_CERT_X509_GUID, list_size, 0, sig_size);
                    out.extend_from_slice(owner);
                    out.extend_from_slice(cert_der);
                }
            }
        }
        flush_sha256_batch(&mut out, &mut sha256_batch)?;
        Ok(out)
    }

    /// Parses one or more concatenated `EFI_SIGNATURE_LIST` blocks strictly.
    pub fn decode_esl(bytes: &[u8]) -> Result<Self, SecureBootError> {
        let mut entries = Vec::new();
        let mut offset = 0usize;

        while offset < bytes.len() {
            let remaining = bytes.len() - offset;
            if remaining < EFI_SIGNATURE_LIST_HEADER_BYTES {
                return Err(SecureBootError::TruncatedListHeader);
            }
            let hdr = &bytes[offset..offset + EFI_SIGNATURE_LIST_HEADER_BYTES];
            let sig_type = &hdr[0..16];
            let list_size = u32::from_le_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]) as usize;
            let header_size = u32::from_le_bytes([hdr[20], hdr[21], hdr[22], hdr[23]]);
            let sig_size = u32::from_le_bytes([hdr[24], hdr[25], hdr[26], hdr[27]]);

            if header_size != 0 {
                return Err(SecureBootError::NonZeroHeaderSize);
            }
            if list_size < EFI_SIGNATURE_LIST_HEADER_BYTES {
                return Err(SecureBootError::InvalidListSize);
            }
            if list_size > remaining {
                return Err(SecureBootError::TrailingBytes);
            }

            let is_sha256 = if sig_type == EFI_CERT_SHA256_GUID {
                true
            } else if sig_type == EFI_CERT_X509_GUID {
                false
            } else if sig_type == EFI_CERT_SHA1_GUID || sig_type == EFI_CERT_RSA2048_GUID {
                return Err(SecureBootError::WeakSignatureType);
            } else {
                return Err(SecureBootError::UnsupportedSignatureType);
            };

            let sig_size_usize = sig_size as usize;
            let payload_len = list_size - EFI_SIGNATURE_LIST_HEADER_BYTES;
            if sig_size_usize <= EFI_GUID_BYTES
                || payload_len == 0
                || !payload_len.is_multiple_of(sig_size_usize)
            {
                return Err(SecureBootError::InvalidSignatureSize);
            }
            if is_sha256 && sig_size != EFI_SHA256_SIGNATURE_SIZE {
                return Err(SecureBootError::InvalidSignatureSize);
            }

            let mut cur = offset + EFI_SIGNATURE_LIST_HEADER_BYTES;
            let end = offset + list_size;
            while cur < end {
                let mut owner = [0u8; EFI_GUID_BYTES];
                owner.copy_from_slice(&bytes[cur..cur + EFI_GUID_BYTES]);
                if owner == ZERO_GUID {
                    return Err(SecureBootError::ZeroOwnerGuid);
                }
                let data = &bytes[cur + EFI_GUID_BYTES..cur + sig_size_usize];
                if data.is_empty() {
                    return Err(SecureBootError::EmptySignatureData);
                }
                if is_sha256 {
                    let mut digest = [0u8; 32];
                    digest.copy_from_slice(data);
                    entries.push(SignatureEntry::Sha256 { owner, digest });
                } else {
                    entries.push(SignatureEntry::X509 {
                        owner,
                        cert_der: data.to_vec(),
                    });
                }
                cur += sig_size_usize;
            }
            offset = end;
        }

        Ok(Self { entries })
    }

    fn contains_sha256(&self, target: &[u8; 32]) -> bool {
        let mut found = false;
        for entry in &self.entries {
            if let SignatureEntry::Sha256 { digest, .. } = entry {
                found |= ct_eq_32(digest, target);
            }
        }
        found
    }

    fn contains_x509(&self, cert_der: &[u8], cert_digest: &[u8; 32]) -> bool {
        let mut found = false;
        for entry in &self.entries {
            if let SignatureEntry::X509 {
                cert_der: stored, ..
            } = entry
            {
                let stored_digest = sha256(stored);
                if stored.len() == cert_der.len() && ct_eq_32(&stored_digest, cert_digest) {
                    found = true;
                }
            }
        }
        found
    }

    fn has_x509(&self) -> bool {
        self.entries
            .iter()
            .any(|e| matches!(e, SignatureEntry::X509 { .. }))
    }
}

fn write_list_header(
    out: &mut Vec<u8>,
    sig_type: &[u8; EFI_GUID_BYTES],
    list_size: u32,
    header_size: u32,
    sig_size: u32,
) {
    out.extend_from_slice(sig_type);
    out.extend_from_slice(&list_size.to_le_bytes());
    out.extend_from_slice(&header_size.to_le_bytes());
    out.extend_from_slice(&sig_size.to_le_bytes());
}

fn flush_sha256_batch(
    out: &mut Vec<u8>,
    batch: &mut Vec<([u8; EFI_GUID_BYTES], [u8; 32])>,
) -> Result<(), SecureBootError> {
    if batch.is_empty() {
        return Ok(());
    }
    let payload_len = batch
        .len()
        .checked_mul(EFI_SHA256_SIGNATURE_SIZE as usize)
        .ok_or(SecureBootError::InvalidListSize)?;
    let list_size = EFI_SIGNATURE_LIST_HEADER_BYTES
        .checked_add(payload_len)
        .and_then(|v| u32::try_from(v).ok())
        .ok_or(SecureBootError::InvalidListSize)?;
    write_list_header(
        out,
        &EFI_CERT_SHA256_GUID,
        list_size,
        0,
        EFI_SHA256_SIGNATURE_SIZE,
    );
    for (owner, digest) in batch.drain(..) {
        out.extend_from_slice(&owner);
        out.extend_from_slice(&digest);
    }
    Ok(())
}

/// Complete UEFI Secure Boot variable policy (`PK`, `KEK`, `db`, `dbx`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecureBootPolicy {
    pub setup_mode: bool,
    pub pk: SignatureList,
    pub kek: SignatureList,
    pub db: SignatureList,
    pub dbx: SignatureList,
}

impl SecureBootPolicy {
    /// Rejects UEFI Setup Mode or missing `PK`/`KEK` X.509 anchors.
    pub fn validate_platform_lock(&self) -> Result<(), SecureBootError> {
        if self.setup_mode {
            return Err(SecureBootError::SetupModeEnabled);
        }
        if !self.pk.has_x509() {
            return Err(SecureBootError::MissingPlatformKey);
        }
        if !self.kek.has_x509() {
            return Err(SecureBootError::MissingKek);
        }
        Ok(())
    }

    /// Verifies a UKI Authenticode `SHA-256` digest and optional signer cert against `dbx` and `db`.
    pub fn verify_uki(
        &self,
        authenticode_sha256: &[u8; 32],
        signer_cert_der: Option<&[u8]>,
    ) -> Result<(), SecureBootError> {
        self.validate_platform_lock()?;

        if self.dbx.contains_sha256(authenticode_sha256) {
            return Err(SecureBootError::ImageRevokedInDbx);
        }

        let signer_digest = signer_cert_der.map(sha256);
        if let (Some(cert), Some(digest)) = (signer_cert_der, signer_digest.as_ref())
            && (self.dbx.contains_x509(cert, digest) || self.dbx.contains_sha256(digest))
        {
            return Err(SecureBootError::SignerRevokedInDbx);
        }

        let trusted_hash = self.db.contains_sha256(authenticode_sha256);
        let trusted_signer = match (signer_cert_der, signer_digest.as_ref()) {
            (Some(cert), Some(digest)) => self.db.contains_x509(cert, digest),
            _ => false,
        };

        if trusted_hash || trusted_signer {
            Ok(())
        } else {
            Err(SecureBootError::ImageNotTrustedInDb)
        }
    }
}

/// Ensures every revocation entry in `previous` remains present in `candidate`.
pub fn verify_dbx_monotonic(
    previous: &SignatureList,
    candidate: &SignatureList,
) -> Result<(), SecureBootError> {
    for entry in &previous.entries {
        match entry {
            SignatureEntry::Sha256 { digest, .. } => {
                if !candidate.contains_sha256(digest) {
                    return Err(SecureBootError::DbxRollbackDetected);
                }
            }
            SignatureEntry::X509 { cert_der, .. } => {
                let digest = sha256(cert_der);
                if !candidate.contains_x509(cert_der, &digest) {
                    return Err(SecureBootError::DbxRollbackDetected);
                }
            }
        }
    }
    Ok(())
}

/// Deterministic `MN-1` conformance report for UEFI Secure Boot policy checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecureBootReport {
    pub esl_codec_round_trip_ok: bool,
    pub weak_sha1_and_malformed_esl_rejected: bool,
    pub setup_mode_and_missing_pk_rejected: bool,
    pub dbx_overrides_db_for_image_and_signer: bool,
    pub dbx_monotonic_revocation_enforced: bool,
    pub all_passed: bool,
}

/// Runs the deterministic UEFI 2.10 `EFI_SIGNATURE_LIST` and `db`/`dbx` conformance suite.
pub fn run_secureboot_db_conformance() -> Result<SecureBootReport, SecureBootError> {
    let owner = [0x11u8; EFI_GUID_BYTES];
    let pk_cert = vec![0x30, 0x82, 0x01, 0x0A, 0x02, 0x01, 0x01];
    let kek_cert = vec![0x30, 0x82, 0x01, 0x0A, 0x02, 0x01, 0x02];
    let db_signer = vec![0x30, 0x82, 0x01, 0x0A, 0x02, 0x01, 0x03];
    let good_hash = sha256(b"mandrh-uki-good-v1");
    let revoked_hash = sha256(b"mandrh-uki-revoked-v0");

    let mixed_list = SignatureList {
        entries: vec![
            SignatureEntry::Sha256 {
                owner,
                digest: good_hash,
            },
            SignatureEntry::X509 {
                owner,
                cert_der: db_signer.clone(),
            },
        ],
    };
    let encoded = mixed_list.encode_esl()?;
    let decoded = SignatureList::decode_esl(&encoded)?;
    let esl_codec_round_trip_ok = decoded == mixed_list;

    let mut sha1_esl = Vec::new();
    write_list_header(
        &mut sha1_esl,
        &EFI_CERT_SHA1_GUID,
        (EFI_SIGNATURE_LIST_HEADER_BYTES + 36) as u32,
        0,
        36,
    );
    sha1_esl.extend_from_slice(&owner);
    sha1_esl.extend_from_slice(&[0xAAu8; 20]);
    let mut bad_hdr_size = encoded.clone();
    bad_hdr_size[20] = 4;
    let weak_sha1_and_malformed_esl_rejected = SignatureList::decode_esl(&sha1_esl)
        == Err(SecureBootError::WeakSignatureType)
        && SignatureList::decode_esl(&bad_hdr_size) == Err(SecureBootError::NonZeroHeaderSize);

    let base_policy = SecureBootPolicy {
        setup_mode: false,
        pk: SignatureList {
            entries: vec![SignatureEntry::X509 {
                owner,
                cert_der: pk_cert,
            }],
        },
        kek: SignatureList {
            entries: vec![SignatureEntry::X509 {
                owner,
                cert_der: kek_cert,
            }],
        },
        db: SignatureList {
            entries: vec![
                SignatureEntry::Sha256 {
                    owner,
                    digest: good_hash,
                },
                SignatureEntry::Sha256 {
                    owner,
                    digest: revoked_hash,
                },
                SignatureEntry::X509 {
                    owner,
                    cert_der: db_signer.clone(),
                },
            ],
        },
        dbx: SignatureList {
            entries: vec![SignatureEntry::Sha256 {
                owner,
                digest: revoked_hash,
            }],
        },
    };
    let setup_mode_policy = SecureBootPolicy {
        setup_mode: true,
        ..base_policy.clone()
    };
    let missing_pk_policy = SecureBootPolicy {
        pk: SignatureList::new(),
        ..base_policy.clone()
    };
    let setup_mode_and_missing_pk_rejected = setup_mode_policy
        .verify_uki(&good_hash, Some(&db_signer))
        == Err(SecureBootError::SetupModeEnabled)
        && missing_pk_policy.verify_uki(&good_hash, Some(&db_signer))
            == Err(SecureBootError::MissingPlatformKey);

    let signer_dbx_policy = SecureBootPolicy {
        dbx: SignatureList {
            entries: vec![
                SignatureEntry::Sha256 {
                    owner,
                    digest: revoked_hash,
                },
                SignatureEntry::X509 {
                    owner,
                    cert_der: db_signer.clone(),
                },
            ],
        },
        ..base_policy.clone()
    };
    let dbx_overrides_db_for_image_and_signer =
        base_policy.verify_uki(&good_hash, Some(&db_signer)).is_ok()
            && base_policy.verify_uki(&revoked_hash, Some(&db_signer))
                == Err(SecureBootError::ImageRevokedInDbx)
            && signer_dbx_policy.verify_uki(&good_hash, Some(&db_signer))
                == Err(SecureBootError::SignerRevokedInDbx);

    let dbx_monotonic_revocation_enforced =
        verify_dbx_monotonic(&base_policy.dbx, &signer_dbx_policy.dbx).is_ok()
            && verify_dbx_monotonic(&signer_dbx_policy.dbx, &base_policy.dbx)
                == Err(SecureBootError::DbxRollbackDetected);

    let all_passed = esl_codec_round_trip_ok
        && weak_sha1_and_malformed_esl_rejected
        && setup_mode_and_missing_pk_rejected
        && dbx_overrides_db_for_image_and_signer
        && dbx_monotonic_revocation_enforced;

    Ok(SecureBootReport {
        esl_codec_round_trip_ok,
        weak_sha1_and_malformed_esl_rejected,
        setup_mode_and_missing_pk_rejected,
        dbx_overrides_db_for_image_and_signer,
        dbx_monotonic_revocation_enforced,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owner_guid(byte: u8) -> [u8; EFI_GUID_BYTES] {
        [byte; EFI_GUID_BYTES]
    }

    fn base_policy() -> SecureBootPolicy {
        let owner = owner_guid(0x22);
        SecureBootPolicy {
            setup_mode: false,
            pk: SignatureList {
                entries: vec![SignatureEntry::X509 {
                    owner,
                    cert_der: vec![0x30, 0x03, 0x01, 0x01, 0x01],
                }],
            },
            kek: SignatureList {
                entries: vec![SignatureEntry::X509 {
                    owner,
                    cert_der: vec![0x30, 0x03, 0x01, 0x01, 0x02],
                }],
            },
            db: SignatureList {
                entries: vec![
                    SignatureEntry::Sha256 {
                        owner,
                        digest: sha256(b"trusted-uki"),
                    },
                    SignatureEntry::X509 {
                        owner,
                        cert_der: vec![0x30, 0x03, 0x01, 0x01, 0x03],
                    },
                ],
            },
            dbx: SignatureList::new(),
        }
    }

    #[test]
    fn multi_list_esl_round_trips_and_handles_empty() -> Result<(), SecureBootError> {
        let empty = SignatureList::decode_esl(&[])?;
        assert!(empty.entries.is_empty());

        let owner = owner_guid(0x44);
        let list = SignatureList {
            entries: vec![
                SignatureEntry::Sha256 {
                    owner,
                    digest: sha256(b"img-1"),
                },
                SignatureEntry::Sha256 {
                    owner,
                    digest: sha256(b"img-2"),
                },
                SignatureEntry::X509 {
                    owner,
                    cert_der: vec![0x30, 0x05, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE],
                },
            ],
        };
        let encoded = list.encode_esl()?;
        assert_eq!(SignatureList::decode_esl(&encoded)?, list);
        Ok(())
    }

    #[test]
    fn weak_signature_types_and_malformed_esl_are_rejected() {
        let owner = owner_guid(0x55);

        let mut sha1 = Vec::new();
        write_list_header(
            &mut sha1,
            &EFI_CERT_SHA1_GUID,
            (EFI_SIGNATURE_LIST_HEADER_BYTES + 36) as u32,
            0,
            36,
        );
        sha1.extend_from_slice(&owner);
        sha1.extend_from_slice(&[0x11u8; 20]);
        assert_eq!(
            SignatureList::decode_esl(&sha1),
            Err(SecureBootError::WeakSignatureType)
        );

        let mut rsa = Vec::new();
        write_list_header(
            &mut rsa,
            &EFI_CERT_RSA2048_GUID,
            (EFI_SIGNATURE_LIST_HEADER_BYTES + 272) as u32,
            0,
            272,
        );
        rsa.extend_from_slice(&owner);
        rsa.extend_from_slice(&[0x22u8; 256]);
        assert_eq!(
            SignatureList::decode_esl(&rsa),
            Err(SecureBootError::WeakSignatureType)
        );

        let mut unknown = Vec::new();
        write_list_header(
            &mut unknown,
            &[0x99u8; EFI_GUID_BYTES],
            (EFI_SIGNATURE_LIST_HEADER_BYTES + 48) as u32,
            0,
            48,
        );
        unknown.extend_from_slice(&owner);
        unknown.extend_from_slice(&[0x33u8; 32]);
        assert_eq!(
            SignatureList::decode_esl(&unknown),
            Err(SecureBootError::UnsupportedSignatureType)
        );

        let mut zero_owner = Vec::new();
        write_list_header(
            &mut zero_owner,
            &EFI_CERT_SHA256_GUID,
            (EFI_SIGNATURE_LIST_HEADER_BYTES + 48) as u32,
            0,
            48,
        );
        zero_owner.extend_from_slice(&ZERO_GUID);
        zero_owner.extend_from_slice(&[0x44u8; 32]);
        assert_eq!(
            SignatureList::decode_esl(&zero_owner),
            Err(SecureBootError::ZeroOwnerGuid)
        );

        let mut bad_sig_size = Vec::new();
        write_list_header(
            &mut bad_sig_size,
            &EFI_CERT_SHA256_GUID,
            (EFI_SIGNATURE_LIST_HEADER_BYTES + 47) as u32,
            0,
            47,
        );
        bad_sig_size.extend_from_slice(&owner);
        bad_sig_size.extend_from_slice(&[0x55u8; 31]);
        assert_eq!(
            SignatureList::decode_esl(&bad_sig_size),
            Err(SecureBootError::InvalidSignatureSize)
        );

        assert_eq!(
            SignatureList::decode_esl(&[0u8; 12]),
            Err(SecureBootError::TruncatedListHeader)
        );
        let mut trailing = zero_owner.clone();
        trailing[EFI_SIGNATURE_LIST_HEADER_BYTES] = 1;
        trailing.push(0xFF);
        assert_eq!(
            SignatureList::decode_esl(&trailing),
            Err(SecureBootError::TruncatedListHeader)
        );
    }

    #[test]
    fn platform_lock_rejects_setup_mode_missing_pk_and_missing_kek() {
        let p = base_policy();
        assert_eq!(p.validate_platform_lock(), Ok(()));
        assert_eq!(
            (SecureBootPolicy {
                setup_mode: true,
                ..p.clone()
            })
            .validate_platform_lock(),
            Err(SecureBootError::SetupModeEnabled)
        );
        assert_eq!(
            (SecureBootPolicy {
                pk: SignatureList::new(),
                ..p.clone()
            })
            .validate_platform_lock(),
            Err(SecureBootError::MissingPlatformKey)
        );
        assert_eq!(
            (SecureBootPolicy {
                kek: SignatureList::new(),
                ..p
            })
            .validate_platform_lock(),
            Err(SecureBootError::MissingKek)
        );
    }

    #[test]
    fn db_trusts_matching_hash_or_signer_and_rejects_unknown() {
        let p = base_policy();
        let trusted_hash = sha256(b"trusted-uki");
        let unknown_hash = sha256(b"unknown-uki");
        let trusted_signer = [0x30, 0x03, 0x01, 0x01, 0x03];
        assert_eq!(p.verify_uki(&trusted_hash, None), Ok(()));
        assert_eq!(p.verify_uki(&unknown_hash, Some(&trusted_signer)), Ok(()));
        assert_eq!(
            p.verify_uki(&unknown_hash, None),
            Err(SecureBootError::ImageNotTrustedInDb)
        );
    }

    #[test]
    fn dbx_overrides_db_for_image_hash_and_signer_cert() {
        let owner = owner_guid(0x77);
        let trusted_hash = sha256(b"trusted-uki");
        let signer = vec![0x30, 0x03, 0x01, 0x01, 0x03];
        let mut p = base_policy();
        p.dbx.entries.push(SignatureEntry::Sha256 {
            owner,
            digest: trusted_hash,
        });
        assert_eq!(
            p.verify_uki(&trusted_hash, Some(&signer)),
            Err(SecureBootError::ImageRevokedInDbx)
        );

        let other_hash = sha256(b"other-uki");
        p.dbx.entries.push(SignatureEntry::X509 {
            owner,
            cert_der: signer.clone(),
        });
        assert_eq!(
            p.verify_uki(&other_hash, Some(&signer)),
            Err(SecureBootError::SignerRevokedInDbx)
        );
    }

    #[test]
    fn dbx_monotonic_check_detects_dropped_hash_or_cert() {
        let owner = owner_guid(0x88);
        let h1 = sha256(b"rev-1");
        let cert = vec![0x30, 0x04, 0x01, 0x02, 0x03, 0x04];
        let prev = SignatureList {
            entries: vec![
                SignatureEntry::Sha256 { owner, digest: h1 },
                SignatureEntry::X509 {
                    owner,
                    cert_der: cert.clone(),
                },
            ],
        };
        let mut grown = prev.clone();
        grown.entries.push(SignatureEntry::Sha256 {
            owner,
            digest: sha256(b"rev-2"),
        });
        assert_eq!(verify_dbx_monotonic(&prev, &grown), Ok(()));
        let missing_cert = SignatureList {
            entries: vec![SignatureEntry::Sha256 { owner, digest: h1 }],
        };
        assert_eq!(
            verify_dbx_monotonic(&prev, &missing_cert),
            Err(SecureBootError::DbxRollbackDetected)
        );
    }

    #[test]
    fn conformance_suite_passes_end_to_end() -> Result<(), SecureBootError> {
        let report = run_secureboot_db_conformance()?;
        assert!(report.all_passed);
        Ok(())
    }
}
