//! Pure-Rust OpenSSH `PROTOCOL.sshsig` v1 armor, wire codec, pre-image builder, and
//! `.srx/allowed_signers` authorization matcher (`MN-1.1` / `MN-1.3`).
//! Signatures are verified with strict RFC 8032 Ed25519.

use crate::lockfile::parse_and_validate_allowed_signers;
use crate::sha256::sha256;
use mn_crypto::{Ed25519, Verify25519, sha512};

/// Opening PEM armor marker for OpenSSH signatures.
pub const SSHSIG_BEGIN: &str = "-----BEGIN SSH SIGNATURE-----";

/// Closing PEM armor marker for OpenSSH signatures.
pub const SSHSIG_END: &str = "-----END SSH SIGNATURE-----";

/// Canonical `6`-byte OpenSSH signature magic preamble.
pub const SSHSIG_MAGIC: &[u8; 6] = b"SSHSIG";

/// Frozen OpenSSH `PROTOCOL.sshsig` wire version.
pub const SSHSIG_VERSION: u32 = 1;

/// Only permitted SSH key and signature algorithm in Mandrh.
pub const SSH_ED25519_ALGO: &str = "ssh-ed25519";

/// Default SSHSIG namespace for binary lockfile verification.
pub const SSHSIG_NAMESPACE_FILE: &str = "file";

/// Maximum accepted armored SSHSIG input length (`8 KiB`).
pub const MAX_ARMOR_BYTES: usize = 8 * 1024;

/// The signer set that this build trusts, fixed at compile time.
pub const PINNED_ALLOWED_SIGNERS: &str = include_str!("../../../.srx/allowed_signers");

// `ssh-keygen -Y sign -n file` output over `FIXTURE_MESSAGE`; the private key was discarded.
const FIXTURE_PUBLIC_KEY: &str = include_str!("testdata/fixture.pub");
const FIXTURE_SIG_SHA256: &str = include_str!("testdata/fixture_sha256.sig");
const FIXTURE_SIG_SHA512: &str = include_str!("testdata/fixture_sha512.sig");
const FIXTURE_MESSAGE: &[u8] = b"mandrh-release-lock-v1\n";

const B64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Typed errors returned by Base64, armor, SSHSIG wire, and authorization checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SshSigError {
    InvalidArmor,
    InvalidBase64,
    InvalidWireFormat,
    InvalidMagicOrVersion,
    UnsupportedKeyAlgorithm,
    InvalidNamespace,
    NonEmptyReservedField,
    UnsupportedHashAlgorithm,
    InvalidSignatureLength,
    AllowedSignersInvalid,
    SignerNotAuthorized,
    SignatureVerificationFailed,
}

/// Encodes `input` using canonical padded RFC 4648 Base64.
pub fn encode_base64(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let (chunks, rem) = input.as_chunks::<3>();
    for &[a, b, c] in chunks {
        let n = (u32::from(a) << 16) | (u32::from(b) << 8) | u32::from(c);
        out.push(B64_TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(B64_TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(B64_TABLE[((n >> 6) & 0x3F) as usize] as char);
        out.push(B64_TABLE[(n & 0x3F) as usize] as char);
    }
    match rem {
        [a] => {
            let n = u32::from(*a) << 16;
            out.push(B64_TABLE[((n >> 18) & 0x3F) as usize] as char);
            out.push(B64_TABLE[((n >> 12) & 0x3F) as usize] as char);
            out.push('=');
            out.push('=');
        }
        [a, b] => {
            let n = (u32::from(*a) << 16) | (u32::from(*b) << 8);
            out.push(B64_TABLE[((n >> 18) & 0x3F) as usize] as char);
            out.push(B64_TABLE[((n >> 12) & 0x3F) as usize] as char);
            out.push(B64_TABLE[((n >> 6) & 0x3F) as usize] as char);
            out.push('=');
        }
        _ => {}
    }
    out
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Decodes strict RFC 4648 padded Base64, rejecting non-canonical padding bits.
pub fn decode_base64(input: &str) -> Result<Vec<u8>, SshSigError> {
    let bytes = input.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return Err(SshSigError::InvalidBase64);
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    let (quads, _) = bytes.as_chunks::<4>();
    for (idx, &[c0, c1, c2, c3]) in quads.iter().enumerate() {
        let is_last = idx + 1 == quads.len();
        let v0 = b64_val(c0).ok_or(SshSigError::InvalidBase64)?;
        let v1 = b64_val(c1).ok_or(SshSigError::InvalidBase64)?;
        match (c2, c3) {
            (b'=', b'=') => {
                if !is_last || (v1 & 0x0F) != 0 {
                    return Err(SshSigError::InvalidBase64);
                }
                out.push((v0 << 2) | (v1 >> 4));
            }
            (c2_byte, b'=') => {
                if !is_last {
                    return Err(SshSigError::InvalidBase64);
                }
                let v2 = b64_val(c2_byte).ok_or(SshSigError::InvalidBase64)?;
                if (v2 & 0x03) != 0 {
                    return Err(SshSigError::InvalidBase64);
                }
                out.push((v0 << 2) | (v1 >> 4));
                out.push(((v1 & 0x0F) << 4) | (v2 >> 2));
            }
            (c2_byte, c3_byte) => {
                let v2 = b64_val(c2_byte).ok_or(SshSigError::InvalidBase64)?;
                let v3 = b64_val(c3_byte).ok_or(SshSigError::InvalidBase64)?;
                out.push((v0 << 2) | (v1 >> 4));
                out.push(((v1 & 0x0F) << 4) | (v2 >> 2));
                out.push(((v2 & 0x03) << 6) | v3);
            }
        }
    }
    Ok(out)
}

fn push_ssh_string(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn read_ssh_string(bytes: &[u8]) -> Result<(&[u8], &[u8]), SshSigError> {
    if bytes.len() < 4 {
        return Err(SshSigError::InvalidWireFormat);
    }
    let len = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    let rest = &bytes[4..];
    if rest.len() < len {
        return Err(SshSigError::InvalidWireFormat);
    }
    Ok((&rest[..len], &rest[len..]))
}

fn read_ssh_ascii(bytes: &[u8]) -> Result<(&str, &[u8]), SshSigError> {
    let (raw, rest) = read_ssh_string(bytes)?;
    if !raw.is_ascii() {
        return Err(SshSigError::InvalidWireFormat);
    }
    let text = core::str::from_utf8(raw).map_err(|_| SshSigError::InvalidWireFormat)?;
    Ok((text, rest))
}

/// Decoded OpenSSH `PROTOCOL.sshsig` v1 `ssh-ed25519` signature envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshSigBlob {
    pub public_key: [u8; 32],
    pub namespace: String,
    pub hash_algorithm: String,
    pub signature: [u8; 64],
}

impl SshSigBlob {
    /// Encodes the inner OpenSSH `ssh-ed25519` public key wire blob as Base64 for `allowed_signers`.
    pub fn public_key_wire_base64(&self) -> String {
        let mut inner = Vec::with_capacity(4 + SSH_ED25519_ALGO.len() + 4 + 32);
        push_ssh_string(&mut inner, SSH_ED25519_ALGO.as_bytes());
        push_ssh_string(&mut inner, &self.public_key);
        encode_base64(&inner)
    }

    /// Encodes this signature envelope into canonical OpenSSH `SSHSIG` v1 binary wire format.
    pub fn encode_wire(&self) -> Result<Vec<u8>, SshSigError> {
        if self.namespace.is_empty() || !self.namespace.is_ascii() {
            return Err(SshSigError::InvalidNamespace);
        }
        if self.hash_algorithm != "sha256" && self.hash_algorithm != "sha512" {
            return Err(SshSigError::UnsupportedHashAlgorithm);
        }
        let mut pub_blob = Vec::with_capacity(51);
        push_ssh_string(&mut pub_blob, SSH_ED25519_ALGO.as_bytes());
        push_ssh_string(&mut pub_blob, &self.public_key);

        let mut sig_blob = Vec::with_capacity(83);
        push_ssh_string(&mut sig_blob, SSH_ED25519_ALGO.as_bytes());
        push_ssh_string(&mut sig_blob, &self.signature);

        let mut out = Vec::with_capacity(180);
        out.extend_from_slice(SSHSIG_MAGIC);
        out.extend_from_slice(&SSHSIG_VERSION.to_be_bytes());
        push_ssh_string(&mut out, &pub_blob);
        push_ssh_string(&mut out, self.namespace.as_bytes());
        push_ssh_string(&mut out, b""); // reserved must stay empty
        push_ssh_string(&mut out, self.hash_algorithm.as_bytes());
        push_ssh_string(&mut out, &sig_blob);
        Ok(out)
    }

    /// Decodes and strictly validates an OpenSSH `SSHSIG` v1 binary wire envelope.
    pub fn decode_wire(bytes: &[u8]) -> Result<Self, SshSigError> {
        if bytes.len() < 10 {
            return Err(SshSigError::InvalidWireFormat);
        }
        if &bytes[0..6] != SSHSIG_MAGIC {
            return Err(SshSigError::InvalidMagicOrVersion);
        }
        let version = u32::from_be_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]);
        if version != SSHSIG_VERSION {
            return Err(SshSigError::InvalidMagicOrVersion);
        }
        let rest = &bytes[10..];
        let (pub_blob, rest) = read_ssh_string(rest)?;
        let (namespace, rest) = read_ssh_ascii(rest)?;
        if namespace.is_empty() {
            return Err(SshSigError::InvalidNamespace);
        }
        let (reserved, rest) = read_ssh_string(rest)?;
        if !reserved.is_empty() {
            return Err(SshSigError::NonEmptyReservedField);
        }
        let (hash_algorithm, rest) = read_ssh_ascii(rest)?;
        if hash_algorithm != "sha256" && hash_algorithm != "sha512" {
            return Err(SshSigError::UnsupportedHashAlgorithm);
        }
        let (sig_blob, rest) = read_ssh_string(rest)?;
        if !rest.is_empty() {
            return Err(SshSigError::InvalidWireFormat);
        }

        let (pk_algo, pk_rest) = read_ssh_ascii(pub_blob)?;
        if pk_algo != SSH_ED25519_ALGO {
            return Err(SshSigError::UnsupportedKeyAlgorithm);
        }
        let (pk_bytes, pk_tail) = read_ssh_string(pk_rest)?;
        if !pk_tail.is_empty() || pk_bytes.len() != 32 {
            return Err(SshSigError::InvalidWireFormat);
        }
        let mut public_key = [0u8; 32];
        public_key.copy_from_slice(pk_bytes);

        let (sig_algo, sig_rest) = read_ssh_ascii(sig_blob)?;
        if sig_algo != SSH_ED25519_ALGO {
            return Err(SshSigError::UnsupportedKeyAlgorithm);
        }
        let (sig_bytes, sig_tail) = read_ssh_string(sig_rest)?;
        if !sig_tail.is_empty() || sig_bytes.len() != 64 {
            return Err(SshSigError::InvalidSignatureLength);
        }
        let mut signature = [0u8; 64];
        signature.copy_from_slice(sig_bytes);

        Ok(Self {
            public_key,
            namespace: namespace.to_owned(),
            hash_algorithm: hash_algorithm.to_owned(),
            signature,
        })
    }

    /// Encodes this signature envelope as standard 70-column armored PEM text.
    pub fn encode_armor(&self) -> Result<String, SshSigError> {
        let b64 = encode_base64(&self.encode_wire()?);
        let mut out = String::with_capacity(SSHSIG_BEGIN.len() + b64.len() + SSHSIG_END.len() + 16);
        out.push_str(SSHSIG_BEGIN);
        out.push('\n');
        for chunk in b64.as_bytes().chunks(70) {
            let line = core::str::from_utf8(chunk).map_err(|_| SshSigError::InvalidArmor)?;
            out.push_str(line);
            out.push('\n');
        }
        out.push_str(SSHSIG_END);
        out.push('\n');
        Ok(out)
    }

    /// Parses and strictly validates armored OpenSSH `SSH SIGNATURE` text.
    pub fn decode_armor(armor: &str) -> Result<Self, SshSigError> {
        if armor.len() > MAX_ARMOR_BYTES {
            return Err(SshSigError::InvalidArmor);
        }
        let mut in_body = false;
        let mut finished = false;
        let mut b64 = String::new();
        for raw_line in armor.lines() {
            let line = raw_line.trim_end_matches('\r');
            if !in_body {
                if line.is_empty() {
                    continue;
                }
                if line == SSHSIG_BEGIN {
                    in_body = true;
                } else {
                    return Err(SshSigError::InvalidArmor);
                }
            } else if !finished {
                if line == SSHSIG_END {
                    finished = true;
                } else if line.is_empty() || line.bytes().any(|b| b.is_ascii_control()) {
                    return Err(SshSigError::InvalidArmor);
                } else {
                    b64.push_str(line);
                }
            } else if !line.is_empty() {
                return Err(SshSigError::InvalidArmor);
            }
        }
        if !finished || b64.is_empty() {
            return Err(SshSigError::InvalidArmor);
        }
        let wire = decode_base64(&b64)?;
        Self::decode_wire(&wire)
    }
}

/// Builds the exact OpenSSH `PROTOCOL.sshsig` signing pre-image for `sha256` or `sha512`.
pub fn build_sshsig_signing_data(
    namespace: &str,
    hash_algorithm: &str,
    message: &[u8],
) -> Result<Vec<u8>, SshSigError> {
    if namespace.is_empty() || !namespace.is_ascii() {
        return Err(SshSigError::InvalidNamespace);
    }
    let digest = match hash_algorithm {
        "sha256" => sha256(message).to_vec(),
        "sha512" => sha512(message).to_vec(),
        _ => return Err(SshSigError::UnsupportedHashAlgorithm),
    };
    let mut out = Vec::with_capacity(6 + 4 + namespace.len() + 4 + 4 + 6 + 4 + digest.len());
    out.extend_from_slice(SSHSIG_MAGIC);
    push_ssh_string(&mut out, namespace.as_bytes());
    push_ssh_string(&mut out, b"");
    push_ssh_string(&mut out, hash_algorithm.as_bytes());
    push_ssh_string(&mut out, &digest);
    Ok(out)
}

/// Verifies an armored SSHSIG over `message` against an `allowed_signers` set.
///
/// Returns the first principal of the signer. Production callers use
/// [`verify_sshsig_pinned`], which fixes the signer set.
pub(crate) fn verify_sshsig_authorized(
    armor: &str,
    expected_namespace: &str,
    message: &[u8],
    allowed_signers_raw: &str,
) -> Result<String, SshSigError> {
    let blob = SshSigBlob::decode_armor(armor)?;
    if blob.namespace != expected_namespace {
        return Err(SshSigError::InvalidNamespace);
    }
    let signers = parse_and_validate_allowed_signers(allowed_signers_raw)
        .map_err(|_| SshSigError::AllowedSignersInvalid)?;
    let key_b64 = blob.public_key_wire_base64();
    let matched = signers
        .iter()
        .find(|s| {
            s.key_type == SSH_ED25519_ALGO
                && s.namespaces.iter().any(|ns| ns == expected_namespace)
                && s.key_data == key_b64
        })
        .ok_or(SshSigError::SignerNotAuthorized)?;
    let preimage = build_sshsig_signing_data(expected_namespace, &blob.hash_algorithm, message)?;
    if !Ed25519::verify(&blob.public_key, &preimage, &blob.signature) {
        return Err(SshSigError::SignatureVerificationFailed);
    }
    matched
        .principals
        .first()
        .cloned()
        .ok_or(SshSigError::SignerNotAuthorized)
}

/// Verifies an armored SSHSIG against [`PINNED_ALLOWED_SIGNERS`].
pub fn verify_sshsig_pinned(
    armor: &str,
    expected_namespace: &str,
    message: &[u8],
) -> Result<String, SshSigError> {
    verify_sshsig_authorized(armor, expected_namespace, message, PINNED_ALLOWED_SIGNERS)
}

/// Machine-readable report produced by [`run_sshsig_conformance`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SshSigConformanceReport {
    pub armor_and_sshsig_v1_round_trip_ok: bool,
    pub signing_preimage_sha256_deterministic_ok: bool,
    pub weak_key_and_bad_namespace_rejected: bool,
    pub unknown_signer_and_tamper_rejected: bool,
    pub non_empty_reserved_and_bad_base64_rejected: bool,
    pub all_passed: bool,
}

fn preimage_is_deterministic() -> Result<bool, SshSigError> {
    let payload = FIXTURE_MESSAGE;
    let preimage = build_sshsig_signing_data(SSHSIG_NAMESPACE_FILE, "sha256", payload)?;
    Ok(
        preimage == build_sshsig_signing_data(SSHSIG_NAMESPACE_FILE, "sha256", payload)?
            && preimage != build_sshsig_signing_data("git", "sha256", payload)?
            && preimage != build_sshsig_signing_data(SSHSIG_NAMESPACE_FILE, "sha512", payload)?,
    )
}

fn reserved_and_bad_base64_rejected(public_key: &[u8; 32]) -> bool {
    let mut res_wire = Vec::new();
    res_wire.extend_from_slice(SSHSIG_MAGIC);
    res_wire.extend_from_slice(&SSHSIG_VERSION.to_be_bytes());
    let mut ed_pk = Vec::new();
    push_ssh_string(&mut ed_pk, SSH_ED25519_ALGO.as_bytes());
    push_ssh_string(&mut ed_pk, public_key);
    push_ssh_string(&mut res_wire, &ed_pk);
    push_ssh_string(&mut res_wire, b"file");
    push_ssh_string(&mut res_wire, b"bad");
    push_ssh_string(&mut res_wire, b"sha256");
    push_ssh_string(&mut res_wire, &ed_pk);
    SshSigBlob::decode_wire(&res_wire) == Err(SshSigError::NonEmptyReservedField)
        && decode_base64("AB==") == Err(SshSigError::InvalidBase64)
        && decode_base64("ABC") == Err(SshSigError::InvalidBase64)
}

/// Runs the codec checks of [`run_sshsig_conformance`], which verify no signature.
///
/// The browser island calls this, so that its WASM does not link Ed25519.
pub fn run_sshsig_codec_conformance() -> Result<bool, SshSigError> {
    let blob = SshSigBlob::decode_armor(FIXTURE_SIG_SHA256)?;
    Ok(blob.encode_armor()? == FIXTURE_SIG_SHA256
        && preimage_is_deterministic()?
        && reserved_and_bad_base64_rejected(&blob.public_key))
}

/// Executes the OpenSSH `PROTOCOL.sshsig` v1 conformance suite on `ssh-keygen` signatures.
pub fn run_sshsig_conformance() -> Result<SshSigConformanceReport, SshSigError> {
    let payload = FIXTURE_MESSAGE;
    let signing_preimage_sha256_deterministic_ok = preimage_is_deterministic()?;

    let blob = SshSigBlob::decode_armor(FIXTURE_SIG_SHA256)?;
    let armor_and_sshsig_v1_round_trip_ok = blob.encode_armor()? == FIXTURE_SIG_SHA256;

    let allowed = format!(
        "sarvex@mandrh namespaces=\"file\" {}\n",
        FIXTURE_PUBLIC_KEY.trim_end()
    );
    let mut rsa_wire = Vec::new();
    rsa_wire.extend_from_slice(SSHSIG_MAGIC);
    rsa_wire.extend_from_slice(&SSHSIG_VERSION.to_be_bytes());
    let mut rsa_pk = Vec::new();
    push_ssh_string(&mut rsa_pk, b"ssh-rsa");
    push_ssh_string(&mut rsa_pk, &[0u8; 32]);
    push_ssh_string(&mut rsa_wire, &rsa_pk);
    push_ssh_string(&mut rsa_wire, b"file");
    push_ssh_string(&mut rsa_wire, b"");
    push_ssh_string(&mut rsa_wire, b"sha256");
    push_ssh_string(&mut rsa_wire, &rsa_pk);
    let weak_key_and_bad_namespace_rejected = SshSigBlob::decode_wire(&rsa_wire)
        == Err(SshSigError::UnsupportedKeyAlgorithm)
        && verify_sshsig_authorized(FIXTURE_SIG_SHA256, "git", payload, &allowed)
            == Err(SshSigError::InvalidNamespace);

    let principal = Ok("sarvex@mandrh".to_owned());
    let wrong_signer_allowed = "sarvex@mandrh namespaces=\"file\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n";
    let unknown_signer_and_tamper_rejected =
        [FIXTURE_SIG_SHA256, FIXTURE_SIG_SHA512]
            .iter()
            .all(|armor| {
                let verify = |message: &[u8], signers: &str| {
                    verify_sshsig_authorized(armor, SSHSIG_NAMESPACE_FILE, message, signers)
                };
                verify(payload, &allowed) == principal
                    && verify(payload, wrong_signer_allowed)
                        == Err(SshSigError::SignerNotAuthorized)
                    && verify(b"tampered-payload", &allowed)
                        == Err(SshSigError::SignatureVerificationFailed)
            });

    let non_empty_reserved_and_bad_base64_rejected =
        reserved_and_bad_base64_rejected(&blob.public_key);

    let all_passed = armor_and_sshsig_v1_round_trip_ok
        && signing_preimage_sha256_deterministic_ok
        && weak_key_and_bad_namespace_rejected
        && unknown_signer_and_tamper_rejected
        && non_empty_reserved_and_bad_base64_rejected;

    Ok(SshSigConformanceReport {
        armor_and_sshsig_v1_round_trip_ok,
        signing_preimage_sha256_deterministic_ok,
        weak_key_and_bad_namespace_rejected,
        unknown_signer_and_tamper_rejected,
        non_empty_reserved_and_bad_base64_rejected,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_matches_rfc4648_vectors() -> Result<(), SshSigError> {
        assert_eq!(encode_base64(b""), "");
        assert_eq!(encode_base64(b"f"), "Zg==");
        assert_eq!(encode_base64(b"fo"), "Zm8=");
        assert_eq!(encode_base64(b"foo"), "Zm9v");
        assert_eq!(encode_base64(b"foobar"), "Zm9vYmFy");
        assert_eq!(decode_base64("Zm9vYmFy")?, b"foobar");
        Ok(())
    }

    #[test]
    fn rejects_trailing_wire_bytes_and_bad_armor() -> Result<(), SshSigError> {
        let blob = SshSigBlob {
            public_key: [1u8; 32],
            namespace: SSHSIG_NAMESPACE_FILE.to_owned(),
            hash_algorithm: "sha256".to_owned(),
            signature: [2u8; 64],
        };
        let mut wire = blob.encode_wire()?;
        wire.push(0x00);
        assert_eq!(
            SshSigBlob::decode_wire(&wire),
            Err(SshSigError::InvalidWireFormat)
        );
        let bad_armor = format!("{}\nextra\n", blob.encode_armor()?);
        assert_eq!(
            SshSigBlob::decode_armor(&bad_armor),
            Err(SshSigError::InvalidArmor)
        );
        Ok(())
    }

    #[test]
    fn sshsig_conformance_passes() -> Result<(), SshSigError> {
        let report = run_sshsig_conformance()?;
        assert!(report.all_passed);
        assert!(report.armor_and_sshsig_v1_round_trip_ok);
        assert!(report.signing_preimage_sha256_deterministic_ok);
        assert!(report.weak_key_and_bad_namespace_rejected);
        assert!(report.unknown_signer_and_tamper_rejected);
        assert!(report.non_empty_reserved_and_bad_base64_rejected);
        Ok(())
    }

    // `git cat-file commit 2ccd0a8` without its `gpgsig` header, and that header.
    const COMMIT: &[u8] = include_bytes!("testdata/signed_commit.txt");
    const COMMIT_SIG: &str = include_str!("testdata/signed_commit.sig");

    fn fixture_signers(namespaces: &str) -> String {
        let key = FIXTURE_PUBLIC_KEY.trim_end();
        format!("sarvex@mandrh namespaces=\"{namespaces}\" {key}\n")
    }

    #[test]
    fn accepts_ssh_keygen_signatures_with_either_hash() {
        for armor in [FIXTURE_SIG_SHA256, FIXTURE_SIG_SHA512] {
            assert_eq!(
                verify_sshsig_authorized(armor, "file", FIXTURE_MESSAGE, &fixture_signers("file")),
                Ok("sarvex@mandrh".to_owned())
            );
        }
    }

    #[test]
    fn rejects_a_changed_message_hash_name_or_signature() -> Result<(), SshSigError> {
        let signers = fixture_signers("file");
        let failed = Err(SshSigError::SignatureVerificationFailed);
        let verify = |armor: &str, message: &[u8]| {
            verify_sshsig_authorized(armor, "file", message, &signers)
        };
        assert_eq!(
            verify(FIXTURE_SIG_SHA512, b"mandrh-release-lock-v2\n"),
            failed
        );

        let mut relabelled = SshSigBlob::decode_armor(FIXTURE_SIG_SHA512)?;
        relabelled.hash_algorithm = "sha256".to_owned();
        assert_eq!(verify(&relabelled.encode_armor()?, FIXTURE_MESSAGE), failed);

        let mut changed = SshSigBlob::decode_armor(FIXTURE_SIG_SHA256)?;
        changed.signature[0] ^= 1;
        assert_eq!(verify(&changed.encode_armor()?, FIXTURE_MESSAGE), failed);
        Ok(())
    }

    #[test]
    fn requires_the_signed_namespace_and_a_signer_allowed_for_it() -> Result<(), SshSigError> {
        assert_eq!(
            verify_sshsig_authorized(
                FIXTURE_SIG_SHA256,
                "git",
                FIXTURE_MESSAGE,
                &fixture_signers("file,git")
            ),
            Err(SshSigError::InvalidNamespace)
        );
        // The commit key is listed for `file` only, so it cannot vouch for `git`.
        let key = SshSigBlob::decode_armor(COMMIT_SIG)?.public_key_wire_base64();
        let file_only = format!("sarvex@mandrh namespaces=\"file\" ssh-ed25519 {key}\n");
        assert_eq!(
            verify_sshsig_authorized(COMMIT_SIG, "git", COMMIT, &file_only),
            Err(SshSigError::SignerNotAuthorized)
        );
        Ok(())
    }

    #[test]
    fn pinned_signers_accept_a_signed_commit_of_this_repository() {
        assert!(verify_sshsig_pinned(COMMIT_SIG, "git", COMMIT).is_ok());
        assert_eq!(
            verify_sshsig_pinned(COMMIT_SIG, "git", b"tree 0\n"),
            Err(SshSigError::SignatureVerificationFailed)
        );
    }

    #[test]
    fn pinned_signers_reject_a_valid_signature_from_another_key() {
        assert_eq!(
            verify_sshsig_pinned(FIXTURE_SIG_SHA256, "file", FIXTURE_MESSAGE),
            Err(SshSigError::SignerNotAuthorized)
        );
    }
}
