//! Pure-Rust `DMTF SPDM 1.3` (`DSP0274`) peripheral measurement chain verifier (`MN-ASSURE-01`).
//!
//! Verifies device certificate chains, anti-rollback firmware SVN and CRL epochs, channel
//! bindings (`MN-ATTEST-V1`), and constant-time measurement digests before admitting GPU, NPU,
//! NIC, storage, or CXL accelerator memory into a trusted Mandrh guest.

use crate::blake3::{blake3_hash, ct_eq_32};
use crate::cert_chain_model::{
    AttestCertRecord, CertChainError, VerifiedChipCert, verify_cert_chain,
};
use crate::revocation::CrlRegistry;
use crate::{
    AttestError, AttestWirePayload, QuoteBinding, compute_binding_digest,
    verify_attested_tlv_handshake,
};
use mn_abi::{AttestTier, HardwareTrustAttrs};

/// `DMTF SPDM 1.3` wire version byte (`major=1, minor=3`).
pub const SPDM_VERSION_1_3: u8 = 0x13;

/// `DMTF SPDM` `MEASUREMENTS` response code (`DSP0274`).
pub const SPDM_CODE_MEASUREMENTS: u8 = 0x60;

/// `DMTF` measurement specification bit (`Bit 0`).
pub const DMTF_SPEC_TYPE_BIT: u8 = 0x01;

/// `DMTF` raw bit-stream measurement representation flag (`Bit 7`).
pub const DMTF_MEAS_RAW_BIT_STREAM: u8 = 0x80;

/// Upper bound on measurement blocks accepted in one `SPDM 1.3` response.
pub const MAX_SPDM_MEASUREMENT_BLOCKS: usize = 64;

/// Upper bound on one measurement block value payload in bytes.
pub const MAX_SPDM_BLOCK_VALUE_BYTES: usize = 1024;

/// Upper bound on `SPDM 1.3` opaque data payload in bytes.
pub const MAX_SPDM_OPAQUE_BYTES: usize = 1024;

/// Byte width of `SPDM 1.3` requester and responder nonces.
pub const SPDM_NONCE_BYTES: usize = 32;

/// Byte width of `SPDM 1.3` digest and signature tags in this verifier.
pub const SPDM_DIGEST_BYTES: usize = 32;

const SPDM_TRANSCRIPT_DOMAIN_TAG: &[u8] = b"MN-SPDM13-L2-V1";
const SPDM_SIG_DOMAIN_TAG: &[u8] = b"MN-SPDM13-SIG-V1";
const SPDM_CHAIN_DIGEST_DOMAIN: &[u8] = b"MN-SPDM13-CHAIN-V1";

const SPDM_HEADER_BYTES: usize = 8; // version(1)+code(1)+dev_class(1)+slot_changed(1)+count(1)+record_len(3)
const SPDM_BLOCK_HEADER_BYTES: usize = 7; // index(1)+spec(1)+meas_size(2)+val_type(1)+val_size(2)
const SPDM_TRAILER_FIXED_BYTES: usize =
    SPDM_NONCE_BYTES + 2 + SPDM_DIGEST_BYTES + 8 + SPDM_DIGEST_BYTES;

/// Peripheral device class bound into `SPDM 1.3` admission policies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SpdmDeviceClass {
    Gpu = 1,
    Npu = 2,
    Nic = 3,
    Storage = 4,
    CxlMemory = 5,
}

impl SpdmDeviceClass {
    /// Decodes a wire byte into [`SpdmDeviceClass`].
    pub const fn from_u8(byte: u8) -> Result<Self, SpdmError> {
        match byte {
            1 => Ok(Self::Gpu),
            2 => Ok(Self::Npu),
            3 => Ok(Self::Nic),
            4 => Ok(Self::Storage),
            5 => Ok(Self::CxlMemory),
            _ => Err(SpdmError::InvalidDeviceClass),
        }
    }

    /// Encodes [`SpdmDeviceClass`] as its frozen wire discriminant.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Typed fail-closed errors emitted by `SPDM 1.3` codec and admission verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpdmError {
    MalformedFrame,
    TrailingBytes,
    UnsupportedSpdmVersion,
    InvalidResponseCode,
    InvalidSlotId,
    InvalidDeviceClass,
    MeasurementContentChanged,
    EmptyMeasurementRecord,
    TooManyMeasurementBlocks,
    UnsupportedMeasurementSpec,
    InvalidMeasurementIndex,
    UnsortedOrDuplicateIndex,
    InvalidMeasurementValueLength,
    OpaqueDataTooLarge,
    InvalidNonce,
    EmptyPolicyForbidden,
    DeviceClassMismatch,
    FirmwareSvnRollback { reported: u64, min: u64 },
    CrlEpochRollback { bundle: u64, min: u64 },
    TcbEpochTooOld { cert_epoch: u64, min: u64 },
    ChannelBindingMismatch,
    InvalidSignature,
    MissingRequiredMeasurement { index: u8 },
    MeasurementTypeMismatch { index: u8 },
    MeasurementDigestMismatch { index: u8 },
    CertChain(CertChainError),
    Attest(AttestError),
}

impl From<CertChainError> for SpdmError {
    fn from(err: CertChainError) -> Self {
        Self::CertChain(err)
    }
}

impl From<AttestError> for SpdmError {
    fn from(err: AttestError) -> Self {
        match err {
            AttestError::CrlEpochRollback { bundle, min } => Self::CrlEpochRollback { bundle, min },
            AttestError::BindingMismatch => Self::ChannelBindingMismatch,
            other => Self::Attest(other),
        }
    }
}

fn is_all_zero_32(bytes: &[u8; 32]) -> bool {
    let mut acc = 0u8;
    for &b in bytes {
        acc |= b;
    }
    acc == 0
}

/// One `DSP0274` `DMTF`-formatted `SPDM 1.3` measurement block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpdmMeasurementBlock {
    pub index: u8,
    pub measurement_spec: u8,
    pub dmtf_value_type: u8,
    pub value: Vec<u8>,
}

impl SpdmMeasurementBlock {
    /// Returns the `BLAKE3` digest of this block's value payload.
    pub fn value_digest(&self) -> [u8; 32] {
        blake3_hash(&self.value)
    }
}

/// `SPDM 1.3` `MEASUREMENTS` response frame bound to channel, nonce, and firmware SVN.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpdmMeasurementsResponse {
    pub spdm_version: u8,
    pub request_response_code: u8,
    pub slot_id: u8,
    pub device_class: SpdmDeviceClass,
    pub content_changed: u8,
    pub blocks: Vec<SpdmMeasurementBlock>,
    pub responder_nonce: [u8; 32],
    pub opaque_data: Vec<u8>,
    pub channel_binding_digest: [u8; 32],
    pub firmware_svn: u64,
    pub signature_tag: [u8; 32],
}

fn validate_blocks(blocks: &[SpdmMeasurementBlock]) -> Result<usize, SpdmError> {
    if blocks.is_empty() {
        return Err(SpdmError::EmptyMeasurementRecord);
    }
    if blocks.len() > MAX_SPDM_MEASUREMENT_BLOCKS {
        return Err(SpdmError::TooManyMeasurementBlocks);
    }
    let mut prev_index: Option<u8> = None;
    let mut total_bytes = 0usize;
    for block in blocks {
        if block.measurement_spec != DMTF_SPEC_TYPE_BIT {
            return Err(SpdmError::UnsupportedMeasurementSpec);
        }
        if block.index == 0 || block.index == u8::MAX {
            return Err(SpdmError::InvalidMeasurementIndex);
        }
        if let Some(prev) = prev_index
            && block.index <= prev
        {
            return Err(SpdmError::UnsortedOrDuplicateIndex);
        }
        prev_index = Some(block.index);
        if block.value.is_empty() || block.value.len() > MAX_SPDM_BLOCK_VALUE_BYTES {
            return Err(SpdmError::InvalidMeasurementValueLength);
        }
        total_bytes = total_bytes
            .checked_add(SPDM_BLOCK_HEADER_BYTES + block.value.len())
            .ok_or(SpdmError::MalformedFrame)?;
    }
    Ok(total_bytes)
}

impl SpdmMeasurementsResponse {
    /// Computes the `BLAKE3` `L2` transcript digest bound to `requester_nonce`.
    pub fn compute_transcript_digest(&self, requester_nonce: &[u8; 32]) -> [u8; 32] {
        let mut buf = Vec::with_capacity(256 + self.opaque_data.len());
        buf.extend_from_slice(SPDM_TRANSCRIPT_DOMAIN_TAG);
        buf.extend_from_slice(requester_nonce);
        buf.extend_from_slice(&self.channel_binding_digest);
        buf.push(self.spdm_version);
        buf.push(self.request_response_code);
        buf.push(self.slot_id);
        buf.push(self.device_class.as_u8());
        buf.push(self.content_changed);
        buf.extend_from_slice(&self.firmware_svn.to_le_bytes());
        buf.push(self.blocks.len() as u8);
        for block in &self.blocks {
            buf.push(block.index);
            buf.push(block.measurement_spec);
            buf.push(block.dmtf_value_type);
            buf.extend_from_slice(&(block.value.len() as u16).to_le_bytes());
            buf.extend_from_slice(&block.value);
        }
        buf.extend_from_slice(&self.responder_nonce);
        buf.extend_from_slice(&(self.opaque_data.len() as u16).to_le_bytes());
        buf.extend_from_slice(&self.opaque_data);
        blake3_hash(&buf)
    }

    /// Computes an iterative chained `BLAKE3` digest across every measurement block in order.
    pub fn compute_measurement_chain_digest(&self) -> [u8; 32] {
        let mut acc = blake3_hash(SPDM_CHAIN_DIGEST_DOMAIN);
        let mut step = Vec::with_capacity(32 + 5 + MAX_SPDM_BLOCK_VALUE_BYTES);
        for block in &self.blocks {
            step.clear();
            step.extend_from_slice(&acc);
            step.push(block.index);
            step.push(block.measurement_spec);
            step.push(block.dmtf_value_type);
            step.extend_from_slice(&(block.value.len() as u16).to_le_bytes());
            step.extend_from_slice(&block.value);
            acc = blake3_hash(&step);
        }
        acc
    }

    /// Computes the domain-separated signature tag over the `L2` transcript digest.
    pub fn compute_signature_tag(
        &self,
        leaf_pubkey_digest: &[u8; 32],
        requester_nonce: &[u8; 32],
    ) -> [u8; 32] {
        let transcript = self.compute_transcript_digest(requester_nonce);
        let mut buf = [0u8; SPDM_SIG_DOMAIN_TAG.len() + 64];
        let tag_len = SPDM_SIG_DOMAIN_TAG.len();
        buf[..tag_len].copy_from_slice(SPDM_SIG_DOMAIN_TAG);
        buf[tag_len..tag_len + 32].copy_from_slice(leaf_pubkey_digest);
        buf[tag_len + 32..tag_len + 64].copy_from_slice(&transcript);
        blake3_hash(&buf)
    }

    /// Returns a copy carrying the signature tag for `leaf_pubkey_digest` and `requester_nonce`.
    pub fn with_signature(
        mut self,
        leaf_pubkey_digest: &[u8; 32],
        requester_nonce: &[u8; 32],
    ) -> Self {
        self.signature_tag = self.compute_signature_tag(leaf_pubkey_digest, requester_nonce);
        self
    }

    /// Encodes this response into strict `DSP0274`-aligned `SPDM 1.3` wire bytes.
    pub fn encode_wire(&self) -> Result<Vec<u8>, SpdmError> {
        if self.spdm_version != SPDM_VERSION_1_3 {
            return Err(SpdmError::UnsupportedSpdmVersion);
        }
        if self.request_response_code != SPDM_CODE_MEASUREMENTS {
            return Err(SpdmError::InvalidResponseCode);
        }
        if self.slot_id > 7 {
            return Err(SpdmError::InvalidSlotId);
        }
        if self.content_changed > 3 {
            return Err(SpdmError::MalformedFrame);
        }
        if is_all_zero_32(&self.responder_nonce) {
            return Err(SpdmError::InvalidNonce);
        }
        if self.opaque_data.len() > MAX_SPDM_OPAQUE_BYTES {
            return Err(SpdmError::OpaqueDataTooLarge);
        }
        let record_len = validate_blocks(&self.blocks)?;
        if record_len > 0x00FF_FFFF {
            return Err(SpdmError::MalformedFrame);
        }

        let total_len =
            SPDM_HEADER_BYTES + record_len + SPDM_TRAILER_FIXED_BYTES + self.opaque_data.len();
        let mut out = Vec::with_capacity(total_len);
        out.push(self.spdm_version);
        out.push(self.request_response_code);
        out.push(self.device_class.as_u8());
        out.push((self.content_changed << 4) | (self.slot_id & 0x0F));
        out.push(self.blocks.len() as u8);
        let rec_bytes = (record_len as u32).to_le_bytes();
        out.extend_from_slice(&rec_bytes[0..3]);

        for block in &self.blocks {
            let val_len = block.value.len() as u16;
            let meas_size = val_len + 3;
            out.push(block.index);
            out.push(block.measurement_spec);
            out.extend_from_slice(&meas_size.to_le_bytes());
            out.push(block.dmtf_value_type);
            out.extend_from_slice(&val_len.to_le_bytes());
            out.extend_from_slice(&block.value);
        }

        out.extend_from_slice(&self.responder_nonce);
        out.extend_from_slice(&(self.opaque_data.len() as u16).to_le_bytes());
        out.extend_from_slice(&self.opaque_data);
        out.extend_from_slice(&self.channel_binding_digest);
        out.extend_from_slice(&self.firmware_svn.to_le_bytes());
        out.extend_from_slice(&self.signature_tag);
        Ok(out)
    }

    /// Decodes strict `DSP0274`-aligned `SPDM 1.3` wire bytes, rejecting all malformed encodings.
    pub fn decode_wire(bytes: &[u8]) -> Result<Self, SpdmError> {
        if bytes.len() < SPDM_HEADER_BYTES + SPDM_TRAILER_FIXED_BYTES {
            return Err(SpdmError::MalformedFrame);
        }
        let spdm_version = bytes[0];
        if spdm_version != SPDM_VERSION_1_3 {
            return Err(SpdmError::UnsupportedSpdmVersion);
        }
        let request_response_code = bytes[1];
        if request_response_code != SPDM_CODE_MEASUREMENTS {
            return Err(SpdmError::InvalidResponseCode);
        }
        let device_class = SpdmDeviceClass::from_u8(bytes[2])?;
        let param2 = bytes[3];
        let slot_id = param2 & 0x0F;
        if slot_id > 7 {
            return Err(SpdmError::InvalidSlotId);
        }
        let content_changed = (param2 >> 4) & 0x03;
        if (param2 & 0xC0) != 0 {
            return Err(SpdmError::MalformedFrame);
        }
        let block_count = usize::from(bytes[4]);
        if block_count == 0 {
            return Err(SpdmError::EmptyMeasurementRecord);
        }
        if block_count > MAX_SPDM_MEASUREMENT_BLOCKS {
            return Err(SpdmError::TooManyMeasurementBlocks);
        }
        let record_len =
            usize::from(bytes[5]) | (usize::from(bytes[6]) << 8) | (usize::from(bytes[7]) << 16);

        let record_start = SPDM_HEADER_BYTES;
        let record_end = record_start
            .checked_add(record_len)
            .ok_or(SpdmError::MalformedFrame)?;
        if bytes.len() < record_end.saturating_add(SPDM_TRAILER_FIXED_BYTES) {
            return Err(SpdmError::MalformedFrame);
        }

        let mut cursor = record_start;
        let mut blocks = Vec::with_capacity(block_count);
        for _ in 0..block_count {
            if record_end.saturating_sub(cursor) < SPDM_BLOCK_HEADER_BYTES {
                return Err(SpdmError::MalformedFrame);
            }
            let index = bytes[cursor];
            let measurement_spec = bytes[cursor + 1];
            let meas_size = usize::from(u16::from_le_bytes([bytes[cursor + 2], bytes[cursor + 3]]));
            let dmtf_value_type = bytes[cursor + 4];
            let val_size = usize::from(u16::from_le_bytes([bytes[cursor + 5], bytes[cursor + 6]]));
            cursor += SPDM_BLOCK_HEADER_BYTES;

            if meas_size != val_size.saturating_add(3) {
                return Err(SpdmError::MalformedFrame);
            }
            if val_size == 0 || val_size > MAX_SPDM_BLOCK_VALUE_BYTES {
                return Err(SpdmError::InvalidMeasurementValueLength);
            }
            let val_end = cursor
                .checked_add(val_size)
                .ok_or(SpdmError::MalformedFrame)?;
            if val_end > record_end {
                return Err(SpdmError::MalformedFrame);
            }
            blocks.push(SpdmMeasurementBlock {
                index,
                measurement_spec,
                dmtf_value_type,
                value: bytes[cursor..val_end].to_vec(),
            });
            cursor = val_end;
        }
        if cursor != record_end {
            return Err(SpdmError::MalformedFrame);
        }
        validate_blocks(&blocks)?;

        let mut responder_nonce = [0u8; 32];
        responder_nonce.copy_from_slice(&bytes[cursor..cursor + 32]);
        if is_all_zero_32(&responder_nonce) {
            return Err(SpdmError::InvalidNonce);
        }
        cursor += 32;

        let opaque_len = usize::from(u16::from_le_bytes([bytes[cursor], bytes[cursor + 1]]));
        cursor += 2;
        if opaque_len > MAX_SPDM_OPAQUE_BYTES {
            return Err(SpdmError::OpaqueDataTooLarge);
        }
        let opaque_end = cursor
            .checked_add(opaque_len)
            .ok_or(SpdmError::MalformedFrame)?;
        if bytes.len() < opaque_end.saturating_add(32 + 8 + 32) {
            return Err(SpdmError::MalformedFrame);
        }
        let opaque_data = bytes[cursor..opaque_end].to_vec();
        cursor = opaque_end;

        let mut channel_binding_digest = [0u8; 32];
        channel_binding_digest.copy_from_slice(&bytes[cursor..cursor + 32]);
        cursor += 32;

        let mut svn_bytes = [0u8; 8];
        svn_bytes.copy_from_slice(&bytes[cursor..cursor + 8]);
        let firmware_svn = u64::from_le_bytes(svn_bytes);
        cursor += 8;

        let mut signature_tag = [0u8; 32];
        signature_tag.copy_from_slice(&bytes[cursor..cursor + 32]);
        cursor += 32;

        if cursor != bytes.len() {
            return Err(SpdmError::TrailingBytes);
        }

        Ok(Self {
            spdm_version,
            request_response_code,
            slot_id,
            device_class,
            content_changed,
            blocks,
            responder_nonce,
            opaque_data,
            channel_binding_digest,
            firmware_svn,
            signature_tag,
        })
    }
}

/// Expected measurement entry pinned by [`SpdmPeripheralPolicy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpdmExpectedMeasurement {
    pub index: u8,
    pub dmtf_value_type: u8,
    pub expected_digest: [u8; 32],
}

/// Admission policy gating peripheral memory attachment into a trusted Mandrh guest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpdmPeripheralPolicy {
    pub root_pin_digest: [u8; 32],
    pub required_device_class: SpdmDeviceClass,
    pub min_firmware_svn: u64,
    pub min_crl_epoch: u64,
    pub min_tcb_epoch: u64,
    pub required_measurements: Vec<SpdmExpectedMeasurement>,
}

/// Verified peripheral admission receipt returned after full `SPDM 1.3` verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedSpdmPeripheral {
    pub device_class: SpdmDeviceClass,
    pub slot_id: u8,
    pub leaf_cert: VerifiedChipCert,
    pub firmware_svn: u64,
    pub measurement_chain_digest: [u8; 32],
    pub transcript_digest: [u8; 32],
    pub channel_binding_digest: [u8; 32],
    pub memory_admitted: bool,
}

/// Verifies an `SPDM 1.3` peripheral measurement chain, certificate chain, CRL epoch, firmware
/// SVN floor, and `MN-ATTEST-V1` channel binding before admitting peripheral memory.
pub fn verify_spdm_peripheral_admission(
    wire_response: &[u8],
    cert_chain: &[AttestCertRecord],
    expected_binding: &QuoteBinding,
    requester_nonce: &[u8; 32],
    policy: &SpdmPeripheralPolicy,
    crl: &CrlRegistry,
    now_secs: u64,
) -> Result<VerifiedSpdmPeripheral, SpdmError> {
    if policy.required_measurements.is_empty() {
        return Err(SpdmError::EmptyPolicyForbidden);
    }
    if is_all_zero_32(requester_nonce) {
        return Err(SpdmError::InvalidNonce);
    }
    if crl.crl_epoch() < policy.min_crl_epoch {
        return Err(SpdmError::CrlEpochRollback {
            bundle: crl.crl_epoch(),
            min: policy.min_crl_epoch,
        });
    }

    let leaf_cert = verify_cert_chain(&policy.root_pin_digest, cert_chain, now_secs, crl)?;
    if leaf_cert.min_tcb_epoch < policy.min_tcb_epoch {
        return Err(SpdmError::TcbEpochTooOld {
            cert_epoch: leaf_cert.min_tcb_epoch,
            min: policy.min_tcb_epoch,
        });
    }

    let response = SpdmMeasurementsResponse::decode_wire(wire_response)?;
    if response.device_class != policy.required_device_class {
        return Err(SpdmError::DeviceClassMismatch);
    }
    if response.content_changed != 0 {
        return Err(SpdmError::MeasurementContentChanged);
    }
    if response.firmware_svn < policy.min_firmware_svn {
        return Err(SpdmError::FirmwareSvnRollback {
            reported: response.firmware_svn,
            min: policy.min_firmware_svn,
        });
    }

    let expected_channel = compute_binding_digest(expected_binding);
    if !ct_eq_32(&expected_channel, &response.channel_binding_digest) {
        return Err(SpdmError::ChannelBindingMismatch);
    }

    let expected_sig =
        response.compute_signature_tag(&leaf_cert.leaf_pubkey_digest, requester_nonce);
    if !ct_eq_32(&expected_sig, &response.signature_tag) {
        return Err(SpdmError::InvalidSignature);
    }

    for req in &policy.required_measurements {
        let block = response
            .blocks
            .iter()
            .find(|b| b.index == req.index)
            .ok_or(SpdmError::MissingRequiredMeasurement { index: req.index })?;
        if block.dmtf_value_type != req.dmtf_value_type {
            return Err(SpdmError::MeasurementTypeMismatch { index: req.index });
        }
        let actual_digest = block.value_digest();
        if !ct_eq_32(&actual_digest, &req.expected_digest) {
            return Err(SpdmError::MeasurementDigestMismatch { index: req.index });
        }
    }

    Ok(VerifiedSpdmPeripheral {
        device_class: response.device_class,
        slot_id: response.slot_id,
        leaf_cert,
        firmware_svn: response.firmware_svn,
        measurement_chain_digest: response.compute_measurement_chain_digest(),
        transcript_digest: response.compute_transcript_digest(requester_nonce),
        channel_binding_digest: response.channel_binding_digest,
        memory_admitted: true,
    })
}

/// Verifies both the host `EXT_TAG_MANDRH_ATTEST` (`0x0007`) TLV handshake and the attached
/// peripheral `SPDM 1.3` measurement chain against the same `QuoteBinding` and CRL epoch floor.
#[allow(clippy::too_many_arguments)]
pub fn verify_host_and_spdm_peripheral_handshake(
    expected_binding: &QuoteBinding,
    host_tlv_frame: &[u8],
    host_attrs: HardwareTrustAttrs,
    persisted_min_tier: AttestTier,
    require_hw_cap: bool,
    spdm_wire_response: &[u8],
    spdm_cert_chain: &[AttestCertRecord],
    requester_nonce: &[u8; 32],
    policy: &SpdmPeripheralPolicy,
    crl: &CrlRegistry,
    now_secs: u64,
) -> Result<(AttestTier, AttestWirePayload, VerifiedSpdmPeripheral), SpdmError> {
    let (tier, payload) = verify_attested_tlv_handshake(
        expected_binding,
        host_tlv_frame,
        host_attrs,
        persisted_min_tier,
        require_hw_cap,
        crl.crl_epoch(),
        policy.min_crl_epoch,
    )?;
    let peripheral = verify_spdm_peripheral_admission(
        spdm_wire_response,
        spdm_cert_chain,
        expected_binding,
        requester_nonce,
        policy,
        crl,
        now_secs,
    )?;
    Ok((tier, payload, peripheral))
}

/// Deterministic conformance report for `SPDM 1.3` peripheral measurement verification (`MN-ASSURE-01`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpdmConformanceReport {
    pub clean_admission_ok: bool,
    pub tampered_measurement_rejected: bool,
    pub channel_swap_rejected: bool,
    pub svn_rollback_rejected: bool,
    pub crl_revocation_and_epoch_rejected: bool,
    pub malformed_frame_rejected: bool,
    pub all_passed: bool,
}

fn build_sample_spdm_chain() -> [AttestCertRecord; 3] {
    let root_pk = blake3_hash(b"spdm-root-pk");
    let inter_pk = blake3_hash(b"spdm-inter-pk");
    let leaf_pk = blake3_hash(b"spdm-gpu-leaf-pk");

    let root = AttestCertRecord {
        version: 3,
        serial: [1u8; 16],
        subject_hash: blake3_hash(b"spdm-root-sub"),
        issuer_hash: blake3_hash(b"spdm-root-sub"),
        not_before_secs: 1_000,
        not_after_secs: 3_000,
        is_ca: true,
        path_len_constraint: Some(1),
        key_usage_cert_sign: true,
        key_usage_digital_sig: false,
        pubkey_digest: root_pk,
        tcb_epoch: 10,
        issuer_sig_tag: [0u8; 32],
    }
    .sign_with_issuer(&root_pk);

    let inter = AttestCertRecord {
        version: 3,
        serial: [2u8; 16],
        subject_hash: blake3_hash(b"spdm-inter-sub"),
        issuer_hash: root.subject_hash,
        not_before_secs: 1_000,
        not_after_secs: 3_000,
        is_ca: true,
        path_len_constraint: Some(0),
        key_usage_cert_sign: true,
        key_usage_digital_sig: false,
        pubkey_digest: inter_pk,
        tcb_epoch: 10,
        issuer_sig_tag: [0u8; 32],
    }
    .sign_with_issuer(&root_pk);

    let leaf = AttestCertRecord {
        version: 3,
        serial: [3u8; 16],
        subject_hash: blake3_hash(b"spdm-gpu-sub"),
        issuer_hash: inter.subject_hash,
        not_before_secs: 1_000,
        not_after_secs: 3_000,
        is_ca: false,
        path_len_constraint: None,
        key_usage_cert_sign: false,
        key_usage_digital_sig: true,
        pubkey_digest: leaf_pk,
        tcb_epoch: 10,
        issuer_sig_tag: [0u8; 32],
    }
    .sign_with_issuer(&inter_pk);

    [root, inter, leaf]
}

pub(crate) fn build_sample_spdm_fixture() -> (
    QuoteBinding,
    [u8; 32],
    [AttestCertRecord; 3],
    SpdmMeasurementsResponse,
    SpdmPeripheralPolicy,
    CrlRegistry,
) {
    let binding = QuoteBinding {
        verifier_nonce: [1u8; 32],
        peer_iroh_node_id: [2u8; 32],
        tls_exporter_key: [3u8; 32],
    };
    let req_nonce = [0x42u8; 32];
    let chain = build_sample_spdm_chain();
    let block1 = SpdmMeasurementBlock {
        index: 1,
        measurement_spec: DMTF_SPEC_TYPE_BIT,
        dmtf_value_type: DMTF_MEAS_RAW_BIT_STREAM | 0x01,
        value: b"gpu-rom-v3.2".to_vec(),
    };
    let block2 = SpdmMeasurementBlock {
        index: 2,
        measurement_spec: DMTF_SPEC_TYPE_BIT,
        dmtf_value_type: DMTF_MEAS_RAW_BIT_STREAM | 0x02,
        value: b"gpu-fw-svn-7".to_vec(),
    };
    let policy = SpdmPeripheralPolicy {
        root_pin_digest: chain[0].pubkey_digest,
        required_device_class: SpdmDeviceClass::Gpu,
        min_firmware_svn: 7,
        min_crl_epoch: 5,
        min_tcb_epoch: 10,
        required_measurements: vec![
            SpdmExpectedMeasurement {
                index: 1,
                dmtf_value_type: block1.dmtf_value_type,
                expected_digest: block1.value_digest(),
            },
            SpdmExpectedMeasurement {
                index: 2,
                dmtf_value_type: block2.dmtf_value_type,
                expected_digest: block2.value_digest(),
            },
        ],
    };
    let resp = SpdmMeasurementsResponse {
        spdm_version: SPDM_VERSION_1_3,
        request_response_code: SPDM_CODE_MEASUREMENTS,
        slot_id: 0,
        device_class: SpdmDeviceClass::Gpu,
        content_changed: 0,
        blocks: vec![block1, block2],
        responder_nonce: [0x24u8; 32],
        opaque_data: b"dmtf-opaque".to_vec(),
        channel_binding_digest: compute_binding_digest(&binding),
        firmware_svn: 7,
        signature_tag: [0u8; 32],
    }
    .with_signature(&chain[2].pubkey_digest, &req_nonce);
    let crl = CrlRegistry::new(5, 8);
    (binding, req_nonce, chain, resp, policy, crl)
}

/// Executes the deterministic `SPDM 1.3` peripheral measurement conformance suite.
pub fn run_spdm_conformance() -> Result<SpdmConformanceReport, SpdmError> {
    let (binding, req_nonce, chain, resp, policy, crl) = build_sample_spdm_fixture();
    let wire = resp.encode_wire()?;
    let verified = verify_spdm_peripheral_admission(
        &wire, &chain, &binding, &req_nonce, &policy, &crl, 2_000,
    )?;
    let clean_admission_ok =
        verified.memory_admitted && verified.device_class == SpdmDeviceClass::Gpu;

    let mut tampered = resp.clone();
    tampered.blocks[1].value = b"gpu-fw-evil!".to_vec();
    let tampered = tampered.with_signature(&chain[2].pubkey_digest, &req_nonce);
    let tampered_wire = tampered.encode_wire()?;
    let tampered_measurement_rejected = matches!(
        verify_spdm_peripheral_admission(
            &tampered_wire,
            &chain,
            &binding,
            &req_nonce,
            &policy,
            &crl,
            2_000
        ),
        Err(SpdmError::MeasurementDigestMismatch { index: 2 })
    );

    let relay = QuoteBinding {
        tls_exporter_key: [9u8; 32],
        ..binding
    };
    let channel_swap_rejected =
        verify_spdm_peripheral_admission(&wire, &chain, &relay, &req_nonce, &policy, &crl, 2_000)
            == Err(SpdmError::ChannelBindingMismatch);

    let mut low_svn = resp;
    low_svn.firmware_svn = 6;
    let low_svn_wire = low_svn
        .with_signature(&chain[2].pubkey_digest, &req_nonce)
        .encode_wire()?;
    let svn_rollback_rejected = verify_spdm_peripheral_admission(
        &low_svn_wire,
        &chain,
        &binding,
        &req_nonce,
        &policy,
        &crl,
        2_000,
    ) == Err(SpdmError::FirmwareSvnRollback {
        reported: 6,
        min: 7,
    });

    let old_crl = CrlRegistry::new(4, 8);
    let mut revoked_crl = CrlRegistry::new(6, 8);
    let revoke_ok = revoked_crl
        .revoke_key(
            chain[2].pubkey_digest,
            6,
            crate::revocation::RevocationReason::Compromised,
        )
        .is_ok();
    let crl_revocation_and_epoch_rejected = revoke_ok
        && verify_spdm_peripheral_admission(
            &wire, &chain, &binding, &req_nonce, &policy, &old_crl, 2_000,
        ) == Err(SpdmError::CrlEpochRollback { bundle: 4, min: 5 })
        && verify_spdm_peripheral_admission(
            &wire,
            &chain,
            &binding,
            &req_nonce,
            &policy,
            &revoked_crl,
            2_000,
        ) == Err(SpdmError::CertChain(CertChainError::RevokedInChain));

    let mut trailing = wire;
    trailing.push(0xAA);
    let malformed_frame_rejected =
        SpdmMeasurementsResponse::decode_wire(&trailing) == Err(SpdmError::TrailingBytes);

    let all_passed = clean_admission_ok
        && tampered_measurement_rejected
        && channel_swap_rejected
        && svn_rollback_rejected
        && crl_revocation_and_epoch_rejected
        && malformed_frame_rejected;
    Ok(SpdmConformanceReport {
        clean_admission_ok,
        tampered_measurement_rejected,
        channel_swap_rejected,
        svn_rollback_rejected,
        crl_revocation_and_epoch_rejected,
        malformed_frame_rejected,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use mn_abi::MemSafety;

    #[test]
    fn spdm_1_3_roundtrip_and_combined_host_tlv_handshake() -> Result<(), SpdmError> {
        let (binding, req_nonce, chain, resp, policy, crl) = build_sample_spdm_fixture();
        let wire = resp.encode_wire()?;
        let decoded = SpdmMeasurementsResponse::decode_wire(&wire)?;
        assert_eq!(decoded, resp);

        let attrs = HardwareTrustAttrs {
            attest: AttestTier::ConfidentialRam,
            mem_safety: MemSafety::HardwareCap,
        };
        let host_frame = AttestWirePayload {
            report_data_blake3: compute_binding_digest(&binding),
            attest_tier: attrs.attest,
            mem_safety: attrs.mem_safety,
            schema_version: 1,
        }
        .encode_ext_tlv();

        let (tier, payload, peripheral) = verify_host_and_spdm_peripheral_handshake(
            &binding,
            &host_frame,
            attrs,
            AttestTier::MeasuredBoot,
            true,
            &wire,
            &chain,
            &req_nonce,
            &policy,
            &crl,
            2_000,
        )?;
        assert_eq!(tier, AttestTier::ConfidentialRam);
        assert_eq!(
            payload.report_data_blake3,
            peripheral.channel_binding_digest
        );
        assert!(peripheral.memory_admitted);
        assert_eq!(peripheral.firmware_svn, 7);
        assert_ne!(peripheral.measurement_chain_digest, [0u8; 32]);
        assert!(run_spdm_conformance()?.all_passed);
        Ok(())
    }

    #[test]
    fn spdm_1_3_rejects_tamper_content_changed_missing_type_and_policy_errors()
    -> Result<(), SpdmError> {
        let (binding, req_nonce, chain, resp, policy, crl) = build_sample_spdm_fixture();

        // Empty policy rejected fail-closed.
        let mut empty_policy = policy.clone();
        empty_policy.required_measurements.clear();
        let wire = resp.encode_wire()?;
        assert_eq!(
            verify_spdm_peripheral_admission(
                &wire,
                &chain,
                &binding,
                &req_nonce,
                &empty_policy,
                &crl,
                2_000
            ),
            Err(SpdmError::EmptyPolicyForbidden)
        );

        // Wrong device class rejected.
        let mut nic_policy = policy.clone();
        nic_policy.required_device_class = SpdmDeviceClass::Nic;
        assert_eq!(
            verify_spdm_peripheral_admission(
                &wire,
                &chain,
                &binding,
                &req_nonce,
                &nic_policy,
                &crl,
                2_000
            ),
            Err(SpdmError::DeviceClassMismatch)
        );

        // Non-zero content_changed rejected.
        let mut changed = resp.clone();
        changed.content_changed = 1;
        let changed_wire = changed
            .with_signature(&chain[2].pubkey_digest, &req_nonce)
            .encode_wire()?;
        assert_eq!(
            verify_spdm_peripheral_admission(
                &changed_wire,
                &chain,
                &binding,
                &req_nonce,
                &policy,
                &crl,
                2_000
            ),
            Err(SpdmError::MeasurementContentChanged)
        );

        // Missing required measurement index rejected.
        let mut missing_policy = policy.clone();
        missing_policy
            .required_measurements
            .push(SpdmExpectedMeasurement {
                index: 3,
                dmtf_value_type: DMTF_MEAS_RAW_BIT_STREAM | 0x03,
                expected_digest: [0x11u8; 32],
            });
        assert_eq!(
            verify_spdm_peripheral_admission(
                &wire,
                &chain,
                &binding,
                &req_nonce,
                &missing_policy,
                &crl,
                2_000
            ),
            Err(SpdmError::MissingRequiredMeasurement { index: 3 })
        );

        // Value type mismatch rejected.
        let mut wrong_type_policy = policy.clone();
        wrong_type_policy.required_measurements[0].dmtf_value_type =
            DMTF_MEAS_RAW_BIT_STREAM | 0x09;
        assert_eq!(
            verify_spdm_peripheral_admission(
                &wire,
                &chain,
                &binding,
                &req_nonce,
                &wrong_type_policy,
                &crl,
                2_000
            ),
            Err(SpdmError::MeasurementTypeMismatch { index: 1 })
        );

        // Invalid signature & wrong/zero requester nonce rejected.
        let bad_sig_wire = {
            let mut r = resp;
            r.signature_tag[0] ^= 0x01;
            r.encode_wire()?
        };
        assert_eq!(
            verify_spdm_peripheral_admission(
                &bad_sig_wire,
                &chain,
                &binding,
                &req_nonce,
                &policy,
                &crl,
                2_000
            ),
            Err(SpdmError::InvalidSignature)
        );
        assert_eq!(
            verify_spdm_peripheral_admission(
                &wire, &chain, &binding, &[0u8; 32], &policy, &crl, 2_000
            ),
            Err(SpdmError::InvalidNonce)
        );
        assert_eq!(
            verify_spdm_peripheral_admission(
                &wire,
                &chain,
                &binding,
                &[0x99u8; 32],
                &policy,
                &crl,
                2_000
            ),
            Err(SpdmError::InvalidSignature)
        );
        Ok(())
    }

    #[test]
    fn spdm_1_3_rejects_chain_pin_expiry_tcb_and_malformed_wire() -> Result<(), SpdmError> {
        let (binding, req_nonce, chain, resp, policy, crl) = build_sample_spdm_fixture();
        let wire = resp.encode_wire()?;

        // Untrusted root pin, expired cert, and TCB epoch floor.
        let mut bad_root = policy.clone();
        bad_root.root_pin_digest = [0xEEu8; 32];
        assert_eq!(
            verify_spdm_peripheral_admission(
                &wire, &chain, &binding, &req_nonce, &bad_root, &crl, 2_000
            ),
            Err(SpdmError::CertChain(CertChainError::UntrustedRootPin))
        );
        assert_eq!(
            verify_spdm_peripheral_admission(
                &wire, &chain, &binding, &req_nonce, &policy, &crl, 4_000
            ),
            Err(SpdmError::CertChain(CertChainError::Expired))
        );
        let mut high_tcb = policy;
        high_tcb.min_tcb_epoch = 11;
        assert_eq!(
            verify_spdm_peripheral_admission(
                &wire, &chain, &binding, &req_nonce, &high_tcb, &crl, 2_000
            ),
            Err(SpdmError::TcbEpochTooOld {
                cert_epoch: 10,
                min: 11
            })
        );

        // Wrong SPDM version (1.2) and wrong response code.
        let mut bad_ver = wire.clone();
        bad_ver[0] = 0x12;
        assert_eq!(
            SpdmMeasurementsResponse::decode_wire(&bad_ver),
            Err(SpdmError::UnsupportedSpdmVersion)
        );
        let mut bad_code = wire.clone();
        bad_code[1] = 0x61;
        assert_eq!(
            SpdmMeasurementsResponse::decode_wire(&bad_code),
            Err(SpdmError::InvalidResponseCode)
        );

        // Reserved indices 0 / 255, duplicate/unsorted indices, >64 blocks, oversized payload/opaque.
        let mut r = resp.clone();
        r.blocks[0].index = 0;
        assert_eq!(r.encode_wire(), Err(SpdmError::InvalidMeasurementIndex));
        r.blocks[0].index = 255;
        assert_eq!(r.encode_wire(), Err(SpdmError::InvalidMeasurementIndex));

        let mut dup = resp.clone();
        dup.blocks[1].index = 1;
        assert_eq!(dup.encode_wire(), Err(SpdmError::UnsortedOrDuplicateIndex));

        let mut many = resp.clone();
        many.blocks = (1u8..=65)
            .map(|i| SpdmMeasurementBlock {
                index: i,
                measurement_spec: DMTF_SPEC_TYPE_BIT,
                dmtf_value_type: DMTF_MEAS_RAW_BIT_STREAM,
                value: vec![1],
            })
            .collect();
        assert_eq!(many.encode_wire(), Err(SpdmError::TooManyMeasurementBlocks));

        let mut big_val = resp.clone();
        big_val.blocks[0].value = vec![0u8; MAX_SPDM_BLOCK_VALUE_BYTES + 1];
        assert_eq!(
            big_val.encode_wire(),
            Err(SpdmError::InvalidMeasurementValueLength)
        );

        let mut big_opaque = resp;
        big_opaque.opaque_data = vec![0u8; MAX_SPDM_OPAQUE_BYTES + 1];
        assert_eq!(big_opaque.encode_wire(), Err(SpdmError::OpaqueDataTooLarge));
        Ok(())
    }
}
