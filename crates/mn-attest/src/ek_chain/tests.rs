//! `TPM` endorsement key chains against the pinned vendor roots.

use super::*;

/// A time inside the validity of every fixture: December 2027.
const NOW: u64 = 1_830_000_000;

const INTEL_EK: &[u8] = include_bytes!("../testdata/ek/intel_ek.der");
const INTEL_CA: &[u8] = include_bytes!("../testdata/ek/intel_intermediate.der");
const GOOGLE_EK: &[u8] = include_bytes!("../testdata/ek/google_ek.der");
const GOOGLE_CA: &[u8] = include_bytes!("../testdata/ek/google_intermediate.der");

macro_rules! synthetic {
    ($name:literal) => {
        include_bytes!(concat!("../testdata/ek/synthetic/", $name, ".der")).as_slice()
    };
}

fn synthetic_chain(leaf: &[u8], intermediate: &[u8]) -> Result<(), EkChainError> {
    verify_to_anchors(leaf, &[intermediate], &[synthetic!("root")], NOW).map(|_| ())
}

#[test]
fn accepts_a_real_intel_ecdsa_chain() -> Result<(), EkChainError> {
    let identity = verify_ek_chain(INTEL_EK, &[INTEL_CA], NOW)?;
    assert_eq!(identity.vendor, EkVendor::Intel);
    assert!(!identity.public_key_der.is_empty());
    Ok(())
}

#[test]
fn accepts_a_real_google_vtpm_rsa_chain() -> Result<(), EkChainError> {
    let identity = verify_ek_chain(GOOGLE_EK, &[GOOGLE_CA], NOW)?;
    assert_eq!(identity.vendor, EkVendor::GoogleVtpm);
    Ok(())
}

#[test]
fn accepts_a_p384_chain_to_a_given_anchor() {
    assert_eq!(
        synthetic_chain(synthetic!("leaf"), synthetic!("inter")),
        Ok(())
    );
}

#[test]
fn refuses_a_root_that_is_not_pinned() {
    assert_eq!(
        verify_ek_chain(synthetic!("leaf"), &[synthetic!("inter")], NOW),
        Err(EkChainError::UntrustedIssuer)
    );
}

#[test]
fn refuses_a_changed_certificate_or_a_wrong_chain() {
    let mut signature = INTEL_EK.to_vec();
    if let Some(last) = signature.last_mut() {
        *last ^= 1;
    }
    assert_eq!(
        verify_ek_chain(&signature, &[INTEL_CA], NOW),
        Err(EkChainError::BadSignature)
    );
    // Byte 15 is inside the serial number, which the signature covers.
    let mut serial = INTEL_EK.to_vec();
    serial[15] ^= 1;
    assert_eq!(
        verify_ek_chain(&serial, &[INTEL_CA], NOW),
        Err(EkChainError::BadSignature)
    );
    for chain in [&[][..], &[GOOGLE_CA][..]] {
        assert_eq!(
            verify_ek_chain(INTEL_EK, chain, NOW),
            Err(EkChainError::UntrustedIssuer)
        );
    }
}

#[test]
fn refuses_a_certificate_outside_its_validity() {
    assert_eq!(
        verify_ek_chain(INTEL_EK, &[INTEL_CA], 1_000_000_000),
        Err(EkChainError::NotYetValid)
    );
    assert_eq!(
        verify_ek_chain(INTEL_EK, &[INTEL_CA], 4_000_000_000),
        Err(EkChainError::Expired)
    );
}

#[test]
fn refuses_malformed_and_oversized_input() {
    let mut trailing = INTEL_EK.to_vec();
    trailing.push(0);
    for bad in [&trailing[..], &INTEL_EK[..40], &[]] {
        assert_eq!(
            verify_ek_chain(bad, &[INTEL_CA], NOW),
            Err(EkChainError::Malformed)
        );
    }
    assert_eq!(
        verify_ek_chain(&vec![0x30; MAX_EK_CERT_BYTES + 1], &[INTEL_CA], NOW),
        Err(EkChainError::TooLong)
    );
    assert_eq!(
        verify_ek_chain(INTEL_EK, &[INTEL_CA; 4], NOW),
        Err(EkChainError::TooLong)
    );
}

#[test]
fn enforces_the_issuer_and_leaf_constraints() {
    let cases = [
        (
            synthetic!("leaf_under_not_ca"),
            synthetic!("inter_not_ca"),
            EkChainError::IssuerNotCa,
        ),
        (
            synthetic!("leaf_under_no_certsign"),
            synthetic!("inter_no_certsign"),
            EkChainError::IssuerNotCa,
        ),
        (
            synthetic!("leaf_is_ca"),
            synthetic!("inter"),
            EkChainError::LeafIsCa,
        ),
        (
            synthetic!("leaf_unknown_critical"),
            synthetic!("inter"),
            EkChainError::UnknownCriticalExtension,
        ),
        (
            synthetic!("leaf_wrong_purpose"),
            synthetic!("inter"),
            EkChainError::WrongKeyPurpose,
        ),
    ];
    for (leaf, intermediate, expected) in cases {
        assert_eq!(synthetic_chain(leaf, intermediate), Err(expected));
    }
    assert_eq!(
        verify_to_anchors(
            synthetic!("leaf_deep"),
            &[synthetic!("inter_under_pathlen0")],
            &[synthetic!("root_pathlen0")],
            NOW,
        )
        .map(|_| ()),
        Err(EkChainError::PathLenExceeded)
    );
}

#[test]
fn refuses_a_leaf_that_is_not_an_endorsement_key() {
    // The Google intermediate also issues attestation (signing) key certificates.
    for leaf in [
        synthetic!("leaf_signing"),
        synthetic!("leaf_signing_and_agreement"),
        synthetic!("leaf_rsa_usage"),
        synthetic!("leaf_no_usage"),
    ] {
        assert_eq!(
            synthetic_chain(leaf, synthetic!("inter")),
            Err(EkChainError::WrongKeyPurpose)
        );
    }
}
