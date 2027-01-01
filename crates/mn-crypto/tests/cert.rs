//! Certificate signature verification against `C2SP/wycheproof` vectors.

use mn_crypto::{CertSignature, CertSignatureAlgorithm, VerifyCertSignature};

const VECTORS: &str = include_str!("testdata/wycheproof.tsv");

fn bytes(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .filter_map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).ok())
        .collect()
}

fn algorithm(name: &str) -> Option<CertSignatureAlgorithm> {
    match name {
        "ecdsa-sha256" => Some(CertSignatureAlgorithm::EcdsaSha256),
        "ecdsa-sha384" => Some(CertSignatureAlgorithm::EcdsaSha384),
        "rsa-sha256" => Some(CertSignatureAlgorithm::RsaPkcs1Sha256),
        "rsa-sha384" => Some(CertSignatureAlgorithm::RsaPkcs1Sha384),
        "rsa-sha512" => Some(CertSignatureAlgorithm::RsaPkcs1Sha512),
        _ => None,
    }
}

#[test]
fn matches_every_wycheproof_case() {
    let mut cases = 0;
    let mut wrong = Vec::new();
    for line in VECTORS.lines().filter(|line| !line.starts_with('#')) {
        let fields: Vec<&str> = line.split('\t').collect();
        let [name, id, result, key, message, signature] = fields[..] else {
            panic!("bad vector line: {line}");
        };
        let Some(alg) = algorithm(name) else {
            panic!("unknown algorithm: {name}");
        };
        let accepted = CertSignature::verify(alg, &bytes(key), &bytes(message), &bytes(signature));
        if accepted != (result == "valid") {
            wrong.push(format!("{name} #{id} expected {result}"));
        }
        cases += 1;
    }
    assert!(cases >= 70, "only {cases} cases");
    assert!(wrong.is_empty(), "{wrong:#?}");
}
