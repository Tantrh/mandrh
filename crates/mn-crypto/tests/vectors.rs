use mn_crypto::{Blake3, Hash32, HkdfSha256, HmacSha256, Kdf32, Mac32, Sha256, Sha256Hasher};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

// NIST Secure Hash Standard SHA-256 examples (FIPS 180-4).
const SHA256_MULTI_BLOCK_MESSAGE: &[u8] =
    b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
const SHA256_MULTI_BLOCK_DIGEST: &str =
    "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1";

#[test]
fn sha256_matches_nist_vectors() {
    assert_eq!(
        hex(&Sha256::hash(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        hex(&Sha256::hash(SHA256_MULTI_BLOCK_MESSAGE)),
        SHA256_MULTI_BLOCK_DIGEST
    );
}

#[test]
fn streaming_sha256_matches_nist_multi_block_vector() {
    let mut hasher = Sha256Hasher::new();
    for part in SHA256_MULTI_BLOCK_MESSAGE.chunks(13) {
        hasher.update(part);
    }
    assert_eq!(hex(&hasher.finalize()), SHA256_MULTI_BLOCK_DIGEST);
}

#[test]
fn hmac_sha256_matches_rfc_4231_cases_1_and_6() {
    assert_eq!(
        hex(&HmacSha256::mac(&[0x0b; 20], b"Hi There")),
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    );
    assert_eq!(
        hex(&HmacSha256::mac(
            &[0xaa; 131],
            b"Test Using Larger Than Block-Size Key - Hash Key First"
        )),
        "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
    );
}

#[test]
fn hkdf_sha256_matches_rfc_5869_appendix_a() {
    // Compare the first 32 bytes of each OKM; this API emits exactly one block.
    let ikm = [0x0b; 22];
    let salt: Vec<u8> = (0x00..=0x0c).collect();
    let info: Vec<u8> = (0xf0..=0xf9).collect();
    let prk = HkdfSha256::extract(&salt, &ikm);
    assert_eq!(
        hex(&prk),
        "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
    );
    assert_eq!(
        hex(&HkdfSha256::expand(&prk, &info)),
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
    );

    let long_ikm: Vec<u8> = (0x00..=0x4f).collect();
    let long_salt: Vec<u8> = (0x60..=0xaf).collect();
    let long_info: Vec<u8> = (0xb0..=0xff).collect();
    let prk = HkdfSha256::extract(&long_salt, &long_ikm);
    assert_eq!(
        hex(&prk),
        "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244"
    );
    assert_eq!(
        hex(&HkdfSha256::expand(&prk, &long_info)),
        "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c"
    );

    let prk = HkdfSha256::extract(&[], &ikm);
    assert_eq!(
        hex(&prk),
        "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04"
    );
    assert_eq!(
        hex(&HkdfSha256::expand(&prk, &[])),
        "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d"
    );
}

#[test]
fn blake3_matches_official_multi_chunk_vectors() {
    // https://github.com/BLAKE3-team/BLAKE3/blob/1.8.2/test_vectors/test_vectors.json
    for (len, expected) in [
        (
            0,
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
        ),
        (
            1025,
            "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444",
        ),
        (
            2049,
            "5f4d72f40d7a5f82b15ca2b2e44b1de3c2ef86c426c95c1af0b6879522563030",
        ),
    ] {
        let input: Vec<u8> = (0..=250).cycle().take(len).collect();
        assert_eq!(hex(&Blake3::hash(&input)), expected, "input length {len}");
    }
}
