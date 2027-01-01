use mn_crypto::{
    Aead24, AeadError, Blake3, Ed25519, Hash32, HkdfSha256, HmacSha256, Kdf32, Mac32, Sha256,
    Sha256Hasher, Verify25519, XChaCha20Poly1305, sha512,
};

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

// RFC 8032 section 7.1: public key, message, signature.
const RFC8032: [(&str, &str, &str); 4] = [
    (
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ),
    (
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    ),
    (
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        "af82",
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    ),
    (
        "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b58909351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704",
    ),
];

fn bytes(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .filter_map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).ok())
        .collect()
}

fn array<const N: usize>(text: &str) -> [u8; N] {
    let mut out = [0; N];
    out.copy_from_slice(&bytes(text));
    out
}

#[test]
fn ed25519_accepts_the_rfc8032_vectors_and_rejects_changes() {
    for (public, message, signature) in RFC8032 {
        let public: [u8; 32] = array(public);
        let signature: [u8; 64] = array(signature);
        let message = bytes(message);
        assert!(Ed25519::verify(&public, &message, &signature));

        let mut longer = message.clone();
        longer.push(0);
        assert!(!Ed25519::verify(&public, &longer, &signature));
        for index in [0, 32] {
            let mut changed = signature;
            changed[index] ^= 1;
            assert!(!Ed25519::verify(&public, &message, &changed));
        }
    }
}

#[test]
fn ed25519_rejects_a_small_order_public_key() {
    // The identity point with an all-zero scalar satisfies the lax equation for any message.
    let mut identity = [0; 32];
    identity[0] = 1;
    let mut signature = [0; 64];
    signature[0] = 1;
    assert!(!Ed25519::verify(&identity, b"anything", &signature));
}

#[test]
fn sha512_matches_the_nist_abc_vector() {
    assert_eq!(
        hex(&sha512(b"abc")),
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
         2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
    );
}

#[test]
fn xchacha20poly1305_matches_draft_irtf_cfrg_xchacha_vector() -> Result<(), AeadError> {
    // draft-irtf-cfrg-xchacha-03 Appendix A.3.1
    let key: [u8; 32] = array("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
    let nonce: [u8; 24] = array("404142434445464748494a4b4c4d4e4f5051525354555657");
    let aad = bytes("50515253c0c1c2c3c4c5c6c7");
    let plaintext = b"Ladies and Gentlemen of the class of '99: \
If I could offer you only one tip for the future, sunscreen would be it.";
    let expected_ct = bytes(
        "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb\
         731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452\
         2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9\
         21f9664c97637da9768812f615c68b13b52e",
    );
    let expected_tag: [u8; 16] = array("c0875924c1c7987947deafd8780acf49");

    let mut buf = plaintext.to_vec();
    let tag = XChaCha20Poly1305::seal_in_place(&key, &nonce, &aad, &mut buf)?;
    assert_eq!(buf, expected_ct);
    assert_eq!(tag, expected_tag);

    let mut bad_aad = aad.clone();
    bad_aad[0] ^= 1;
    let mut untouched = buf.clone();
    assert_eq!(
        XChaCha20Poly1305::open_in_place(&key, &nonce, &bad_aad, &mut untouched, &tag),
        Err(AeadError)
    );
    assert_eq!(untouched, expected_ct);

    let mut bad_tag = tag;
    bad_tag[15] ^= 1;
    assert_eq!(
        XChaCha20Poly1305::open_in_place(&key, &nonce, &aad, &mut untouched, &bad_tag),
        Err(AeadError)
    );

    let mut bad_nonce = nonce;
    bad_nonce[23] ^= 1;
    assert_eq!(
        XChaCha20Poly1305::open_in_place(&key, &bad_nonce, &aad, &mut untouched, &tag),
        Err(AeadError)
    );

    let mut bad_key = key;
    bad_key[0] ^= 1;
    assert_eq!(
        XChaCha20Poly1305::open_in_place(&bad_key, &nonce, &aad, &mut untouched, &tag),
        Err(AeadError)
    );

    XChaCha20Poly1305::open_in_place(&key, &nonce, &aad, &mut buf, &tag)?;
    assert_eq!(buf, plaintext);

    let mut empty = [];
    let empty_tag = XChaCha20Poly1305::seal_in_place(&key, &nonce, &aad, &mut empty)?;
    XChaCha20Poly1305::open_in_place(&key, &nonce, &aad, &mut empty, &empty_tag)?;
    Ok(())
}
