use ilpanda_core::crypto::{
    constant_time_eq, decrypt_aead, encrypt_aead, hmac_sha256, try_generate_random_bytes,
    SecureKey, NONCE_LEN,
};
use sha2::{Digest, Sha256};

#[test]
fn cry1_os_csprng_produces_unique_high_entropy_buffers() {
    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    try_generate_random_bytes(&mut a).expect("OS CSPRNG must succeed");
    try_generate_random_bytes(&mut b).expect("OS CSPRNG must succeed");
    assert_ne!(a, [0u8; 32]);
    assert_ne!(a, b);
}

#[test]
fn cry2_nist_sha256_and_rfc4231_hmac_sha256_vectors() {
    // NIST SHA-256 vector for "abc"
    let digest = Sha256::digest(b"abc");
    assert_eq!(
        format!("{:x}", digest),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );

    // RFC 4231 Test Case 1
    let key = [0x0bu8; 20];
    let data = b"Hi There";
    let mac = hmac_sha256(&key, data);
    let hex_mac: String = mac.iter().map(|b| format!("{:02x}", b)).collect();
    assert_eq!(
        hex_mac,
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    );
}

#[test]
fn cry2_rfc6070_pbkdf2_hmac_sha256_vectors() {
    // RFC 7914 / PBKDF2-HMAC-SHA256 known test vector:
    // P = "password", S = "salt", c = 1 -> 120fb6cfcf f8b32c43e7225256c4f837 a86548c92ccc35480805987cb70be17b
    let dk1 = SecureKey::derive_with_iterations("password", b"salt", 1);
    let hex1: String = dk1
        .as_bytes()
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect();
    assert_eq!(
        hex1,
        "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
    );

    // P = "password", S = "salt", c = 2 -> ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43
    let dk2 = SecureKey::derive_with_iterations("password", b"salt", 2);
    let hex2: String = dk2
        .as_bytes()
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect();
    assert_eq!(
        hex2,
        "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
    );
}

#[test]
fn cry4_cry5_constant_time_eq_and_tamper_rejection() {
    let k = SecureKey::new([0x42u8; 32]);
    let mut nonce = [0u8; NONCE_LEN];
    try_generate_random_bytes(&mut nonce).unwrap();

    let ct = encrypt_aead(&k, b"ilpanda-vault-payload", &nonce, b"aad-v1");
    assert!(decrypt_aead(&k, &ct, &nonce, b"aad-v1").is_ok());

    // Wrong AAD must fail Poly1305 tag
    assert!(decrypt_aead(&k, &ct, &nonce, b"aad-wrong").is_err());

    // Truncated ciphertext must fail
    assert!(decrypt_aead(&k, &ct[..ct.len() - 1], &nonce, b"aad-v1").is_err());

    // Bit-flip in tag must fail
    let mut bad = ct.clone();
    let last = bad.len() - 1;
    bad[last] ^= 0x80;
    assert!(decrypt_aead(&k, &bad, &nonce, b"aad-v1").is_err());

    assert!(constant_time_eq(b"abcdef", b"abcdef"));
    assert!(!constant_time_eq(b"abcdef", b"abcdeg"));
    assert!(!constant_time_eq(b"abcdef", b"abcde"));
}
