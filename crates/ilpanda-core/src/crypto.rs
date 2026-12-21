//! Hardened Cryptography for IlPanda Vault & Profiles (Pure Rust)
//!
//! - Key Derivation: RFC 2898 PBKDF2-HMAC-SHA256 (600,000 iterations in release)
//! - Authenticated Encryption: RFC 8439 ChaCha20-Poly1305 AEAD (256-bit key, 96-bit nonce, 128-bit Poly1305 tag)
//! - Key Zeroization: automatic zeroing on Drop via `zeroize`
//!
//! Copyright (C) 2026 d4ruerk <https://github.com/d4ruerk/IlPanda>
//! Licensed under the GNU General Public License v3.0.

use sha2::{Digest, Sha256};
use zeroize::Zeroize;

pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 12;
pub const POLY1305_TAG_LEN: usize = 16;

pub const PBKDF2_MIN_ITERATIONS: u32 = 10_000;
pub const PBKDF2_MAX_ITERATIONS: u32 = 1_200_000;
#[cfg(not(debug_assertions))]
pub const PBKDF2_DEFAULT_ITERATIONS: u32 = 600_000;
#[cfg(debug_assertions)]
pub const PBKDF2_DEFAULT_ITERATIONS: u32 = 25_000;

pub const VAULT_V2_MAGIC: &[u8; 5] = b"MVLT2";
pub const VAULT_V3_MAGIC: &[u8; 5] = b"MVLT3";

/// Secure memory key container that automatically zeroizes its contents when dropped
pub struct SecureKey {
    bytes: [u8; KEY_LEN],
}

impl SecureKey {
    pub fn new(key_bytes: [u8; KEY_LEN]) -> Self {
        Self { bytes: key_bytes }
    }

    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.bytes
    }

    /// Derive a 256-bit key using RFC 2898 PBKDF2-HMAC-SHA256
    pub fn derive(passphrase: &str, salt: &[u8]) -> Self {
        Self::derive_with_iterations(passphrase, salt, PBKDF2_DEFAULT_ITERATIONS)
    }

    /// Derive a 256-bit key using RFC 2898 PBKDF2-HMAC-SHA256 with precomputed HMAC pad states (M-15).
    pub fn derive_with_iterations(passphrase: &str, salt: &[u8], iterations: u32) -> Self {
        let iters = iterations.max(1);
        let key_bytes = passphrase.as_bytes();
        let mut key_block = [0u8; 64];
        if key_bytes.len() > 64 {
            let digest = Sha256::digest(key_bytes);
            key_block[..32].copy_from_slice(&digest);
        } else {
            key_block[..key_bytes.len()].copy_from_slice(key_bytes);
        }
        let mut ipad = [0x36u8; 64];
        let mut opad = [0x5cu8; 64];
        for i in 0..64 {
            ipad[i] ^= key_block[i];
            opad[i] ^= key_block[i];
        }
        let mut inner_base = Sha256::new();
        inner_base.update(ipad);
        let mut outer_base = Sha256::new();
        outer_base.update(opad);
        key_block.zeroize();
        ipad.zeroize();
        opad.zeroize();

        let mut inner = inner_base.clone();
        inner.update(salt);
        inner.update(1u32.to_be_bytes());
        let inner_hash = inner.finalize();

        let mut outer = outer_base.clone();
        outer.update(inner_hash);
        let mut u = [0u8; 32];
        u.copy_from_slice(&outer.finalize());
        let mut t = u;

        for _ in 1..iters {
            let mut inner_i = inner_base.clone();
            inner_i.update(u);
            let ih = inner_i.finalize();
            let mut outer_i = outer_base.clone();
            outer_i.update(ih);
            u.copy_from_slice(&outer_i.finalize());
            for (ti, ui) in t.iter_mut().zip(u.iter()) {
                *ti ^= *ui;
            }
        }
        u.zeroize();
        Self { bytes: t }
    }
}

impl Drop for SecureKey {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

/// Fills `buf` with cryptographically strong random bytes from the OS CSPRNG (**CRY-1**).
/// Returns an explicit error if the OS entropy source is unavailable.
pub fn try_generate_random_bytes(buf: &mut [u8]) -> Result<(), String> {
    must_sys::random::fill_os_random(buf).map_err(|e| e.to_string())
}

/// Fills `buf` with cryptographically strong random bytes from the OS CSPRNG (**CRY-1**).
/// Panics explicitly rather than falling back to weak non-CSPRNG entropy.
pub fn generate_random_bytes(buf: &mut [u8]) {
    if let Err(err) = try_generate_random_bytes(buf) {
        panic!("OS CSPRNG failure (CRY-1 abort): {}", err);
    }
}

/// Constant-time slice comparison (**CRY-4**) hardened with `black_box` to resist branch optimization.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= std::hint::black_box(*x ^ *y);
    }
    std::hint::black_box(diff) == 0
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let digest = Sha256::digest(key);
        key_block[..32].copy_from_slice(&digest);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let mut out = [0u8; 32];
    out.copy_from_slice(&outer.finalize());
    key_block.zeroize();
    ipad.zeroize();
    opad.zeroize();
    out
}

// ============================================================================
// RFC 8439 ChaCha20-Poly1305 AEAD
// ============================================================================

#[inline]
fn quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(16);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(12);

    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(8);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(7);
}

fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let le32 = |b: &[u8]| u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    let initial: [u32; 16] = [
        0x6170_7865,
        0x3320_646e,
        0x7962_2d32,
        0x6b20_6574,
        le32(&key[0..4]),
        le32(&key[4..8]),
        le32(&key[8..12]),
        le32(&key[12..16]),
        le32(&key[16..20]),
        le32(&key[20..24]),
        le32(&key[24..28]),
        le32(&key[28..32]),
        counter,
        le32(&nonce[0..4]),
        le32(&nonce[4..8]),
        le32(&nonce[8..12]),
    ];

    let mut working = initial;
    for _ in 0..10 {
        quarter_round(&mut working, 0, 4, 8, 12);
        quarter_round(&mut working, 1, 5, 9, 13);
        quarter_round(&mut working, 2, 6, 10, 14);
        quarter_round(&mut working, 3, 7, 11, 15);

        quarter_round(&mut working, 0, 5, 10, 15);
        quarter_round(&mut working, 1, 6, 11, 12);
        quarter_round(&mut working, 2, 7, 8, 13);
        quarter_round(&mut working, 3, 4, 9, 14);
    }

    let mut out = [0u8; 64];
    for i in 0..16 {
        let v = working[i].wrapping_add(initial[i]).to_le_bytes();
        out[i * 4..i * 4 + 4].copy_from_slice(&v);
    }
    out
}

fn chacha20_xor(key: &[u8; 32], initial_counter: u32, nonce: &[u8; 12], input: &[u8]) -> Vec<u8> {
    assert!(
        (input.len() as u64) <= (u32::MAX as u64 - initial_counter as u64) * 64,
        "ChaCha20 counter overflow (L-02)"
    );
    let mut output = Vec::with_capacity(input.len());
    let mut counter = initial_counter;
    for chunk in input.chunks(64) {
        let block = chacha20_block(key, counter, nonce);
        for (b, k) in chunk.iter().zip(block.iter()) {
            output.push(b ^ k);
        }
        counter = counter
            .checked_add(1)
            .unwrap_or_else(|| panic!("ChaCha20 block counter overflow"));
    }
    output
}

fn poly1305_mac(one_time_key: &[u8; 32], msg: &[u8]) -> [u8; POLY1305_TAG_LEN] {
    // r clamped per RFC 8439 Section 2.5
    let mut r_bytes = [0u8; 16];
    r_bytes.copy_from_slice(&one_time_key[0..16]);
    r_bytes[3] &= 15;
    r_bytes[7] &= 15;
    r_bytes[11] &= 15;
    r_bytes[15] &= 15;
    r_bytes[4] &= 252;
    r_bytes[8] &= 252;
    r_bytes[12] &= 252;

    let r0 =
        u32::from_le_bytes([r_bytes[0], r_bytes[1], r_bytes[2], r_bytes[3]]) as u64 & 0x3ff_ffff;
    let r1 = (u32::from_le_bytes([r_bytes[3], r_bytes[4], r_bytes[5], r_bytes[6]]) >> 2) as u64
        & 0x3ff_ff03;
    let r2 = (u32::from_le_bytes([r_bytes[6], r_bytes[7], r_bytes[8], r_bytes[9]]) >> 4) as u64
        & 0x3ff_c0ff;
    let r3 = (u32::from_le_bytes([r_bytes[9], r_bytes[10], r_bytes[11], r_bytes[12]]) >> 6) as u64
        & 0x3f0_3fff;
    let r4 = (u32::from_le_bytes([r_bytes[12], r_bytes[13], r_bytes[14], r_bytes[15]]) >> 8) as u64
        & 0x00f_ffff;

    let s1 = r1 * 5;
    let s2 = r2 * 5;
    let s3 = r3 * 5;
    let s4 = r4 * 5;

    let (mut h0, mut h1, mut h2, mut h3, mut h4) = (0u64, 0u64, 0u64, 0u64, 0u64);

    for chunk in msg.chunks(16) {
        let mut block = [0u8; 17];
        block[..chunk.len()].copy_from_slice(chunk);
        block[chunk.len()] = 1;

        let t0 = u32::from_le_bytes([block[0], block[1], block[2], block[3]]) as u64;
        let t1 = u32::from_le_bytes([block[3], block[4], block[5], block[6]]) as u64;
        let t2 = u32::from_le_bytes([block[6], block[7], block[8], block[9]]) as u64;
        let t3 = u32::from_le_bytes([block[9], block[10], block[11], block[12]]) as u64;
        let t4 = u32::from_le_bytes([block[12], block[13], block[14], block[15]]) as u64;

        h0 += t0 & 0x3ff_ffff;
        h1 += (t1 >> 2) & 0x3ff_ffff;
        h2 += (t2 >> 4) & 0x3ff_ffff;
        h3 += (t3 >> 6) & 0x3ff_ffff;
        h4 += (t4 >> 8) | ((block[16] as u64) << 24);

        let d0 = (h0 as u128) * (r0 as u128)
            + (h1 as u128) * (s4 as u128)
            + (h2 as u128) * (s3 as u128)
            + (h3 as u128) * (s2 as u128)
            + (h4 as u128) * (s1 as u128);
        let d1 = (h0 as u128) * (r1 as u128)
            + (h1 as u128) * (r0 as u128)
            + (h2 as u128) * (s4 as u128)
            + (h3 as u128) * (s3 as u128)
            + (h4 as u128) * (s2 as u128);
        let d2 = (h0 as u128) * (r2 as u128)
            + (h1 as u128) * (r1 as u128)
            + (h2 as u128) * (r0 as u128)
            + (h3 as u128) * (s4 as u128)
            + (h4 as u128) * (s3 as u128);
        let d3 = (h0 as u128) * (r3 as u128)
            + (h1 as u128) * (r2 as u128)
            + (h2 as u128) * (r1 as u128)
            + (h3 as u128) * (r0 as u128)
            + (h4 as u128) * (s4 as u128);
        let d4 = (h0 as u128) * (r4 as u128)
            + (h1 as u128) * (r3 as u128)
            + (h2 as u128) * (r2 as u128)
            + (h3 as u128) * (r1 as u128)
            + (h4 as u128) * (r0 as u128);

        let mut c = (d0 >> 26) as u64;
        h0 = (d0 as u64) & 0x3ff_ffff;
        let d1 = d1 + (c as u128);
        c = (d1 >> 26) as u64;
        h1 = (d1 as u64) & 0x3ff_ffff;
        let d2 = d2 + (c as u128);
        c = (d2 >> 26) as u64;
        h2 = (d2 as u64) & 0x3ff_ffff;
        let d3 = d3 + (c as u128);
        c = (d3 >> 26) as u64;
        h3 = (d3 as u64) & 0x3ff_ffff;
        let d4 = d4 + (c as u128);
        c = (d4 >> 26) as u64;
        h4 = (d4 as u64) & 0x3ff_ffff;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= 0x3ff_ffff;
        h1 += c;
    }

    let mut c = h1 >> 26;
    h1 &= 0x3ff_ffff;
    h2 += c;
    c = h2 >> 26;
    h2 &= 0x3ff_ffff;
    h3 += c;
    c = h3 >> 26;
    h3 &= 0x3ff_ffff;
    h4 += c;
    c = h4 >> 26;
    h4 &= 0x3ff_ffff;
    h0 += c * 5;
    c = h0 >> 26;
    h0 &= 0x3ff_ffff;
    h1 += c;

    let mut g0 = h0.wrapping_add(5);
    c = g0 >> 26;
    g0 &= 0x3ff_ffff;
    let mut g1 = h1.wrapping_add(c);
    c = g1 >> 26;
    g1 &= 0x3ff_ffff;
    let mut g2 = h2.wrapping_add(c);
    c = g2 >> 26;
    g2 &= 0x3ff_ffff;
    let mut g3 = h3.wrapping_add(c);
    c = g3 >> 26;
    g3 &= 0x3ff_ffff;
    let g4 = h4.wrapping_add(c).wrapping_sub(1 << 26);

    let mask = (g4 >> 63).wrapping_sub(1);
    g0 &= mask;
    g1 &= mask;
    g2 &= mask;
    g3 &= mask;
    let nmask = !mask;
    h0 = (h0 & nmask) | g0;
    h1 = (h1 & nmask) | g1;
    h2 = (h2 & nmask) | g2;
    h3 = (h3 & nmask) | g3;
    h4 = (h4 & nmask) | (g4 & mask);

    let f0 = (h0 | (h1 << 26)) as u32 as u64;
    let f1 = ((h1 >> 6) | (h2 << 20)) as u32 as u64;
    let f2 = ((h2 >> 12) | (h3 << 14)) as u32 as u64;
    let f3 = ((h3 >> 18) | (h4 << 8)) as u32 as u64;

    let s0 = u32::from_le_bytes([
        one_time_key[16],
        one_time_key[17],
        one_time_key[18],
        one_time_key[19],
    ]) as u64;
    let s1_k = u32::from_le_bytes([
        one_time_key[20],
        one_time_key[21],
        one_time_key[22],
        one_time_key[23],
    ]) as u64;
    let s2_k = u32::from_le_bytes([
        one_time_key[24],
        one_time_key[25],
        one_time_key[26],
        one_time_key[27],
    ]) as u64;
    let s3_k = u32::from_le_bytes([
        one_time_key[28],
        one_time_key[29],
        one_time_key[30],
        one_time_key[31],
    ]) as u64;

    let a0 = f0 + s0;
    let a1 = f1 + s1_k + (a0 >> 32);
    let a2 = f2 + s2_k + (a1 >> 32);
    let a3 = f3 + s3_k + (a2 >> 32);

    let mut tag = [0u8; 16];
    tag[0..4].copy_from_slice(&(a0 as u32).to_le_bytes());
    tag[4..8].copy_from_slice(&(a1 as u32).to_le_bytes());
    tag[8..12].copy_from_slice(&(a2 as u32).to_le_bytes());
    tag[12..16].copy_from_slice(&(a3 as u32).to_le_bytes());
    tag
}

fn poly1305_aead_input(aad: &[u8], ciphertext: &[u8]) -> Vec<u8> {
    let mut mac_data = Vec::with_capacity(aad.len() + ciphertext.len() + 48);
    mac_data.extend_from_slice(aad);
    let aad_pad = (16 - (aad.len() % 16)) % 16;
    mac_data.resize(mac_data.len() + aad_pad, 0);

    mac_data.extend_from_slice(ciphertext);
    let ct_pad = (16 - (ciphertext.len() % 16)) % 16;
    mac_data.resize(mac_data.len() + ct_pad, 0);

    mac_data.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    mac_data.extend_from_slice(&(ciphertext.len() as u64).to_le_bytes());
    mac_data
}

/// RFC 8439 ChaCha20-Poly1305 AEAD Encryption (returns `ciphertext || 16-byte tag`)
pub fn encrypt_aead(
    key: &SecureKey,
    plaintext: &[u8],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
) -> Vec<u8> {
    let block0 = chacha20_block(key.as_bytes(), 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&block0[..32]);

    let mut ciphertext = chacha20_xor(key.as_bytes(), 1, nonce, plaintext);
    let mac_input = poly1305_aead_input(aad, &ciphertext);
    let tag = poly1305_mac(&otk, &mac_input);
    otk.zeroize();

    ciphertext.extend_from_slice(&tag);
    ciphertext
}

/// RFC 8439 ChaCha20-Poly1305 AEAD Decryption with constant-time tag verification
pub fn decrypt_aead(
    key: &SecureKey,
    ciphertext_with_tag: &[u8],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
) -> anyhow::Result<Vec<u8>> {
    if ciphertext_with_tag.len() < POLY1305_TAG_LEN {
        anyhow::bail!("Ciphertext too short, missing Poly1305 MAC tag");
    }
    let payload_len = ciphertext_with_tag.len() - POLY1305_TAG_LEN;
    let payload = &ciphertext_with_tag[..payload_len];
    let tag = &ciphertext_with_tag[payload_len..];

    let block0 = chacha20_block(key.as_bytes(), 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&block0[..32]);

    let mac_input = poly1305_aead_input(aad, payload);
    let expected_tag = poly1305_mac(&otk, &mac_input);
    otk.zeroize();

    if !constant_time_eq(tag, &expected_tag) {
        anyhow::bail!("Authentication failed: Poly1305 MAC tag mismatch or corrupted ciphertext");
    }

    Ok(chacha20_xor(key.as_bytes(), 1, nonce, payload))
}

/// Compute SHA-256 digest of `data`.
pub fn sha256_digest(data: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Encrypt profile / vault data using RFC 8439 ChaCha20-Poly1305
pub fn encrypt_profile_data(key: &SecureKey, plaintext: &[u8], nonce: &[u8; NONCE_LEN]) -> Vec<u8> {
    encrypt_aead(key, plaintext, nonce, b"ilpanda-must-v1")
}

/// Decrypt profile / vault data using RFC 8439 ChaCha20-Poly1305
pub fn decrypt_profile_data(
    key: &SecureKey,
    ciphertext_with_tag: &[u8],
    nonce: &[u8; NONCE_LEN],
) -> anyhow::Result<Vec<u8>> {
    decrypt_aead(key, ciphertext_with_tag, nonce, b"ilpanda-must-v1")
}

/// Seals a vault payload using an already-derived key and explicit per-profile `(salt, iterations)`.
/// Uses `MVLT3` envelope where the entire header (`MVLT3 || iters || salt || nonce`) is authenticated in AAD (M-16).
pub fn seal_vault_v2_with_key(
    key: &SecureKey,
    profile_id: &str,
    salt: &[u8; 16],
    iterations: u32,
    plaintext: &[u8],
) -> anyhow::Result<Vec<u8>> {
    let iters = iterations.clamp(PBKDF2_MIN_ITERATIONS, PBKDF2_MAX_ITERATIONS);
    let mut nonce = [0u8; NONCE_LEN];
    try_generate_random_bytes(&mut nonce).map_err(|e| anyhow::anyhow!(e))?;

    let mut header = Vec::with_capacity(5 + 4 + 16 + NONCE_LEN);
    header.extend_from_slice(VAULT_V3_MAGIC);
    header.extend_from_slice(&iters.to_be_bytes());
    header.extend_from_slice(salt);
    header.extend_from_slice(&nonce);

    let mut aad = format!("ilpanda-vault-v3:{}:", profile_id).into_bytes();
    aad.extend_from_slice(&header);
    let ct = encrypt_aead(key, plaintext, &nonce, &aad);

    header.extend_from_slice(&ct);
    Ok(header)
}

/// Opens a `MVLT3` (authenticated header) or legacy `MVLT2` vault payload and returns
/// `(plaintext, derived_key, salt, iterations)` so subsequent saves reuse the exact same KDF parameters (H-02).
pub fn open_vault_v2_returning_key(
    passphrase: &str,
    profile_id: &str,
    blob: &[u8],
) -> anyhow::Result<(Vec<u8>, SecureKey, [u8; 16], u32)> {
    let header_len = 5 + 4 + 16 + NONCE_LEN;
    if blob.len() < header_len + POLY1305_TAG_LEN {
        anyhow::bail!("Vault blob truncated");
    }
    let magic = &blob[..5];
    let is_v3 = magic == VAULT_V3_MAGIC;
    let is_v2 = magic == VAULT_V2_MAGIC;
    if !is_v3 && !is_v2 {
        anyhow::bail!("Invalid vault magic header");
    }
    let mut iter_bytes = [0u8; 4];
    iter_bytes.copy_from_slice(&blob[5..9]);
    let iters = u32::from_be_bytes(iter_bytes);
    if !(PBKDF2_MIN_ITERATIONS..=PBKDF2_MAX_ITERATIONS).contains(&iters) {
        anyhow::bail!("Out-of-range PBKDF2 iteration count in vault header");
    }
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&blob[9..25]);
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&blob[25..37]);
    let ct = &blob[37..];

    let key = SecureKey::derive_with_iterations(passphrase, &salt, iters);
    let aad = if is_v3 {
        let mut v = format!("ilpanda-vault-v3:{}:", profile_id).into_bytes();
        v.extend_from_slice(&blob[..header_len]);
        v
    } else {
        format!("ilpanda-vault-v2:{}", profile_id).into_bytes()
    };
    let pt = decrypt_aead(&key, ct, &nonce, &aad)?;
    Ok((pt, key, salt, iters))
}

/// Encrypt vault payload using versioned v3 envelope (authenticated header).
pub fn encrypt_vault_v2(
    passphrase: &str,
    profile_id: &str,
    plaintext: &[u8],
    iterations: u32,
) -> anyhow::Result<Vec<u8>> {
    let iters = iterations.clamp(PBKDF2_MIN_ITERATIONS, PBKDF2_MAX_ITERATIONS);
    let mut salt = [0u8; 16];
    try_generate_random_bytes(&mut salt).map_err(|e| anyhow::anyhow!(e))?;
    let key = SecureKey::derive_with_iterations(passphrase, &salt, iters);
    seal_vault_v2_with_key(&key, profile_id, &salt, iters, plaintext)
}

/// Decrypt a v2/v3 vault payload encrypted by [`encrypt_vault_v2`].
pub fn decrypt_vault_v2(
    passphrase: &str,
    profile_id: &str,
    blob: &[u8],
) -> anyhow::Result<Vec<u8>> {
    let (pt, _key, _salt, _iters) = open_vault_v2_returning_key(passphrase, profile_id, blob)?;
    Ok(pt)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rfc8439_chacha20_poly1305_vector() {
        // RFC 8439 Section 2.8.2 Test Vector
        let key = SecureKey::new([
            0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d,
            0x8e, 0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b,
            0x9c, 0x9d, 0x9e, 0x9f,
        ]);
        let nonce = [
            0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
        ];
        let aad = [
            0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
        ];
        let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";

        let out = encrypt_aead(&key, pt, &nonce, &aad);
        let expected_ct = [
            0xd3, 0x1a, 0x8d, 0x34, 0x64, 0x8e, 0x60, 0xdb, 0x7b, 0x86, 0xaf, 0xbc, 0x53, 0xef,
            0x7e, 0xc2, 0xa4, 0xad, 0xed, 0x51, 0x29, 0x6e, 0x08, 0xfe, 0xa9, 0xe2, 0xb5, 0xa7,
            0x36, 0xee, 0x62, 0xd6, 0x3d, 0xbe, 0xa4, 0x5e, 0x8c, 0xa9, 0x67, 0x12, 0x82, 0xfa,
            0xfb, 0x69, 0xda, 0x92, 0x72, 0x8b, 0x1a, 0x71, 0xde, 0x0a, 0x9e, 0x06, 0x0b, 0x29,
            0x05, 0xd6, 0xa5, 0xb6, 0x7e, 0xcd, 0x3b, 0x36, 0x92, 0xdd, 0xbd, 0x7f, 0x2d, 0x77,
            0x8b, 0x8c, 0x98, 0x03, 0xae, 0xe3, 0x28, 0x09, 0x1b, 0x58, 0xfa, 0xb3, 0x24, 0xe4,
            0xfa, 0xd6, 0x75, 0x94, 0x55, 0x85, 0x80, 0x8b, 0x48, 0x31, 0xd7, 0xbc, 0x3f, 0xf4,
            0xde, 0xf0, 0x8e, 0x4b, 0x7a, 0x9d, 0xe5, 0x76, 0xd2, 0x65, 0x86, 0xce, 0xc6, 0x4b,
            0x61, 0x16,
        ];
        let expected_tag = [
            0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a, 0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60,
            0x06, 0x91,
        ];
        assert_eq!(&out[..pt.len()], &expected_ct);
        assert_eq!(&out[pt.len()..], &expected_tag);

        let dec = decrypt_aead(&key, &out, &nonce, &aad).unwrap();
        assert_eq!(dec, pt);
    }
}
