use argon2::{Algorithm, Argon2, Block, Params, Version};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use rand_core::{OsRng, RngCore};
use thiserror::Error;
use zeroize::Zeroizing;

pub const MAGIC: &[u8; 4] = b"PASS";
pub const FORMAT_VERSION: u8 = 1;
pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 24;
pub const KEY_LEN: usize = 32;

// Header layout:
// [0..4]   magic "PASS"
// [4]      version (u8)
// [5..9]   argon2 m_cost_kib (u32 LE)
// [9..13]  argon2 t_cost (u32 LE)
// [13..17] argon2 p_cost (u32 LE)
// [17..33] salt (16 bytes)
// [33..57] xchacha20 nonce (24 bytes)
pub const HEADER_LEN: usize = 4 + 1 + 4 + 4 + 4 + SALT_LEN + NONCE_LEN;

pub const DEFAULT_M_COST_KIB: u32 = 64 * 1024; // 64 MiB
pub const DEFAULT_T_COST: u32 = 3;
pub const DEFAULT_P_COST: u32 = 1;

// Bounds protect against OOM/CPU DoS and weak-KDF downgrade from tampered headers.
pub const MIN_M_COST_KIB: u32 = 16 * 1024; // 16 MiB
pub const MAX_M_COST_KIB: u32 = 256 * 1024; // 256 MiB
pub const MIN_T_COST: u32 = 2;
pub const MAX_T_COST: u32 = 16;
pub const MIN_P_COST: u32 = 1;
pub const MAX_P_COST: u32 = 8;
pub const MAX_WORK_KIB: u64 = 512 * 1024; // m_cost_kib * t_cost * p_cost <= 512 MiB-passes
pub const MAX_MASTER_PASSWORD_BYTES: usize = 1024;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("Invalid vault header or unsupported format")]
    InvalidFormat,
    #[error("Key derivation failed")]
    KeyDerivation,
    #[error("Decryption failed: invalid password or corrupted data")]
    DecryptionFailed,
    #[error("Encryption failed")]
    EncryptionFailed,
}

#[derive(Debug, Clone, Copy)]
pub struct KdfParams {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    pub salt: [u8; SALT_LEN],
}

impl KdfParams {
    pub fn generate_default() -> Self {
        let mut salt = [0u8; SALT_LEN];
        OsRng.fill_bytes(&mut salt);
        Self {
            m_cost_kib: DEFAULT_M_COST_KIB,
            t_cost: DEFAULT_T_COST,
            p_cost: DEFAULT_P_COST,
            salt,
        }
    }
}

pub fn validate_kdf_params(m_cost_kib: u32, t_cost: u32, p_cost: u32) -> Result<(), CryptoError> {
    let work = (m_cost_kib as u64)
        .saturating_mul(t_cost as u64)
        .saturating_mul(p_cost as u64);
    if !(MIN_M_COST_KIB..=MAX_M_COST_KIB).contains(&m_cost_kib)
        || !(MIN_T_COST..=MAX_T_COST).contains(&t_cost)
        || !(MIN_P_COST..=MAX_P_COST).contains(&p_cost)
        || work > MAX_WORK_KIB
    {
        return Err(CryptoError::InvalidFormat);
    }
    Ok(())
}

pub fn derive_key(
    password: &str,
    params: &KdfParams,
) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
    if password.len() > MAX_MASTER_PASSWORD_BYTES {
        return Err(CryptoError::KeyDerivation);
    }
    validate_kdf_params(params.m_cost_kib, params.t_cost, params.p_cost)?;
    let argon_params = Params::new(
        params.m_cost_kib,
        params.t_cost,
        params.p_cost,
        Some(KEY_LEN),
    )
    .map_err(|_| CryptoError::KeyDerivation)?;
    let block_count = argon_params.block_count();
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let mut key = Zeroizing::new([0u8; KEY_LEN]);

    // Explicitly zeroize Argon2id working memory on drop.
    let mut memory = Zeroizing::new(vec![Block::new(); block_count]);
    argon2
        .hash_password_into_with_memory(password.as_bytes(), &params.salt, &mut *key, &mut memory)
        .map_err(|_| CryptoError::KeyDerivation)?;
    Ok(key)
}

pub fn encrypt_vault(
    plaintext: &[u8],
    key: &[u8; KEY_LEN],
    kdf: &KdfParams,
) -> Result<Vec<u8>, CryptoError> {
    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);

    let header = encode_header(kdf, &nonce_bytes);
    let cipher = XChaCha20Poly1305::new(key.into());
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext,
                aad: &header,
            },
        )
        .map_err(|_| CryptoError::EncryptionFailed)?;

    let mut out = Vec::with_capacity(HEADER_LEN + ciphertext.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

pub fn parse_header(data: &[u8]) -> Result<(KdfParams, [u8; NONCE_LEN]), CryptoError> {
    if data.len() < HEADER_LEN + 16 {
        return Err(CryptoError::InvalidFormat);
    }
    if &data[0..4] != MAGIC || data[4] != FORMAT_VERSION {
        return Err(CryptoError::InvalidFormat);
    }
    let m_cost_kib = u32::from_le_bytes(data[5..9].try_into().unwrap());
    let t_cost = u32::from_le_bytes(data[9..13].try_into().unwrap());
    let p_cost = u32::from_le_bytes(data[13..17].try_into().unwrap());

    validate_kdf_params(m_cost_kib, t_cost, p_cost)?;

    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&data[17..33]);

    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&data[33..57]);

    Ok((
        KdfParams {
            m_cost_kib,
            t_cost,
            p_cost,
            salt,
        },
        nonce,
    ))
}

pub fn decrypt_vault(data: &[u8], key: &[u8; KEY_LEN]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let (_kdf, nonce_bytes) = parse_header(data)?;
    let header = &data[..HEADER_LEN];
    let ciphertext = &data[HEADER_LEN..];

    let cipher = XChaCha20Poly1305::new(key.into());
    let plaintext = cipher
        .decrypt(
            XNonce::from_slice(&nonce_bytes),
            Payload {
                msg: ciphertext,
                aad: header,
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)?;

    Ok(Zeroizing::new(plaintext))
}

fn encode_header(kdf: &KdfParams, nonce: &[u8; NONCE_LEN]) -> [u8; HEADER_LEN] {
    let mut header = [0u8; HEADER_LEN];
    header[0..4].copy_from_slice(MAGIC);
    header[4] = FORMAT_VERSION;
    header[5..9].copy_from_slice(&kdf.m_cost_kib.to_le_bytes());
    header[9..13].copy_from_slice(&kdf.t_cost.to_le_bytes());
    header[13..17].copy_from_slice(&kdf.p_cost.to_le_bytes());
    header[17..33].copy_from_slice(&kdf.salt);
    header[33..57].copy_from_slice(nonce);
    header
}
