use aes_gcm::{
    Aes256Gcm, Key, Nonce,
    aead::{Aead, KeyInit, OsRng, rand_core::RngCore},
};
use argon2::Argon2;
use zeroize::Zeroize;

/// Derives a 32-byte key with Argon2id (default parameters).
///
/// Fails instead of returning an all-zero key when Argon2 rejects its input
/// (for example a salt shorter than 8 bytes).
pub fn derive_key(password: &str, salt: &[u8]) -> Result<[u8; 32], &'static str> {
    let mut key = [0u8; 32];
    Argon2::default()
        .hash_password_into(password.as_bytes(), salt, &mut key)
        .map_err(|_| "Key derivation failed")?;
    Ok(key)
}

pub fn encrypt_file_data(password: &str, plaintext: &[u8]) -> Vec<u8> {
    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);

    let key = derive_key(password, &salt).expect("16-byte random salt is valid for Argon2");
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key));

    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(nonce, plaintext)
        .expect("encryption failure");

    // Explicitly zeroize key since derive_key returns raw array
    let mut k = key;
    k.zeroize();

    let mut out = Vec::new();
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    out
}

pub fn decrypt_file_data(password: &str, data: &[u8]) -> Result<Vec<u8>, &'static str> {
    if data.len() < 16 + 12 {
        return Err("Data too short");
    }
    let salt = &data[0..16];
    let nonce_bytes = &data[16..28];
    let ciphertext = &data[28..];

    let key = derive_key(password, salt)?;
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key));
    let nonce = Nonce::from_slice(nonce_bytes);

    let res = cipher
        .decrypt(nonce, ciphertext)
        .map_err(|_| "Decryption failed (wrong password?)");

    let mut k = key;
    k.zeroize();

    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_salt_is_rejected_instead_of_zero_key() {
        assert!(derive_key("password", b"short").is_err());
    }

    #[test]
    fn truncated_salt_header_fails_decryption() {
        assert!(decrypt_file_data("password", &[0u8; 10]).is_err());
    }

    #[test]
    fn roundtrip() {
        let blob = encrypt_file_data("password", b"hello");
        assert_eq!(decrypt_file_data("password", &blob).unwrap(), b"hello");
        assert!(decrypt_file_data("wrong", &blob).is_err());
    }
}
