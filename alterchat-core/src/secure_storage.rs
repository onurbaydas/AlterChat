use aes_gcm::{
    Aes256Gcm,
    aead::{Aead, KeyInit},
};
use argon2::Argon2;
use zeroize::Zeroize;

/// Configurable Argon2id KDF cost profiles.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum KdfProfile {
    /// Argon2id default parameters (backward-compatible with existing salts/blobs).
    #[default]
    Standard,
    /// Hardened Argon2id profile (64 MiB memory, 4 iterations, 1 lane).
    Hardened,
}

/// Derives a 32-byte key with Argon2id using the selected cost profile.
///
/// Fails instead of returning an all-zero key when Argon2 rejects its input
/// (for example a salt shorter than 8 bytes).
pub fn derive_key_with_profile(
    password: &str,
    salt: &[u8],
    profile: KdfProfile,
) -> Result<[u8; 32], &'static str> {
    let mut key = [0u8; 32];
    let argon2 = match profile {
        KdfProfile::Standard => Argon2::default(),
        KdfProfile::Hardened => {
            let params =
                argon2::Params::new(65_536, 4, 1, Some(32)).map_err(|_| "Invalid KDF params")?;
            Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
        }
    };
    argon2
        .hash_password_into(password.as_bytes(), salt, &mut key)
        .map_err(|_| "Key derivation failed")?;
    Ok(key)
}

/// Derives a 32-byte key with Argon2id (default parameters).
///
/// Fails instead of returning an all-zero key when Argon2 rejects its input
/// (for example a salt shorter than 8 bytes).
pub fn derive_key(password: &str, salt: &[u8]) -> Result<[u8; 32], &'static str> {
    derive_key_with_profile(password, salt, KdfProfile::Standard)
}

const HARDENED_BLOB_MAGIC: &[u8; 4] = b"ACHK";

fn random_array<const N: usize>() -> [u8; N] {
    let mut buf = vec![0u8; N];
    crate::crypto::os_random(&mut buf);
    buf.try_into().expect("exact length")
}

pub fn encrypt_file_data_with_profile(
    password: &str,
    plaintext: &[u8],
    profile: KdfProfile,
) -> Vec<u8> {
    let salt: [u8; 16] = random_array();

    let key = derive_key_with_profile(password, &salt, profile)
        .expect("16-byte random salt is valid for Argon2");
    let cipher = Aes256Gcm::new(crate::crypto::aes_key(&key));

    let nonce_bytes: [u8; 12] = random_array();
    let nonce = crate::crypto::aes_nonce(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(nonce, plaintext)
        .expect("encryption failure");

    // Explicitly zeroize key since derive_key_with_profile returns raw array
    let mut k = key;
    k.zeroize();

    let mut out = Vec::with_capacity(
        if profile == KdfProfile::Hardened {
            4
        } else {
            0
        } + 16
            + 12
            + ciphertext.len(),
    );
    if profile == KdfProfile::Hardened {
        out.extend_from_slice(HARDENED_BLOB_MAGIC);
    }
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    out
}

pub fn encrypt_file_data(password: &str, plaintext: &[u8]) -> Vec<u8> {
    encrypt_file_data_with_profile(password, plaintext, KdfProfile::Standard)
}

pub fn decrypt_file_data(password: &str, data: &[u8]) -> Result<Vec<u8>, &'static str> {
    let (profile, body) = if let Some(rest) = data.strip_prefix(HARDENED_BLOB_MAGIC) {
        (KdfProfile::Hardened, rest)
    } else {
        (KdfProfile::Standard, data)
    };
    if body.len() < 16 + 12 {
        return Err("Data too short");
    }
    let salt = &body[0..16];
    let nonce_bytes = &body[16..28];
    let ciphertext = &body[28..];

    let key = derive_key_with_profile(password, salt, profile)?;
    let cipher = Aes256Gcm::new(crate::crypto::aes_key(&key));
    let nonce = crate::crypto::aes_nonce(nonce_bytes);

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

    fn random_test_secret() -> String {
        let buf: [u8; 8] = random_array();
        buf.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn random_test_bytes(len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        crate::crypto::os_random(&mut out);
        out
    }

    fn different_test_secret(avoid: &str) -> String {
        loop {
            let s = random_test_secret();
            if s != avoid {
                return s;
            }
        }
    }

    #[test]
    fn short_salt_is_rejected_instead_of_zero_key() {
        let pass = random_test_secret();
        let salt = random_test_bytes(5);
        assert!(derive_key(&pass, &salt).is_err());
    }

    #[test]
    fn truncated_salt_header_fails_decryption() {
        let pass = random_test_secret();
        let data = random_test_bytes(10);
        assert!(decrypt_file_data(&pass, &data).is_err());
    }

    #[test]
    fn roundtrip() {
        let pass = random_test_secret();
        let wrong = different_test_secret(&pass);
        let blob = encrypt_file_data(&pass, b"hello");
        assert_eq!(decrypt_file_data(&pass, &blob).unwrap(), b"hello");
        assert!(decrypt_file_data(&wrong, &blob).is_err());
    }

    #[test]
    fn kdf_profiles_derive_distinct_keys_and_standard_matches_default() {
        let pass = random_test_secret();
        let salt = random_test_bytes(16);
        let default_key = derive_key(&pass, &salt).unwrap();
        let std_key = derive_key_with_profile(&pass, &salt, KdfProfile::Standard).unwrap();
        let hardened_key = derive_key_with_profile(&pass, &salt, KdfProfile::Hardened).unwrap();
        assert_eq!(default_key, std_key);
        assert_ne!(std_key, hardened_key);
    }

    #[test]
    fn hardened_blob_roundtrip_and_standard_backward_compat() {
        let pass = random_test_secret();
        let wrong = different_test_secret(&pass);
        let std_blob = encrypt_file_data(&pass, b"std-secret");
        assert!(!std_blob.starts_with(HARDENED_BLOB_MAGIC));
        assert_eq!(decrypt_file_data(&pass, &std_blob).unwrap(), b"std-secret");

        let hard_blob = encrypt_file_data_with_profile(&pass, b"hard-secret", KdfProfile::Hardened);
        assert!(hard_blob.starts_with(HARDENED_BLOB_MAGIC));
        assert_eq!(
            decrypt_file_data(&pass, &hard_blob).unwrap(),
            b"hard-secret"
        );
        assert!(decrypt_file_data(&wrong, &hard_blob).is_err());
    }
}
