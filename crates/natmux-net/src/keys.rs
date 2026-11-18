//! Ed25519 identity key generation and platform-protected persistence (`host.key`, `client.key`).

use std::path::Path;

use iroh::SecretKey;
use rand::RngCore;
use rand::rngs::OsRng;

use crate::config::write_atomic_with_mode;
use crate::error::NetError;

const SECRET_KEY_LEN: usize = 32;
#[cfg(windows)]
const KEY_FILE_MAGIC: &[u8; 5] = b"NMXK1";
#[cfg(not(windows))]
const KEY_FILE_MAGIC: &[u8; 5] = b"NMXK0";

/// Loads an existing Ed25519 [`SecretKey`] from `path`, or generates and persists a new one.
///
/// On Windows, the 32-byte seed is protected using DPAPI (`CryptProtectData`) for the current user.
/// On Unix, the key file is created with `0600` owner-only permissions.
pub fn load_or_generate_key(path: &Path) -> Result<SecretKey, NetError> {
    if path.exists() {
        return load_key(path);
    }
    let key = generate_secret_key();
    save_key(path, &key)?;
    Ok(key)
}

/// Generates a fresh Ed25519 [`SecretKey`] using the OS cryptographic RNG.
#[must_use]
pub fn generate_secret_key() -> SecretKey {
    let mut seed = [0u8; SECRET_KEY_LEN];
    OsRng.fill_bytes(&mut seed);
    SecretKey::from_bytes(&seed)
}

/// Loads an Ed25519 [`SecretKey`] from `path`.
pub fn load_key(path: &Path) -> Result<SecretKey, NetError> {
    enforce_owner_only_read(path)?;
    let raw = std::fs::read(path).map_err(|source| NetError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    decode_persisted_key(path, &raw)
}

/// Persists an Ed25519 [`SecretKey`] atomically to `path` with platform-specific protection.
pub fn save_key(path: &Path, key: &SecretKey) -> Result<(), NetError> {
    let encoded = encode_persisted_key(path, key)?;
    write_atomic_with_mode(path, &encoded, Some(0o600))
}

#[cfg(windows)]
fn encode_persisted_key(path: &Path, key: &SecretKey) -> Result<Vec<u8>, NetError> {
    let seed = key.to_bytes();
    let protected = dpapi_protect(&seed).map_err(|err| NetError::KeyStorage {
        path: path.to_path_buf(),
        reason: err.to_string(),
    })?;
    let mut out = Vec::with_capacity(KEY_FILE_MAGIC.len() + protected.len());
    out.extend_from_slice(KEY_FILE_MAGIC);
    out.extend_from_slice(&protected);
    Ok(out)
}

#[cfg(windows)]
fn decode_persisted_key(path: &Path, raw: &[u8]) -> Result<SecretKey, NetError> {
    let Some(ciphertext) = raw.strip_prefix(KEY_FILE_MAGIC) else {
        return Err(NetError::KeyStorage {
            path: path.to_path_buf(),
            reason: "unrecognized DPAPI key header".to_owned(),
        });
    };
    let plaintext = dpapi_unprotect(ciphertext).map_err(|err| NetError::KeyStorage {
        path: path.to_path_buf(),
        reason: err.to_string(),
    })?;
    let seed: [u8; SECRET_KEY_LEN] = plaintext.try_into().map_err(|_| NetError::KeyStorage {
        path: path.to_path_buf(),
        reason: "decrypted secret key has invalid length".to_owned(),
    })?;
    Ok(SecretKey::from_bytes(&seed))
}

#[cfg(not(windows))]
fn encode_persisted_key(_path: &Path, key: &SecretKey) -> Result<Vec<u8>, NetError> {
    let seed = key.to_bytes();
    let mut out = Vec::with_capacity(KEY_FILE_MAGIC.len() + seed.len());
    out.extend_from_slice(KEY_FILE_MAGIC);
    out.extend_from_slice(&seed);
    Ok(out)
}

#[cfg(not(windows))]
fn decode_persisted_key(path: &Path, raw: &[u8]) -> Result<SecretKey, NetError> {
    let Some(seed_bytes) = raw.strip_prefix(KEY_FILE_MAGIC) else {
        return Err(NetError::KeyStorage {
            path: path.to_path_buf(),
            reason: "unrecognized key file header".to_owned(),
        });
    };
    let seed: [u8; SECRET_KEY_LEN] = seed_bytes.try_into().map_err(|_| NetError::KeyStorage {
        path: path.to_path_buf(),
        reason: "secret key has invalid length".to_owned(),
    })?;
    Ok(SecretKey::from_bytes(&seed))
}

#[cfg(unix)]
fn enforce_owner_only_read(path: &Path) -> Result<(), NetError> {
    use std::os::unix::fs::PermissionsExt;

    let meta = std::fs::metadata(path).map_err(|source| NetError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(NetError::KeyStorage {
            path: path.to_path_buf(),
            reason: format!("insecure key file permissions {mode:04o}; expected 0600"),
        });
    }
    Ok(())
}

#[cfg(not(unix))]
fn enforce_owner_only_read(_path: &Path) -> Result<(), NetError> {
    Ok(())
}

/// Encrypts `plaintext` for the current Windows user via DPAPI (`CryptProtectData`).
#[cfg(windows)]
pub fn dpapi_protect(plaintext: &[u8]) -> Result<Vec<u8>, std::io::Error> {
    use windows_sys::Win32::Security::Cryptography::{CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData};

    dpapi_call(plaintext, |in_blob, out_blob| unsafe {
        CryptProtectData(
            in_blob,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            out_blob,
        )
    })
}

/// Decrypts a DPAPI blob produced by [`dpapi_protect`] via `CryptUnprotectData`.
#[cfg(windows)]
pub fn dpapi_unprotect(ciphertext: &[u8]) -> Result<Vec<u8>, std::io::Error> {
    use windows_sys::Win32::Security::Cryptography::{
        CRYPTPROTECT_UI_FORBIDDEN, CryptUnprotectData,
    };

    dpapi_call(ciphertext, |in_blob, out_blob| unsafe {
        CryptUnprotectData(
            in_blob,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            out_blob,
        )
    })
}

#[cfg(windows)]
fn dpapi_call<F>(input: &[u8], op: F) -> Result<Vec<u8>, std::io::Error>
where
    F: FnOnce(
        *const windows_sys::Win32::Security::Cryptography::CRYPT_INTEGER_BLOB,
        *mut windows_sys::Win32::Security::Cryptography::CRYPT_INTEGER_BLOB,
    ) -> windows_sys::core::BOOL,
{
    use windows_sys::Win32::Foundation::{HLOCAL, LocalFree};
    use windows_sys::Win32::Security::Cryptography::CRYPT_INTEGER_BLOB;

    struct LocalMemGuard(*mut u8);
    impl Drop for LocalMemGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    LocalFree(self.0 as HLOCAL);
                }
            }
        }
    }

    let cb_data = u32::try_from(input.len())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "blob too large"))?;
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: cb_data,
        pbData: input.as_ptr().cast_mut(),
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };

    let ok = op(&in_blob, &mut out_blob);
    let _guard = LocalMemGuard(out_blob.pbData);
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    if out_blob.pbData.is_null() && out_blob.cbData > 0 {
        return Err(std::io::Error::other("DPAPI returned null buffer"));
    }

    let out_len = out_blob.cbData as usize;
    let slice = if out_len == 0 {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(out_blob.pbData, out_len) }
    };
    Ok(slice.to_vec())
}
