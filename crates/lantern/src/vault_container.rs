//! Generic 46-byte authenticated Argon2id + BLAKE3-SIV-ChaCha20 encrypted JSON container.
//!
//! Layout (`46B` header authenticated as AAD + `N` ciphertext bytes + `16B` SIV tag):
//! - `[0..5]`: 5-byte container magic (e.g. `b"BFVT2"` for Blackfeather, `b"LNVT1"` for Lantern)
//! - `[5]`: `kdf_id = 0x01` (RFC 9106 Argon2id v0x13)
//! - `[6..10]`: `m_kib: u32 LE` (`>= 32,768 KiB` in production)
//! - `[10..14]`: `t_cost: u32 LE` (`>= 3` passes in production)
//! - `[14..18]`: `p_cost: u32 LE` (`1..=16` lanes)
//! - `[18..34]`: `salt: [u8; 16]`
//! - `[34..46]`: `per_save_nonce_seed: [u8; 12]`
//!
//! AEAD key derivation: `derive_key(kdf_domain, &[&argon2_out_32b])` +
//! `seal_siv_v2_in_place` / `open_siv_v2_in_place`.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

use lantern_crypto::v2::{open_siv_v2_in_place, seal_siv_v2_in_place};
use lantern_crypto::{AEAD_TAG_LEN, derive_key};
use rand::{CryptoRng, RngCore};
use serde::Serialize;
use serde::de::DeserializeOwned;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::kdf::{
    Argon2Params, KDF_ID_ARGON2ID_V13, KdfError, argon2id_256, argon2id_256_allow_test,
};

/// Total authenticated vault container header byte length (`46B`).
pub const VAULT_CONTAINER_HEADER_LEN: usize = 46;
/// Length of the per-vault Argon2id salt in bytes (`16B`).
pub const VAULT_SALT_LEN: usize = 16;
/// Length of the per-save CSPRNG SIV nonce seed in bytes (`12B`).
pub const VAULT_NONCE_LEN: usize = 12;

/// Cached vault session key derived once per session via Argon2id + a domain-separated BLAKE3 KDF
/// and reused with a fresh CSPRNG `12B` `per_save_nonce_seed` on every atomic save (`< 1 ms`).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct VaultSessionKey {
    #[zeroize(skip)]
    params: Argon2Params,
    salt: [u8; VAULT_SALT_LEN],
    aead_key: [u8; 32],
}

impl VaultSessionKey {
    pub const fn params(&self) -> Argon2Params {
        self.params
    }

    pub const fn salt(&self) -> &[u8; VAULT_SALT_LEN] {
        &self.salt
    }
}

/// Errors surfaced when reading, decrypting, encrypting, or atomically writing a vault container.
#[derive(Debug, Error)]
pub enum VaultContainerError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("vault decryption failed (wrong passphrase or corrupted vault)")]
    DecryptFailed,
    #[error("KDF error: {0}")]
    Kdf(#[from] KdfError),
    #[error("invalid vault format: {0}")]
    Format(&'static str),
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Atomically write `bytes` to `path`, creating the temporary file with strict Unix mode `0o600`
/// (`rw-------`) BEFORE writing any plaintext or ciphertext bytes, syncing to disk, and renaming
/// into place.
pub fn write_atomic_0600<R: RngCore + CryptoRng>(
    path: &Path,
    bytes: &[u8],
    rng: &mut R,
) -> Result<(), std::io::Error> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("vault-artifact");
    let mut rnd_suffix = [0u8; 8];
    rng.fill_bytes(&mut rnd_suffix);
    let tmp_name = format!(
        ".{file_name}.tmp.{}.{}",
        std::process::id(),
        hex::encode(rnd_suffix)
    );
    let tmp_path = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.join(tmp_name),
        _ => Path::new(&tmp_name).to_path_buf(),
    };

    let write_res = (|| -> Result<(), std::io::Error> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    #[cfg(unix)]
    {
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    sync_parent_dir(path);

    Ok(())
}

/// Best-effort `fsync` of `path`'s parent directory so a sudden battery pull / power cut on
/// `ext4` or `FAT32` SD cards cannot lose a newly renamed vault or ownership sidecar entry.
pub fn sync_parent_dir(path: &Path) {
    #[cfg(unix)]
    {
        let dir = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        if let Ok(d) = fs::File::open(dir) {
            let _ = d.sync_all();
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

/// Advisory non-blocking `<vault>.lock` guard (`flock(LOCK_EX | LOCK_NB)`) preventing an offline
/// CLI command (or duplicate Hub process) from silently clobbering `lantern.enc` while a Hub is live.
pub struct VaultFileLock {
    _file: fs::File,
}

impl VaultFileLock {
    /// Acquire an exclusive non-blocking lock on `<vault_path>.lock`.
    /// Returns `Err(WouldBlock)` if another process currently holds the lock.
    pub fn try_acquire(vault_path: &Path) -> Result<Self, std::io::Error> {
        let mut lock_os = vault_path.as_os_str().to_owned();
        lock_os.push(".lock");
        let lock_path = Path::new(&lock_os);
        if let Some(parent) = lock_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            opts.mode(0o600);
        }
        let file = opts.open(lock_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if rc != 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EWOULDBLOCK)
                    || err.raw_os_error() == Some(libc::EAGAIN)
                {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::WouldBlock,
                        format!(
                            "vault '{}' is currently open by a running Lantern Hub; use Desk Mode (/desk) on the live Hub or stop the Hub first",
                            vault_path.display()
                        ),
                    ));
                }
                return Err(err);
            }
        }
        Ok(Self { _file: file })
    }
}

/// Derive a reusable [`VaultSessionKey`] using RFC 9106 Argon2id v0x13 and the caller's
/// `kdf_domain` separation string.
///
/// When `allow_test_params` is `false`, strictly enforces production bounds
/// (`m_kib >= 32_768`, `t_cost >= 3`).
pub fn derive_vault_session_key_with_domain<R: RngCore + CryptoRng>(
    passphrase: &str,
    params: Argon2Params,
    kdf_domain: &str,
    allow_test_params: bool,
    rng: &mut R,
) -> Result<VaultSessionKey, VaultContainerError> {
    if !allow_test_params {
        params.validate_production()?;
    }
    let mut salt = [0u8; VAULT_SALT_LEN];
    rng.fill_bytes(&mut salt);
    let mut raw_key = if allow_test_params {
        argon2id_256_allow_test(passphrase.as_bytes(), &salt, params)?
    } else {
        argon2id_256(passphrase.as_bytes(), &salt, params)?
    };
    let aead_key = derive_key(kdf_domain, &[&raw_key]);
    raw_key.zeroize();
    Ok(VaultSessionKey {
        params,
        salt,
        aead_key,
    })
}

/// Seal raw `plaintext` bytes with a fresh CSPRNG `12B` nonce seed under the 46-byte authenticated
/// header (`magic` + Argon2id params + salt + nonce seed) and atomically write to `path` (`0o600`).
pub fn seal_and_write_vault_bytes<R: RngCore + CryptoRng>(
    path: &Path,
    magic: &[u8; 5],
    session_key: &VaultSessionKey,
    plaintext: &[u8],
    rng: &mut R,
) -> Result<(), VaultContainerError> {
    let mut nonce_seed = [0u8; VAULT_NONCE_LEN];
    rng.fill_bytes(&mut nonce_seed);

    let mut header = [0u8; VAULT_CONTAINER_HEADER_LEN];
    header[0..5].copy_from_slice(magic);
    header[5] = KDF_ID_ARGON2ID_V13;
    header[6..10].copy_from_slice(&session_key.params.m_kib.to_le_bytes());
    header[10..14].copy_from_slice(&session_key.params.t_cost.to_le_bytes());
    header[14..18].copy_from_slice(&session_key.params.p_cost.to_le_bytes());
    header[18..34].copy_from_slice(&session_key.salt);
    header[34..46].copy_from_slice(&nonce_seed);

    let mut ciphertext = plaintext.to_vec();
    let siv_tag =
        seal_siv_v2_in_place(&session_key.aead_key, &nonce_seed, &header, &mut ciphertext)
            .map_err(|_| VaultContainerError::DecryptFailed)?;

    let mut blob = Vec::with_capacity(VAULT_CONTAINER_HEADER_LEN + ciphertext.len() + AEAD_TAG_LEN);
    blob.extend_from_slice(&header);
    blob.extend_from_slice(&ciphertext);
    blob.extend_from_slice(&siv_tag);
    ciphertext.zeroize();

    write_atomic_0600(path, &blob, rng)?;
    Ok(())
}

/// Read, validate magic/KDF header, derive the AEAD key with `kdf_domain`, and decrypt a 46-byte
/// authenticated vault container into raw plaintext bytes plus its reusable [`VaultSessionKey`].
pub fn open_vault_raw(
    path: &Path,
    expected_magic: &[u8; 5],
    kdf_domain: &str,
    passphrase: &str,
    allow_test_params: bool,
) -> Result<(Vec<u8>, VaultSessionKey), VaultContainerError> {
    let bytes = fs::read(path)?;
    if bytes.len() < VAULT_CONTAINER_HEADER_LEN + AEAD_TAG_LEN {
        return Err(VaultContainerError::Format(
            "invalid vault container length",
        ));
    }
    if &bytes[0..5] != expected_magic {
        return Err(VaultContainerError::Format(
            "invalid encrypted vault header magic",
        ));
    }
    if bytes[5] != KDF_ID_ARGON2ID_V13 {
        return Err(VaultContainerError::Format(
            "unsupported vault KDF algorithm",
        ));
    }

    let params = Argon2Params {
        m_kib: u32::from_le_bytes(bytes[6..10].try_into().unwrap()),
        t_cost: u32::from_le_bytes(bytes[10..14].try_into().unwrap()),
        p_cost: u32::from_le_bytes(bytes[14..18].try_into().unwrap()),
    };
    let mut salt = [0u8; VAULT_SALT_LEN];
    salt.copy_from_slice(&bytes[18..34]);
    let mut nonce_seed = [0u8; VAULT_NONCE_LEN];
    nonce_seed.copy_from_slice(&bytes[34..46]);

    let mut raw_argon2 = if allow_test_params {
        argon2id_256_allow_test(passphrase.as_bytes(), &salt, params)?
    } else {
        argon2id_256(passphrase.as_bytes(), &salt, params)?
    };
    let aead_key = derive_key(kdf_domain, &[&raw_argon2]);
    raw_argon2.zeroize();

    let tag_offset = bytes.len() - AEAD_TAG_LEN;
    let mut buf = bytes[VAULT_CONTAINER_HEADER_LEN..tag_offset].to_vec();
    let mut siv_tag = [0u8; AEAD_TAG_LEN];
    siv_tag.copy_from_slice(&bytes[tag_offset..]);

    if open_siv_v2_in_place(
        &aead_key,
        &nonce_seed,
        &bytes[..VAULT_CONTAINER_HEADER_LEN],
        &mut buf,
        &siv_tag,
    )
    .is_err()
    {
        let mut sk = VaultSessionKey {
            params,
            salt,
            aead_key,
        };
        sk.zeroize();
        buf.zeroize();
        return Err(VaultContainerError::DecryptFailed);
    }

    Ok((
        buf,
        VaultSessionKey {
            params,
            salt,
            aead_key,
        },
    ))
}

/// Serialize `value` as JSON, zeroize the plaintext buffer after encryption, and atomically write
/// the encrypted container under `magic` using `session_key`.
pub fn save_encrypted_json_with_session_key<T: Serialize, R: RngCore + CryptoRng>(
    path: &Path,
    magic: &[u8; 5],
    session_key: &VaultSessionKey,
    value: &T,
    rng: &mut R,
) -> Result<(), VaultContainerError> {
    let mut plaintext = serde_json::to_vec_pretty(value)?;
    let res = seal_and_write_vault_bytes(path, magic, session_key, &plaintext, rng);
    plaintext.zeroize();
    res
}

/// Open, authenticate, decrypt, and JSON-deserialize a container matching `expected_magic` and
/// `kdf_domain`, returning `(T, VaultSessionKey)` while zeroizing decrypted plaintext bytes.
pub fn load_encrypted_json_with_session_key<T: DeserializeOwned>(
    path: &Path,
    expected_magic: &[u8; 5],
    kdf_domain: &str,
    passphrase: &str,
    allow_test_params: bool,
) -> Result<(T, VaultSessionKey), VaultContainerError> {
    let (mut plain, sk) = open_vault_raw(
        path,
        expected_magic,
        kdf_domain,
        passphrase,
        allow_test_params,
    )?;
    let parsed_res = serde_json::from_slice::<T>(&plain);
    plain.zeroize();
    Ok((parsed_res?, sk))
}
