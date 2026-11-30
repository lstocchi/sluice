//! The secret store: values protected by DPAPI on Windows, referenced from
//! `sandbox.toml` by key.
//!
//! Only the *reference* is in the sandbox state. The value is encrypted at
//! rest with a process-independent, user-scoped key: another Windows user
//! on the same machine cannot decrypt it, and neither can a copy of the
//! file alone.
//!
//! On platforms without an implemented backend the store refuses to write,
//! rather than falling back to plaintext: a help text is better than a
//! silent leak. Unix keychain/libsecret support is not implemented yet.

#[cfg(windows)]
use anyhow::Context as _;
use anyhow::{Result, bail};
#[cfg(test)]
use std::collections::BTreeMap;
#[cfg(windows)]
use std::fs;
use std::path::PathBuf;
#[cfg(test)]
use std::sync::Mutex;

use crate::paths::SluiceHome;
#[cfg(windows)]
use crate::util::atomic_write;
use crate::util::hex_encode;

/// The longest key accepted, so its hex-encoded file name stays below the
/// 255-byte component limit on every platform.
const MAX_KEY_LEN: usize = 100;

/// A small key/value store for secret values.
pub trait SecretStore: Send + Sync {
    /// Encrypts and stores `value` under `key`, replacing an old value.
    fn put(&self, key: &str, value: &[u8]) -> Result<()>;
    /// Returns the plaintext, or `None` when the key is absent.
    // The guest is not started yet, so only tests read values back.
    #[allow(dead_code)]
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>>;
    /// Removes one key; a missing key is not an error.
    #[allow(dead_code)]
    fn remove(&self, key: &str) -> Result<()>;
    /// Removes every key starting with `prefix`, used by `sluice rm`.
    fn remove_prefix(&self, prefix: &str) -> Result<()>;
}

/// Lets tests keep a handle to a fake after it has been boxed as a trait
/// object.
impl<T: SecretStore + ?Sized> SecretStore for std::sync::Arc<T> {
    fn put(&self, key: &str, value: &[u8]) -> Result<()> {
        (**self).put(key, value)
    }

    fn get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        (**self).get(key)
    }

    fn remove(&self, key: &str) -> Result<()> {
        (**self).remove(key)
    }

    fn remove_prefix(&self, prefix: &str) -> Result<()> {
        (**self).remove_prefix(prefix)
    }
}

/// The store for this platform.
pub fn open_store(home: &SluiceHome) -> Box<dyn SecretStore> {
    let dir = home.secrets_dir();
    #[cfg(windows)]
    {
        Box::new(DpapiSecretStore::new(dir))
    }
    #[cfg(not(windows))]
    {
        let _ = dir;
        Box::new(UnsupportedSecretStore)
    }
}

/// The store key for one sandbox environment variable.
#[must_use]
pub fn env_key(sandbox: &str, variable: &str) -> String {
    format!("sandbox/{sandbox}/env/{variable}")
}

/// The store key prefix owned by one sandbox.
#[must_use]
pub fn sandbox_prefix(sandbox: &str) -> String {
    format!("sandbox/{sandbox}/")
}

fn key_file(dir: &std::path::Path, key: &str) -> Result<PathBuf> {
    if key.is_empty() {
        bail!("secret key cannot be empty");
    }
    if key.len() > MAX_KEY_LEN {
        bail!("secret key is longer than {MAX_KEY_LEN} bytes");
    }
    Ok(dir.join(format!("{}.bin", hex_encode(key.as_bytes()))))
}

/// Rejects a store key the backend cannot name, without touching the
/// disk. Callers validate before creating any other state, so an over-long
/// key fails early rather than halfway through a write.
pub(crate) fn validate_key(key: &str) -> Result<()> {
    key_file(std::path::Path::new("."), key).map(drop)
}

/// A store with no backend on this platform.
#[cfg_attr(windows, allow(dead_code))] // selected by `open_store` on Unix only
pub struct UnsupportedSecretStore;

impl SecretStore for UnsupportedSecretStore {
    fn put(&self, _key: &str, _value: &[u8]) -> Result<()> {
        bail!(
            "secret storage is not implemented on this platform yet; \
             run sluice on Windows or use the guest without injected secrets"
        )
    }

    fn get(&self, _key: &str) -> Result<Option<Vec<u8>>> {
        Ok(None)
    }

    fn remove(&self, _key: &str) -> Result<()> {
        Ok(())
    }

    fn remove_prefix(&self, _prefix: &str) -> Result<()> {
        Ok(())
    }
}

/// A DPAPI-backed store, one encrypted file per key.
#[cfg(windows)]
pub struct DpapiSecretStore {
    dir: PathBuf,
}

#[cfg(windows)]
impl DpapiSecretStore {
    #[must_use]
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }
}

#[cfg(windows)]
impl SecretStore for DpapiSecretStore {
    fn put(&self, key: &str, value: &[u8]) -> Result<()> {
        validate_key(key)?;
        let encrypted = dpapi::protect(value)?;
        fs::create_dir_all(&self.dir)
            .with_context(|| format!("cannot create {}", self.dir.display()))?;
        atomic_write(&key_file(&self.dir, key)?, &encrypted)
    }

    fn get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        let path = key_file(&self.dir, key)?;
        let encrypted = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(error).with_context(|| format!("cannot read {}", path.display()));
            }
        };
        Ok(Some(dpapi::unprotect(&encrypted).with_context(|| {
            format!("cannot decrypt the secret stored at {}", path.display())
        })?))
    }

    fn remove(&self, key: &str) -> Result<()> {
        let path = key_file(&self.dir, key)?;
        match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error).with_context(|| format!("cannot remove {}", path.display())),
        }
    }

    fn remove_prefix(&self, prefix: &str) -> Result<()> {
        validate_key(prefix)?;
        let encoded = hex_encode(prefix.as_bytes());
        let entries = match fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => {
                return Err(error).with_context(|| format!("cannot read {}", self.dir.display()));
            }
        };
        for entry in entries {
            let entry = entry.with_context(|| format!("cannot read {}", self.dir.display()))?;
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            // Only encrypted values end in `.bin`; skipping anything else
            // keeps a stray scratch file from matching a key prefix.
            let Some(stem) = name.strip_suffix(".bin") else {
                continue;
            };
            if stem.starts_with(&encoded) {
                fs::remove_file(entry.path())
                    .with_context(|| format!("cannot remove {}", entry.path().display()))?;
            }
        }
        Ok(())
    }
}

/// The DPAPI calls, kept in one place with their safety arguments.
#[cfg(windows)]
mod dpapi {
    use anyhow::{Context as _, Result, bail};
    use std::ptr;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
    };

    /// Binds the ciphertext to this application's use of DPAPI. A blob
    /// copied from another tool with the same user still fails to decrypt.
    const ENTROPY: &[u8] = b"sluice/v1";

    fn entropy_blob(entropy: &mut [u8]) -> CRYPT_INTEGER_BLOB {
        CRYPT_INTEGER_BLOB {
            cbData: u32::try_from(entropy.len()).unwrap_or(0),
            pbData: entropy.as_mut_ptr(),
        }
    }

    /// Overwrites `bytes` with zeroes through volatile writes, so plaintext
    /// DPAPI handled in a heap buffer does not outlive the call. The
    /// compiler fence keeps the stores from being folded away.
    #[allow(unsafe_code)]
    fn wipe(bytes: &mut [u8]) {
        for byte in bytes.iter_mut() {
            // SAFETY: `byte` is a valid, uniquely borrowed `u8`; a volatile
            // store cannot be elided as a dead write.
            unsafe { ptr::write_volatile(byte, 0) };
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }

    /// Encrypts with the current user's DPAPI key.
    // SAFETY: the unsafe blocks below are the two DPAPI calls and their
    // paired LocalFree; each has its own safety argument.
    #[allow(unsafe_code)]
    pub fn protect(plaintext: &[u8]) -> Result<Vec<u8>> {
        let mut input = plaintext.to_vec();
        let mut entropy = ENTROPY.to_vec();
        let input_blob = CRYPT_INTEGER_BLOB {
            cbData: u32::try_from(input.len()).context("secret is longer than 4 GiB")?,
            pbData: input.as_mut_ptr(),
        };
        let entropy_blob = entropy_blob(&mut entropy);
        let mut output = CRYPT_INTEGER_BLOB::default();
        // SAFETY: both blobs point at live, writable slices for the whole
        // call; the description, reserved and prompt pointers are null,
        // which DPAPI accepts; `output` is zeroed and written by the call.
        let ok = unsafe {
            CryptProtectData(
                &raw const input_blob,
                ptr::null(),
                &raw const entropy_blob,
                ptr::null(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &raw mut output,
            )
        };
        // The copy of the plaintext is no longer needed, whether or not
        // the call succeeded.
        wipe(&mut input);
        if ok == 0 {
            return Err(std::io::Error::last_os_error()).context("CryptProtectData failed");
        }
        // SAFETY: on success DPAPI allocated `output.pbData` with the
        // process heap; copy it out before freeing with LocalFree. The
        // check above guarantees it is non-null when `cbData` is non-zero.
        let bytes = unsafe {
            if output.pbData.is_null() {
                bail!("CryptProtectData returned no data");
            }
            let slice = std::slice::from_raw_parts(output.pbData, output.cbData as usize);
            let bytes = slice.to_vec();
            LocalFree(output.pbData.cast());
            bytes
        };
        Ok(bytes)
    }

    /// Decrypts with the current user's DPAPI key and this app's entropy.
    // Reached through `SecretStore::get`, which the guest channel will
    // use once it exists; the tests cover it today.
    #[allow(dead_code)]
    // SAFETY: the unsafe blocks below are the two DPAPI calls and the
    // paired LocalFree; each has its own safety argument.
    #[allow(unsafe_code)]
    pub fn unprotect(ciphertext: &[u8]) -> Result<Vec<u8>> {
        let mut input = ciphertext.to_vec();
        let mut entropy = ENTROPY.to_vec();
        let input_blob = CRYPT_INTEGER_BLOB {
            cbData: u32::try_from(input.len()).context("secret is longer than 4 GiB")?,
            pbData: input.as_mut_ptr(),
        };
        let entropy_blob = entropy_blob(&mut entropy);
        let mut output = CRYPT_INTEGER_BLOB::default();
        let mut description: *mut u16 = ptr::null_mut();
        // SAFETY: as in `protect`; `description` receives an optional
        // string that DPAPI allocates and this function frees below.
        let ok = unsafe {
            CryptUnprotectData(
                &raw const input_blob,
                &raw mut description,
                &raw const entropy_blob,
                ptr::null(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &raw mut output,
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error()).context("CryptUnprotectData failed");
        }
        // SAFETY: as in `protect`. The description is a DPAPI-owned
        // allocation, or null; LocalFree is the documented release.
        let bytes = unsafe {
            if !description.is_null() {
                LocalFree(description.cast());
            }
            if output.pbData.is_null() {
                bail!("CryptUnprotectData returned no data");
            }
            // SAFETY: the check above guarantees a non-null buffer of
            // `cbData` bytes, valid until the LocalFree below.
            let slice = std::slice::from_raw_parts_mut(output.pbData, output.cbData as usize);
            let bytes = slice.to_vec();
            // The buffer holds decrypted plaintext; scrub it before the
            // allocator can hand the page to someone else.
            wipe(slice);
            LocalFree(output.pbData.cast());
            bytes
        };
        Ok(bytes)
    }
}

/// A store for tests and for callers that deliberately do not persist.
#[cfg(test)]
#[derive(Default)]
pub struct InMemorySecretStore {
    values: Mutex<BTreeMap<String, Vec<u8>>>,
}

#[cfg(test)]
impl InMemorySecretStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.values.lock().unwrap().len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.values.lock().unwrap().is_empty()
    }
}

#[cfg(test)]
impl SecretStore for InMemorySecretStore {
    fn put(&self, key: &str, value: &[u8]) -> Result<()> {
        validate_key(key)?;
        self.values
            .lock()
            .unwrap()
            .insert(key.to_owned(), value.to_vec());
        Ok(())
    }

    fn get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        Ok(self.values.lock().unwrap().get(key).cloned())
    }

    fn remove(&self, key: &str) -> Result<()> {
        self.values.lock().unwrap().remove(key);
        Ok(())
    }

    fn remove_prefix(&self, prefix: &str) -> Result<()> {
        self.values
            .lock()
            .unwrap()
            .retain(|key, _| !key.starts_with(prefix));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(windows)]
    use tempfile::TempDir;

    #[test]
    fn keys_are_bounded_and_hex_named() {
        assert!(validate_key("").is_err());
        assert!(validate_key(&"k".repeat(MAX_KEY_LEN + 1)).is_err());
        assert!(validate_key(&"k".repeat(MAX_KEY_LEN)).is_ok());
        let path = key_file(std::path::Path::new("secrets"), "a/b").unwrap();
        assert!(path.ends_with("612f62.bin"));
    }

    #[test]
    fn in_memory_store_removes_prefixes() {
        let store = InMemorySecretStore::new();
        store.put("sandbox/demo/env/A", b"1").unwrap();
        store.put("sandbox/demo/env/B", b"2").unwrap();
        store.put("sandbox/other/env/A", b"3").unwrap();
        store.remove_prefix(&sandbox_prefix("demo")).unwrap();
        assert_eq!(store.len(), 1);
        assert!(store.get("sandbox/other/env/A").unwrap().is_some());
        store.remove("sandbox/other/env/A").unwrap();
        assert_eq!(store.len(), 0);
    }

    #[cfg(windows)]
    #[test]
    fn dpapi_round_trips_and_never_writes_plaintext() {
        let temp = TempDir::new().unwrap();
        let store = DpapiSecretStore::new(temp.path().join("secrets"));
        let value = b"sk-ant-not-a-real-key";
        store.put("sandbox/demo/env/KEY", value).unwrap();
        assert_eq!(
            store.get("sandbox/demo/env/KEY").unwrap().as_deref(),
            Some(&value[..])
        );

        let file = fs::read_dir(temp.path().join("secrets"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap();
        let ciphertext = fs::read(file.path()).unwrap();
        assert!(
            !ciphertext
                .windows(value.len())
                .any(|window| window == value)
        );
        assert_ne!(ciphertext, value);

        store.remove("sandbox/demo/env/KEY").unwrap();
        assert!(store.get("sandbox/demo/env/KEY").unwrap().is_none());
    }

    #[cfg(windows)]
    #[test]
    fn dpapi_removes_every_key_under_a_prefix() {
        let temp = TempDir::new().unwrap();
        let store = DpapiSecretStore::new(temp.path().to_path_buf());
        store.put(&env_key("demo", "A"), b"1").unwrap();
        store.put(&env_key("demo", "B"), b"2").unwrap();
        store.put(&env_key("other", "A"), b"3").unwrap();
        store.remove_prefix(&sandbox_prefix("demo")).unwrap();
        assert!(store.get(&env_key("demo", "A")).unwrap().is_none());
        assert!(store.get(&env_key("demo", "B")).unwrap().is_none());
        assert_eq!(
            store.get(&env_key("other", "A")).unwrap().as_deref(),
            Some(&b"3"[..])
        );
    }
}
