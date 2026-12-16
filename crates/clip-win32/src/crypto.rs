use crate::error::{Result, Win32Error};
use windows::Win32::Foundation::{HLOCAL, LocalFree};
use windows::Win32::Security::Cryptography::{
    BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom, CRYPT_INTEGER_BLOB,
    CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
};

/// Encrypt sensitive bytes (such as a Vault Data Encryption Key) under the current
/// Windows user account via DPAPI (`CryptProtectData`).
pub fn dpapi_protect(plaintext: &[u8], entropy: Option<&[u8]>) -> Result<Vec<u8>> {
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: plaintext.len() as u32,
        pbData: plaintext.as_ptr() as *mut u8,
    };
    let entropy_blob = entropy.map(|e| CRYPT_INTEGER_BLOB {
        cbData: e.len() as u32,
        pbData: e.as_ptr() as *mut u8,
    });
    let mut out_blob = CRYPT_INTEGER_BLOB::default();

    unsafe {
        CryptProtectData(
            &in_blob,
            None,
            entropy_blob.as_ref().map(|b| b as *const _),
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
        .map_err(|e| Win32Error::Dpapi(format!("CryptProtectData failed: {e}")))?;

        let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
        let result = slice.to_vec();
        let _ = LocalFree(Some(HLOCAL(out_blob.pbData as *mut _)));
        Ok(result)
    }
}

/// Decrypt DPAPI-protected bytes under the current Windows user account.
pub fn dpapi_unprotect(ciphertext: &[u8], entropy: Option<&[u8]>) -> Result<Vec<u8>> {
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: ciphertext.len() as u32,
        pbData: ciphertext.as_ptr() as *mut u8,
    };
    let entropy_blob = entropy.map(|e| CRYPT_INTEGER_BLOB {
        cbData: e.len() as u32,
        pbData: e.as_ptr() as *mut u8,
    });
    let mut out_blob = CRYPT_INTEGER_BLOB::default();

    unsafe {
        CryptUnprotectData(
            &in_blob,
            None,
            entropy_blob.as_ref().map(|b| b as *const _),
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
        .map_err(|e| Win32Error::Dpapi(format!("CryptUnprotectData failed: {e}")))?;

        let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
        let result = slice.to_vec();
        // Scrub DPAPI plaintext buffer before releasing it back to the OS heap.
        std::ptr::write_bytes(out_blob.pbData, 0, out_blob.cbData as usize);
        let _ = LocalFree(Some(HLOCAL(out_blob.pbData as *mut _)));
        Ok(result)
    }
}

/// Fill a buffer with cryptographically secure random bytes using Windows CNG (`BCryptGenRandom`).
pub fn fill_random(buf: &mut [u8]) -> Result<()> {
    unsafe {
        BCryptGenRandom(None, buf, BCRYPT_USE_SYSTEM_PREFERRED_RNG)
            .ok()
            .map_err(|e| Win32Error::Dpapi(format!("BCryptGenRandom failed: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dpapi_roundtrip_and_rng() {
        let mut key = [0u8; 32];
        fill_random(&mut key).unwrap();
        assert!(key.iter().any(|&b| b != 0));

        let entropy = b"RustClip-Vault-v1";
        let protected = dpapi_protect(&key, Some(entropy)).unwrap();
        assert_ne!(protected.as_slice(), &key);

        let recovered = dpapi_unprotect(&protected, Some(entropy)).unwrap();
        assert_eq!(recovered.as_slice(), &key);
    }
}
