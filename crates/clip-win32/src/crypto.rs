use crate::error::{Result, Win32Error};
use windows::Win32::Foundation::{HLOCAL, LocalFree};
use windows::Win32::Security::Cryptography::{
    BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom, CRYPT_INTEGER_BLOB,
    CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
};

fn dpapi_crypt(data: &[u8], entropy: Option<&[u8]>, protect: bool) -> Result<Vec<u8>> {
    let to_blob = |s: &[u8]| CRYPT_INTEGER_BLOB { cbData: s.len() as u32, pbData: s.as_ptr() as *mut u8 };
    let in_blob = to_blob(data);
    let entropy_blob = entropy.map(to_blob);
    let entropy_ptr = entropy_blob.as_ref().map(|b| b as *const _);
    let mut out_blob = CRYPT_INTEGER_BLOB::default();
    unsafe {
        let (res, name) = if protect {
            (CryptProtectData(&in_blob, None, entropy_ptr, None, None, CRYPTPROTECT_UI_FORBIDDEN, &mut out_blob), "CryptProtectData")
        } else {
            (CryptUnprotectData(&in_blob, None, entropy_ptr, None, None, CRYPTPROTECT_UI_FORBIDDEN, &mut out_blob), "CryptUnprotectData")
        };
        res.map_err(|e| Win32Error::Dpapi(format!("{name} failed: {e}")))?;
        let result = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize).to_vec();
        if !protect {
            // Scrub DPAPI plaintext buffer before releasing it back to the OS heap.
            std::ptr::write_bytes(out_blob.pbData, 0, out_blob.cbData as usize);
        }
        let _ = LocalFree(Some(HLOCAL(out_blob.pbData as *mut _)));
        Ok(result)
    }
}

/// Encrypt sensitive bytes under the current Windows user account via DPAPI.
pub fn dpapi_protect(plaintext: &[u8], entropy: Option<&[u8]>) -> Result<Vec<u8>> { dpapi_crypt(plaintext, entropy, true) }
/// Decrypt DPAPI-protected bytes under the current Windows user account.
pub fn dpapi_unprotect(ciphertext: &[u8], entropy: Option<&[u8]>) -> Result<Vec<u8>> { dpapi_crypt(ciphertext, entropy, false) }

/// Fill a buffer with cryptographically secure random bytes using Windows CNG.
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
        assert_eq!(dpapi_unprotect(&protected, Some(entropy)).unwrap().as_slice(), &key);
    }
}
