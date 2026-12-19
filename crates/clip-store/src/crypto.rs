use crate::error::{Result, StoreError};
use argon2::Argon2;
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce, aead::{Aead, KeyInit, Payload}};
use std::sync::Arc;

const VAULT_MAGIC: &[u8; 4] = b"RCV1";
const NONCE_LEN: usize = 12;
const HEADER_LEN: usize = VAULT_MAGIC.len() + NONCE_LEN;

/// OS-provided key wrapper (Windows DPAPI in production; mockable in tests).
pub trait MasterKeyProtector: Send + Sync {
    fn protect(&self, plaintext: &[u8]) -> Result<Vec<u8>>;
    fn unprotect(&self, ciphertext: &[u8]) -> Result<Vec<u8>>;
    fn fill_random(&self, buf: &mut [u8]) -> Result<()>;
}

/// Authenticated Vault cipher using `ChaCha20-Poly1305` with a 256-bit DEK wrapped by
/// Windows DPAPI or an Argon2id passphrase-derived KEK.
pub struct VaultCrypto {
    dek: [u8; 32],
    protector: Arc<dyn MasterKeyProtector>,
}

impl VaultCrypto {
    /// Generate a random DEK and return `(VaultCrypto, wrapped_dek)`.
    pub fn create_dpapi(protector: Arc<dyn MasterKeyProtector>) -> Result<(Self, Vec<u8>)> {
        let mut dek = [0u8; 32];
        protector.fill_random(&mut dek)?;
        let wrapped = protector.protect(&dek)?;
        Ok((Self { dek, protector }, wrapped))
    }

    /// Unwrap a previously DPAPI-protected DEK.
    pub fn open_dpapi(protector: Arc<dyn MasterKeyProtector>, wrapped_dek: &[u8]) -> Result<Self> {
        let raw = protector.unprotect(wrapped_dek)?;
        let dek: [u8; 32] = raw.try_into().map_err(|v: Vec<u8>| StoreError::Crypto(format!("invalid unwrapped DEK length: {}", v.len())))?;
        Ok(Self { dek, protector })
    }

    /// Derive a 256-bit key from a user passphrase + 16-byte salt using Argon2id.
    pub fn from_passphrase(protector: Arc<dyn MasterKeyProtector>, passphrase: &str, salt: &[u8; 16]) -> Result<Self> {
        let mut dek = [0u8; 32];
        Argon2::default().hash_password_into(passphrase.as_bytes(), salt, &mut dek)
            .map_err(|e| StoreError::Crypto(format!("Argon2id KDF failed: {e}")))?;
        Ok(Self { dek, protector })
    }

    /// Encrypt bytes with a fresh 96-bit nonce and AAD. Format: `RCV1` (4B) || nonce (12B) || ct+tag.
    pub fn encrypt(&self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        let mut nonce = [0u8; NONCE_LEN];
        self.protector.fill_random(&mut nonce)?;
        let ct = ChaCha20Poly1305::new(&Key::from(self.dek))
            .encrypt(&Nonce::from(nonce), Payload { msg: plaintext, aad })
            .map_err(|e| StoreError::Crypto(format!("ChaCha20-Poly1305 encrypt failed: {e}")))?;
        let mut out = Vec::with_capacity(HEADER_LEN + ct.len());
        out.extend_from_slice(VAULT_MAGIC);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Decrypt a `RCV1` envelope with AAD verification.
    pub fn decrypt(&self, envelope: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        if envelope.len() < HEADER_LEN + 16 || &envelope[0..4] != VAULT_MAGIC {
            return Err(StoreError::Crypto("invalid vault ciphertext header".into()));
        }
        let nonce: [u8; NONCE_LEN] = envelope[4..HEADER_LEN].try_into().unwrap();
        ChaCha20Poly1305::new(&Key::from(self.dek))
            .decrypt(&Nonce::from(nonce), Payload { msg: &envelope[HEADER_LEN..], aad })
            .map_err(|e| StoreError::Crypto(format!("ChaCha20-Poly1305 decrypt failed: {e}")))
    }
}

impl Drop for VaultCrypto {
    fn drop(&mut self) {
        for b in &mut self.dek { unsafe { std::ptr::write_volatile(b, 0); } }
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    pub struct MockProtector;
    impl MasterKeyProtector for MockProtector {
        fn protect(&self, plaintext: &[u8]) -> Result<Vec<u8>> { Ok(plaintext.iter().map(|b| b ^ 0xA5).collect()) }
        fn unprotect(&self, ciphertext: &[u8]) -> Result<Vec<u8>> { Ok(ciphertext.iter().map(|b| b ^ 0xA5).collect()) }
        fn fill_random(&self, buf: &mut [u8]) -> Result<()> {
            static COUNTER: AtomicU64 = AtomicU64::new(1);
            let seed = COUNTER.fetch_add(1, Ordering::Relaxed);
            for (i, b) in buf.iter_mut().enumerate() { *b = ((seed.wrapping_mul(31) + i as u64 * 17) & 0xFF) as u8; }
            Ok(())
        }
    }

    #[test]
    fn vault_dpapi_and_passphrase_roundtrip() {
        let prot = Arc::new(MockProtector);
        let (v1, wrapped) = VaultCrypto::create_dpapi(prot.clone()).unwrap();
        let ct = v1.encrypt(b"super secret password", b"item:1").unwrap();
        let v2 = VaultCrypto::open_dpapi(prot.clone(), &wrapped).unwrap();
        assert_eq!(v2.decrypt(&ct, b"item:1").unwrap(), b"super secret password");
        assert!(v2.decrypt(&ct, b"wrong-aad").is_err());
        let vp = VaultCrypto::from_passphrase(prot, "my-strong-passphrase", &[7u8; 16]).unwrap();
        let ct2 = vp.encrypt(b"token-123", b"aad").unwrap();
        assert_eq!(vp.decrypt(&ct2, b"aad").unwrap(), b"token-123");
    }
}
