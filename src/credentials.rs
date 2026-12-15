//! Only generated, high-entropy app credentials have an NTLM verifier. Primary
//! passwords remain Argon2 hashes and cannot be used for NTLM authentication.
use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use anyhow::{Context, Result, ensure};
use md4::{Digest, Md4};
use rand::RngCore;
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::Path,
};
use uuid::Uuid;

pub(crate) struct Key(Aes256Gcm, zeroize::Zeroizing<[u8; 32]>);
impl Key {
    fn factor_aad(id: Uuid) -> Vec<u8> {
        [b"solidmailer.console.totp.v1".as_slice(), id.as_bytes()].concat()
    }
    pub fn seal_factor(&self, id: Uuid, seed: &[u8; 20]) -> Result<Vec<u8>> {
        let mut nonce = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let encrypted = self
            .0
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: seed,
                    aad: &Self::factor_aad(id),
                },
            )
            .map_err(|_| anyhow::anyhow!("Cannot protect authenticator key"))?;
        Ok([nonce.as_slice(), encrypted.as_slice()].concat())
    }
    pub fn open_factor(&self, id: Uuid, stored: &[u8]) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        ensure!(stored.len() == 48, "Invalid encrypted authenticator key");
        let seed = self
            .0
            .decrypt(
                &Nonce::from(<[u8; 12]>::try_from(&stored[..12])?),
                Payload {
                    msg: &stored[12..],
                    aad: &Self::factor_aad(id),
                },
            )
            .map_err(|_| anyhow::anyhow!("Authenticator key does not match the database"))?;
        Ok(zeroize::Zeroizing::new(seed))
    }
    pub fn seal_integration(&self, secret: &[u8]) -> Result<Vec<u8>> {
        self.protect("cloudflare", secret)
    }
    pub fn open_integration(&self, stored: &[u8]) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        self.unprotect("cloudflare", stored)
    }
    pub fn protect(&self, purpose: &str, secret: &[u8]) -> Result<Vec<u8>> {
        ensure!(
            !secret.is_empty()
                && secret.len()
                    <= if purpose.starts_with("tls.host.") {
                        65536
                    } else {
                        4096
                    },
            "Invalid integration token length"
        );
        let mut nonce = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let encrypted = self
            .0
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: secret,
                    aad: format!("solidmailer.integration.{purpose}.v1").as_bytes(),
                },
            )
            .map_err(|_| anyhow::anyhow!("Cannot protect integration token"))?;
        Ok([nonce.as_slice(), encrypted.as_slice()].concat())
    }

    pub fn unprotect(&self, purpose: &str, stored: &[u8]) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        ensure!(
            (29..=if purpose.starts_with("tls.host.") {
                65564
            } else {
                4124
            })
                .contains(&stored.len()),
            "Invalid encrypted integration token"
        );
        let secret = self
            .0
            .decrypt(
                &Nonce::from(<[u8; 12]>::try_from(&stored[..12])?),
                Payload {
                    msg: &stored[12..],
                    aad: format!("solidmailer.integration.{purpose}.v1").as_bytes(),
                },
            )
            .map_err(|_| anyhow::anyhow!("Integration token key does not match the database"))?;
        Ok(zeroize::Zeroizing::new(secret))
    }
    pub fn open(data: &Path) -> Result<Self> {
        Self::load(data, true)
    }
    pub fn existing(data: &Path) -> Result<Self> {
        Self::load(data, false)
    }
    fn load(data: &Path, allow_create: bool) -> Result<Self> {
        let directory = data.join("keys");
        match fs::DirBuilder::new().mode(0o700).create(&directory) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error).context("Cannot create private key directory"),
        }
        let meta = fs::symlink_metadata(&directory)?;
        ensure!(
            meta.is_dir()
                && meta.uid() == rustix::process::geteuid().as_raw()
                && meta.mode() & 0o777 == 0o700,
            "Private key directory must be owned by the service user with mode 0700"
        );
        let path = directory.join("app-credentials-v1.key");
        let open = || {
            OpenOptions::new()
                .read(true)
                .custom_flags(
                    (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::CLOEXEC).bits() as i32,
                )
                .open(&path)
        };
        let file = match open() {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                ensure!(
                    allow_create,
                    "Application credential key is missing; restore keys/app-credentials-v1.key from the database backup"
                );
                let temporary = directory.join(format!(".credential-key-{}", Uuid::new_v4()));
                let mut key = [0u8; 32];
                rand::rngs::OsRng.fill_bytes(&mut key);
                let result = (|| -> Result<()> {
                    let mut file = OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .mode(0o600)
                        .custom_flags(
                            (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::CLOEXEC).bits()
                                as i32,
                        )
                        .open(&temporary)?;
                    file.write_all(&key)?;
                    file.sync_all()?;
                    // A complete key is linked into place without replacing a
                    // concurrently-created key. Readers never see a partial key.
                    match fs::hard_link(&temporary, &path) {
                        Ok(()) => {}
                        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                        Err(error) => return Err(error.into()),
                    }
                    Ok(())
                })();
                let _ = fs::remove_file(&temporary);
                key.fill(0);
                result?;
                File::open(&directory)?.sync_all()?;
                open()?
            }
            Err(error) => return Err(error).context("Cannot open application credential key"),
        };
        let meta = file.metadata()?;
        ensure!(
            meta.is_file()
                && meta.uid() == rustix::process::geteuid().as_raw()
                && meta.mode() & 0o777 == 0o600
                && meta.len() == 32,
            "Application credential key must be a private 32-byte regular file"
        );
        let mut bytes = Vec::new();
        file.take(33).read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() == 32,
            "Application credential key is incomplete"
        );
        let result = Self::from_bytes(&bytes);
        bytes.fill(0);
        result
    }
    /// Validate already-captured key bytes without reopening a mutable path.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() == 32,
            "Application credential key must contain exactly 32 bytes"
        );
        let cipher = Aes256Gcm::new_from_slice(bytes)
            .map_err(|_| anyhow::anyhow!("Application credential key is invalid"))?;
        use hmac::{Hmac, Mac};
        let mut derivation = <Hmac<sha2::Sha256> as Mac>::new_from_slice(bytes)
            .expect("HMAC accepts every key length");
        derivation.update(b"solidmailer.activesync.cursor.key.v1");
        let mac_key = zeroize::Zeroizing::new(derivation.finalize().into_bytes().into());
        Ok(Self(cipher, mac_key))
    }
    fn associated(owner: Uuid, credential: Uuid) -> Vec<u8> {
        let mut bytes = b"solidmailer.app-credential.ntlm.v1:".to_vec();
        bytes.extend_from_slice(owner.as_bytes());
        bytes.extend_from_slice(credential.as_bytes());
        bytes
    }
    pub fn sync_tag(&self, parts: &[&[u8]]) -> [u8; 12] {
        use hmac::{Hmac, Mac};
        let mut mac = <Hmac<sha2::Sha256> as Mac>::new_from_slice(self.1.as_ref())
            .expect("HMAC accepts every key length");
        mac.update(b"solidmailer.activesync.cursor.v1");
        for part in parts {
            mac.update(&(part.len() as u64).to_be_bytes());
            mac.update(part);
        }
        mac.finalize().into_bytes()[..12]
            .try_into()
            .expect("truncated HMAC has twelve bytes")
    }
    pub fn seal(&self, owner: Uuid, credential: Uuid, secret: &[u8; 16]) -> Result<Vec<u8>> {
        let mut nonce = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let encrypted = self
            .0
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: secret,
                    aad: &Self::associated(owner, credential),
                },
            )
            .map_err(|_| anyhow::anyhow!("Application credential encryption failed"))?;
        let mut stored = vec![1];
        stored.extend_from_slice(&nonce);
        stored.extend(encrypted);
        Ok(stored)
    }
    pub fn open_secret(&self, owner: Uuid, credential: Uuid, stored: &[u8]) -> Result<[u8; 16]> {
        ensure!(
            stored.len() == 45 && stored[0] == 1,
            "Application credential has an invalid encrypted format"
        );
        let mut secret = self
            .0
            .decrypt(
                &Nonce::from(<[u8; 12]>::try_from(&stored[1..13])?),
                Payload {
                    msg: &stored[13..],
                    aad: &Self::associated(owner, credential),
                },
            )
            .map_err(|_| anyhow::anyhow!("Application credential cannot be decrypted"))?;
        let output = secret
            .as_slice()
            .try_into()
            .map_err(|_| anyhow::anyhow!("Application credential verifier has an invalid length"));
        secret.fill(0);
        output
    }
}
pub(crate) fn nt_hash(password: &str) -> [u8; 16] {
    let mut hash = Md4::new();
    for unit in password.encode_utf16() {
        hash.update(unit.to_le_bytes());
    }
    hash.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    #[test]
    fn simultaneous_startup_uses_one_complete_key() {
        let directory = tempfile::tempdir().unwrap();
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
        let owner = Uuid::new_v4();
        let credential = Uuid::new_v4();
        let secret = [7u8; 16];
        let stored = std::thread::scope(|scope| {
            let threads = (0..8)
                .map(|_| {
                    let barrier = barrier.clone();
                    let path = directory.path();
                    scope.spawn(move || {
                        barrier.wait();
                        Key::open(path)
                            .unwrap()
                            .seal(owner, credential, &secret)
                            .unwrap()
                    })
                })
                .collect::<Vec<_>>();
            threads
                .into_iter()
                .map(|thread| thread.join().unwrap())
                .collect::<Vec<_>>()
        });
        let key = Key::open(directory.path()).unwrap();
        for value in stored {
            assert_eq!(key.open_secret(owner, credential, &value).unwrap(), secret);
        }
    }
    #[test]
    fn encrypted_verifiers_bind_to_both_account_and_credential() {
        let directory = tempfile::tempdir().unwrap();
        let key = Key::open(directory.path()).unwrap();
        let owner = Uuid::new_v4();
        let credential = Uuid::new_v4();
        let secret = nt_hash("Password");
        assert_eq!(hex::encode(secret), "a4f49c406510bdcab6824ee7c30fd852");
        let stored = key.seal(owner, credential, &secret).unwrap();
        assert_eq!(
            Key::open(directory.path())
                .unwrap()
                .open_secret(owner, credential, &stored)
                .unwrap(),
            secret
        );
        assert_ne!(stored, key.seal(owner, credential, &secret).unwrap());
        assert!(
            key.open_secret(Uuid::new_v4(), credential, &stored)
                .is_err()
        );
        assert!(key.open_secret(owner, Uuid::new_v4(), &stored).is_err());
        let mut tampered = stored.clone();
        tampered[25] ^= 1;
        assert!(key.open_secret(owner, credential, &tampered).is_err());
        let other = tempfile::tempdir().unwrap();
        assert!(
            Key::open(other.path())
                .unwrap()
                .open_secret(owner, credential, &stored)
                .is_err()
        );
    }
    #[test]
    fn key_loading_rejects_symlinks_and_insecure_permissions() {
        let directory = tempfile::tempdir().unwrap();
        let _ = Key::open(directory.path()).unwrap();
        let path = directory.path().join("keys/app-credentials-v1.key");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(Key::open(directory.path()).is_err());
        fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink("/dev/zero", &path).unwrap();
        assert!(Key::open(directory.path()).is_err());
    }
    #[test]
    fn integration_tokens_require_the_matching_key_and_authenticated_ciphertext() {
        let key = Key::from_bytes(&[7; 32]).unwrap();
        let encrypted = key
            .seal_integration(b"opaque-cloudflare-test-token")
            .unwrap();
        assert_eq!(
            &**key.open_integration(&encrypted).unwrap(),
            b"opaque-cloudflare-test-token"
        );
        assert_ne!(
            encrypted,
            key.seal_integration(b"opaque-cloudflare-test-token")
                .unwrap()
        );
        assert!(
            Key::from_bytes(&[8; 32])
                .unwrap()
                .open_integration(&encrypted)
                .is_err()
        );
        let mut tampered = encrypted;
        tampered[15] ^= 1;
        assert!(key.open_integration(&tampered).is_err());
    }
}
