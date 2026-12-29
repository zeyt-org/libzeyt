// SPDX-License-Identifier: Apache-2.0
//! The account's Ed25519 key.

use ring::signature::{ED25519, Ed25519KeyPair, KeyPair as _, UnparsedPublicKey};
use zeroize::Zeroizing;

use crate::{KeyError, PUBLIC_KEY_BYTES, Result, SIGNATURE_BYTES};

/// The only labels other crates may sign with the account key.
const EXTERNAL_PREFIX: &str = "zeyt-drive-";

/// The account's private key. Only full devices and the recovery backup hold it.
pub struct AccountSecret {
    seed: Zeroizing<[u8; 32]>,
    pair: Ed25519KeyPair,
}

impl std::fmt::Debug for AccountSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccountSecret")
            .field("public", &self.public())
            .finish_non_exhaustive()
    }
}

impl AccountSecret {
    /// A new account key, made once by the account's first device.
    pub fn generate() -> Result<Self> {
        let seed = crate::random::<32>()?;
        Self::from_seed(seed.as_ref())
    }

    /// The key from its 32-byte seed, as the device's keychain, a linking grant or a backup keep it.
    pub fn from_seed(seed: &[u8]) -> Result<Self> {
        let seed: [u8; 32] = seed
            .try_into()
            .map_err(|_| KeyError::Invalid("account key"))?;
        let seed = Zeroizing::new(seed);
        let pair = Ed25519KeyPair::from_seed_unchecked(seed.as_ref())
            .map_err(|_| KeyError::Invalid("account key"))?;
        Ok(Self { seed, pair })
    }

    /// The seed, for the device's keychain only. It never leaves a device except sealed: in a linking grant to the
    /// person's own new device or in the backup under the recovery code.
    pub fn seed(&self) -> &[u8; 32] {
        &self.seed
    }

    /// The public half everyone checks certificates with.
    pub fn public(&self) -> AccountPublic {
        let mut key = [0u8; PUBLIC_KEY_BYTES];
        key.copy_from_slice(self.pair.public_key().as_ref());
        AccountPublic(key)
    }

    /// A signature for another part of Zeyt (the storage, `zeyt-drive`): only labels that start with `zeyt-drive-`, so
    /// nothing signed this way passes for a certificate, a revocation or anything else this crate signs.
    pub fn sign_external(&self, label: &str, body: &[u8]) -> Result<[u8; SIGNATURE_BYTES]> {
        if !label.starts_with(EXTERNAL_PREFIX) || label.as_bytes().contains(&0) {
            return Err(KeyError::Invalid("label"));
        }
        Ok(self.sign(label, body))
    }

    pub(crate) fn sign(&self, label: &str, body: &[u8]) -> [u8; SIGNATURE_BYTES] {
        let mut out = [0u8; SIGNATURE_BYTES];
        out.copy_from_slice(self.pair.sign(&signed(label, body)).as_ref());
        out
    }
}

/// The account's public key: what a group's roster pins.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AccountPublic([u8; PUBLIC_KEY_BYTES]);

impl AccountPublic {
    /// A public key from its 32 bytes. Whether it is a valid point shows on the first verification.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        Ok(Self(
            bytes
                .try_into()
                .map_err(|_| KeyError::Invalid("account public key"))?,
        ))
    }

    /// Its 32 bytes.
    pub fn as_bytes(&self) -> &[u8; PUBLIC_KEY_BYTES] {
        &self.0
    }

    /// Checks a signature made by [`AccountSecret::sign_external`].
    pub fn verify_external(&self, label: &str, body: &[u8], signature: &[u8]) -> Result<()> {
        if !label.starts_with(EXTERNAL_PREFIX) || label.as_bytes().contains(&0) {
            return Err(KeyError::Invalid("label"));
        }
        self.verify(label, body, signature)
    }

    pub(crate) fn verify(&self, label: &str, body: &[u8], signature: &[u8]) -> Result<()> {
        UnparsedPublicKey::new(&ED25519, &self.0)
            .verify(&signed(label, body), signature)
            .map_err(|_| KeyError::BadSignature)
    }
}

/// What a signature covers: the label keeps a signature of one kind from passing for another.
fn signed(label: &str, body: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(label.len() + 1 + body.len());
    message.extend_from_slice(label.as_bytes());
    message.push(0);
    message.extend_from_slice(body);
    message
}
