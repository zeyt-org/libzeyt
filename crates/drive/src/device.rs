// SPDX-License-Identifier: Apache-2.0
//! A device's storage keys: Ed25519 to sign what it writes and X25519 (HPKE) to receive the person's key.
//! They are not the MLS keys of chats. The account key certifies them in a [`DeviceRecord`], so any device of the person
//! checks who wrote a node with the account key it already trusts.
//!
//! ```text
//! record = 1 | account id (short) | device id (16) | signing key (32) | HPKE key (32) | signature (64)
//! ```

use hpke::kem::X25519HkdfSha256;
use hpke::{Kem as _, Serializable as _};
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair as _, UnparsedPublicKey};
use zeroize::Zeroizing;
use zeyt_keys::{AccountPublic, AccountSecret, DEVICE_ID_BYTES};

use crate::wire::{Reader, Writer, account_id};
use crate::{DriveError, Result};

pub(crate) type Kem = X25519HkdfSha256;

const FORMAT: u8 = 1;
const RECORD_LABEL: &str = "zeyt-drive-device-v1";
const SIGN_INFO: &[u8] = b"zeyt-drive-device-sign-v1";
const HPKE_INFO: &[u8] = b"zeyt-drive-device-hpke-v1";
const REMOVAL_LABEL: &str = "zeyt-drive-removal-v1";
/// The labels another crate may sign with the device's storage key: Zeyt Docs' records.
const EXTERNAL_PREFIX: &str = "zeyt-doc-";

/// A device's private storage keys, made from one 32-byte seed the device keeps in its keychain.
pub struct DeviceKeys {
    seed: Zeroizing<[u8; 32]>,
    sign: Ed25519KeyPair,
    hpke: <Kem as hpke::Kem>::PrivateKey,
    public: DevicePublic,
}

impl std::fmt::Debug for DeviceKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceKeys").field("public", &self.public).finish_non_exhaustive()
    }
}

/// A device's public storage keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DevicePublic {
    /// Ed25519, checks what the device signs.
    pub signing: [u8; 32],
    /// X25519, what copies of the person's key are sealed for.
    pub hpke: [u8; 32],
}

impl DeviceKeys {
    /// New keys for this device.
    pub fn generate() -> Result<Self> {
        Self::from_seed(crate::random::<32>()?.as_ref())
    }

    /// The keys from their seed.
    pub fn from_seed(seed: &[u8]) -> Result<Self> {
        let seed: [u8; 32] = seed.try_into().map_err(|_| DriveError::Invalid("device seed"))?;
        let seed = Zeroizing::new(seed);
        let sign_seed = crate::hkdf(SIGN_INFO, seed.as_ref(), b"")?;
        let sign = Ed25519KeyPair::from_seed_unchecked(sign_seed.as_ref()).map_err(|_| DriveError::Invalid("device seed"))?;
        let hpke_ikm = crate::hkdf(HPKE_INFO, seed.as_ref(), b"")?;
        let (hpke, hpke_public) = Kem::derive_keypair(hpke_ikm.as_ref());
        let mut signing = [0u8; 32];
        signing.copy_from_slice(sign.public_key().as_ref());
        let mut hpke_bytes = [0u8; 32];
        hpke_bytes.copy_from_slice(&hpke_public.to_bytes());
        Ok(Self { seed, sign, hpke, public: DevicePublic { signing, hpke: hpke_bytes } })
    }

    /// The seed, for the device's keychain only.
    pub fn seed(&self) -> &[u8; 32] {
        &self.seed
    }

    /// The public halves.
    pub fn public(&self) -> DevicePublic {
        self.public
    }

    pub(crate) fn sign(&self, label: &str, body: &[u8]) -> [u8; 64] {
        let mut out = [0u8; 64];
        out.copy_from_slice(self.sign.sign(&crate::signed(label, body)).as_ref());
        out
    }

    /// A signature for Zeyt Docs (`zeyt-doc`): only labels that start with `zeyt-doc-`, so nothing
    /// signed this way passes for a node, a file seal or anything else this crate signs.
    pub fn sign_external(&self, label: &str, body: &[u8]) -> Result<[u8; 64]> {
        if !label.starts_with(EXTERNAL_PREFIX) || label.as_bytes().contains(&0) {
            return Err(DriveError::Invalid("label"));
        }
        Ok(self.sign(label, body))
    }

    pub(crate) fn hpke_secret(&self) -> &<Kem as hpke::Kem>::PrivateKey {
        &self.hpke
    }
}

impl DevicePublic {
    pub(crate) fn verify(&self, label: &str, body: &[u8], signature: &[u8]) -> Result<()> {
        UnparsedPublicKey::new(&ED25519, &self.signing)
            .verify(&crate::signed(label, body), signature)
            .map_err(|_| DriveError::BadSignature)
    }

    /// Checks [`DeviceKeys::sign_external`]: the same `zeyt-doc-` labels only.
    pub fn verify_external(&self, label: &str, body: &[u8], signature: &[u8]) -> Result<()> {
        if !label.starts_with(EXTERNAL_PREFIX) || label.as_bytes().contains(&0) {
            return Err(DriveError::Invalid("label"));
        }
        self.verify(label, body, signature)
    }
}

/// A device of the person removed by another one: signed, so that a server restored from a backup that
/// forgot it is reminded, and no record the removed device signs later is believed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceRemoval {
    /// The removed device's author name (`DeviceRecord::author`).
    pub removed: String,
    /// Seconds since 1970, by the clock of the device that removed it.
    pub at: u64,
    /// The remover's Ed25519 signature.
    pub signature: [u8; 64],
}

impl DeviceRemoval {
    /// Signed by the device that removes `removed`.
    pub fn issue(device: &DeviceKeys, account: &str, removed: &str, at: u64) -> Result<Self> {
        let signature = device.sign(REMOVAL_LABEL, &removal_body(account, removed, at)?);
        Ok(Self { removed: removed.into(), at, signature })
    }

    /// Checks the remover's signature; whether the remover is a device of the person is the caller's check.
    pub fn verify(&self, account: &str, remover: &DevicePublic) -> Result<()> {
        remover.verify(REMOVAL_LABEL, &removal_body(account, &self.removed, self.at)?, &self.signature)
    }
}

fn removal_body(account: &str, removed: &str, at: u64) -> Result<Vec<u8>> {
    if removed.is_empty() || removed.len() > 64 {
        return Err(DriveError::Invalid("removed device"));
    }
    Ok(Writer::new().u8(FORMAT).short(account_id(account)?).short(removed.as_bytes()).u64(at).finish())
}

/// The account key's word that a device's storage keys belong to the account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceRecord {
    account_id: String,
    device_id: [u8; DEVICE_ID_BYTES],
    public: DevicePublic,
    bytes: Vec<u8>,
}

impl DeviceRecord {
    /// Signed by a full device with the account key, when the device joins the storage.
    pub fn issue(account: &AccountSecret, account_id: &str, device_id: [u8; DEVICE_ID_BYTES], public: DevicePublic) -> Result<Self> {
        let body = Writer::new()
            .u8(FORMAT)
            .short(account_id_bytes(account_id)?)
            .bytes(&device_id)
            .bytes(&public.signing)
            .bytes(&public.hpke)
            .finish();
        let signature = account.sign_external(RECORD_LABEL, &body).map_err(|_| DriveError::Failed("account signature"))?;
        let bytes = [body.as_slice(), &signature].concat();
        Ok(Self { account_id: account_id.to_owned(), device_id, public, bytes })
    }

    /// Reads a record and checks it is the account's: `account_id` and its pinned key.
    pub fn verify(bytes: &[u8], account_id: &str, account: &AccountPublic) -> Result<Self> {
        let (record, body, signature) = Self::read(bytes, account_id)?;
        account.verify_external(RECORD_LABEL, body, signature).map_err(|_| DriveError::BadSignature)?;
        Ok(record)
    }

    fn read<'a>(bytes: &'a [u8], account_id: &str) -> Result<(Self, &'a [u8], &'a [u8])> {
        const WHAT: &str = "device record";
        if bytes.len() < 64 {
            return Err(DriveError::Malformed(WHAT));
        }
        let (body, signature) = bytes.split_at(bytes.len() - 64);
        let mut reader = Reader::new(body, WHAT);
        if reader.u8()? != FORMAT {
            return Err(DriveError::Malformed(WHAT));
        }
        let id = reader.short()?;
        let device_id = reader.array::<DEVICE_ID_BYTES>()?;
        let signing = reader.array::<32>()?;
        let hpke = reader.array::<32>()?;
        reader.end()?;
        if id != account_id.as_bytes() {
            return Err(DriveError::Mismatch("account"));
        }
        let record = Self { account_id: account_id.to_owned(), device_id, public: DevicePublic { signing, hpke }, bytes: bytes.to_vec() };
        Ok((record, body, signature))
    }

    /// The device's id, as `accounts` lists it.
    pub fn device_id(&self) -> &[u8; DEVICE_ID_BYTES] {
        &self.device_id
    }

    /// Hex of the id: how nodes name their author.
    pub fn author(&self) -> String {
        hex(&self.device_id)
    }

    /// Its public keys.
    pub fn public(&self) -> DevicePublic {
        self.public
    }

    /// The account.
    pub fn account_id(&self) -> &str {
        &self.account_id
    }

    /// The bytes to publish.
    pub fn to_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

fn account_id_bytes(id: &str) -> Result<&[u8]> {
    account_id(id)
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
