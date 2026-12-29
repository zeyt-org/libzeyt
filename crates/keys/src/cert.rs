// SPDX-License-Identifier: Apache-2.0
//! Device certificates and revocations.
//!
//! ```text
//! certificate = 1 (format) | account id (short) | account key version (u32) | account key (32) | device id (16)
//!             | signature key (32) | kind (u8) | agent mode (u8) | created at (u64, Unix seconds) | signature (64)
//! revocation = 1 (format) | account id (short) | account key version (u32) | account key (32) | device id (16)
//!             | revoked at (u64) | signature (64)
//! ```
//!
//! The signature is the account key's over `label | 0x00 | everything before it`, with the labels
//! `zeyt-device-cert-v1` and `zeyt-device-revoke-v1`. A parsed structure has been checked against the account key it
//! names; whether that key is the person's is the caller's question ([`DeviceCert::check`]): the group roster pins it.

use crate::account::{AccountPublic, AccountSecret};
use crate::wire::{self, Reader, Writer};
use crate::{DEVICE_ID_BYTES, KeyError, PUBLIC_KEY_BYTES, Result, SIGNATURE_BYTES};

const FORMAT: u8 = 1;
const CERT_LABEL: &str = "zeyt-device-cert-v1";
const REVOKE_LABEL: &str = "zeyt-device-revoke-v1";

/// What a device is: group members see it, not the device's name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeviceKind {
    /// A phone or a computer: holds the account key and approves new devices.
    Full,
    /// A browser: no account key, approves nothing.
    Web,
    /// An AI agent, added only to the folders it is given.
    Agent(AgentMode),
}

/// Where an agent's keys and model run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AgentMode {
    /// On a computer of the company: the data stays there.
    Local,
    /// On a server: the folders it is given are not end-to-end encrypted against that server.
    Cloud,
}

impl DeviceKind {
    fn to_bytes(self) -> [u8; 2] {
        match self {
            Self::Full => [1, 0],
            Self::Web => [2, 0],
            Self::Agent(AgentMode::Local) => [3, 1],
            Self::Agent(AgentMode::Cloud) => [3, 2],
        }
    }

    fn from_bytes(kind: u8, mode: u8) -> Option<Self> {
        Some(match (kind, mode) {
            (1, 0) => Self::Full,
            (2, 0) => Self::Web,
            (3, 1) => Self::Agent(AgentMode::Local),
            (3, 2) => Self::Agent(AgentMode::Cloud),
            _ => return None,
        })
    }

    /// Whether this kind of device keeps the account key.
    pub fn holds_account_key(self) -> bool {
        self == Self::Full
    }
}

/// What a certificate says, before it is signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceCertFields {
    /// The account the device belongs to.
    pub account_id: String,
    /// The version of the account key `accounts` keeps; a new account key starts a new version.
    pub account_key_version: u32,
    /// The device's id.
    pub device_id: [u8; DEVICE_ID_BYTES],
    /// The device's MLS signature key (Ed25519).
    pub signature_key: [u8; PUBLIC_KEY_BYTES],
    /// What the device is.
    pub kind: DeviceKind,
    /// When it was issued, Unix seconds.
    pub created_at: u64,
}

/// A device's certificate: the account key's word that this signature key is one of the account's devices.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceCert {
    fields: DeviceCertFields,
    account_key: AccountPublic,
    bytes: Vec<u8>,
}

impl DeviceCert {
    /// Signs a certificate with the account key.
    pub fn issue(account: &AccountSecret, fields: DeviceCertFields) -> Result<Self> {
        let account_key = account.public();
        let body = cert_body(&fields, &account_key)?;
        let signature = account.sign(CERT_LABEL, &body);
        let mut bytes = body;
        bytes.extend_from_slice(&signature);
        Ok(Self {
            fields,
            account_key,
            bytes,
        })
    }

    /// Reads a certificate and checks its signature against the account key it names.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        const WHAT: &str = "device certificate";
        let mut reader = Reader::new(bytes, WHAT);
        if reader.u8()? != FORMAT {
            return Err(KeyError::Malformed(WHAT));
        }
        let account_id = wire::read_account_id(&mut reader)?;
        let account_key_version = reader.u32()?;
        let account_key = AccountPublic::from_bytes(&reader.array::<PUBLIC_KEY_BYTES>()?)?;
        let device_id = reader.array()?;
        let signature_key = reader.array()?;
        let (kind, mode) = (reader.u8()?, reader.u8()?);
        let kind = DeviceKind::from_bytes(kind, mode).ok_or(KeyError::Malformed(WHAT))?;
        let created_at = reader.u64()?;
        let body_length = bytes.len() - reader.rest().len();
        let signature = reader.array::<SIGNATURE_BYTES>()?;
        reader.end()?;
        account_key.verify(CERT_LABEL, &bytes[..body_length], &signature)?;
        Ok(Self {
            fields: DeviceCertFields {
                account_id,
                account_key_version,
                device_id,
                signature_key,
                kind,
                created_at,
            },
            account_key,
            bytes: bytes.to_vec(),
        })
    }

    /// Checks that the certificate belongs to `account_id` and was signed by the key the roster pins for it.
    pub fn check(&self, account_id: &str, pinned: &AccountPublic) -> Result<()> {
        if self.fields.account_id != account_id {
            return Err(KeyError::Mismatch("account"));
        }
        if !crate::same(self.account_key.as_bytes(), pinned.as_bytes()) {
            return Err(KeyError::Mismatch("account key"));
        }
        Ok(())
    }

    /// What the certificate says.
    pub fn fields(&self) -> &DeviceCertFields {
        &self.fields
    }

    /// The account key that signed it.
    pub fn account_key(&self) -> &AccountPublic {
        &self.account_key
    }

    /// The signed bytes, as the MLS leaf carries them (extension `zeyt_device_cert`).
    pub fn to_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Whether `revocation` withdraws this certificate: the same account, key and device.
    pub fn is_revoked_by(&self, revocation: &Revocation) -> bool {
        revocation.account_id == self.fields.account_id
            && revocation.device_id == self.fields.device_id
            && revocation.account_key == self.account_key
    }
}

fn cert_body(fields: &DeviceCertFields, account_key: &AccountPublic) -> Result<Vec<u8>> {
    let account_id = wire::account_id(&fields.account_id)?;
    Ok(Writer::new()
        .u8(FORMAT)
        .short(account_id)
        .u32(fields.account_key_version)
        .bytes(account_key.as_bytes())
        .bytes(&fields.device_id)
        .bytes(&fields.signature_key)
        .bytes(&fields.kind.to_bytes())
        .u64(fields.created_at)
        .finish())
}

/// The account key's word that a device is no longer one of the account's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Revocation {
    account_id: String,
    account_key_version: u32,
    account_key: AccountPublic,
    device_id: [u8; DEVICE_ID_BYTES],
    revoked_at: u64,
    bytes: Vec<u8>,
}

impl Revocation {
    /// Signs the revocation of `device_id` with the account key.
    pub fn issue(
        account: &AccountSecret,
        account_id: &str,
        account_key_version: u32,
        device_id: [u8; DEVICE_ID_BYTES],
        revoked_at: u64,
    ) -> Result<Self> {
        let account_key = account.public();
        let body = Writer::new()
            .u8(FORMAT)
            .short(wire::account_id(account_id)?)
            .u32(account_key_version)
            .bytes(account_key.as_bytes())
            .bytes(&device_id)
            .u64(revoked_at)
            .finish();
        let signature = account.sign(REVOKE_LABEL, &body);
        let mut bytes = body;
        bytes.extend_from_slice(&signature);
        Ok(Self {
            account_id: account_id.to_owned(),
            account_key_version,
            account_key,
            device_id,
            revoked_at,
            bytes,
        })
    }

    /// Reads a revocation and checks its signature against the account key it names.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        const WHAT: &str = "revocation";
        let mut reader = Reader::new(bytes, WHAT);
        if reader.u8()? != FORMAT {
            return Err(KeyError::Malformed(WHAT));
        }
        let account_id = wire::read_account_id(&mut reader)?;
        let account_key_version = reader.u32()?;
        let account_key = AccountPublic::from_bytes(&reader.array::<PUBLIC_KEY_BYTES>()?)?;
        let device_id = reader.array()?;
        let revoked_at = reader.u64()?;
        let body_length = bytes.len() - reader.rest().len();
        let signature = reader.array::<SIGNATURE_BYTES>()?;
        reader.end()?;
        account_key.verify(REVOKE_LABEL, &bytes[..body_length], &signature)?;
        Ok(Self {
            account_id,
            account_key_version,
            account_key,
            device_id,
            revoked_at,
            bytes: bytes.to_vec(),
        })
    }

    /// The account whose device it is.
    pub fn account_id(&self) -> &str {
        &self.account_id
    }

    /// The version of the key that signed it.
    pub fn account_key_version(&self) -> u32 {
        self.account_key_version
    }

    /// The key that signed it.
    pub fn account_key(&self) -> &AccountPublic {
        &self.account_key
    }

    /// The revoked device.
    pub fn device_id(&self) -> &[u8; DEVICE_ID_BYTES] {
        &self.device_id
    }

    /// When, Unix seconds.
    pub fn revoked_at(&self) -> u64 {
        self.revoked_at
    }

    /// The signed bytes.
    pub fn to_bytes(&self) -> &[u8] {
        &self.bytes
    }
}
