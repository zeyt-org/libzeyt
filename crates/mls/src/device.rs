// SPDX-License-Identifier: Apache-2.0
//! This device's MLS identity — its signature key, its certificate — and the database that keeps it and its groups.

use std::path::Path;

use openmls::prelude::tls_codec::Serialize as _;
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_libcrux_crypto::CryptoProvider as Crypto;
use openmls_traits::storage::StorageProvider as _;
use openmls_traits::types::SignatureScheme;
use rusqlite::{Connection, OptionalExtension as _, Transaction, TransactionBehavior, params};
use zeyt_keys::{DEVICE_ID_BYTES, DeviceCert};

use crate::revoked::Revocations;
use crate::storage::{self, Provider, opening, sql};
use crate::{CIPHERSUITE, DEVICE_CERT_EXTENSION, MlsError, ROSTER_EXTENSION, Result, Roster, mls};
use zeyt_mls_rules::policy;

/// A device's MLS signature key, made before its certificate: the certificate names its public half.
#[derive(Debug)]
pub struct DeviceSigner(pub(crate) SignatureKeyPair);

impl DeviceSigner {
    /// A new Ed25519 signature key.
    pub fn generate() -> Result<Self> {
        Ok(Self(
            SignatureKeyPair::new(SignatureScheme::ED25519)
                .map_err(|_| MlsError::Failed("signature key"))?,
        ))
    }

    /// The public half, which the certificate names.
    pub fn public_key(&self) -> [u8; 32] {
        let mut key = [0u8; 32];
        let public = self.0.to_public_vec();
        let length = public.len().min(32);
        key[..length].copy_from_slice(&public[..length]);
        key
    }
}

/// This device and its database. Not shared between threads: the app keeps one per process and serializes calls; the
/// iOS notification extension opens its own on the same file, and SQLite's locks keep the two apart.
pub struct Device {
    connection: Connection,
    crypto: Crypto,
    pub(crate) signer: SignatureKeyPair,
    pub(crate) cert: DeviceCert,
    pub(crate) server_key: Vec<u8>,
    pub(crate) revoked: Vec<(String, [u8; DEVICE_ID_BYTES])>,
    /// When each of `revoked` was, Unix seconds; 0 if unknown (revoked for all time).
    revoked_at: Vec<u64>,
    /// The revocations themselves, as they were signed; none for the rows made before they were kept.
    pub(crate) revocations: Revocations,
}

impl std::fmt::Debug for Device {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Device")
            .field("cert", &self.cert.fields())
            .finish_non_exhaustive()
    }
}

/// The device's signature key. `SignatureKeyPair::read` makes any failure a missing key, so the storage is asked itself:
/// only a key that is not there or is not one is damage, a file that cannot be read now is not a damaged one.
fn read_signer(provider: &Provider<'_>, public: &[u8]) -> Result<SignatureKeyPair> {
    let id = SignatureKeyPair::from_raw(SignatureScheme::ED25519, Vec::new(), public.to_vec()).id();
    match provider.storage().signature_key_pair(&id) {
        Ok(Some(signer)) => Ok(signer),
        Ok(None) => Err(MlsError::Damaged("the signature key is missing".to_owned())),
        Err(
            rusqlite::Error::FromSqlConversionFailure(..) | rusqlite::Error::InvalidColumnType(..),
        ) => Err(MlsError::Damaged("the signature key".to_owned())),
        Err(error) => Err(opening(error)),
    }
}

/// How long a key package is valid: ten years, and from two days ago for a phone whose clock is behind. Every member's MLS
/// checks the date against its own clock when it reads the commit that used the package, and one who read it later could
/// never go on with the group. How long a package is handed out is for `accounts` to say (the server's code `keys`).
fn key_package_lifetime() -> Lifetime {
    const DAY: u64 = 24 * 60 * 60;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    Lifetime::init(now.saturating_sub(2 * DAY), now + 3650 * DAY)
}

impl Device {
    /// Makes the device's database at `path`, encrypted with `storage_key` (32 bytes from the Keychain or Keystore),
    /// with its signer and the certificate issued for it. `server_key` is the server's external-sender key the app
    /// ships with. A database that already holds a device is refused.
    pub fn create(
        path: &Path,
        storage_key: &[u8],
        signer: DeviceSigner,
        cert: &[u8],
        server_key: &[u8],
    ) -> Result<Self> {
        Self::create_with(path, storage_key, &mut Some(signer), cert, server_key)
    }

    /// [`Device::create`] that takes the signer only when the device is made: after a failure it is still in
    /// `signer`, to try again with. The certificate was issued for this very key and may not be had a second time
    /// (an old device's grant), so the key must not go with a database that could not be written.
    pub fn create_with(
        path: &Path,
        storage_key: &[u8],
        signer: &mut Option<DeviceSigner>,
        cert: &[u8],
        server_key: &[u8],
    ) -> Result<Self> {
        let cert =
            DeviceCert::parse(cert).map_err(|_| MlsError::Malformed("device certificate"))?;
        let Some(given) = signer.as_ref() else {
            return Err(MlsError::State("the signer went into a device"));
        };
        if cert.fields().signature_key != given.public_key() {
            return Err(MlsError::Mismatch("certificate of another key"));
        }
        if server_key.len() != 32 {
            return Err(MlsError::Invalid("server key"));
        }
        let connection = storage::open(path, storage_key)?;
        let crypto = crypto()?;
        let Some(taken) = signer.take() else {
            return Err(MlsError::State("the signer went into a device"));
        };
        let device = Self {
            connection,
            crypto,
            signer: taken.0,
            cert,
            server_key: server_key.to_vec(),
            revoked: Vec::new(),
            revoked_at: Vec::new(),
            revocations: Revocations::default(),
        };
        let stored = device.transact(|provider| {
            let exists: Option<i64> = provider
                .sql()
                .query_row("SELECT id FROM zeyt_device", [], |row| row.get(0))
                .optional()
                .map_err(sql)?;
            if exists.is_some() {
                return Err(MlsError::State("the database already holds a device"));
            }
            device.signer.store(provider.storage()).map_err(mls)?;
            provider
                .sql()
                .execute(
                    "INSERT INTO zeyt_device (id, cert, signer_public, server_key) VALUES (1, ?1, ?2, ?3)",
                    params![
                        device.cert.to_bytes(),
                        device.signer.to_public_vec(),
                        device.server_key
                    ],
                )
                .map_err(sql)?;
            Ok(())
        });
        if let Err(error) = stored {
            *signer = Some(DeviceSigner(device.signer));
            return Err(error);
        }
        Ok(device)
    }

    /// Opens the device's database. [`MlsError::WrongStorageKey`] if the key is not this file's,
    /// [`MlsError::Damaged`] if what a device cannot be without is broken or missing in it.
    pub fn open(path: &Path, storage_key: &[u8]) -> Result<Self> {
        let connection = storage::open(path, storage_key)?;
        let (cert, signer_public, server_key): (Vec<u8>, Vec<u8>, Vec<u8>) = connection
            .query_row(
                "SELECT cert, signer_public, server_key FROM zeyt_device WHERE id = 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(opening)?
            .ok_or(MlsError::Damaged("no device".to_owned()))?;
        let cert = DeviceCert::parse(&cert)
            .map_err(|_| MlsError::Damaged("the certificate".to_owned()))?;
        let crypto = crypto()?;
        let signer = {
            let provider = Provider::new(&crypto, &connection);
            read_signer(&provider, &signer_public)?
        };
        let revoked = {
            let mut statement = connection
                .prepare("SELECT account_id, device_id, revoked_at FROM zeyt_revoked")
                .map_err(opening)?;
            let rows = statement
                .query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, Vec<u8>>(1)?,
                        row.get::<_, i64>(2)?,
                    ))
                })
                .map_err(opening)?;
            let mut revoked = Vec::new();
            let mut times = Vec::new();
            for row in rows {
                let (account, device, at) = row.map_err(opening)?;
                let device: [u8; DEVICE_ID_BYTES] = device
                    .try_into()
                    .map_err(|_| MlsError::Damaged("a stored device id".to_owned()))?;
                revoked.push((account, device));
                times.push(u64::try_from(at).unwrap_or(0));
            }
            (revoked, times)
        };
        let (revoked, revoked_at) = revoked;
        let mut revocations = Revocations::default();
        {
            let mut statement = connection
                .prepare("SELECT revocation FROM zeyt_revocations")
                .map_err(opening)?;
            let rows = statement
                .query_map([], |row| row.get::<_, Vec<u8>>(0))
                .map_err(opening)?;
            for row in rows {
                let revocation = zeyt_keys::Revocation::parse(&row.map_err(opening)?)
                    .map_err(|_| MlsError::Damaged("a stored revocation".to_owned()))?;
                revocations.add(revocation);
            }
        }
        Ok(Self {
            connection,
            crypto,
            signer,
            cert,
            server_key,
            revoked,
            revoked_at,
            revocations,
        })
    }

    /// Runs `work` in one transaction of the database: everything it writes lands together, or nothing does.
    pub(crate) fn transact<T>(&self, work: impl FnOnce(&Provider<'_>) -> Result<T>) -> Result<T> {
        // It takes the write lock first. One that began by reading could not write once another connection had: SQLite
        // refuses that at once, without the wait (`storage::open`).
        let behavior = TransactionBehavior::Immediate;
        let transaction = Transaction::new_unchecked(&self.connection, behavior).map_err(sql)?;
        let out = {
            let provider = Provider::new(&self.crypto, &transaction);
            work(&provider)?
        };
        transaction.commit().map_err(sql)?;
        Ok(out)
    }

    /// Reads without writing.
    pub(crate) fn read<T>(&self, work: impl FnOnce(&Provider<'_>) -> Result<T>) -> Result<T> {
        work(&Provider::new(&self.crypto, &self.connection))
    }

    /// The certificate this device joins groups with.
    pub fn cert(&self) -> &DeviceCert {
        &self.cert
    }

    /// The ids of the groups this device keeps, for [`crate::Group::load`].
    pub fn groups(&self) -> Result<Vec<Vec<u8>>> {
        let mut statement = self
            .connection
            .prepare("SELECT group_id FROM zeyt_groups ORDER BY group_id")
            .map_err(sql)?;
        let rows = statement
            .query_map([], |row| row.get::<_, Vec<u8>>(0))
            .map_err(sql)?;
        rows.collect::<Result<_, _>>().map_err(sql)
    }

    /// A revocation this device has seen (from `accounts`): it adds that device to no group from now on. While a revoked
    /// device of its own account is in a group, it seals and hands on nothing there ([`Group::ring_to_hand_on`]), and
    /// its next commit removes that device. It still reads the group on, whatever the device did before: every member
    /// takes the same commits. For its own account a revocation must be signed by the
    /// very account key that certifies this device: else whoever relays revocations could have it remove the others.
    pub fn note_revoked(&mut self, revocation: &[u8]) -> Result<()> {
        let revocation = zeyt_keys::Revocation::parse(revocation)
            .map_err(|_| MlsError::Malformed("revocation"))?;
        if revocation.account_id() == self.cert.fields().account_id
            && revocation.account_key() != self.cert.account_key()
        {
            return Err(MlsError::Mismatch("a revocation by another account key"));
        }
        let entry = (revocation.account_id().to_owned(), *revocation.device_id());
        let known = self.revoked.iter().position(|seen| *seen == entry);
        // The earliest revocation counts; a row from before times were kept (0) takes the first one it is given.
        // A revocation names the account key that signed it and is not checked against a pinned one here, so whoever
        // relays revocations can make a device look revoked earlier than it was — and only that: a later or a forged
        // one never pushes a real revocation's time forward. It costs readers a refused message, which the relay
        // could as well not deliver; it never makes a revoked device's message pass.
        let at = match known.map(|index| self.revoked_at[index]) {
            None => revocation.revoked_at(),
            // Never allow a later revocation (or a peer revocation signed by an untrusted key) to push a 0 ("for all
            // time") revocation forward.
            Some(0) => 0,
            Some(seen) => seen.min(revocation.revoked_at()),
        };
        let stored = i64::try_from(at).map_err(|_| MlsError::Malformed("revocation"))?;
        let keeps = self.revocations.lacks(&revocation);
        self.transact(|provider| {
            provider
                .sql()
                .execute(
                    "INSERT INTO zeyt_revoked (account_id, device_id, revoked_at) VALUES (?1, ?2, ?3)
                     ON CONFLICT (account_id, device_id) DO UPDATE SET revoked_at = excluded.revoked_at",
                    params![entry.0, entry.1.to_vec(), stored],
                )
                .map_err(sql)?;
            if keeps {
                let key = revocation.account_key().as_bytes().to_vec();
                provider
                    .sql()
                    .execute(
                        "INSERT INTO zeyt_revocations (account_id, device_id, account_key, revocation)
                         VALUES (?1, ?2, ?3, ?4)
                         ON CONFLICT (account_id, device_id, account_key)
                         DO UPDATE SET revocation = excluded.revocation",
                        params![entry.0, entry.1.to_vec(), key, revocation.to_bytes()],
                    )
                    .map_err(sql)?;
            }
            Ok(())
        })?;
        self.revocations.add(revocation);
        match known {
            Some(index) => self.revoked_at[index] = at,
            None => {
                self.revoked.push(entry);
                self.revoked_at.push(at);
            }
        }
        Ok(())
    }

    /// How many devices of its account this device knows to be revoked. It only grows.
    pub(crate) fn own_revocations(&self) -> u64 {
        let own = &self.cert.fields().account_id;
        self.revoked.iter().filter(|(of, _)| of == own).count() as u64
    }

    /// Checks a leaf this device is about to bring into a group: it adds no device it knows to be revoked (by the
    /// account key that certified the device). What others have added is not judged by that ([`policy::check_commit`]).
    pub(crate) fn check_new_leaf(&self, leaf: &LeafNode, roster: &Roster) -> Result<DeviceCert> {
        let cert = policy::check_leaf(leaf, roster)?;
        if self.revoked_at_cert(&cert).is_some() {
            return Err(MlsError::Refused("a revoked device"));
        }
        Ok(cert)
    }

    /// When `cert`'s device was revoked, verified against the exact account key that certified it (falling back to the
    /// legacy `zeyt_revoked` table only for this device's own account, where `note_revoked` already checks the key).
    pub(crate) fn revoked_at_cert(&self, cert: &DeviceCert) -> Option<u64> {
        let keyed = self.revocations.of(cert);
        if cert.fields().account_id == self.cert.fields().account_id
            && cert.account_key() == self.cert.account_key()
        {
            let legacy = self.revoked_at(&cert.fields().account_id, &cert.fields().device_id);
            [keyed, legacy].into_iter().flatten().min()
        } else {
            keyed
        }
    }

    /// When this device learned `device_id` of `account_id` was revoked, Unix seconds (0: for all time); `None` if
    /// it was not.
    pub(crate) fn revoked_at(
        &self,
        account_id: &str,
        device_id: &[u8; DEVICE_ID_BYTES],
    ) -> Option<u64> {
        self.revoked
            .iter()
            .position(|(account, device)| account == account_id && device == device_id)
            .map(|index| self.revoked_at[index])
    }

    /// Revoked devices of `account_id` known to this device whose revocations were signed by a key accepted by
    /// `pinned`, sorted by `device_id` with the earliest `revoked_at` per device.
    pub(crate) fn revoked_devices_for(
        &self,
        account_id: &str,
        pinned: impl Fn(&zeyt_keys::AccountPublic) -> bool,
    ) -> Vec<([u8; DEVICE_ID_BYTES], u64)> {
        let mut by_device: std::collections::BTreeMap<[u8; DEVICE_ID_BYTES], u64> =
            std::collections::BTreeMap::new();
        for rev in self.revocations.iter() {
            if rev.account_id() == account_id && pinned(rev.account_key()) {
                let at = rev.revoked_at();
                by_device
                    .entry(*rev.device_id())
                    .and_modify(|seen| *seen = (*seen).min(at))
                    .or_insert(at);
            }
        }
        if account_id == self.cert.fields().account_id && pinned(self.cert.account_key()) {
            for ((account, id), &at) in self.revoked.iter().zip(self.revoked_at.iter()) {
                if account == account_id {
                    by_device
                        .entry(*id)
                        .and_modify(|seen| *seen = (*seen).min(at))
                        .or_insert(at);
                }
            }
        }
        by_device.into_iter().collect()
    }

    /// Signs with the device's MLS signature key.
    pub(crate) fn sign(&self, message: &[u8]) -> Result<[u8; zeyt_keys::SIGNATURE_BYTES]> {
        use openmls_traits::signatures::Signer as _;
        self.signer
            .sign(message)
            .map_err(|_| MlsError::Failed("signature"))?
            .try_into()
            .map_err(|_| MlsError::Failed("signature"))
    }

    /// A key package for `accounts` to hand out: someone adds this device to a group with it. Its private keys stay
    /// in the database until a welcome uses them.
    pub fn key_package(&self, last_resort: bool) -> Result<Vec<u8>> {
        self.key_package_with(last_resort, None, capabilities())
    }

    /// For tests only: a key package of an app of before, valid for 84 days.
    #[cfg(feature = "forge")]
    #[doc(hidden)]
    pub fn key_package_of_84_days(&self, last_resort: bool) -> Result<Vec<u8>> {
        self.key_package_with(last_resort, Some(Lifetime::default()), capabilities())
    }

    /// For tests only: a key package that stops being valid `seconds` from now, as one made long ago would have.
    #[cfg(feature = "forge")]
    #[doc(hidden)]
    pub fn key_package_expiring(&self, seconds: u64) -> Result<Vec<u8>> {
        self.key_package_with(false, Some(Lifetime::new(seconds)), capabilities())
    }

    /// For tests only: a key package as a build before group chats made it — its leaf does not list their rules
    /// ([`zeyt_mls_rules::GROUP_V1_EXTENSION`]). `accounts` still held such packages of updated phones.
    #[cfg(feature = "forge")]
    #[doc(hidden)]
    pub fn key_package_before_groups(&self) -> Result<Vec<u8>> {
        let now = capabilities();
        let listed: Vec<ExtensionType> = now
            .extensions()
            .iter()
            .copied()
            .filter(|one| *one != ExtensionType::Unknown(zeyt_mls_rules::GROUP_V1_EXTENSION))
            .collect();
        let earlier = Capabilities::new(
            None,
            Some(&[CIPHERSUITE]),
            Some(&listed),
            None,
            Some(&[CredentialType::Basic]),
        );
        self.key_package_with(false, None, earlier)
    }

    /// For tests only: this device's signature over `message`, for what a changed client could sign.
    #[cfg(feature = "forge")]
    #[doc(hidden)]
    pub fn forge_signature(&self, message: &[u8]) -> Result<Vec<u8>> {
        Ok(self.sign(message)?.to_vec())
    }

    fn key_package_with(
        &self,
        last_resort: bool,
        lifetime: Option<Lifetime>,
        capabilities: Capabilities,
    ) -> Result<Vec<u8>> {
        self.transact(|provider| {
            let mut builder = KeyPackage::builder()
                .leaf_node_capabilities(capabilities)
                .leaf_node_extensions(self.leaf_extensions()?);
            if last_resort {
                builder = builder.mark_as_last_resort();
            }
            builder = builder.key_package_lifetime(lifetime.unwrap_or_else(key_package_lifetime));
            let bundle = builder
                .build(CIPHERSUITE, provider, &self.signer, self.credential())
                .map_err(mls)?;
            MlsMessageOut::from(bundle.key_package().clone())
                .tls_serialize_detached()
                .map_err(mls)
        })
    }

    pub(crate) fn credential(&self) -> CredentialWithKey {
        CredentialWithKey {
            credential: BasicCredential::new(self.cert.fields().device_id.to_vec()).into(),
            signature_key: self.signer.to_public_vec().into(),
        }
    }

    pub(crate) fn leaf_extensions(&self) -> Result<Extensions<LeafNode>> {
        Extensions::single(Extension::Unknown(
            DEVICE_CERT_EXTENSION,
            UnknownExtension(self.cert.to_bytes().to_vec()),
        ))
        .map_err(mls)
    }
}

/// What every leaf supports: Zeyt's two extensions on top of MLS's defaults.
/// OpenMLS's cryptography on this device, its random bits from a DRBG the system seeds.
fn crypto() -> Result<Crypto> {
    Crypto::new().map_err(|_| MlsError::State("no randomness from the system"))
}

pub(crate) fn capabilities() -> Capabilities {
    Capabilities::new(
        None,
        Some(&[CIPHERSUITE]),
        Some(&[
            ExtensionType::Unknown(DEVICE_CERT_EXTENSION),
            ExtensionType::Unknown(ROSTER_EXTENSION),
            // This build reads and writes the records of protected chats in their first format.
            ExtensionType::Unknown(zeyt_mls_rules::CONTENT_V1_EXTENSION),
            // ...and keeps the rules of group chats.
            ExtensionType::Unknown(zeyt_mls_rules::GROUP_V1_EXTENSION),
            ExtensionType::ExternalSenders,
            ExtensionType::RequiredCapabilities,
            // A last-resort key package carries this extension; a leaf that does not list it fails MLS validation.
            ExtensionType::LastResort,
        ]),
        None,
        Some(&[CredentialType::Basic]),
    )
}
