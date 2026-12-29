// SPDX-License-Identifier: Apache-2.0
//! Account and device keys for Swift and Kotlin (`zeyt-keys`): the account key, device
//! certificates and revocations, linking a new device by QR or by code, the recovery code and its backup, and the safety
//! number. The apps keep the account key's seed in the Keychain or Keystore and pass it back as an [`AccountKey`].
//! Restoring a backup runs Argon2id over 64 MiB: the apps call it off the main thread.

use std::sync::{Arc, Mutex};

use zeyt_keys::copy::CopyAddress;
use zeyt_keys::link::{self, CodeExchange, CodeKey, CodeSide, LinkQr, LinkRequest};
use zeyt_keys::recovery::{self, BackupContents, PasskeySecret, RecoveryCode};
use zeyt_keys::{
    AccountPublic, AccountSecret, AgentMode, DeviceCert, DeviceCertFields, DeviceKind, KeyError,
    Revocation, SafetyNumber,
};

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum KeysError {
    /// Not this format: cut short, too long, an unknown version or value.
    #[error("{reason}")]
    Malformed { reason: String },
    /// A signature does not match.
    #[error("{reason}")]
    BadSignature { reason: String },
    /// Valid, but another account, device or key than expected.
    #[error("{reason}")]
    Mismatch { reason: String },
    /// A wrong recovery or linking code, or changed data.
    #[error("{reason}")]
    BadCode { reason: String },
    /// A wrong argument.
    #[error("{reason}")]
    Invalid { reason: String },
    /// The random source or a primitive failed.
    #[error("{reason}")]
    Failed { reason: String },
}

impl From<KeyError> for KeysError {
    fn from(error: KeyError) -> Self {
        let reason = error.to_string();
        match error {
            KeyError::Malformed(_) => Self::Malformed { reason },
            KeyError::BadSignature => Self::BadSignature { reason },
            KeyError::Mismatch(_) => Self::Mismatch { reason },
            KeyError::BadCode => Self::BadCode { reason },
            KeyError::Invalid(_) => Self::Invalid { reason },
            KeyError::Failed(_) => Self::Failed { reason },
        }
    }
}

fn invalid(reason: &str) -> KeysError {
    KeysError::Invalid {
        reason: reason.to_owned(),
    }
}

fn array<const N: usize>(bytes: &[u8], what: &str) -> Result<[u8; N], KeysError> {
    bytes
        .try_into()
        .map_err(|_| invalid(&format!("{what} is {N} bytes")))
}

/// What a device is, as members see it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum DeviceKindValue {
    Full,
    Web,
    LocalAgent,
    CloudAgent,
}

impl From<DeviceKind> for DeviceKindValue {
    fn from(kind: DeviceKind) -> Self {
        match kind {
            DeviceKind::Full => Self::Full,
            DeviceKind::Web => Self::Web,
            DeviceKind::Agent(AgentMode::Local) => Self::LocalAgent,
            DeviceKind::Agent(AgentMode::Cloud) => Self::CloudAgent,
        }
    }
}

impl From<DeviceKindValue> for DeviceKind {
    fn from(kind: DeviceKindValue) -> Self {
        match kind {
            DeviceKindValue::Full => Self::Full,
            DeviceKindValue::Web => Self::Web,
            DeviceKindValue::LocalAgent => Self::Agent(AgentMode::Local),
            DeviceKindValue::CloudAgent => Self::Agent(AgentMode::Cloud),
        }
    }
}

/// What a certificate says, and the account key that signed it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DeviceCertInfo {
    pub account_id: String,
    pub account_key_version: u32,
    /// 32 bytes.
    pub account_key: Vec<u8>,
    /// 16 bytes.
    pub device_id: Vec<u8>,
    /// The MLS signature key, 32 bytes.
    pub signature_key: Vec<u8>,
    pub kind: DeviceKindValue,
    /// Unix seconds.
    pub created_at: u64,
}

impl From<&DeviceCert> for DeviceCertInfo {
    fn from(cert: &DeviceCert) -> Self {
        let fields = cert.fields();
        Self {
            account_id: fields.account_id.clone(),
            account_key_version: fields.account_key_version,
            account_key: cert.account_key().as_bytes().to_vec(),
            device_id: fields.device_id.to_vec(),
            signature_key: fields.signature_key.to_vec(),
            kind: fields.kind.into(),
            created_at: fields.created_at,
        }
    }
}

/// What a revocation says.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct RevocationInfo {
    pub account_id: String,
    pub account_key_version: u32,
    pub account_key: Vec<u8>,
    pub device_id: Vec<u8>,
    pub revoked_at: u64,
}

/// The account key on a full device.
#[derive(Debug, uniffi::Object)]
pub struct AccountKey(pub(crate) AccountSecret);

#[uniffi::export]
impl AccountKey {
    /// A new account key, made once by the account's first device.
    #[uniffi::constructor]
    pub fn generate() -> Result<Arc<Self>, KeysError> {
        Ok(Arc::new(Self(AccountSecret::generate()?)))
    }

    /// The key from the seed the Keychain or Keystore keeps.
    #[uniffi::constructor]
    pub fn from_seed(seed: Vec<u8>) -> Result<Arc<Self>, KeysError> {
        Ok(Arc::new(Self(AccountSecret::from_seed(&seed)?)))
    }

    /// The seed, for the Keychain or Keystore only (`ThisDeviceOnly`).
    pub fn seed(&self) -> Vec<u8> {
        self.0.seed().to_vec()
    }

    pub fn public_key(&self) -> Vec<u8> {
        self.0.public().as_bytes().to_vec()
    }

    /// Certifies a device of this account: an agent, or this device itself when the account key is new.
    pub fn issue_cert(
        &self,
        account_id: String,
        account_key_version: u32,
        device_id: Vec<u8>,
        signature_key: Vec<u8>,
        kind: DeviceKindValue,
        created_at: u64,
    ) -> Result<Vec<u8>, KeysError> {
        let cert = DeviceCert::issue(
            &self.0,
            DeviceCertFields {
                account_id,
                account_key_version,
                device_id: array(&device_id, "a device id")?,
                signature_key: array(&signature_key, "a signature key")?,
                kind: kind.into(),
                created_at,
            },
        )?;
        Ok(cert.to_bytes().to_vec())
    }

    /// Where others seal this account's copies of content keys: published in `accounts` beside the
    /// account key.
    pub fn copy_address(
        &self,
        account_id: String,
        account_key_version: u32,
    ) -> Result<Vec<u8>, KeysError> {
        let address = CopyAddress::issue(&self.0, &account_id, account_key_version)?;
        Ok(address.to_bytes().to_vec())
    }

    /// Revokes a device of this account.
    pub fn revoke(
        &self,
        account_id: String,
        account_key_version: u32,
        device_id: Vec<u8>,
        revoked_at: u64,
    ) -> Result<Vec<u8>, KeysError> {
        let revocation = Revocation::issue(
            &self.0,
            &account_id,
            account_key_version,
            array(&device_id, "a device id")?,
            revoked_at,
        )?;
        Ok(revocation.to_bytes().to_vec())
    }
}

/// Reads a certificate and checks its signature against the key it names; whether that key is the person's is
/// [`device_cert_check`]'s question.
#[uniffi::export]
pub fn device_cert_read(cert: Vec<u8>) -> Result<DeviceCertInfo, KeysError> {
    Ok((&DeviceCert::parse(&cert)?).into())
}

/// Reads a certificate and checks it belongs to `account_id` under the pinned account key.
#[uniffi::export]
pub fn device_cert_check(
    cert: Vec<u8>,
    account_id: String,
    pinned_key: Vec<u8>,
) -> Result<DeviceCertInfo, KeysError> {
    let cert = DeviceCert::parse(&cert)?;
    cert.check(&account_id, &AccountPublic::from_bytes(&pinned_key)?)?;
    Ok((&cert).into())
}

#[uniffi::export]
pub fn revocation_read(revocation: Vec<u8>) -> Result<RevocationInfo, KeysError> {
    let revocation = Revocation::parse(&revocation)?;
    Ok(RevocationInfo {
        account_id: revocation.account_id().to_owned(),
        account_key_version: revocation.account_key_version(),
        account_key: revocation.account_key().as_bytes().to_vec(),
        device_id: revocation.device_id().to_vec(),
        revoked_at: revocation.revoked_at(),
    })
}

/// The safety number of two accounts: 60 digits and the QR to show.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SafetyNumberValue {
    pub digits: String,
    pub qr: Vec<u8>,
    /// What the QR code shows: `ZEYTSAFE1-` and base32 of `qr`.
    pub qr_text: String,
}

#[uniffi::export]
pub fn safety_number(
    my_id: String,
    my_key: Vec<u8>,
    their_id: String,
    their_key: Vec<u8>,
) -> Result<SafetyNumberValue, KeysError> {
    let number = SafetyNumber::new(
        &my_id,
        &AccountPublic::from_bytes(&my_key)?,
        &their_id,
        &AccountPublic::from_bytes(&their_key)?,
    )?;
    Ok(SafetyNumberValue {
        digits: number.digits().to_owned(),
        qr: number.qr().to_vec(),
        qr_text: number.qr_text(),
    })
}

/// Whether the QR scanned from the other person's screen is this number. An unreadable QR is an error.
#[uniffi::export]
pub fn safety_number_matches(
    my_id: String,
    my_key: Vec<u8>,
    their_id: String,
    their_key: Vec<u8>,
    scanned: Vec<u8>,
) -> Result<bool, KeysError> {
    let number = SafetyNumber::new(
        &my_id,
        &AccountPublic::from_bytes(&my_key)?,
        &their_id,
        &AccountPublic::from_bytes(&their_key)?,
    )?;
    Ok(number.matches_qr(&scanned)?)
}

/// [`safety_number_matches`] for the scanned QR's text.
#[uniffi::export]
pub fn safety_number_matches_text(
    my_id: String,
    my_key: Vec<u8>,
    their_id: String,
    their_key: Vec<u8>,
    scanned: String,
) -> Result<bool, KeysError> {
    let number = SafetyNumber::new(
        &my_id,
        &AccountPublic::from_bytes(&my_key)?,
        &their_id,
        &AccountPublic::from_bytes(&their_key)?,
    )?;
    Ok(number.matches_qr_text(&scanned)?)
}

/// What a linked device receives.
#[derive(Debug, uniffi::Record)]
pub struct LinkedDevice {
    pub cert: Vec<u8>,
    /// The account key, for a full device.
    pub account: Option<Arc<AccountKey>>,
}

/// The new device's side of a link: shows the QR, puts the request on the relay, opens the grant.
#[derive(Debug, uniffi::Object)]
pub struct LinkOffer(link::LinkOffer);

#[uniffi::export]
impl LinkOffer {
    /// `kind` is `Full` or `Web`: agents are certified by their owner, not linked.
    #[uniffi::constructor]
    pub fn new(
        device_id: Vec<u8>,
        signature_key: Vec<u8>,
        kind: DeviceKindValue,
    ) -> Result<Arc<Self>, KeysError> {
        Ok(Arc::new(Self(link::LinkOffer::new(LinkRequest {
            device_id: array(&device_id, "a device id")?,
            signature_key: array(&signature_key, "a signature key")?,
            kind: kind.into(),
        })?)))
    }

    /// The text of the QR code.
    pub fn qr_text(&self) -> String {
        self.0.qr().to_text()
    }

    /// The link's id, which the relay keys the request and the grant by.
    pub fn link_id(&self) -> Vec<u8> {
        self.0.qr().link_id().to_vec()
    }

    /// What to put on the relay.
    pub fn request(&self) -> Vec<u8> {
        self.0.request_bytes().to_vec()
    }

    /// Opens the grant and checks it certifies this device for the account it signed in to.
    pub fn accept(&self, sealed: Vec<u8>, account_id: String) -> Result<LinkedDevice, KeysError> {
        let linked = self.0.accept(&sealed, &account_id)?;
        Ok(LinkedDevice {
            cert: linked.cert.to_bytes().to_vec(),
            account: linked.account.map(|account| Arc::new(AccountKey(account))),
        })
    }
}

/// The old device's side: checks the relay's request against the scanned QR and seals the grant.
#[uniffi::export]
pub fn link_approve(
    qr_text: String,
    request: Vec<u8>,
    account: Arc<AccountKey>,
    account_id: String,
    account_key_version: u32,
    now: u64,
) -> Result<Vec<u8>, KeysError> {
    let qr = LinkQr::parse_text(&qr_text)?;
    Ok(link::approve(
        &qr,
        &request,
        &account.0,
        &account_id,
        account_key_version,
        now,
    )?)
}

/// The link id a scanned QR names, so the old device can fetch its request from the relay. An unreadable QR is an error.
#[uniffi::export]
pub fn link_qr_id(qr_text: String) -> Result<Vec<u8>, KeysError> {
    Ok(LinkQr::parse_text(&qr_text)?.link_id().to_vec())
}

/// What a link request asks for, so the old device can say «Войти на …?» with the right kind.
#[uniffi::export]
pub fn link_request_kind(request: Vec<u8>) -> Result<DeviceKindValue, KeysError> {
    Ok(LinkRequest::parse(&request)?.kind.into())
}

/// A fresh 8-digit code for the old device to show.
#[uniffi::export]
pub fn link_code() -> Result<String, KeysError> {
    Ok(link::link_code()?)
}

/// A fresh 6-digit code for the approving device to show when a new device signs in after the password.
#[uniffi::export]
pub fn sign_in_code() -> Result<String, KeysError> {
    Ok(link::sign_in_code()?)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum LinkCodeSide {
    Approver,
    NewDevice,
}

/// One side of the code exchange: send [`LinkCodeExchange::message`], then [`LinkCodeExchange::finish`] with the
/// other side's once.
#[derive(Debug, uniffi::Object)]
pub struct LinkCodeExchange {
    state: Mutex<Option<CodeExchange>>,
    message: Vec<u8>,
}

#[uniffi::export]
impl LinkCodeExchange {
    #[uniffi::constructor]
    pub fn new(
        code: String,
        session_id: Vec<u8>,
        side: LinkCodeSide,
    ) -> Result<Arc<Self>, KeysError> {
        let side = match side {
            LinkCodeSide::Approver => CodeSide::Approver,
            LinkCodeSide::NewDevice => CodeSide::NewDevice,
        };
        let (state, message) = CodeExchange::start(&code, &session_id, side)?;
        Ok(Arc::new(Self {
            state: Mutex::new(Some(state)),
            message,
        }))
    }

    pub fn message(&self) -> Vec<u8> {
        self.message.clone()
    }

    /// Once: a second call is [`KeysError::Invalid`].
    pub fn finish(&self, peer: Vec<u8>) -> Result<Arc<LinkCodeKey>, KeysError> {
        let state = self
            .state
            .lock()
            .map_err(|_| KeysError::Failed {
                reason: "the exchange is poisoned".to_owned(),
            })?
            .take()
            .ok_or_else(|| invalid("the exchange is finished"))?;
        Ok(Arc::new(LinkCodeKey(state.finish(&peer)?)))
    }
}

/// The key both devices agree on when the codes match.
#[derive(Debug, uniffi::Object)]
pub struct LinkCodeKey(CodeKey);

#[uniffi::export]
impl LinkCodeKey {
    /// The new device seals its QR for the old one.
    pub fn seal_qr(&self, offer: Arc<LinkOffer>) -> Result<Vec<u8>, KeysError> {
        Ok(self.0.seal_qr(offer.0.qr())?)
    }

    /// The old device opens it into the QR text [`link_approve`] takes; [`KeysError::BadCode`] if the codes differed.
    pub fn open_qr(&self, sealed: Vec<u8>) -> Result<String, KeysError> {
        Ok(self.0.open_qr(&sealed)?.to_text())
    }
}

/// A new recovery code to show once: `ABCD-EFGH-…`.
#[uniffi::export]
pub fn recovery_code_generate() -> Result<String, KeysError> {
    Ok(RecoveryCode::generate()?.to_text().to_string())
}

/// The typed code in the form [`recovery_code_generate`] shows, or [`KeysError::BadCode`] if it cannot be a code.
#[uniffi::export]
pub fn recovery_code_normalize(code: String) -> Result<String, KeysError> {
    Ok(RecoveryCode::parse(&code)?.to_text().to_string())
}

/// A person whose key this person verified.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct VerifiedPerson {
    pub account_id: String,
    pub account_key: Vec<u8>,
}

/// What a backup restores.
#[derive(Debug, uniffi::Record)]
pub struct RestoredAccount {
    pub account: Arc<AccountKey>,
    pub account_key_version: u32,
    pub verified: Vec<VerifiedPerson>,
}

/// What a backup keeps, from the app's side of the boundary.
fn contents_of(
    account_id: String,
    account_key_version: u32,
    account: &AccountKey,
    verified: Vec<VerifiedPerson>,
) -> Result<BackupContents, KeysError> {
    let verified = verified
        .into_iter()
        .map(|person| {
            Ok((
                person.account_id,
                AccountPublic::from_bytes(&person.account_key)?,
            ))
        })
        .collect::<Result<Vec<_>, KeyError>>()?;
    Ok(BackupContents {
        account_id,
        account_key_version,
        account: AccountSecret::from_seed(account.0.seed())?,
        verified,
    })
}

fn restored(contents: BackupContents) -> RestoredAccount {
    RestoredAccount {
        account: Arc::new(AccountKey(contents.account)),
        account_key_version: contents.account_key_version,
        verified: contents
            .verified
            .into_iter()
            .map(|(account_id, key)| VerifiedPerson {
                account_id,
                account_key: key.as_bytes().to_vec(),
            })
            .collect(),
    }
}

/// Seals the backup `accounts` keeps (Argon2id over 64 MiB: off the main thread).
#[uniffi::export]
pub fn backup_seal(
    code: String,
    account_id: String,
    account_key_version: u32,
    account: Arc<AccountKey>,
    verified: Vec<VerifiedPerson>,
) -> Result<Vec<u8>, KeysError> {
    let code = RecoveryCode::parse(&code)?;
    let contents = contents_of(account_id, account_key_version, &account, verified)?;
    Ok(recovery::seal_backup(&code, &contents)?)
}

/// Opens the backup of `account_id` with the typed code (Argon2id: off the main thread).
#[uniffi::export]
pub fn backup_restore(
    code: String,
    backup: Vec<u8>,
    account_id: String,
) -> Result<RestoredAccount, KeysError> {
    let contents = recovery::open_backup(&RecoveryCode::parse(&code)?, &backup, &account_id)?;
    Ok(restored(contents))
}

/// Seals the copy a passkey opens: `secret` is the 32 bytes its PRF extension answered.
#[uniffi::export]
pub fn backup_seal_passkey(
    secret: Vec<u8>,
    account_id: String,
    account_key_version: u32,
    account: Arc<AccountKey>,
    verified: Vec<VerifiedPerson>,
) -> Result<Vec<u8>, KeysError> {
    let secret = PasskeySecret::from_bytes(&secret)?;
    let contents = contents_of(account_id, account_key_version, &account, verified)?;
    Ok(recovery::seal_backup_passkey(&secret, &contents)?)
}

/// Opens the passkey's copy of `account_id`; [`KeysError::BadCode`] when it is another passkey's or was changed.
#[uniffi::export]
pub fn backup_restore_passkey(
    secret: Vec<u8>,
    backup: Vec<u8>,
    account_id: String,
) -> Result<RestoredAccount, KeysError> {
    let secret = PasskeySecret::from_bytes(&secret)?;
    Ok(restored(recovery::open_backup_passkey(&secret, &backup, &account_id)?))
}
