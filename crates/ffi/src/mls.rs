// SPDX-License-Identifier: Apache-2.0
//! Zeyt's MLS groups for Swift and Kotlin (`zeyt-mls`): the device and its SQLCipher
//! database, groups, their membership changes, incoming messages checked by the protocol's rules, and the content ring.
//!
//! Every call reads or writes the database: the apps make them off the main thread. A group holds its device; calls on
//! one device are serialized (the device's lock, then the group's), so the app may call from several threads.

use std::sync::{Arc, Mutex, MutexGuard};

use zeyt_keys::DEVICE_ID_BYTES;
use zeyt_keys::copy::{CopyAddress, CopySecret};
use zeyt_mls::{
    Device, DeviceSigner, Group, Incoming, KeyCopy, MlsError as Failure, OpenedRecord, Outgoing,
    Purpose, RecordKind, Restored, Role, Roster, RosterEntry, UnsentKind, Zeroizing,
};

use crate::keys::AccountKey;

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum GroupError {
    /// Bytes that are not what they claim.
    #[error("{reason}")]
    Malformed { reason: String },
    /// A change the protocol's rules do not allow: the group stays where it was.
    #[error("{reason}")]
    Refused { reason: String },
    /// Valid, but not for this group, epoch, device or ring version.
    #[error("{reason}")]
    Mismatch { reason: String },
    /// Content or a ring this device has no keys for.
    #[error("{reason}")]
    Undecryptable { reason: String },
    /// A record that opened but whose author is not who the server says: «Не удалось проверить сообщение».
    #[error("{reason}")]
    Unverified { reason: String },
    /// A wrong argument.
    #[error("{reason}")]
    Invalid { reason: String },
    /// Not now: a commit is pending, no ring yet, the group was deleted.
    #[error("{reason}")]
    NotNow { reason: String },
    /// MLS itself refused or failed.
    #[error("{reason}")]
    Protocol { reason: String },
    /// The database failed.
    #[error("{reason}")]
    Storage { reason: String },
    /// The storage key does not open this database.
    #[error("{reason}")]
    WrongStorageKey { reason: String },
    /// The random source or a primitive failed.
    #[error("{reason}")]
    Failed { reason: String },
    /// The device's database is broken and will never open again; only opening it says so. One that is busy or cannot be read
    /// now is `Storage`.
    #[error("{reason}")]
    Damaged { reason: String },
}

impl From<Failure> for GroupError {
    fn from(error: Failure) -> Self {
        let reason = error.to_string();
        match error {
            Failure::Malformed(_) => Self::Malformed { reason },
            Failure::Refused(_) => Self::Refused { reason },
            Failure::Mismatch(_) => Self::Mismatch { reason },
            Failure::Undecryptable => Self::Undecryptable { reason },
            Failure::Unverified(_) => Self::Unverified { reason },
            Failure::Invalid(_) => Self::Invalid { reason },
            Failure::State(_) => Self::NotNow { reason },
            Failure::Mls(_) => Self::Protocol { reason },
            Failure::Storage(_) => Self::Storage { reason },
            Failure::WrongStorageKey => Self::WrongStorageKey { reason },
            Failure::Damaged(_) => Self::Damaged { reason },
            Failure::Failed(_) => Self::Failed { reason },
        }
    }
}

fn poisoned() -> GroupError {
    GroupError::Failed {
        reason: "a lock is poisoned".to_owned(),
    }
}

fn device_id(bytes: &[u8]) -> Result<[u8; DEVICE_ID_BYTES], GroupError> {
    bytes.try_into().map_err(|_| GroupError::Invalid {
        reason: format!("a device id is {DEVICE_ID_BYTES} bytes"),
    })
}

/// A role in a group's roster.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum RoleValue {
    Owner,
    Admin,
    Member,
}

impl From<Role> for RoleValue {
    fn from(role: Role) -> Self {
        match role {
            Role::Owner => Self::Owner,
            Role::Admin => Self::Admin,
            Role::Member => Self::Member,
        }
    }
}

impl From<RoleValue> for Role {
    fn from(role: RoleValue) -> Self {
        match role {
            RoleValue::Owner => Self::Owner,
            RoleValue::Admin => Self::Admin,
            RoleValue::Member => Self::Member,
        }
    }
}

/// What one commit changed in a group chat's people: its author as MLS checked them (`None`: a device that joined by
/// itself), who came in, who left, and whose role changed to what. The apps word their service lines from it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct RosterChangeValue {
    pub author: Option<String>,
    pub joined: Vec<String>,
    pub left: Vec<String>,
    pub roles: Vec<RoleChangeValue>,
    /// Who began to take the ownership over from an owner with no device left in the group.
    #[uniffi(default = None)]
    pub succession_begun: Option<String>,
    /// Who was to take it over, once that was called off.
    #[uniffi(default = None)]
    pub succession_off: Option<String>,
}

/// An account's new role.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct RoleChangeValue {
    pub account_id: String,
    pub role: RoleValue,
}

impl From<zeyt_mls::RosterChange> for RosterChangeValue {
    fn from(change: zeyt_mls::RosterChange) -> Self {
        Self {
            author: change.author,
            joined: change.joined,
            left: change.left,
            succession_begun: change.succession_begun,
            succession_off: change.succession_off,
            roles: change
                .roles
                .into_iter()
                .map(|(account_id, role)| RoleChangeValue {
                    account_id,
                    role: role.into(),
                })
                .collect(),
        }
    }
}

/// An account of a group's roster.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct RosterEntryValue {
    pub account_id: String,
    pub account_key_version: u32,
    /// 32 bytes: compare with the key the app pinned for this person.
    pub account_key: Vec<u8>,
    pub role: RoleValue,
    /// In a group chat, the number the account joined with; 0 elsewhere. Ignored when adding people: the roster gives it.
    #[uniffi(default = 0)]
    pub joined: u32,
}

impl TryFrom<RosterEntryValue> for RosterEntry {
    type Error = GroupError;

    fn try_from(value: RosterEntryValue) -> Result<Self, GroupError> {
        Ok(Self::new(
            value.account_id,
            value.account_key_version,
            account_key(&value.account_key)?,
            value.role.into(),
        ))
    }
}

fn account_key(bytes: &[u8]) -> Result<zeyt_keys::AccountPublic, GroupError> {
    zeyt_keys::AccountPublic::from_bytes(bytes).map_err(|_| GroupError::Invalid {
        reason: "an account key is 32 bytes".to_owned(),
    })
}

/// What a group is for: it never changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum PurposeValue {
    /// A shared space with owners and admins.
    Folder,
    /// A personal chat: exactly two accounts, for life.
    Conversation,
    /// An account's own group of its devices.
    Own,
    /// A group chat: owners and admins add and remove people.
    Group,
}

/// A key an account had before in this group: what its devices signed then still verifies.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PreviousKeyValue {
    pub account_id: String,
    pub account_key_version: u32,
    pub account_key: Vec<u8>,
}

/// A group's roster: its purpose, its accounts, the keys they had before and the agents it admits.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct RosterValue {
    pub purpose: PurposeValue,
    pub accounts: Vec<RosterEntryValue>,
    pub previous_keys: Vec<PreviousKeyValue>,
    pub agents: Vec<Vec<u8>>,
    /// In a group chat, the accounts that left (role `member`): what their devices signed here still verifies.
    pub formers: Vec<RosterEntryValue>,
    /// In a group chat whose owner is being replaced: the account that takes over.
    #[uniffi(default = None)]
    pub successor: Option<String>,
}

/// The kind of a chat's sealed record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum RecordKindValue {
    /// A message or an edit; the entry id is the bytes of its `client_message_id`.
    Message,
    /// The text of a message's notification; the same entry id.
    Notice,
    /// A person's reactions on a message; the entry id is 16 random bytes sent with the block.
    Reaction,
    /// A draft, in the account's own group; the entry id is 16 random bytes sent with the block.
    Draft,
    /// A group chat's name, description and photo; the entry id is 16 random bytes sent with the block.
    Profile,
    /// A personal name and note for another person, in the account's own group; conversation 0, the entry id 16 random
    /// bytes sent with the block.
    Contact,
}

impl From<RecordKindValue> for RecordKind {
    fn from(kind: RecordKindValue) -> Self {
        match kind {
            RecordKindValue::Message => Self::Message,
            RecordKindValue::Notice => Self::Notice,
            RecordKindValue::Reaction => Self::Reaction,
            RecordKindValue::Draft => Self::Draft,
            RecordKindValue::Profile => Self::Profile,
            RecordKindValue::Contact => Self::Contact,
        }
    }
}

/// A record sealed with a version of the ring.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SealedRecord {
    pub ring_version: u32,
    pub block: Vec<u8>,
}

/// The key that opens the notices of one ring version, and nothing else.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct NoticeKey {
    pub ring_version: u32,
    /// 32 bytes.
    pub key: Vec<u8>,
}

/// Without the key: what is printed ends up in logs.
impl std::fmt::Debug for NoticeKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NoticeKey")
            .field("ring_version", &self.ring_version)
            .finish_non_exhaustive()
    }
}

/// A revoked device of a chat's author, checked inside [`record_notice_open`] against the signing device certified
/// inside the opened block (`opened.cert.fields().device_id`).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct RevokedDeviceValue {
    /// 16-byte device id.
    pub device_id: Vec<u8>,
    /// Unix seconds when revoked (0: for all time).
    pub revoked_at: u64,
}

/// A record opened and its author checked. `cert` and `signature` go into a report.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct OpenedRecordValue {
    /// An encoded `ZeytContent` (libzeyt/proto/content.proto).
    pub content: Vec<u8>,
    pub ring_version: u32,
    pub device_id: Vec<u8>,
    pub cert: Vec<u8>,
    pub signature: Vec<u8>,
}

impl From<OpenedRecord> for OpenedRecordValue {
    fn from(opened: OpenedRecord) -> Self {
        Self {
            content: opened.content,
            ring_version: opened.ring_version,
            device_id: opened.device_id.to_vec(),
            cert: opened.cert,
            signature: opened.signature,
        }
    }
}

impl From<Roster> for RosterValue {
    fn from(roster: Roster) -> Self {
        Self {
            successor: roster
                .succession()
                .map(|under_way| under_way.successor.clone()),
            purpose: match roster.purpose() {
                Purpose::Folder => PurposeValue::Folder,
                Purpose::Conversation => PurposeValue::Conversation,
                Purpose::Own => PurposeValue::Own,
                Purpose::Group => PurposeValue::Group,
            },
            previous_keys: roster
                .accounts()
                .iter()
                .chain(roster.formers())
                .flat_map(|entry| {
                    entry
                        .previous_keys
                        .iter()
                        .map(|(version, key)| PreviousKeyValue {
                            account_id: entry.account_id.clone(),
                            account_key_version: *version,
                            account_key: key.as_bytes().to_vec(),
                        })
                })
                .collect(),
            accounts: roster
                .accounts()
                .iter()
                .map(|entry| RosterEntryValue {
                    account_id: entry.account_id.clone(),
                    account_key_version: entry.account_key_version,
                    account_key: entry.account_key.as_bytes().to_vec(),
                    role: entry.role.into(),
                    joined: entry.joined,
                })
                .collect(),
            formers: roster
                .formers()
                .iter()
                .map(|entry| RosterEntryValue {
                    account_id: entry.account_id.clone(),
                    account_key_version: entry.account_key_version,
                    account_key: entry.account_key.as_bytes().to_vec(),
                    role: entry.role.into(),
                    joined: entry.joined,
                })
                .collect(),
            agents: roster.agents().iter().map(|agent| agent.to_vec()).collect(),
        }
    }
}

/// A device in a group.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GroupDevice {
    pub account_id: String,
    pub device_id: Vec<u8>,
}

/// What a change sends to the server.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct OutgoingValue {
    /// Empty for a new group, which has no commit.
    pub commit: Vec<u8>,
    pub welcome: Option<Vec<u8>>,
    pub group_info: Vec<u8>,
    pub ring: Option<Vec<u8>>,
}

impl From<Outgoing> for OutgoingValue {
    fn from(out: Outgoing) -> Self {
        Self {
            commit: out.commit,
            welcome: out.welcome,
            group_info: out.group_info,
            ring: out.ring,
        }
    }
}

/// A version of the content ring sealed to an account, for the server to keep.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct KeyCopyValue {
    pub account_id: String,
    pub ring_version: u32,
    pub sealed: Vec<u8>,
}

impl From<KeyCopy> for KeyCopyValue {
    fn from(copy: KeyCopy) -> Self {
        Self {
            account_id: copy.account_id,
            ring_version: copy.ring_version,
            sealed: copy.sealed,
        }
    }
}

/// What the account's copies gave a device without the ring ([`MlsGroup::restore_ring`]).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct RestoredValue {
    /// The whole ring: everything opens, and after `rotate` this device writes. If not, only what `versions` sealed
    /// opens, and nothing is written until a member hands out the ring.
    pub whole: bool,
    pub versions: Vec<u32>,
    pub missing: Vec<u32>,
    /// The versions whose copies name different keys.
    pub conflicting: Vec<u32>,
    /// How many copies were refused.
    pub refused: u32,
    /// How many copies a later build wrote, in a format this one does not read: the app is to be updated.
    pub later: u32,
}

impl From<Restored> for RestoredValue {
    fn from(restored: Restored) -> Self {
        Self {
            whole: restored.whole,
            versions: restored.versions,
            missing: restored.missing,
            conflicting: restored.conflicting,
            refused: restored.refused,
            later: restored.later,
        }
    }
}

/// What the server has not answered yet ([`MlsGroup::unsent`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum UnsentKindValue {
    /// The group itself: `sent` when the server has it, `forget` when it refused.
    Create,
    /// This device's own way in: `sent` when accepted, `forget` when another commit came first or the server refused.
    Join,
    /// A change: `confirm` when accepted, `discard` when another commit came first or the server refused.
    Commit,
}

impl From<UnsentKind> for UnsentKindValue {
    fn from(kind: UnsentKind) -> Self {
        match kind {
            UnsentKind::Create => Self::Create,
            UnsentKind::Join => Self::Join,
            UnsentKind::Commit => Self::Commit,
        }
    }
}

/// A request to send again, byte for byte; its key copies are sealed anew.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct UnsentValue {
    pub kind: UnsentKindValue,
    pub outgoing: OutgoingValue,
}

/// What an incoming message was.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum IncomingValue {
    /// A proposal (the server's removal), kept until someone commits it.
    Proposal,
    /// A commit, checked and merged.
    Commit { epoch: u64, ring_from_author: bool },
    /// Application data.
    Application { data: Vec<u8> },
}

impl From<Incoming> for IncomingValue {
    fn from(incoming: Incoming) -> Self {
        match incoming {
            Incoming::Proposal => Self::Proposal,
            Incoming::Commit {
                epoch,
                ring_from_author,
            } => Self::Commit {
                epoch,
                ring_from_author,
            },
            Incoming::Application(data) => Self::Application { data },
        }
    }
}

/// Content sealed with a version of the ring.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SealedContent {
    pub version: u32,
    pub sealed: Vec<u8>,
}

/// A device's MLS signature key before its certificate exists; the certificate names [`MlsSigner::public_key`].
#[derive(Debug, uniffi::Object)]
pub struct MlsSigner(Mutex<Option<DeviceSigner>>);

#[uniffi::export]
impl MlsSigner {
    #[uniffi::constructor]
    pub fn generate() -> Result<Arc<Self>, GroupError> {
        Ok(Arc::new(Self(Mutex::new(Some(DeviceSigner::generate()?)))))
    }

    pub fn public_key(&self) -> Result<Vec<u8>, GroupError> {
        let signer = self.0.lock().map_err(|_| poisoned())?;
        Ok(signer
            .as_ref()
            .ok_or_else(|| GroupError::NotNow {
                reason: "the signer went into a device".to_owned(),
            })?
            .public_key()
            .to_vec())
    }
}

/// This device and its database.
#[derive(Debug, uniffi::Object)]
pub struct MlsDevice(Mutex<Device>);

impl MlsDevice {
    /// The device, under its lock. A panic under the lock (a dependency's, on input no check foresaw) poisons it, and
    /// must not end MLS for the session. The device is as it was: every operation is one transaction of the database,
    /// which rolled back as the panic unwound, and what the device keeps in memory changes only after its transaction
    /// is through. So the lock is taken all the same.
    pub(crate) fn device(&self) -> Result<MutexGuard<'_, Device>, GroupError> {
        Ok(self.0.lock().unwrap_or_else(|held| {
            self.0.clear_poison();
            held.into_inner()
        }))
    }
}

#[uniffi::export]
impl MlsDevice {
    /// Makes the database at `path` with the signer (used up) and its certificate.
    #[uniffi::constructor]
    pub fn create(
        path: String,
        storage_key: Vec<u8>,
        signer: Arc<MlsSigner>,
        cert: Vec<u8>,
        server_key: Vec<u8>,
    ) -> Result<Arc<Self>, GroupError> {
        let storage_key = Zeroizing::new(storage_key);
        // The signer goes into the device only if the device is made: after a failure the app tries again with it.
        let mut signer = signer.0.lock().map_err(|_| poisoned())?;
        Ok(Arc::new(Self(Mutex::new(Device::create_with(
            path.as_ref(),
            &storage_key,
            &mut signer,
            &cert,
            &server_key,
        )?))))
    }

    #[uniffi::constructor]
    pub fn open(path: String, storage_key: Vec<u8>) -> Result<Arc<Self>, GroupError> {
        let storage_key = Zeroizing::new(storage_key);
        Ok(Arc::new(Self(Mutex::new(Device::open(
            path.as_ref(),
            &storage_key,
        )?))))
    }

    pub fn cert(&self) -> Result<Vec<u8>, GroupError> {
        Ok(self.device()?.cert().to_bytes().to_vec())
    }

    pub fn groups(&self) -> Result<Vec<Vec<u8>>, GroupError> {
        Ok(self.device()?.groups()?)
    }

    pub fn key_package(&self, last_resort: bool) -> Result<Vec<u8>, GroupError> {
        Ok(self.device()?.key_package(last_resort)?)
    }

    pub fn note_revoked(&self, revocation: Vec<u8>) -> Result<(), GroupError> {
        Ok(self.device()?.note_revoked(&revocation)?)
    }
}

/// A group on this device.
#[derive(Debug, uniffi::Object)]
pub struct MlsGroup {
    device: Arc<MlsDevice>,
    group: Mutex<Option<Group>>,
}

/// A group just made or joined by this device, and what goes to the server.
#[derive(Debug, uniffi::Record)]
pub struct GroupStart {
    pub group: Arc<MlsGroup>,
    pub outgoing: OutgoingValue,
}

impl MlsGroup {
    fn wrap(device: Arc<MlsDevice>, group: Group) -> Arc<Self> {
        Arc::new(Self {
            device,
            group: Mutex::new(Some(group)),
        })
    }

    /// Runs `work` with the device's lock, then the group's: the one order every call takes.
    pub(crate) fn with<T>(
        &self,
        work: impl FnOnce(&mut Device, &mut Group) -> Result<T, Failure>,
    ) -> Result<T, GroupError> {
        let mut device = self.device.device()?;
        let mut group = self.group(&device)?;
        let group = group.as_mut().ok_or_else(|| GroupError::NotNow {
            reason: "the group was deleted".to_owned(),
        })?;
        Ok(work(&mut device, group)?)
    }

    /// The group, under its lock, taken after the device's. A panic under the lock leaves the group in memory as far
    /// as the operation got, while its transaction rolled back as the panic unwound: the group is read again from the
    /// database, as after any failed change, before the lock is good again.
    fn group(&self, device: &Device) -> Result<MutexGuard<'_, Option<Group>>, GroupError> {
        match self.group.lock() {
            Ok(group) => Ok(group),
            Err(held) => {
                let mut group = held.into_inner();
                let id = group.as_ref().map(|stale| stale.group_id().to_vec());
                if let Some(id) = id {
                    *group = Some(Group::load(device, &id)?);
                }
                self.group.clear_poison();
                Ok(group)
            }
        }
    }
}

#[uniffi::export]
pub fn mls_group_create(
    device: Arc<MlsDevice>,
    group_id: Vec<u8>,
    owner: RosterEntryValue,
) -> Result<GroupStart, GroupError> {
    let owner = owner.try_into()?;
    let (group, outgoing) = {
        let held = device.device()?;
        Group::create(&held, &group_id, owner)?
    };
    Ok(GroupStart {
        group: MlsGroup::wrap(device, group),
        outgoing: outgoing.into(),
    })
}

/// A new personal chat of this device's account (`me`) and `peer`, both members: the roster
/// never takes anyone else. The peer's devices and this account's other ones join by `addDevices`.
#[uniffi::export]
pub fn mls_group_create_conversation(
    device: Arc<MlsDevice>,
    group_id: Vec<u8>,
    me: RosterEntryValue,
    peer: RosterEntryValue,
) -> Result<GroupStart, GroupError> {
    let (me, peer) = (me.try_into()?, peer.try_into()?);
    let (group, outgoing) = {
        let held = device.device()?;
        Group::create_conversation(&held, &group_id, me, peer)?
    };
    Ok(GroupStart {
        group: MlsGroup::wrap(device, group),
        outgoing: outgoing.into(),
    })
}

/// A new group chat with this device's account as its owner: people come in by
/// `addPeople`, each with a new ring version, and read only what comes after.
#[uniffi::export]
pub fn mls_group_create_group(
    device: Arc<MlsDevice>,
    group_id: Vec<u8>,
    me: RosterEntryValue,
) -> Result<GroupStart, GroupError> {
    let me = me.try_into()?;
    let (group, outgoing) = {
        let held = device.device()?;
        Group::create_group(&held, &group_id, me)?
    };
    Ok(GroupStart {
        group: MlsGroup::wrap(device, group),
        outgoing: outgoing.into(),
    })
}

/// This account's own group of its devices: its ring seals «Заметки» and drafts.
#[uniffi::export]
pub fn mls_group_create_own(
    device: Arc<MlsDevice>,
    group_id: Vec<u8>,
    me: RosterEntryValue,
) -> Result<GroupStart, GroupError> {
    let me = me.try_into()?;
    let (group, outgoing) = {
        let held = device.device()?;
        Group::create_own(&held, &group_id, me)?
    };
    Ok(GroupStart {
        group: MlsGroup::wrap(device, group),
        outgoing: outgoing.into(),
    })
}

/// Opens the text of a notification with the notice key of its ring version alone, and checks its author: what the
/// iOS notification extension and Android push handler do without the chat's ring.
/// `expected_ring_version` is the ring version `notice_key` belongs to; `account_keys` are the keys the chat's roster
/// pins for `author`, now and before; `revoked_devices` are the revoked devices of `author` known to the app, matched
/// against the authenticated `device_id` inside the decrypted block.
#[uniffi::export]
#[allow(clippy::too_many_arguments)]
pub fn record_notice_open(
    notice_key: Vec<u8>,
    expected_ring_version: u32,
    group_id: Vec<u8>,
    conversation_id: i64,
    entry_id: Vec<u8>,
    author: String,
    account_keys: Vec<Vec<u8>>,
    revoked_devices: Vec<RevokedDeviceValue>,
    recorded_at: u64,
    block: Vec<u8>,
) -> Result<OpenedRecordValue, GroupError> {
    let key: [u8; 32] = notice_key
        .as_slice()
        .try_into()
        .map_err(|_| GroupError::Invalid {
            reason: "a notice key is 32 bytes".to_owned(),
        })?;
    if expected_ring_version == 0 {
        return Err(GroupError::Invalid {
            reason: "ring version starts at 1".to_owned(),
        });
    }
    let keys = account_keys
        .iter()
        .map(|key| account_key(key))
        .collect::<Result<Vec<_>, _>>()?;
    let mut revoked = Vec::with_capacity(revoked_devices.len());
    for entry in revoked_devices {
        let id: [u8; zeyt_keys::DEVICE_ID_BYTES] =
            entry
                .device_id
                .try_into()
                .map_err(|_| GroupError::Invalid {
                    reason: "a device id is 16 bytes".to_owned(),
                })?;
        revoked.push((id, entry.revoked_at));
    }
    let block_version = zeyt_content::ring_version_of(&block).map_err(Failure::from)?;
    if block_version != expected_ring_version {
        return Err(GroupError::Mismatch {
            reason: "ring version".to_owned(),
        });
    }
    let place = zeyt_content::Place {
        kind: zeyt_content::Kind::Notice,
        group_id: &group_id,
        conversation_id,
        entry_id: &entry_id,
    };
    let opened = zeyt_content::open(&place, zeyt_content::Secret::NoticeRoot(&key), &block)
        .map_err(Failure::from)?;
    let revoked_at = revoked
        .iter()
        .filter(|(id, _)| *id == opened.cert.fields().device_id)
        .map(|(_, at)| *at)
        .min();
    opened
        .check_author(&author, |key| keys.contains(key), revoked_at, recorded_at)
        .map_err(Failure::from)?;
    Ok(OpenedRecordValue {
        ring_version: opened.ring_version,
        device_id: opened.cert.fields().device_id.to_vec(),
        cert: opened.cert.to_bytes().to_vec(),
        signature: opened.signature.to_vec(),
        content: opened.content,
    })
}

#[uniffi::export]
pub fn mls_group_join_welcome(
    device: Arc<MlsDevice>,
    welcome: Vec<u8>,
    ring: Option<Vec<u8>>,
) -> Result<Arc<MlsGroup>, GroupError> {
    let group = {
        let held = device.device()?;
        Group::join_welcome(&held, &welcome, ring.as_deref())?
    };
    Ok(MlsGroup::wrap(device, group))
}

/// Joins a group chat by a welcome whose ratchet tree the server hands apart;
/// the tree is checked against the tree hash of the welcome's group context.
#[uniffi::export]
pub fn mls_group_join_welcome_with_tree(
    device: Arc<MlsDevice>,
    welcome: Vec<u8>,
    ring: Option<Vec<u8>>,
    ratchet_tree: Vec<u8>,
) -> Result<Arc<MlsGroup>, GroupError> {
    let group = {
        let held = device.device()?;
        Group::join_welcome_with_tree(&held, &welcome, ring.as_deref(), Some(&ratchet_tree))?
    };
    Ok(MlsGroup::wrap(device, group))
}

/// Joins a group chat by itself, with the ratchet tree the server hands apart from its group info.
#[uniffi::export]
pub fn mls_group_join_external_with_tree(
    device: Arc<MlsDevice>,
    group_info: Vec<u8>,
    ratchet_tree: Vec<u8>,
) -> Result<GroupStart, GroupError> {
    let (group, outgoing) = {
        let held = device.device()?;
        Group::join_external_with_tree(&held, &group_info, Some(&ratchet_tree))?
    };
    Ok(GroupStart {
        group: MlsGroup::wrap(device, group),
        outgoing: outgoing.into(),
    })
}

#[uniffi::export]
pub fn mls_group_join_external(
    device: Arc<MlsDevice>,
    group_info: Vec<u8>,
) -> Result<GroupStart, GroupError> {
    let (group, outgoing) = {
        let held = device.device()?;
        Group::join_external(&held, &group_info)?
    };
    Ok(GroupStart {
        group: MlsGroup::wrap(device, group),
        outgoing: outgoing.into(),
    })
}

#[uniffi::export]
pub fn mls_group_load(
    device: Arc<MlsDevice>,
    group_id: Vec<u8>,
) -> Result<Arc<MlsGroup>, GroupError> {
    let group = {
        let held = device.device()?;
        Group::load(&held, &group_id)?
    };
    Ok(MlsGroup::wrap(device, group))
}

#[uniffi::export]
impl MlsGroup {
    pub fn group_id(&self) -> Result<Vec<u8>, GroupError> {
        self.with(|_, group| Ok(group.group_id().to_vec()))
    }

    pub fn epoch(&self) -> Result<u64, GroupError> {
        self.with(|_, group| Ok(group.epoch()))
    }

    pub fn roster(&self) -> Result<RosterValue, GroupError> {
        self.with(|_, group| Ok(group.roster()?.into()))
    }

    /// Whether this device is still in the group: false once a commit took it out. The app then forgets this state and
    /// comes back by a welcome, or by itself when its account is in the roster again.
    pub fn is_active(&self) -> Result<bool, GroupError> {
        self.with(|_, group| Ok(group.is_active()))
    }

    pub fn devices(&self) -> Result<Vec<GroupDevice>, GroupError> {
        self.with(|_, group| {
            Ok(group
                .devices()?
                .into_iter()
                .map(|(account_id, device_id)| GroupDevice {
                    account_id,
                    device_id: device_id.to_vec(),
                })
                .collect())
        })
    }

    pub fn group_info(&self) -> Result<Vec<u8>, GroupError> {
        self.with(|device, group| group.group_info(device))
    }

    pub fn add_people(
        &self,
        people: Vec<RosterEntryValue>,
        key_packages: Vec<Vec<u8>>,
    ) -> Result<OutgoingValue, GroupError> {
        let people = people
            .into_iter()
            .map(RosterEntry::try_from)
            .collect::<Result<Vec<_>, _>>()?;
        self.with(|device, group| Ok(group.add_people(device, people, &key_packages)?.into()))
    }

    pub fn add_devices(&self, key_packages: Vec<Vec<u8>>) -> Result<OutgoingValue, GroupError> {
        self.with(|device, group| Ok(group.add_devices(device, &key_packages)?.into()))
    }

    pub fn admit_agents(&self, device_ids: Vec<Vec<u8>>) -> Result<OutgoingValue, GroupError> {
        let ids = device_ids
            .iter()
            .map(|id| device_id(id))
            .collect::<Result<Vec<_>, _>>()?;
        self.with(|device, group| Ok(group.admit_agents(device, &ids)?.into()))
    }

    pub fn remove_people(&self, account_ids: Vec<String>) -> Result<OutgoingValue, GroupError> {
        let ids: Vec<&str> = account_ids.iter().map(String::as_str).collect();
        self.with(|device, group| Ok(group.remove_people(device, &ids)?.into()))
    }

    pub fn remove_devices(&self, device_ids: Vec<Vec<u8>>) -> Result<OutgoingValue, GroupError> {
        let ids = device_ids
            .iter()
            .map(|id| device_id(id))
            .collect::<Result<Vec<_>, _>>()?;
        self.with(|device, group| Ok(group.remove_devices(device, &ids)?.into()))
    }

    /// In a group chat: makes `account_id` an owner, admin or member. Only the owner hands ownership on, and becomes an
    /// admin with it.
    pub fn set_role(
        &self,
        account_id: String,
        role: RoleValue,
    ) -> Result<OutgoingValue, GroupError> {
        self.with(|device, group| Ok(group.set_role(device, &account_id, role.into())?.into()))
    }

    /// In a group chat with no owner or admin left who has a device in it: whether this account joined first of those
    /// who do, and may make itself an admin (`claimAdmin`).
    pub fn may_claim_admin(&self) -> Result<bool, GroupError> {
        self.with(|device, group| group.may_claim_admin(device))
    }

    /// Makes this account an admin of a group chat nobody manages any more ([`Group::claim_admin`]).
    pub fn claim_admin(&self) -> Result<OutgoingValue, GroupError> {
        self.with(|device, group| Ok(group.claim_admin(device)?.into()))
    }

    /// Whether this account may begin the replacement of a group chat's owner who has no device left in it.
    pub fn may_begin_succession(&self) -> Result<bool, GroupError> {
        self.with(|device, group| group.may_begin_succession(device))
    }

    /// Begins the replacement of the owner by this account ([`Group::begin_succession`]).
    pub fn begin_succession(&self) -> Result<OutgoingValue, GroupError> {
        self.with(|device, group| Ok(group.begin_succession(device)?.into()))
    }

    /// Calls the owner's replacement off ([`Group::cancel_succession`]).
    pub fn cancel_succession(&self) -> Result<OutgoingValue, GroupError> {
        self.with(|device, group| Ok(group.cancel_succession(device)?.into()))
    }

    /// Makes this account the owner once the server's wait is over ([`Group::finish_succession`]).
    pub fn finish_succession(&self) -> Result<OutgoingValue, GroupError> {
        self.with(|device, group| Ok(group.finish_succession(device)?.into()))
    }

    /// Leaves a group chat: proposals to remove every device of this account, for the server to pass on. The last
    /// owner or admin names another first.
    pub fn leave(&self) -> Result<Vec<Vec<u8>>, GroupError> {
        self.with(|device, group| group.leave(device))
    }

    /// Leaves a group chat for good, as the account is being deleted: the only owner or admin too. Once the account is
    /// out of the roster, the member who joined first may become an admin; the server alone never brings that about.
    pub fn leave_for_good(&self) -> Result<Vec<Vec<u8>>, GroupError> {
        self.with(|device, group| group.leave_for_good(device))
    }

    /// `commitPending` that also makes formers of `gone`: accounts the server took out of the group chat, as its member
    /// list says. Only those whose every device leaves in this commit, or that have none, are dropped; an owner or admin
    /// never is on the server's word.
    pub fn commit_pending_dropping(&self, gone: Vec<String>) -> Result<OutgoingValue, GroupError> {
        let gone: Vec<&str> = gone.iter().map(String::as_str).collect();
        self.with(|device, group| Ok(group.commit_pending_dropping(device, &gone)?.into()))
    }

    /// Who of `gone` is still in the group chat's roster with no device left: `commitPendingDropping` drops them, though
    /// nothing else be pending ([`Group::left_behind`]).
    pub fn left_behind(&self, gone: Vec<String>) -> Result<Vec<String>, GroupError> {
        let gone: Vec<&str> = gone.iter().map(String::as_str).collect();
        self.with(|_, group| group.left_behind(&gone))
    }

    pub fn commit_pending(&self) -> Result<OutgoingValue, GroupError> {
        self.with(|device, group| Ok(group.commit_pending(device)?.into()))
    }

    pub fn update(&self) -> Result<OutgoingValue, GroupError> {
        self.with(|device, group| Ok(group.update(device)?.into()))
    }

    /// `update` with a new ring version: a chat's planned refresh.
    pub fn rotate(&self) -> Result<OutgoingValue, GroupError> {
        self.with(|device, group| Ok(group.rotate(device)?.into()))
    }

    /// In a personal chat, after the two compared their safety code: replaces the other person's account key with
    /// their new one and brings in its devices («Поделиться историей»).
    pub fn replace_peer_key(
        &self,
        account_id: String,
        account_key_version: u32,
        account_key: Vec<u8>,
        key_packages: Vec<Vec<u8>>,
    ) -> Result<OutgoingValue, GroupError> {
        let key = self::account_key(&account_key)?;
        self.with(|device, group| {
            Ok(group
                .replace_peer_key(device, &account_id, account_key_version, key, &key_packages)?
                .into())
        })
    }

    /// Seals a record of a chat with the ring's newest version: padded, signed by this device, bound to its place.
    pub fn seal_record(
        &self,
        kind: RecordKindValue,
        conversation_id: i64,
        entry_id: Vec<u8>,
        content: Vec<u8>,
    ) -> Result<SealedRecord, GroupError> {
        self.with(|device, group| {
            let (ring_version, block) =
                group.seal_record(device, kind.into(), conversation_id, &entry_id, &content)?;
            Ok(SealedRecord {
                ring_version,
                block,
            })
        })
    }

    /// Opens a record the server gave as written by `author` and recorded at `recorded_at` (Unix seconds), and checks
    /// its author. `Mismatch`: this device lacks the ring version (install the epoch's ring and try again);
    /// `Undecryptable`: not a block of this place; `Unverified`: its author is someone else.
    pub fn open_record(
        &self,
        kind: RecordKindValue,
        conversation_id: i64,
        entry_id: Vec<u8>,
        author: String,
        recorded_at: u64,
        block: Vec<u8>,
    ) -> Result<OpenedRecordValue, GroupError> {
        self.with(|device, group| {
            Ok(group
                .open_record(
                    device,
                    kind.into(),
                    conversation_id,
                    &entry_id,
                    &author,
                    recorded_at,
                    &block,
                )?
                .into())
        })
    }

    /// The notice keys of the ring versions a new message may still be sealed with (made since a device was last
    /// removed), oldest first: what the app keeps where its notification extension reads, replacing what it kept
    /// before, and `recordNoticeOpen` takes. Empty: the app removes what it kept.
    pub fn notice_keys(&self) -> Result<Vec<NoticeKey>, GroupError> {
        self.with(|_, group| {
            Ok(group
                .notice_keys()?
                .into_iter()
                .map(|(ring_version, key)| NoticeKey {
                    ring_version,
                    key: key.to_vec(),
                })
                .collect())
        })
    }

    /// Revoked devices of `account_id` known to this device and signed by a key this group's roster pins for
    /// `account_id`, kept alongside `noticeKeys` so `recordNoticeOpen` checks revocations against the signing device
    /// inside the opened block.
    pub fn revoked_devices(&self, account_id: String) -> Result<Vec<RevokedDeviceValue>, GroupError> {
        self.with(|device, group| {
            Ok(group
                .revoked_devices(device, &account_id)?
                .into_iter()
                .map(|(device_id, revoked_at)| RevokedDeviceValue {
                    device_id: device_id.to_vec(),
                    revoked_at,
                })
                .collect())
        })
    }

    /// The request this group waits for an answer to. It is kept with the change it belongs to, so a lost answer or a
    /// crash leaves it here: send it again as it is. Only an answer ends it; without one the change may have been
    /// accepted, and dropping it would lose the group. Until then nothing else changes and the log is not read.
    pub fn unsent(&self) -> Result<Option<UnsentValue>, GroupError> {
        self.with(|_, group| {
            Ok(group.unsent().map(|unsent| UnsentValue {
                kind: unsent.kind.into(),
                outgoing: unsent.outgoing.into(),
            }))
        })
    }

    /// What `unsent` waits with, without the bytes.
    pub fn unsent_kind(&self) -> Result<Option<UnsentKindValue>, GroupError> {
        self.with(|_, group| Ok(group.unsent_kind().map(Into::into)))
    }

    /// The server has this new group, or let this device in.
    pub fn sent(&self) -> Result<(), GroupError> {
        self.with(|device, group| group.sent(device))
    }

    /// Before the app asks the server for the group's log; `caughtUp` takes it once the log was read to its end. After
    /// a revocation of one of the account's devices nothing is sealed or handed on until then (`NotNow`).
    pub fn catching_up(&self) -> Result<u64, GroupError> {
        self.with(|device, group| Ok(group.catching_up(device)))
    }

    /// The log was asked for after `catchingUp` gave `known`, and read to its end. Whether the ring may be handed on
    /// again only now.
    pub fn caught_up(&self, known: u64) -> Result<bool, GroupError> {
        self.with(|device, group| group.caught_up(device, known))
    }

    /// Whether the group waits for a commit this device can make with `commitPending`: proposed removals, a revoked
    /// device of this account, a restored ring without a new version.
    pub fn owes_commit(&self) -> Result<bool, GroupError> {
        self.with(|device, group| group.owes_commit(device))
    }

    /// The newest version of the ring this device has; 0 without one.
    pub fn ring_version(&self) -> Result<u32, GroupError> {
        self.with(|_, group| Ok(group.ring_version()))
    }

    /// Seals every version of the ring after `after` to the accounts of `addresses`. Call it with a
    /// change pending and `after: ringVersion`, and send the copies with the commit: the server stores both or
    /// neither, and only then `confirm`. A new group sends those of its first version (`after: 0`) the same way.
    pub fn key_copies(
        &self,
        addresses: Vec<Vec<u8>>,
        after: u32,
    ) -> Result<Vec<KeyCopyValue>, GroupError> {
        // An address that does not parse gets no copy, like one the roster does not pin: whoever published it goes
        // without their own copy, and everyone else still gets theirs.
        let addresses: Vec<CopyAddress> = addresses
            .iter()
            .filter_map(|address| CopyAddress::parse(address).ok())
            .collect();
        self.with(|device, group| {
            let copies = group.key_copies(device, &addresses, after)?;
            Ok(copies.into_iter().map(Into::into).collect())
        })
    }

    /// Puts the ring together from this account's copies, on a device that joined by itself and has none: `copies` are
    /// all the server keeps of this group for the account, `newest` the number it gives for the group's last version.
    /// Restored keys only open; with the whole ring, `rotate` (with its copies) comes before anything is written.
    pub fn restore_ring(
        &self,
        account: Arc<AccountKey>,
        copies: Vec<Vec<u8>>,
        newest: u32,
    ) -> Result<RestoredValue, GroupError> {
        self.with(|device, group| {
            let fields = device.cert().fields();
            if account.0.public() != *device.cert().account_key() {
                return Err(Failure::Mismatch("the account key of another device"));
            }
            let secret = CopySecret::of(&account.0, &fields.account_id, fields.account_key_version)
                .map_err(|_| Failure::Failed("the copy key"))?;
            let restored = group.restore_ring(device, &secret, &copies, newest)?;
            Ok(restored.into())
        })
    }

    /// The versions of the ring this device has whose very key another device of this account signed into the
    /// account's copy; `copies` are what the server keeps of this group for the account. Only looks, changes nothing.
    /// What was written with such a version was written by someone who knew a key this account's own device had.
    pub fn vouched_versions(
        &self,
        account: Arc<AccountKey>,
        copies: Vec<Vec<u8>>,
    ) -> Result<Vec<u32>, GroupError> {
        self.with(|device, group| {
            let secret = crate::past::own_secret(device, &account)?;
            group.vouched_versions(device, &secret, &copies)
        })
    }

    /// The server accepted this device's pending commit.
    pub fn confirm(&self) -> Result<(), GroupError> {
        self.with(|device, group| group.confirm(device))
    }

    /// What the last commit merged on this device changed in a group chat's people, and whose it was; `None` when it
    /// changed nothing of them. Read right after `confirm` or `process`.
    pub fn last_change(&self) -> Result<Option<RosterChangeValue>, GroupError> {
        self.with(|_, group| Ok(group.last_change().map(Into::into)))
    }

    /// The server refused it: another commit came first.
    pub fn discard(&self) -> Result<(), GroupError> {
        self.with(|device, group| group.discard(device))
    }

    pub fn process(&self, message: Vec<u8>) -> Result<IncomingValue, GroupError> {
        self.with(|device, group| Ok(group.process(device, &message)?.into()))
    }

    pub fn install_ring(&self, sealed: Vec<u8>) -> Result<(), GroupError> {
        self.with(|device, group| group.install_ring(device, &sealed))
    }

    pub fn seal_ring(&self) -> Result<Vec<u8>, GroupError> {
        self.with(|device, group| group.seal_ring(device))
    }

    pub fn seal_content(
        &self,
        entry_id: Vec<u8>,
        plaintext: Vec<u8>,
    ) -> Result<SealedContent, GroupError> {
        self.with(|device, group| {
            let (version, sealed) = group.seal_content(device, &entry_id, &plaintext)?;
            Ok(SealedContent { version, sealed })
        })
    }

    pub fn open_content(
        &self,
        entry_id: Vec<u8>,
        version: u32,
        sealed: Vec<u8>,
    ) -> Result<Vec<u8>, GroupError> {
        self.with(|_, group| group.open_content(&entry_id, version, &sealed))
    }

    pub fn send(&self, plaintext: Vec<u8>) -> Result<Vec<u8>, GroupError> {
        self.with(|device, group| group.send(device, &plaintext))
    }

    /// Forgets the group on this device (it left or was removed); the object is unusable afterwards. If that fails,
    /// the group is still on the device and the object goes on with it.
    pub fn forget(&self) -> Result<(), GroupError> {
        let device = self.device.device()?;
        let mut group = self.group(&device)?;
        group
            .as_mut()
            .ok_or_else(|| GroupError::NotNow {
                reason: "the group was deleted".to_owned(),
            })?
            .delete(&device)?;
        *group = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
            .collect()
    }

    const STORAGE_KEY: [u8; 32] = [0x5a; 32];

    /// A place for one test's database, as the apps name it.
    fn database(name: &str) -> String {
        let dir = std::env::temp_dir().join(format!("zeyt-ffi-mls-tests-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("a directory");
        dir.join(name).to_str().expect("a path").to_owned()
    }

    /// A signer, and the certificate of a device of "alice" issued for it.
    fn certified(account: &zeyt_keys::AccountSecret) -> (Arc<MlsSigner>, Vec<u8>) {
        let signer = MlsSigner::generate().expect("a signer");
        let signature_key = signer.public_key().expect("its public key");
        let cert = zeyt_keys::DeviceCert::issue(
            account,
            zeyt_keys::DeviceCertFields {
                account_id: "alice".to_owned(),
                account_key_version: 1,
                device_id: [1; 16],
                signature_key: signature_key.try_into().expect("32 bytes"),
                kind: zeyt_keys::DeviceKind::Full,
                created_at: 0,
            },
        )
        .expect("a certificate");
        (signer, cert.to_bytes().to_vec())
    }

    /// The server's external-sender key: any Ed25519 public key.
    fn server_key() -> Vec<u8> {
        let key = MlsSigner::generate().expect("a key");
        key.public_key().expect("its public key")
    }

    /// Alice's device at `path` with her own group on it, not yet sent to the server.
    fn own_group(path: &str) -> (Arc<MlsDevice>, Arc<MlsGroup>) {
        let account = zeyt_keys::AccountSecret::generate().expect("an account");
        own_group_of(path, &account)
    }

    fn own_group_of(
        path: &str,
        account: &zeyt_keys::AccountSecret,
    ) -> (Arc<MlsDevice>, Arc<MlsGroup>) {
        let (signer, cert) = certified(account);
        let device = MlsDevice::create(
            path.to_owned(),
            STORAGE_KEY.to_vec(),
            signer,
            cert,
            server_key(),
        )
        .expect("a device");
        let me = RosterEntryValue {
            account_id: "alice".to_owned(),
            account_key_version: 1,
            account_key: account.public().as_bytes().to_vec(),
            role: RoleValue::Owner,
            joined: 0,
        };
        let start = mls_group_create_own(device.clone(), b"own".to_vec(), me).expect("a group");
        (device, start.group)
    }

    /// The same group through another handle on the same database: the app's engine made anew, or its extension.
    fn elsewhere(path: &str) -> Arc<MlsGroup> {
        let device = MlsDevice::open(path.to_owned(), STORAGE_KEY.to_vec()).expect("the device");
        mls_group_load(device, b"own".to_vec()).expect("the group")
    }

    #[test]
    fn a_device_that_could_not_be_made_keeps_its_signer() {
        let account = zeyt_keys::AccountSecret::generate().expect("an account");
        let (signer, cert) = certified(&account);
        // A folder that is not there: the database cannot be written.
        let nowhere = format!("{}/device.db", database("no-such-folder"));
        let failed = MlsDevice::create(
            nowhere,
            STORAGE_KEY.to_vec(),
            signer.clone(),
            cert.clone(),
            server_key(),
        );
        assert!(matches!(failed, Err(GroupError::Storage { .. })), "{failed:?}");
        // The certificate was issued for this signer: it makes the device on the next try, and only one.
        assert!(signer.public_key().is_ok());
        let made = MlsDevice::create(
            database("kept-signer.db"),
            STORAGE_KEY.to_vec(),
            signer.clone(),
            cert.clone(),
            server_key(),
        );
        assert!(made.is_ok(), "{made:?}");
        assert!(matches!(
            signer.public_key(),
            Err(GroupError::NotNow { .. })
        ));
        let again = MlsDevice::create(
            database("second.db"),
            STORAGE_KEY.to_vec(),
            signer,
            cert,
            server_key(),
        );
        assert!(matches!(again, Err(GroupError::NotNow { .. })), "{again:?}");
    }

    #[test]
    fn a_panic_under_the_locks_does_not_end_mls_for_the_session() {
        let path = database("panic.db");
        let (device, group) = own_group(&path);
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            group.with(|_, _| -> Result<(), Failure> { panic!("a dependency's panic") })
        }));
        assert!(panicked.is_err());
        // Meanwhile the database moved on: what comes back is the group as the database has it, not as memory had it.
        elsewhere(&path).update().expect("a change elsewhere");
        assert_eq!(
            group.unsent_kind().expect("the group's lock is good again"),
            Some(UnsentKindValue::Commit)
        );
        assert_eq!(device.groups().expect("the device's lock too").len(), 1);
        group.discard().expect("and the group goes on");
    }

    #[test]
    fn a_group_that_could_not_be_forgotten_goes_on() {
        let path = database("forget.db");
        let (device, group) = own_group(&path);
        // Changed elsewhere since this object read it: forgetting it is refused.
        elsewhere(&path).update().expect("a change elsewhere");
        let refused = group.forget();
        assert!(matches!(refused, Err(GroupError::NotNow { .. })), "{refused:?}");
        // The group is still on the device, and the object holds it as the database has it.
        assert_eq!(
            group.unsent_kind().expect("the group is still here"),
            Some(UnsentKindValue::Commit)
        );
        group.forget().expect("forgotten");
        assert!(matches!(group.epoch(), Err(GroupError::NotNow { .. })));
        assert!(device.groups().expect("the groups").is_empty());
    }

    #[test]
    fn a_copy_address_that_does_not_parse_costs_only_its_own_copy() {
        let account = zeyt_keys::AccountSecret::generate().expect("an account");
        let (_device, group) = own_group_of(&database("copies.db"), &account);
        let address = CopyAddress::issue(&account, "alice", 1).expect("an address");
        let mut damaged = address.to_bytes().to_vec();
        damaged.truncate(damaged.len() - 1);
        let copies = group
            .key_copies(vec![damaged, address.to_bytes().to_vec()], 0)
            .expect("the copies of the addresses that parse");
        assert_eq!(copies.len(), 1);
        assert_eq!(copies[0].account_id, "alice");
        assert_eq!(copies[0].ring_version, 1);
    }

    #[test]
    fn a_notice_key_is_not_printed() {
        let key = NoticeKey {
            ring_version: 3,
            key: vec![0xab; 32],
        };
        let printed = format!("{key:?}");
        assert!(printed.contains("ring_version: 3"), "{printed}");
        assert!(!printed.contains("171"), "{printed}");
    }

    #[test]
    fn record_notice_open_checks_ring_version_and_signer_device_revocation() {
        let notice_vector = "0100000003434343434343434343434343aeb723d9df467032a3755d2cbc8e2cf8a4b8a8edac481e18ca027a09dc59e633dcad3fab3f67c60b831791270377b4c846acf8f88d537d45ef27ccea5bdc110925c496fc141a19492bfa3f3674c58ce1e4a8b52407b1216fa0793a3c1ac5c3d56cefbde0ec3dd03e7fd2868bb075581dd9e6b60a45d37eb2f0a9229e907d15119ce1e6fcb2772ec1aed952eafb0b3dd2240fc1f0e78b937bffa158fbddd82c0e33e46dd9efdf8937e2751140c57214be58f50e07745472a06d4596536f68c81a86acfe38ecf196db744dde4f7e61bb5ef2ea4ea665424496622b605a0ea46ae09653a08f3d9bcec1a33edbfddb6db1df17dc1db1159d6f9ec6d94db59e529ee17dcba4f8d2c7b406af60b04b190449da8cdada42c6bebd9224dde236eaf49db701a76d5834d7191af42d6553884947f87fcf099184c7fea8846f8ba1b26eabebc0a2d15442b82cef0e918c37ca4f8b5c328bf0c36ff028b647c2fa45e2535654b3f57cafaa7521e7473662b155ef9b468588db7bf39ca8c8a7b5993f6326c9051c8fef869776df4258574c2390e60023b9a90645a3528674af6bad0503a8cb0dc89036166fb362cffc8e62f0688f9f05e2346fa5d146d034abe2abb65563aa74b295d679be4e26d5ddeb8cae31f93c7bd87b05a8d72b4b2420e439806c005b7fffc8f13e212e4360d6a911ea20fc1bb6089d1e255c2605";
        let notice_key = unhex("4759c4d03e75886758427f28cde41281187c038c4154d7434ee8f0942a1ab189");
        let alice = zeyt_keys::AccountSecret::from_seed(&[1u8; 32]).expect("account");
        let open = |expected_version: u32, revoked: Vec<RevokedDeviceValue>| {
            record_notice_open(
                notice_key.clone(),
                expected_version,
                b"chat-generation-1".to_vec(),
                7_001,
                b"0b8f3c0e-6f0a-4c56-9d1e-2f7a5c1d9e10".to_vec(),
                "alice".to_owned(),
                vec![alice.public().as_bytes().to_vec()],
                revoked,
                2_000,
                unhex(notice_vector),
            )
        };
        // Unrelated revoked device id does not reject the authentic signer `[1; 16]`.
        let opened = open(
            3,
            vec![RevokedDeviceValue {
                device_id: vec![2u8; 16],
                revoked_at: 1_000,
            }],
        )
        .expect("unrelated device revocation must not block signer");
        assert_eq!(opened.ring_version, 3);
        assert_eq!(opened.device_id, vec![1u8; 16]);

        // Revoking the actual signing device `[1; 16]` rejects it even when mixed with other entries.
        assert!(matches!(
            open(
                3,
                vec![
                    RevokedDeviceValue {
                        device_id: vec![2u8; 16],
                        revoked_at: 5_000,
                    },
                    RevokedDeviceValue {
                        device_id: vec![1u8; 16],
                        revoked_at: 1_999,
                    },
                ],
            ),
            Err(GroupError::Unverified { .. })
        ));

        // Mismatched expected ring version is refused before decrypting.
        assert!(matches!(open(2, vec![]), Err(GroupError::Mismatch { .. })));
        assert!(matches!(open(0, vec![]), Err(GroupError::Invalid { .. })));

        // Malformed device_id length in revocation list is refused.
        assert!(matches!(
            open(
                3,
                vec![RevokedDeviceValue {
                    device_id: vec![1u8; 3],
                    revoked_at: 1_000,
                }],
            ),
            Err(GroupError::Invalid { .. })
        ));
    }
}
