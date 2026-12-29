// SPDX-License-Identifier: Apache-2.0
//! The groups of an earlier account key for Swift and Kotlin (`zeyt_mls::PastGroup`): only to read.
//! No key leaves the library: a past group goes from one device's database to the next, or sealed into the archive.

use std::sync::Arc;

use zeyt_keys::archive::PastCopyKey;
use zeyt_keys::copy::{CopyAddress, CopySecret};
use zeyt_mls::{Device, MlsError as Failure, PastFound, PastGroup};

use crate::keys::AccountKey;
use crate::mls::{
    GroupError, MlsDevice, MlsGroup, OpenedRecordValue, RecordKindValue, RosterValue,
};

/// A group of an earlier account key: what it takes to read it. Nothing is written or joined with it, and it does not
/// change: what adds to it gives another one.
#[derive(Debug, uniffi::Object)]
pub struct MlsPastGroup(PastGroup);

/// What archive records or copies gave for a past group.
#[derive(Debug, uniffi::Record)]
pub struct PastFoundValue {
    /// All of it together; none if no record counts, or if they disagree about who is in the group.
    pub group: Option<Arc<MlsPastGroup>>,
    /// The versions named with different keys by those who count equally: there is no telling which one is right.
    pub conflicting: Vec<u32>,
    /// How many were refused: damaged, not of this group or account, or with nobody to vouch for them.
    pub refused: u32,
    /// Whether the records disagree about who is in the group, so that none of them is taken.
    pub disputed: bool,
}

impl From<PastFound> for PastFoundValue {
    fn from(found: PastFound) -> Self {
        Self {
            group: found.group.map(|group| Arc::new(MlsPastGroup(group))),
            conflicting: found.conflicting,
            refused: found.refused,
            disputed: found.disputed,
        }
    }
}

/// The copy key of an earlier account key: it opens the copies sealed to it and certifies nothing.
#[derive(Debug, uniffi::Object)]
pub struct MlsPastCopyKey(PastCopyKey);

fn address(bytes: &[u8]) -> Result<CopyAddress, Failure> {
    CopyAddress::parse(bytes).map_err(|_| Failure::Malformed("key copy address"))
}

/// The copy key of `account`, which must be the account key this device is certified by.
pub(crate) fn own_secret(device: &Device, account: &AccountKey) -> Result<CopySecret, Failure> {
    let fields = device.cert().fields();
    if account.0.public() != *device.cert().account_key() {
        return Err(Failure::Mismatch("the account key of another device"));
    }
    CopySecret::of(&account.0, &fields.account_id, fields.account_key_version)
        .map_err(|_| Failure::Failed("the copy key"))
}

/// A past group this device keeps.
#[uniffi::export]
pub fn mls_past_group_load(
    device: Arc<MlsDevice>,
    group_id: Vec<u8>,
) -> Result<Arc<MlsPastGroup>, GroupError> {
    let group = PastGroup::load(&*device.device()?, &group_id)?;
    Ok(Arc::new(MlsPastGroup(group)))
}

/// What the archive has of a group: `records` are all the server keeps for it, `account` is the account's current key,
/// the one `device` is certified by.
#[uniffi::export]
pub fn mls_past_group_from_archive(
    device: Arc<MlsDevice>,
    account: Arc<AccountKey>,
    group_id: Vec<u8>,
    records: Vec<Vec<u8>>,
) -> Result<PastFoundValue, GroupError> {
    let device = device.device()?;
    let secret = own_secret(&device, &account)?;
    Ok(PastGroup::from_archive(&device, &secret, &group_id, &records).into())
}

#[uniffi::export]
impl MlsGroup {
    /// Whether this device has the whole ring, with the version made at the last removal. Without it, `past` lacks
    /// versions that may be on their way.
    pub fn is_settled(&self) -> Result<bool, GroupError> {
        self.with(|_, group| Ok(group.is_settled()))
    }

    /// What it takes to read this group after the account key is replaced. `NotNow` while a request waits for its
    /// answer (`unsentKind`): that is found out first, also by a device that was away.
    pub fn past(&self) -> Result<Arc<MlsPastGroup>, GroupError> {
        self.with(|device, group| Ok(Arc::new(MlsPastGroup(group.past(device)?))))
    }
}

#[uniffi::export]
impl MlsPastGroup {
    pub fn group_id(&self) -> Vec<u8> {
        self.0.group_id().to_vec()
    }

    /// Who was in it. The app compares the account keys with the ones it pinned, as for any group.
    pub fn roster(&self) -> RosterValue {
        self.0.roster().clone().into()
    }

    /// The versions there is a key of.
    pub fn versions(&self) -> Vec<u32> {
        self.0.versions()
    }

    /// Seals this for the archive. `device` is a device of the newer account key, `address` that key's copy address.
    pub fn seal(&self, device: Arc<MlsDevice>, address: Vec<u8>) -> Result<Vec<u8>, GroupError> {
        let address = self::address(&address)?;
        Ok(self.0.seal(&*device.device()?, &address)?)
    }

    /// Whether `archive` has all that this has. What the device keeps is let go of only after this, against the
    /// archive as it was read back.
    pub fn is_kept_by(&self, archive: Arc<MlsPastGroup>) -> bool {
        self.0.is_kept_by(&archive.0)
    }

    /// This group with the versions made after it was left: `copies` are all the server keeps of the group for `key`.
    /// Only a later version counts, and only one that a device of another account vouches for.
    pub fn with_copies(&self, key: Arc<MlsPastCopyKey>, copies: Vec<Vec<u8>>) -> PastFoundValue {
        self.0.with_copies(&key.0, &copies).into()
    }

    /// Adds this to what `device` (of the newer account key) keeps of the group, and gives all of it. A key the device
    /// had in the group itself stays whatever this says. `Mismatch` if the two disagree about the group's people:
    /// nothing changes then.
    pub fn keep(&self, device: Arc<MlsDevice>) -> Result<PastFoundValue, GroupError> {
        Ok(self.0.keep(&*device.device()?)?.into())
    }

    /// Opens a record of this group and checks its author, as `MlsGroup.openRecord` does.
    #[allow(clippy::too_many_arguments)]
    pub fn open_record(
        &self,
        device: Arc<MlsDevice>,
        kind: RecordKindValue,
        conversation_id: i64,
        entry_id: Vec<u8>,
        author: String,
        recorded_at: u64,
        block: Vec<u8>,
    ) -> Result<OpenedRecordValue, GroupError> {
        let opened = self.0.open_record(
            &*device.device()?,
            kind.into(),
            conversation_id,
            &entry_id,
            &author,
            recorded_at,
            &block,
        )?;
        Ok(opened.into())
    }
}

#[uniffi::export]
impl MlsPastCopyKey {
    /// The copy key of an account key that is being replaced.
    #[uniffi::constructor]
    pub fn of(
        account: Arc<AccountKey>,
        account_id: String,
        account_key_version: u32,
    ) -> Result<Arc<Self>, GroupError> {
        let key = PastCopyKey::of(&account.0, &account_id, account_key_version)
            .map_err(|_| Failure::Invalid("account id"))?;
        Ok(Arc::new(Self(key)))
    }

    pub fn account_key_version(&self) -> u32 {
        self.0.account_key_version()
    }

    /// Seals it for the archive. `device` is a device of the newer account key, `address` that key's copy address.
    pub fn seal(&self, device: Arc<MlsDevice>, address: Vec<u8>) -> Result<Vec<u8>, GroupError> {
        let address = self::address(&address)?;
        Ok(device.device()?.seal_past_copy_key(&self.0, &address)?)
    }

    /// Keeps it in the database of `device`, of the newer account key.
    pub fn keep(&self, device: Arc<MlsDevice>) -> Result<(), GroupError> {
        Ok(device.device()?.keep_past_copy_key(&self.0)?)
    }

    /// Whether `other` is this very key: what was sealed is compared with what the archive gives back.
    pub fn is_same(&self, other: Arc<MlsPastCopyKey>) -> bool {
        self.0.is_same(&other.0)
    }
}

/// The copy key of the earlier account key of this version, as the archive has it: `records` are all the server keeps
/// for it. None if no record counts; `Mismatch` if those that do name different keys.
#[uniffi::export]
pub fn mls_past_copy_key_from_archive(
    device: Arc<MlsDevice>,
    account: Arc<AccountKey>,
    account_key_version: u32,
    records: Vec<Vec<u8>>,
) -> Result<Option<Arc<MlsPastCopyKey>>, GroupError> {
    let device = device.device()?;
    let secret = own_secret(&device, &account)?;
    let key = device.archived_copy_key(&secret, account_key_version, &records)?;
    Ok(key.map(|key| Arc::new(MlsPastCopyKey(key))))
}

#[uniffi::export]
impl MlsDevice {
    /// The ids of the past groups this device keeps.
    pub fn past_groups(&self) -> Result<Vec<Vec<u8>>, GroupError> {
        Ok(self.device()?.past_groups()?)
    }

    /// The copy keys of the account's earlier keys this device keeps, oldest first.
    pub fn past_copy_keys(&self) -> Result<Vec<Arc<MlsPastCopyKey>>, GroupError> {
        let keys = self.device()?.past_copy_keys()?;
        Ok(keys
            .into_iter()
            .map(|key| Arc::new(MlsPastCopyKey(key)))
            .collect())
    }
}
