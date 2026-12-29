// SPDX-License-Identifier: Apache-2.0
//! The groups of an account's earlier key, only to read. After the account key is replaced its
//! devices are in none of them; what each one's content opens with is kept on the device and in the account's archive
//! (`zeyt_keys::archive`), and an author is still checked by the keys the group pinned.
//!
//! ```text
//! past group = 1 (format) | epoch (u64) | roster (u32 length)
//!            | keys (u32 count, each: version (u32) | created at epoch (u64) | key (32) | standing (u8))
//!            | revoked (u32 count, each: revocation (u16 length), as its account signed it)
//! standing = 0 only others vouch for it, 1 the account itself; in the device's database also
//!              2: from this device's own group
//! ```
//!
//! Keys go by version, and revocations by account, device and the account key that signed, the earliest of each. So one
//! past group has one spelling.

use std::collections::BTreeMap;

use rusqlite::{OptionalExtension as _, params};
use zeroize::Zeroizing;
use zeyt_keys::archive::{self, Archived, PastCopyKey};
use zeyt_keys::copy::{CopyAddress, CopySecret};
use zeyt_keys::{DeviceCert, KeyError, Revocation};

use crate::device::Device;
use crate::group::{Group, may_vouch, open_signed, record_place};
use crate::revoked::Revocations;
use crate::ring::{Kept, VERSIONS_MOST, Version};
use crate::storage::sql;
use crate::{MlsError, OpenedRecord, Purpose, RecordKind, Result, Roster, RosterEntry};

const FORMAT: u8 = 1;
const BAD: MlsError = MlsError::Malformed("past group");
const OTHER_PEOPLE: MlsError = MlsError::Mismatch("a past group with other people");

/// Who says that a key is the version's, the weakest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Standing {
    /// Only devices of other accounts.
    Others = 0,
    /// The account's own: an archive record, or the copies its devices made.
    Own = 1,
    /// The group as this very device had it. Nothing an archive says changes such a key.
    Device = 2,
}

/// A version's key and who stands behind it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Held {
    version: Version,
    standing: Standing,
}

/// A group of an earlier account key: what it takes to read it, and nothing to write or join with. A value in memory;
/// [`PastGroup::keep`] puts it into the device's database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PastGroup {
    group_id: Vec<u8>,
    /// The epoch the roster is of.
    epoch: u64,
    roster: Roster,
    keys: Vec<Held>,
    revoked: Revocations,
}

/// What records or copies gave for a past group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PastFound {
    /// All of it together; `None` if no record counts, or if they disagree about who is in the group.
    pub group: Option<PastGroup>,
    /// The versions named with different keys by those who count equally. None of them is taken, except one this
    /// device had in the group itself.
    pub conflicting: Vec<u32>,
    /// How many records or copies were refused: damaged, not of this group or account, or with nobody to vouch for
    /// them.
    pub refused: u32,
    /// Whether the records disagree about who is in the group, so that none of them is taken.
    pub disputed: bool,
}

/// One key for each version: of those who count most, if they agree. What comes first is what was known first.
fn settle(candidates: impl IntoIterator<Item = Held>) -> (Vec<Held>, Vec<u32>) {
    let mut found: BTreeMap<u32, Vec<Held>> = BTreeMap::new();
    for held in candidates {
        let known = found.entry(held.version.version).or_default();
        if !known.contains(&held) {
            known.push(held);
        }
    }
    let (mut keys, mut conflicting) = (Vec::new(), Vec::new());
    for (version, mut known) in found {
        let most = known.iter().map(|held| held.standing).max();
        known.retain(|held| Some(held.standing) == most);
        let agreed = known.len() == 1;
        if !agreed {
            conflicting.push(version);
        }
        if agreed || most == Some(Standing::Device) {
            keys.extend(known.into_iter().next());
        }
    }
    (keys, conflicting)
}

/// Every account key the entry has had, with its version, oldest first.
fn history(entry: &RosterEntry) -> Vec<(u32, zeyt_keys::AccountPublic)> {
    let current = (entry.account_key_version, entry.account_key);
    entry
        .previous_keys
        .iter()
        .copied()
        .chain([current])
        .collect()
}

/// Whether the roster `earlier` can have become `later`. The people of a chat never change, and their keys only
/// follow one another; in a shared space people come and go.
fn became(earlier: &Roster, later: &Roster) -> bool {
    let grew = |entry: &RosterEntry| {
        later
            .get(&entry.account_id)
            .is_some_and(|now| now.role == entry.role && history(now).starts_with(&history(entry)))
    };
    earlier.purpose() == later.purpose()
        && (matches!(earlier.purpose(), Purpose::Folder | Purpose::Group)
            || (earlier.accounts().len() == later.accounts().len()
                && earlier.accounts().iter().all(grew)))
}

/// The newest of the rosters, if each is what the one before became.
fn newest(mut rosters: Vec<(u64, Roster)>) -> Option<(u64, Roster)> {
    rosters.sort_by_key(|(epoch, _)| *epoch);
    let in_order = rosters.windows(2).all(|pair| {
        let ((before, earlier), (after, later)) = (&pair[0], &pair[1]);
        earlier == later || (before < after && became(earlier, later))
    });
    rosters.pop().filter(|_| in_order)
}

/// Whether `roster` is of a group the account was in with an earlier key than that of `own`.
fn check_past(roster: &Roster, own: &DeviceCert) -> Result<()> {
    let fields = own.fields();
    let past = roster.get_author(&fields.account_id).is_some_and(|entry| {
        entry.account_key_version < fields.account_key_version
            && entry.account_key != *own.account_key()
    });
    if past {
        Ok(())
    } else {
        Err(MlsError::Mismatch("not a group of an earlier account key"))
    }
}

fn archive_error(error: KeyError) -> MlsError {
    match error {
        KeyError::Mismatch(what) => MlsError::Mismatch(what),
        _ => MlsError::Failed("archive record"),
    }
}

impl Group {
    /// Whether this device has the whole ring, with the version made at the last removal. A past group made without
    /// it lacks versions that may be on their way: [`Group::past`] is for after that, unless they are lost.
    pub fn is_settled(&self) -> bool {
        self.settled_ring().is_ok()
    }

    /// What it takes to read this group after the account key is replaced: its roster, every key this device has, and
    /// the revocations of its people's devices. Not while a request of this device waits for its answer: the
    /// version it makes is the group's only if the server took it, so that is found out first ([`Group::unsent`]).
    pub fn past(&self, device: &Device) -> Result<PastGroup> {
        if self.unsent_kind().is_some() {
            return Err(MlsError::State("a request waits for its answer"));
        }
        self.no_pending()?;
        let roster = self.roster()?;
        let keys = match self.ring_to_keep() {
            Some((versions, false)) => versions
                .iter()
                .map(|version| Held {
                    version: version.clone(),
                    standing: Standing::Device,
                })
                .collect(),
            Some((versions, true)) => {
                let kept = self.kept_keys();
                versions
                    .iter()
                    .map(|version| {
                        let standing = match kept
                            .0
                            .iter()
                            .find(|k| k.version.version == version.version)
                        {
                            Some(k) if k.own => Standing::Own,
                            Some(_) | None => Standing::Others,
                        };
                        Held {
                            version: version.clone(),
                            standing,
                        }
                    })
                    .collect()
            }
            None => Held::from_kept(self.kept_keys()),
        };
        let revoked = device.revocations.within(&roster);
        Ok(PastGroup {
            group_id: self.group_id().to_vec(),
            epoch: self.epoch(),
            roster,
            keys,
            revoked,
        })
    }
}

impl Held {
    fn from_kept(kept: &Kept) -> Vec<Self> {
        let mut keys: Vec<Self> = kept
            .0
            .iter()
            .map(|kept| Self {
                version: kept.version.clone(),
                standing: if kept.own {
                    Standing::Own
                } else {
                    Standing::Others
                },
            })
            .collect();
        keys.sort_by_key(|held| held.version.version);
        keys
    }
}

impl PastGroup {
    /// A past group this device keeps.
    pub fn load(device: &Device, group_id: &[u8]) -> Result<Self> {
        device.read(|provider| {
            Self::stored(provider.sql(), group_id)?
                .ok_or(MlsError::State("no such past group on this device"))
        })
    }

    fn stored(connection: &rusqlite::Connection, group_id: &[u8]) -> Result<Option<Self>> {
        let content: Option<Vec<u8>> = connection
            .query_row(
                "SELECT content FROM zeyt_past_groups WHERE group_id = ?1",
                [group_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(sql)?;
        content
            .map(|content| Self::from_plain(group_id, &Zeroizing::new(content), true))
            .transpose()
    }

    /// What the archive has of `group_id`: `records` are all the server keeps for it, `secret` is the copy key of the
    /// account's current key. A record counts only if a device of that key made it; all that count are put together.
    pub fn from_archive(
        device: &Device,
        secret: &CopySecret,
        group_id: &[u8],
        records: &[Vec<u8>],
    ) -> PastFound {
        let what = Archived::Group(group_id);
        let mut refused = 0u32;
        let mut found = Vec::new();
        for record in records {
            let group = archive::open(secret, &device.cert, &what, record)
                .map_err(archive_error)
                .and_then(|content| Self::from_plain(group_id, &content, false))
                .and_then(|group| check_past(&group.roster, &device.cert).map(|()| group));
            match group {
                Ok(group) => found.push(group),
                Err(_) => refused = refused.saturating_add(1),
            }
        }
        let some = !found.is_empty();
        let (group, conflicting) = match Self::together(found) {
            Some((group, conflicting)) => (Some(group), conflicting),
            None => (None, Vec::new()),
        };
        PastFound {
            disputed: some && group.is_none(),
            group,
            conflicting,
            refused,
        }
    }

    /// Several views of one group as one, what was known first going first; `None` without any, or if they disagree
    /// about its people.
    fn together(views: Vec<Self>) -> Option<(Self, Vec<u32>)> {
        let group_id = views.first()?.group_id.clone();
        let rosters = views.iter().map(|view| (view.epoch, view.roster.clone()));
        let (epoch, roster) = newest(rosters.collect())?;
        let mut revoked = Revocations::default();
        for revocation in views.iter().flat_map(|view| view.revoked.iter()) {
            revoked.add(revocation.clone());
        }
        // Those of people who have left a shared space go with them: nobody there can be their author any more.
        let revoked = revoked.within(&roster);
        let (keys, conflicting) = settle(views.into_iter().flat_map(|view| view.keys));
        let group = Self {
            group_id,
            epoch,
            roster,
            keys,
            revoked,
        };
        Some((group, conflicting))
    }

    /// This group with the versions made after it was left. `key` is the copy key the account had then, `copies` are
    /// all the server keeps for that key. What the account itself knew is never taken from there, nor anything its own
    /// devices of that time signed: only a later version, and only one that a device of another account vouches for.
    pub fn with_copies(&self, key: &PastCopyKey, copies: &[Vec<u8>]) -> PastFound {
        let last = self
            .keys
            .iter()
            .rfind(|held| held.standing > Standing::Others)
            .map(|held| (held.version.version, held.version.created_epoch));
        let mut refused = 0u32;
        let mut candidates = self.keys.clone();
        for copy in copies {
            let opened = key.secret().open(&self.group_id, copy).ok();
            let counts = opened.filter(|opened| {
                let later = last.is_none_or(|(version, epoch)| {
                    opened.ring_version > version && opened.created_epoch > epoch
                });
                later
                    && opened.ring_version as usize <= VERSIONS_MOST
                    && opened.cert.fields().account_id != key.secret().account_id()
                    && may_vouch(&self.roster, &opened.cert)
            });
            match counts {
                Some(opened) => candidates.push(Held {
                    version: Version {
                        version: opened.ring_version,
                        created_epoch: opened.created_epoch,
                        key: opened.key,
                    },
                    standing: Standing::Others,
                }),
                None => refused = refused.saturating_add(1),
            }
        }
        let (keys, conflicting) = settle(candidates);
        PastFound {
            group: Some(Self {
                keys,
                ..self.clone()
            }),
            conflicting,
            refused,
            disputed: false,
        }
    }

    /// Adds this to what the device keeps of the group, in one transaction, and gives all of it. A key this device had
    /// in the group itself stays whatever this says. If the two disagree about the group's people nothing changes.
    pub fn keep(&self, device: &Device) -> Result<PastFound> {
        check_past(&self.roster, &device.cert)?;
        device.transact(|provider| {
            let known = Self::stored(provider.sql(), &self.group_id)?;
            let views = known.into_iter().chain([self.clone()]).collect();
            let (group, conflicting) = Self::together(views).ok_or(OTHER_PEOPLE)?;
            let content = group.to_plain(true)?;
            provider
                .sql()
                .execute(
                    "INSERT INTO zeyt_past_groups (group_id, content) VALUES (?1, ?2)
                     ON CONFLICT (group_id) DO UPDATE SET content = excluded.content",
                    params![group.group_id, *content],
                )
                .map_err(sql)?;
            Ok(PastFound {
                group: Some(group),
                conflicting,
                refused: 0,
                disputed: false,
            })
        })
    }

    /// Seals this for the archive of the account's newer key. `device` is a device of that key, `address` its
    /// address.
    pub fn seal(&self, device: &Device, address: &CopyAddress) -> Result<Vec<u8>> {
        check_past(&self.roster, &device.cert)?;
        let what = Archived::Group(&self.group_id);
        let content = self.to_plain(false)?;
        archive::seal(address, &what, &content, &device.cert, |message| {
            device.sign_for_keys(message)
        })
        .map_err(archive_error)
    }

    /// Whether `archive` has all that this has: every key, unchanged, the same people or what they became, every
    /// revocation that still says something of them, no later. What the device keeps is let go of only after this.
    pub fn is_kept_by(&self, archive: &Self) -> bool {
        let people = self.roster == archive.roster
            || (self.epoch < archive.epoch && became(&self.roster, &archive.roster));
        let keys = self.keys.iter().all(|mine| {
            archive.version(mine.version.version).is_ok_and(|theirs| {
                theirs.created_epoch == mine.version.created_epoch
                    && crate::same(theirs.key.as_ref(), mine.version.key.as_ref())
            })
        });
        let revoked = archive.revoked.cover(&self.revoked.within(&archive.roster));
        self.group_id == archive.group_id && people && keys && revoked
    }

    /// The group's id.
    pub fn group_id(&self) -> &[u8] {
        &self.group_id
    }

    /// Who was in it. The app compares its account keys with the ones it pinned, as for any group.
    pub fn roster(&self) -> &Roster {
        &self.roster
    }

    /// The versions there is a key of.
    pub fn versions(&self) -> Vec<u32> {
        self.keys.iter().map(|held| held.version.version).collect()
    }

    fn version(&self, version: u32) -> Result<&Version> {
        self.keys
            .iter()
            .map(|held| &held.version)
            .find(|held| held.version == version)
            .ok_or(MlsError::Mismatch("ring version"))
    }

    /// Opens a record of this group and checks its author, as [`Group::open_record`] does: by the keys the group
    /// pinned, and by the revocations known when it was left or to `device` since. Here one counts only if the key that
    /// certified the author's device signed it: the account's key of now says nothing of its earlier devices.
    #[allow(clippy::too_many_arguments)]
    pub fn open_record(
        &self,
        device: &Device,
        kind: RecordKind,
        conversation_id: i64,
        entry_id: &[u8],
        author: &str,
        recorded_at: u64,
        block: &[u8],
    ) -> Result<OpenedRecord> {
        let purpose = self.roster.purpose();
        if kind == RecordKind::Profile
            && !self
                .roster
                .get_author(author)
                .is_some_and(|entry| entry.role.manages())
        {
            return Err(MlsError::Unverified(
                "a group's profile sealed by someone who does not manage it",
            ));
        }
        let place = record_place(purpose, &self.group_id, kind, conversation_id, entry_id)?;
        let version = self.version(zeyt_content::ring_version_of(block)?)?;
        let revoked_at = |cert: &DeviceCert| {
            let known = [self.revoked.of(cert), device.revocations.of(cert)];
            known.into_iter().flatten().min()
        };
        open_signed(
            &place,
            version,
            &self.roster,
            revoked_at,
            author,
            recorded_at,
            block,
        )
    }

    /// For the fuzzer: what a record of the archive or, `local`, the device's database keeps of this.
    #[cfg(feature = "forge")]
    #[doc(hidden)]
    pub fn spelled(&self, local: bool) -> Result<Vec<u8>> {
        Ok(self.to_plain(local)?.to_vec())
    }

    /// For the fuzzer: these bytes read and written again.
    #[cfg(feature = "forge")]
    #[doc(hidden)]
    pub fn respelled(bytes: &[u8], local: bool) -> Result<Vec<u8>> {
        Self::from_plain(b"fuzz", bytes, local)?.spelled(local)
    }

    /// `local`: for the device's own database, which tells what this device had in the group itself.
    fn to_plain(&self, local: bool) -> Result<Zeroizing<Vec<u8>>> {
        let count = |length: usize| {
            u32::try_from(length)
                .map(u32::to_be_bytes)
                .map_err(|_| MlsError::Invalid("past group"))
        };
        let roster = self.roster.to_bytes();
        // As long as it gets, so that no half of it is left behind in memory.
        let revoked: usize = self
            .revoked
            .iter()
            .map(|one| 2 + one.to_bytes().len())
            .sum();
        let length = 21 + roster.len() + self.keys.len() * 45 + revoked;
        let mut out = Zeroizing::new(Vec::with_capacity(length));
        out.push(FORMAT);
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&count(roster.len())?);
        out.extend_from_slice(&roster);
        out.extend_from_slice(&count(self.keys.len())?);
        for Held { version, standing } in &self.keys {
            let standing = if local {
                *standing
            } else {
                (*standing).min(Standing::Own)
            };
            out.extend_from_slice(&version.version.to_be_bytes());
            out.extend_from_slice(&version.created_epoch.to_be_bytes());
            out.extend_from_slice(version.key.as_ref());
            out.push(standing as u8);
        }
        out.extend_from_slice(&count(self.revoked.len())?);
        for revocation in self.revoked.iter() {
            let bytes = revocation.to_bytes();
            let length = u16::try_from(bytes.len()).map_err(|_| MlsError::Invalid("revocation"))?;
            out.extend_from_slice(&length.to_be_bytes());
            out.extend_from_slice(bytes);
        }
        Ok(out)
    }

    fn from_plain(group_id: &[u8], bytes: &[u8], local: bool) -> Result<Self> {
        let mut rest = Rest(bytes);
        if rest.array::<1>()? != [FORMAT] {
            return Err(BAD);
        }
        let epoch = u64::from_be_bytes(rest.array()?);
        let length = rest.count()?;
        let roster = Roster::parse(rest.take(length)?).map_err(|_| BAD)?;
        let mut keys: Vec<Held> = Vec::new();
        for _ in 0..rest.count()? {
            let version = u32::from_be_bytes(rest.array()?);
            let created_epoch = u64::from_be_bytes(rest.array()?);
            let key = Zeroizing::new(rest.array::<32>()?);
            let standing = match rest.array::<1>()? {
                [0] => Standing::Others,
                [1] => Standing::Own,
                [2] if local => Standing::Device,
                _ => return Err(BAD),
            };
            let after = keys.last().map_or(0, |held| held.version.version);
            if version <= after || version as usize > VERSIONS_MOST {
                return Err(BAD);
            }
            keys.push(Held {
                version: Version {
                    version,
                    created_epoch,
                    key,
                },
                standing,
            });
        }
        let mut revoked = Revocations::default();
        for _ in 0..rest.count()? {
            let length = usize::from(u16::from_be_bytes(rest.array()?));
            let revocation = Revocation::parse(rest.take(length)?).map_err(|_| BAD)?;
            if !revoked.push(revocation, &roster) {
                return Err(BAD);
            }
        }
        if !rest.0.is_empty() {
            return Err(BAD);
        }
        Ok(Self {
            group_id: group_id.to_vec(),
            epoch,
            roster,
            keys,
            revoked,
        })
    }
}

/// What is left to read of a past group.
struct Rest<'a>(&'a [u8]);

impl<'a> Rest<'a> {
    fn take(&mut self, length: usize) -> Result<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(length).ok_or(BAD)?;
        self.0 = rest;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let (head, rest) = self.0.split_first_chunk::<N>().ok_or(BAD)?;
        self.0 = rest;
        Ok(*head)
    }

    fn count(&mut self) -> Result<usize> {
        Ok(u32::from_be_bytes(self.array()?) as usize)
    }
}

impl Device {
    /// The ids of the past groups this device keeps, for [`PastGroup::load`].
    pub fn past_groups(&self) -> Result<Vec<Vec<u8>>> {
        self.read(|provider| {
            let mut statement = provider
                .sql()
                .prepare("SELECT group_id FROM zeyt_past_groups ORDER BY group_id")
                .map_err(sql)?;
            let rows = statement.query_map([], |row| row.get(0)).map_err(sql)?;
            rows.collect::<Result<_, _>>().map_err(sql)
        })
    }

    /// Keeps the copy key of an earlier key of this device's account. One version has one: another is refused.
    pub fn keep_past_copy_key(&self, key: &PastCopyKey) -> Result<()> {
        let fields = self.cert.fields();
        if key.secret().account_id() != fields.account_id
            || key.account_key_version() >= fields.account_key_version
        {
            return Err(MlsError::Mismatch(
                "not an earlier copy key of this account",
            ));
        }
        self.transact(|provider| {
            let known: Option<Vec<u8>> = provider
                .sql()
                .query_row(
                    "SELECT secret FROM zeyt_past_copy_keys WHERE account_key_version = ?1",
                    [key.account_key_version()],
                    |row| row.get(0),
                )
                .optional()
                .map_err(sql)?;
            let secret = key.to_bytes();
            if let Some(known) = known.map(Zeroizing::new) {
                return if crate::same(&known, secret.as_ref()) {
                    Ok(())
                } else {
                    Err(MlsError::Mismatch("another copy key of that version"))
                };
            }
            provider
                .sql()
                .execute(
                    "INSERT INTO zeyt_past_copy_keys (account_key_version, secret) VALUES (?1, ?2)",
                    params![key.account_key_version(), secret.as_ref()],
                )
                .map_err(sql)?;
            Ok(())
        })
    }

    /// The copy keys of the account's earlier keys this device keeps, oldest first.
    pub fn past_copy_keys(&self) -> Result<Vec<PastCopyKey>> {
        let account = &self.cert.fields().account_id;
        self.read(|provider| {
            let mut statement = provider
                .sql()
                .prepare(
                    "SELECT account_key_version, secret FROM zeyt_past_copy_keys
                     ORDER BY account_key_version",
                )
                .map_err(sql)?;
            let rows = statement
                .query_map([], |row| Ok((row.get(0)?, row.get::<_, Vec<u8>>(1)?)))
                .map_err(sql)?;
            rows.map(|row| {
                let (version, secret) = row.map_err(sql)?;
                PastCopyKey::from_bytes(account, version, &Zeroizing::new(secret))
                    .map_err(|_| MlsError::Storage("a stored copy key".to_owned()))
            })
            .collect()
        })
    }

    /// Seals an earlier copy key for the archive of this device's account key, whose address is `address`.
    pub fn seal_past_copy_key(&self, key: &PastCopyKey, address: &CopyAddress) -> Result<Vec<u8>> {
        key.seal(address, &self.cert, |message| self.sign_for_keys(message))
            .map_err(archive_error)
    }

    /// The copy key of the account's earlier key of this version, as the archive has it: `records` are all the server
    /// keeps for it, `secret` is the copy key of the account's current key. `None` if none of them counts; if those
    /// that do name different keys, there is no telling which one is right.
    pub fn archived_copy_key(
        &self,
        secret: &CopySecret,
        account_key_version: u32,
        records: &[Vec<u8>],
    ) -> Result<Option<PastCopyKey>> {
        let mut found: Option<PastCopyKey> = None;
        for record in records {
            let Ok(key) = PastCopyKey::open(secret, &self.cert, account_key_version, record) else {
                continue;
            };
            match &found {
                Some(known) if !known.is_same(&key) => {
                    return Err(MlsError::Mismatch("records of different copy keys"));
                }
                Some(_) => {}
                None => found = Some(key),
            }
        }
        Ok(found)
    }

    fn sign_for_keys(&self, message: &[u8]) -> Result<[u8; zeyt_keys::SIGNATURE_BYTES], KeyError> {
        self.sign(message)
            .map_err(|_| KeyError::Failed("signature"))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use zeyt_keys::AccountSecret;

    use super::*;
    use crate::Role;

    fn key(seed: u8) -> zeyt_keys::AccountPublic {
        AccountSecret::from_seed(&[seed; 32]).unwrap().public()
    }

    /// Alice, who keeps it, and Bob with these keys, oldest first.
    fn people(bobs: &[u8]) -> Roster {
        let mut bob = RosterEntry::new("bob", 1, key(bobs[0]), Role::Member);
        for (seed, version) in bobs[1..].iter().zip(2..) {
            bob = bob.rekeyed(version, key(*seed));
        }
        let alice = RosterEntry::new("alice", 1, key(1), Role::Member);
        Roster::new(Purpose::Conversation, vec![alice, bob], Vec::new()).unwrap()
    }

    fn held(version: u32, key: u8, standing: Standing) -> Held {
        Held {
            version: Version {
                version,
                created_epoch: u64::from(version) * 10,
                key: Zeroizing::new([key; 32]),
            },
            standing,
        }
    }

    fn group(epoch: u64, roster: Roster, keys: Vec<Held>) -> PastGroup {
        PastGroup {
            group_id: b"chat".to_vec(),
            epoch,
            roster,
            keys,
            revoked: Revocations::default(),
        }
    }

    use Standing::{Device as Mine, Others, Own};

    /// `account`'s revocation of its device `number`, signed by the key of `seed`.
    fn signed(account: &str, seed: u8, number: u8, at: u64) -> Revocation {
        let secret = AccountSecret::from_seed(&[seed; 32]).unwrap();
        Revocation::issue(&secret, account, 1, [number; 16], at).unwrap()
    }

    fn revocations(all: impl IntoIterator<Item = Revocation>) -> Revocations {
        let mut revocations = Revocations::default();
        all.into_iter().for_each(|one| revocations.add(one));
        revocations
    }

    #[test]
    fn those_who_count_most_are_taken_if_they_agree() {
        let all = [
            held(1, 1, Others),
            held(1, 2, Own),
            held(1, 2, Own),
            held(2, 1, Own),
            held(2, 2, Own),
            held(3, 1, Others),
            held(3, 2, Others),
            held(4, 1, Own),
            held(4, 2, Mine),
            held(4, 3, Own),
            held(5, 1, Others),
        ];
        let taken = [held(1, 2, Own), held(4, 2, Mine), held(5, 1, Others)];
        // Whichever comes first.
        for turn in 0..all.len() {
            let mut candidates = all.to_vec();
            candidates.rotate_left(turn);
            assert_eq!(settle(candidates), (taken.to_vec(), vec![2, 3]), "{turn}");
        }
        // Two of this device's own: what was known first stays, and it shows.
        let twice = [held(1, 1, Mine), held(1, 2, Mine)];
        assert_eq!(settle(twice), (vec![held(1, 1, Mine)], vec![1]));
        // The same key made at another epoch is another claim.
        let mut moved = held(2, 1, Own);
        moved.version.created_epoch += 1;
        assert_eq!(settle([held(2, 1, Own), moved]), (Vec::new(), vec![2]));
    }

    #[test]
    fn people_only_become_who_they_can() {
        let (before, after, last) = (people(&[2]), people(&[2, 3]), people(&[2, 3, 4]));
        let views = |views: &[(u64, &Roster)]| {
            newest(
                views
                    .iter()
                    .map(|(epoch, r)| (*epoch, (*r).clone()))
                    .collect(),
            )
        };
        for order in [
            [(1, &before), (2, &after), (3, &last)],
            [(3, &last), (2, &after), (1, &before)],
            [(2, &after), (3, &last), (1, &before)],
        ] {
            assert_eq!(views(&order), Some((3, last.clone())));
        }
        assert_eq!(
            views(&[(1, &before), (5, &before)]),
            Some((5, before.clone()))
        );
        assert_eq!(views(&[(4, &last), (4, &last)]), Some((4, last.clone())));
        // Back, at once, with another key in between, with someone else or in another role.
        let other = people(&[2, 5]);
        let mallory = RosterEntry::new("mallory", 1, key(6), Role::Member);
        let alice = RosterEntry::new("alice", 1, key(1), Role::Member);
        let someone = Roster::new(Purpose::Conversation, vec![alice, mallory], Vec::new()).unwrap();
        for wrong in [
            [(1, &after), (2, &before)],
            [(1, &before), (1, &after)],
            [(1, &after), (2, &other)],
            [(1, &before), (2, &someone)],
        ] {
            assert_eq!(views(&wrong), None);
        }
        assert_eq!(newest(Vec::new()), None);
        let own = |role, purpose| {
            let one = RosterEntry::new("alice", 1, key(1), role);
            Roster::new(purpose, vec![one], Vec::new()).unwrap()
        };
        let (folder, notes) = (
            own(Role::Owner, Purpose::Folder),
            own(Role::Owner, Purpose::Own),
        );
        assert_eq!(views(&[(1, &folder), (2, &notes)]), None);
        // In a shared space people come and go, one roster an epoch.
        let grown = folder
            .changed([RosterEntry::new("bob", 1, key(2), Role::Admin)], &[])
            .unwrap();
        assert_eq!(
            views(&[(2, &folder), (1, &grown)]),
            Some((2, folder.clone()))
        );
        assert_eq!(views(&[(1, &folder), (1, &grown)]), None);
    }

    #[test]
    fn views_go_together_and_take_nothing_away() {
        let bobs = |number, at| signed("bob", 2, number, at);
        let mut one = group(1, people(&[2]), vec![held(1, 1, Own), held(2, 1, Own)]);
        one.revoked = revocations([bobs(1, 50), bobs(2, 0)]);
        let mut two = group(
            2,
            people(&[2, 3]),
            vec![held(1, 1, Own), held(3, 1, Others)],
        );
        let later = signed("bob", 3, 1, 10);
        two.revoked = revocations([bobs(1, 40), bobs(2, 70), bobs(3, 9), later.clone()]);
        let mut expected = group(
            2,
            people(&[2, 3]),
            vec![held(1, 1, Own), held(2, 1, Own), held(3, 1, Others)],
        );
        // Each key says when by itself.
        let all = [bobs(1, 40), bobs(2, 0), bobs(3, 9), later];
        expected.revoked = revocations(all.clone());
        for views in [[&one, &two], [&two, &one]] {
            let together = PastGroup::together(views.map(Clone::clone).to_vec());
            assert_eq!(together, Some((expected.clone(), Vec::new())));
        }
        assert!(one.is_kept_by(&expected) && two.is_kept_by(&expected));
        assert!(!expected.is_kept_by(&one) && !expected.is_kept_by(&two));
        assert_eq!(PastGroup::together(Vec::new()), None);
        let stranger = group(3, people(&[4]), Vec::new());
        assert_eq!(PastGroup::together(vec![one.clone(), stranger]), None);

        // Anything less, or other, does not keep it.
        let mut changed = vec![expected.clone(); 8];
        changed[0].keys.pop();
        changed[1].keys[0] = held(1, 9, Own);
        changed[2].keys[0].version.created_epoch = 11;
        changed[3].revoked = revocations(all[..3].to_vec());
        changed[4].revoked =
            revocations([all[0].clone(), all[1].clone(), bobs(3, 10), all[3].clone()]);
        changed[5].roster = people(&[2]);
        changed[6].group_id = b"another".to_vec();
        changed[7].revoked = revocations(all[1..].to_vec());
        for (index, less) in changed.iter().enumerate() {
            assert!(!expected.is_kept_by(less), "{index}");
        }
        // Earlier revocations and more people's keys do.
        let mut more = expected.clone();
        more.revoked.add(bobs(3, 8));
        assert_ne!(more.revoked, expected.revoked);
        (more.epoch, more.roster) = (3, people(&[2, 3, 4]));
        assert!(expected.is_kept_by(&more));
        more.epoch = 2;
        assert!(!expected.is_kept_by(&more));
    }

    /// A revocation counts for the devices its own key certified, the earliest of them, whichever comes first.
    #[test]
    fn a_revocation_is_of_the_key_that_signed_it() {
        let cert = |account: &str, seed: u8, number: u8| {
            let fields = zeyt_keys::DeviceCertFields {
                account_id: account.to_owned(),
                account_key_version: 1,
                device_id: [number; 16],
                signature_key: [9; 32],
                kind: zeyt_keys::DeviceKind::Full,
                created_at: 0,
            };
            DeviceCert::issue(&AccountSecret::from_seed(&[seed; 32]).unwrap(), fields).unwrap()
        };
        let mut all = vec![
            signed("bob", 2, 1, 50),
            signed("bob", 2, 1, 40),
            signed("bob", 2, 1, 60),
            signed("bob", 3, 1, 1),
            signed("alice", 2, 1, 2),
            signed("bob", 2, 2, 3),
        ];
        for _ in 0..all.len() {
            let known = revocations(all.clone());
            assert_eq!(known.len(), 4);
            assert_eq!(known.of(&cert("bob", 2, 1)), Some(40));
            assert_eq!(known.of(&cert("bob", 3, 1)), Some(1));
            assert_eq!(known.of(&cert("bob", 4, 1)), None);
            assert_eq!(known.of(&cert("bob", 2, 3)), None);
            // Only those of keys that people there have or had.
            let within = known.within(&people(&[2]));
            assert_eq!(within, revocations([all_of(&all, 40), all_of(&all, 3)]));
            assert_eq!(known.within(&people(&[2, 3])).len(), 3);
            assert!(known.cover(&within) && !within.cover(&known));
            all.rotate_left(1);
        }
        // Two of one time: always the same one of them.
        let other = |version| {
            let secret = AccountSecret::from_seed(&[2; 32]).unwrap();
            Revocation::issue(&secret, "bob", version, [1; 16], 40).unwrap()
        };
        assert_eq!(
            revocations([other(1), other(2)]),
            revocations([other(2), other(1)])
        );
    }

    /// The one of `all` with this time.
    fn all_of(all: &[Revocation], at: u64) -> Revocation {
        all.iter()
            .find(|one| one.revoked_at() == at)
            .unwrap()
            .clone()
    }

    /// Someone who has left a shared space takes their revocations along, and the rest still reads back.
    #[test]
    fn revocations_of_people_who_left_are_not_kept() {
        let owner = RosterEntry::new("alice", 1, key(1), Role::Owner);
        let bob = RosterEntry::new("bob", 1, key(2), Role::Member);
        let with = Roster::new(Purpose::Folder, vec![owner.clone(), bob], Vec::new()).unwrap();
        let without = Roster::new(Purpose::Folder, vec![owner], Vec::new()).unwrap();
        let mut before = group(1, with, vec![held(1, 1, Own)]);
        before.revoked = revocations([signed("bob", 2, 1, 5), signed("alice", 1, 2, 6)]);
        let after = group(2, without, vec![held(1, 1, Own)]);
        let (both, _) = PastGroup::together(vec![before.clone(), after]).unwrap();
        assert_eq!(both.revoked, revocations([signed("alice", 1, 2, 6)]));
        let bytes = both.to_plain(false).unwrap();
        assert_eq!(
            PastGroup::from_plain(b"chat", &bytes, false),
            Ok(both.clone())
        );
        assert!(before.is_kept_by(&both));
    }

    /// A device that signs what it is told, whatever a real one would refuse.
    struct Signer {
        pair: ring::signature::Ed25519KeyPair,
        cert: DeviceCert,
    }

    impl Signer {
        fn new(account: u8, id: &str, kind: zeyt_keys::DeviceKind) -> Self {
            use ring::signature::{Ed25519KeyPair, KeyPair as _};
            let pair = Ed25519KeyPair::from_seed_unchecked(&[account + 100; 32]).unwrap();
            let fields = zeyt_keys::DeviceCertFields {
                account_id: id.to_owned(),
                account_key_version: 1,
                device_id: [account; 16],
                signature_key: pair.public_key().as_ref().try_into().unwrap(),
                kind,
                created_at: 0,
            };
            let account = AccountSecret::from_seed(&[account; 32]).unwrap();
            let cert = DeviceCert::issue(&account, fields).unwrap();
            Self { pair, cert }
        }

        /// A copy of a version for Alice's earlier key.
        fn copy(&self, version: u32, epoch: u64, key: u8) -> Vec<u8> {
            let alice = AccountSecret::from_seed(&[1; 32]).unwrap();
            let address = CopyAddress::issue(&alice, "alice", 1).unwrap();
            let place = zeyt_keys::copy::CopyPlace {
                group_id: b"chat",
                ring_version: version,
                created_epoch: epoch,
            };
            let sign = |message: &[u8]| Ok(self.pair.sign(message).as_ref().try_into().unwrap());
            address.seal(&place, &[key; 32], &self.cert, sign).unwrap()
        }
    }

    /// Copies add to what the account knew and never to its middle, whoever signs them.
    #[test]
    fn copies_only_add_later_versions_of_the_chats_people() {
        use zeyt_keys::{AgentMode, DeviceKind};
        let alice = AccountSecret::from_seed(&[1; 32]).unwrap();
        let key = PastCopyKey::of(&alice, "alice", 1).unwrap();
        let bob = Signer::new(2, "bob", DeviceKind::Full);
        // The account knows 2 and 4; others said something of 1 and 6.
        let known = vec![
            held(1, 1, Others),
            held(2, 2, Own),
            held(4, 4, Own),
            held(6, 6, Others),
        ];
        let past = group(100, people(&[2]), known.clone());
        let with = |copies: &[Vec<u8>]| {
            let found = past.with_copies(&key, copies);
            let keys = found.group.unwrap().keys;
            (keys, found.conflicting, found.refused)
        };
        for wrong in [
            bob.copy(1, 10, 1),
            bob.copy(3, 50, 3),
            bob.copy(4, 50, 9),
            bob.copy(5, 40, 5),
            bob.copy(5, 39, 5),
            bob.copy(VERSIONS_MOST as u32 + 1, 1_000, 5),
            Signer::new(1, "alice", DeviceKind::Full).copy(5, 50, 5),
            Signer::new(2, "mallory", DeviceKind::Full).copy(5, 50, 5),
            Signer::new(3, "bob", DeviceKind::Full).copy(5, 50, 5),
            Signer::new(2, "bob", DeviceKind::Agent(AgentMode::Cloud)).copy(5, 50, 5),
            b"nothing".to_vec(),
        ] {
            assert_eq!(with(&[wrong]), (known.clone(), Vec::new(), 1));
        }
        // What others said of 6 is no end: 5 may come after it, and 6 again.
        let mut more = known.clone();
        more.insert(3, held(5, 5, Others));
        let right = [bob.copy(5, 50, 5), bob.copy(6, 60, 6), bob.copy(5, 50, 5)];
        assert_eq!(with(&right), (more, Vec::new(), 0));
        // Nor do they outweigh each other.
        let (keys, conflicting, refused) = with(&[bob.copy(6, 60, 7), bob.copy(7, 70, 7)]);
        assert_eq!((conflicting, refused), (vec![6], 0));
        assert_eq!(keys[..3], known[..3]);
        assert_eq!(keys[3..], [held(7, 7, Others)]);
        // With an earlier key of Bob's that the chat has had.
        let past = group(100, people(&[2, 3]), known);
        assert_eq!(past.with_copies(&key, &right).refused, 0);
    }

    /// A signed record still says only what a past group can be: never a group of the account's current key.
    #[test]
    fn a_record_of_a_live_group_is_refused() {
        let dir = std::env::temp_dir().join(format!("zeyt-past-unit-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let account = AccountSecret::from_seed(&[9; 32]).unwrap();
        let signer = crate::DeviceSigner::generate().unwrap();
        let fields = zeyt_keys::DeviceCertFields {
            account_id: "alice".to_owned(),
            account_key_version: 2,
            device_id: [9; 16],
            signature_key: signer.public_key(),
            kind: zeyt_keys::DeviceKind::Full,
            created_at: 0,
        };
        let cert = DeviceCert::issue(&account, fields).unwrap();
        let path = dir.join("device.db");
        let _ = std::fs::remove_file(&path);
        let device = Device::create(&path, &[7; 32], signer, cert.to_bytes(), &[8; 32]).unwrap();
        let address = CopyAddress::issue(&account, "alice", 2).unwrap();
        let secret = CopySecret::of(&account, "alice", 2).unwrap();
        let read = |version: u32, seed: u8| {
            let alice = RosterEntry::new("alice", version, key(seed), Role::Owner);
            let roster = Roster::new(Purpose::Own, vec![alice], Vec::new()).unwrap();
            let content = group(1, roster, vec![held(1, 1, Own)])
                .to_plain(false)
                .unwrap();
            let what = Archived::Group(b"chat");
            let sign = |message: &[u8]| device.sign_for_keys(message);
            let record = archive::seal(&address, &what, &content, &device.cert, sign).unwrap();
            let found = PastGroup::from_archive(&device, &secret, b"chat", &[record]);
            (found.group.is_some(), found.refused)
        };
        assert_eq!(read(1, 1), (true, 0));
        for (version, seed) in [(2, 9), (1, 9), (2, 1), (3, 1)] {
            assert_eq!(read(version, seed), (false, 1), "{version} {seed}");
        }
    }

    #[test]
    fn a_past_group_has_one_spelling() {
        let mut past = group(
            7,
            people(&[2, 3]),
            vec![held(1, 1, Others), held(2, 2, Own), held(5, 3, Mine)],
        );
        let all = [
            signed("alice", 1, 4, 4),
            signed("bob", 2, 1, 1),
            signed("bob", 3, 1, 2),
            signed("bob", 2, 2, 3),
        ];
        past.revoked = revocations(all.clone());
        let stored = past.to_plain(true).unwrap();
        assert_eq!(stored.len(), stored.capacity());
        let read = |bytes: &[u8], local| PastGroup::from_plain(b"chat", bytes, local);
        assert_eq!(read(&stored, true), Ok(past.clone()));
        // What goes into the archive does not say which device it was, and cannot claim to be this one's.
        assert_eq!(read(&stored, false), Err(BAD));
        let sent = past.to_plain(false).unwrap();
        let mut theirs = past.clone();
        theirs.keys[2].standing = Own;
        assert_eq!(read(&sent, false), Ok(theirs));
        let empty = group(0, people(&[2]), Vec::new());
        assert_eq!(read(&empty.to_plain(false).unwrap(), false), Ok(empty));

        for length in 0..sent.len() {
            assert!(read(&sent[..length], false).is_err(), "{length}");
        }
        assert_eq!(read(&[&sent[..], &[0]].concat(), false), Err(BAD));
        // Whatever reads at all is written the same way.
        for index in 0..sent.len() {
            for bit in 0..8 {
                let mut changed = sent.to_vec();
                changed[index] ^= 1 << bit;
                if let Ok(other) = read(&changed, false) {
                    assert_eq!(*other.to_plain(false).unwrap(), changed, "{index}.{bit}");
                }
            }
        }
        // Versions twice, out of order, none, too many; a revocation of someone who is not there.
        let wrong = [
            vec![held(2, 1, Own), held(2, 2, Own)],
            vec![held(2, 1, Own), held(1, 1, Own)],
            vec![held(0, 1, Own)],
            vec![held(VERSIONS_MOST as u32 + 1, 1, Own)],
        ];
        for keys in wrong {
            let bytes = group(1, people(&[2]), keys).to_plain(false).unwrap();
            assert_eq!(read(&bytes, false), Err(BAD));
        }
        // Nor a key that its account never had there, though it signed; the account's own of now is one.
        for stranger in [
            signed("eve", 1, 1, 1),
            signed("bob", 4, 1, 1),
            signed("alice", 2, 1, 1),
        ] {
            let mut past = group(1, people(&[2, 3]), Vec::new());
            past.revoked = revocations([stranger]);
            let bytes = past.to_plain(false).unwrap();
            assert_eq!(read(&bytes, false), Err(BAD));
        }
        // Revocations out of order, twice, or with another time than was signed.
        let start = group(1, people(&[2, 3]), Vec::new())
            .to_plain(false)
            .unwrap();
        let spell = |all: &[Vec<u8>]| {
            let mut bytes = start[..start.len() - 4].to_vec();
            bytes.extend_from_slice(&(all.len() as u32).to_be_bytes());
            for one in all {
                bytes.extend_from_slice(&(one.len() as u16).to_be_bytes());
                bytes.extend_from_slice(one);
            }
            bytes
        };
        let written: Vec<Vec<u8>> = revocations(all)
            .iter()
            .map(|one| one.to_bytes().to_vec())
            .collect();
        assert!(read(&spell(&written), false).is_ok());
        let (mut swapped, mut twice, mut earlier) = (written.clone(), written.clone(), written);
        swapped.swap(0, 1);
        twice.insert(0, twice[0].clone());
        let time = earlier[0].len() - zeyt_keys::SIGNATURE_BYTES - 1;
        earlier[0][time] = 0;
        for wrong in [swapped, twice, earlier] {
            assert_eq!(read(&spell(&wrong), false), Err(BAD));
        }
        // A count that promises more than there is takes no memory.
        let roster = people(&[2]).to_bytes();
        let mut short = vec![FORMAT];
        short.extend_from_slice(&[0; 8]);
        short.extend_from_slice(&(roster.len() as u32).to_be_bytes());
        short.extend_from_slice(&roster);
        short.extend_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(read(&short, false), Err(BAD));
    }
}
