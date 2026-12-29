// SPDX-License-Identifier: Apache-2.0
//! A group on this device: membership changes, incoming messages checked by [`crate::policy`], and the content ring.
//!
//! A change this device makes is pending until the server accepts it ([`Group::confirm`]) or refuses it because
//! another commit came first ([`Group::discard`], then process that commit and try again). The ring for the new epoch
//! is sealed before the commit leaves, so the server stores both at once.

use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use zeroize::Zeroizing;
use zeyt_keys::{DEVICE_ID_BYTES, DeviceCert, DeviceKind};

use rusqlite::{OptionalExtension as _, params};

use crate::device::{Device, capabilities};
use crate::ring::{self, Kept, Ring, Version};
use crate::storage::{Provider, sql};
use crate::{CIPHERSUITE, MlsError, Result, mls};
use crate::{Purpose, Role, Roster, RosterEntry, Succession};
use zeyt_content::{Kind, Place, Secret};
use zeyt_mls_rules::policy;

mod copies;
mod unsent;

pub(crate) use copies::may_vouch;
pub use copies::{KeyCopy, Restored};
pub use unsent::{Unsent, UnsentKind};

/// What a change sends: the server stores the commit, the new epoch's group info and ring, and hands the welcome to
/// the devices it adds.
#[derive(Debug, Clone)]
pub struct Outgoing {
    /// The commit (MLS message).
    pub commit: Vec<u8>,
    /// The welcome for added devices, if any (MLS message).
    pub welcome: Option<Vec<u8>>,
    /// The group info of the new epoch, with the ratchet tree, for external joins (MLS message).
    pub group_info: Vec<u8>,
    /// The ring sealed for the new epoch; `None` after an external join, which a member seals instead.
    pub ring: Option<Vec<u8>>,
}

/// What an incoming message was.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Incoming {
    /// A proposal (the server's removal), kept until someone commits it: [`Group::commit_pending`].
    Proposal,
    /// A commit, checked and merged: the group is now in `epoch`. `ring_from_author` says the author sealed a new
    /// ring with it; otherwise this device may seal the ring for the epoch itself if the server has none
    /// ([`Group::seal_ring`]).
    Commit {
        /// The new epoch.
        epoch: u64,
        /// Whether only the commit's author can seal this epoch's ring (it added a version).
        ring_from_author: bool,
    },
    /// Application data (chats, later).
    Application(Vec<u8>),
}

/// A record of a chat, opened and checked: its author's device signed it and is certified by the account key the
/// group's roster pins for the author.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenedRecord {
    /// The content: an encoded `ZeytContent` (libzeyt/proto/content.proto).
    pub content: Vec<u8>,
    /// The ring version it was sealed with.
    pub ring_version: u32,
    /// The device that signed it.
    pub device_id: [u8; DEVICE_ID_BYTES],
    /// The device's certificate, for a report.
    pub cert: Vec<u8>,
    /// The device's signature, for a report.
    pub signature: Vec<u8>,
}

/// A group on this device.
pub struct Group {
    mls: MlsGroup,
    ring: Option<Ring>,
    pending_ring: Option<Ring>,
    /// Keys restored from the account's copy that do not make a whole ring; empty once there is one.
    kept: Kept,
    /// The ring was put together from copies and no member has handed one out since: it opens, and this device
    /// neither writes with it nor hands it on before it makes a new version.
    restored: bool,
    /// The request the server has not answered yet ([`Group::unsent`]).
    outgoing: Option<Outgoing>,
    /// The epoch of the newest commit that removed someone: content waits for a ring version made at or after it.
    /// On a device that got its ring later, no earlier than when that ring's newest version was made
    /// ([`Group::newest_since_removal`]).
    removal_epoch: u64,
    /// How many revocations of its account's devices were known when the group's log was last read to its end
    /// ([`Group::caught_up`]).
    read_revocations: u64,
    /// The number the group was last read or written with ([`Group::guarded`]).
    stamp: i64,
    /// What the last commit merged here changed in a group chat's roster ([`Group::last_change`]); in memory only.
    last_change: Option<RosterChange>,
    /// Server `Remove` proposals temporarily set aside when a member's own `Remove` targets the same leaf; restored on
    /// [`Group::discard`] so a lost commit race never leaves this device with `MissingProposal`.
    stashed_proposals: Vec<QueuedProposal>,
}

/// What one commit changed in a group chat's roster: its
/// author as MLS checked them, who came in, who left, whose role changed. The apps word their service lines from this,
/// never from the server.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RosterChange {
    /// The account whose device made the commit; `None` for a device that joined by itself.
    pub author: Option<String>,
    /// Accounts that came in.
    pub joined: Vec<String>,
    /// Accounts that left, or were taken out.
    pub left: Vec<String>,
    /// Accounts whose role changed, with the new one.
    pub roles: Vec<(String, zeyt_mls_rules::Role)>,
    /// Who began to take the ownership over from an owner with no device left ([`Group::begin_succession`]).
    pub succession_begun: Option<String>,
    /// Who was to take it over, once that was called off.
    pub succession_off: Option<String>,
}

impl RosterChange {
    /// What changed from `old` to `new`: `None` when nothing of the people did, or outside a group chat.
    fn of(old: &Roster, new: &Roster, author: Option<String>) -> Option<Self> {
        if new.purpose() != zeyt_mls_rules::Purpose::Group {
            return None;
        }
        let joined: Vec<String> = new
            .accounts()
            .iter()
            // Someone back with a new account key came in anew.
            .filter(|e| old.get(&e.account_id).is_none_or(|was| was.joined != e.joined))
            .map(|e| e.account_id.clone())
            .collect();
        let left: Vec<String> = old
            .accounts()
            .iter()
            .filter(|e| new.get(&e.account_id).is_none())
            .map(|e| e.account_id.clone())
            .collect();
        let roles: Vec<(String, zeyt_mls_rules::Role)> = new
            .accounts()
            .iter()
            .filter_map(|e| {
                old.get(&e.account_id)
                    .filter(|was| was.role != e.role)
                    .map(|_| (e.account_id.clone(), e.role))
            })
            .collect();
        let successor = |roster: &Roster| roster.succession().map(|s| s.successor.clone());
        let same = new.succession() == old.succession();
        let succession_begun = if same { None } else { successor(new) };
        let ended = |who: &String| {
            new.owner()
                .is_some_and(|owner| owner.account_id.as_str() == who)
        };
        let succession_off = if same {
            None
        } else {
            successor(old).filter(|who| !ended(who))
        };
        let changed = !joined.is_empty()
            || !left.is_empty()
            || !roles.is_empty()
            || succession_begun.is_some()
            || succession_off.is_some();
        changed.then_some(Self {
            author,
            joined,
            left,
            roles,
            succession_begun,
            succession_off,
        })
    }
}

impl std::fmt::Debug for Group {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Group")
            .field("epoch", &self.epoch())
            .finish_non_exhaustive()
    }
}

/// What every member joins with: commits in the clear for the server to check and order, application data encrypted,
/// the ratchet tree in the group info so a device can join by itself. A group chat's tree is too big to travel with every
/// welcome and group info: the server, which keeps it anyway, hands it out
/// apart, and the joining device checks it against the tree hash in the group context (RFC 9420, 12.4.3.3).
///
/// Both ways in also skip the lifetimes of the leaves already in the tree (`skip_lifetime_validation`). A leaf keeps
/// its key package's lifetime until its device commits, which most devices of a chat never do, and one such leaf past
/// its date would otherwise close the group to every new device, by the joiner's clock. A key package's lifetime is
/// checked by whoever adds it; for a tree one joins RFC 9420 (7.3) only recommends the check, for this reason.
fn join_config(tree_inside: bool) -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .wire_format_policy(MIXED_PLAINTEXT_WIRE_FORMAT_POLICY)
        .use_ratchet_tree_extension(tree_inside)
        .build()
}

/// A ratchet tree handed apart from its welcome or group info.
fn read_tree(tree: Option<&[u8]>) -> Result<Option<RatchetTreeIn>> {
    tree.map(|bytes| {
        RatchetTreeIn::tls_deserialize_exact(bytes).map_err(|_| MlsError::Malformed("ratchet tree"))
    })
    .transpose()
}

fn context_extensions(roster: &Roster, server_key: &[u8]) -> Result<Extensions<GroupContext>> {
    Ok(zeyt_mls_rules::context_extensions(roster, server_key)?)
}

fn read_message(bytes: &[u8]) -> Result<MlsMessageBodyIn> {
    Ok(MlsMessageIn::tls_deserialize_exact(bytes)
        .map_err(|_| MlsError::Malformed("MLS message"))?
        .extract())
}

fn write(message: &MlsMessageOut) -> Result<Vec<u8>> {
    message.tls_serialize_detached().map_err(mls)
}

/// The place of a record in a group of this purpose, if it holds such records.
pub(crate) fn record_place<'a>(
    purpose: Purpose,
    group_id: &'a [u8],
    kind: Kind,
    conversation_id: i64,
    entry_id: &'a [u8],
) -> Result<Place<'a>> {
    // A folder has entries, not records; a draft and a personal name are the account's own.
    let allowed = match (purpose, kind) {
        (Purpose::Folder, _) => false,
        (Purpose::Conversation | Purpose::Group, Kind::Draft | Kind::Contact) => false,
        // A profile is a group chat's alone.
        (Purpose::Conversation | Purpose::Own, Kind::Profile) => false,
        (Purpose::Conversation | Purpose::Own | Purpose::Group, _) => true,
    };
    if !allowed {
        return Err(MlsError::Invalid("a record this group does not hold"));
    }
    Ok(Place {
        kind,
        group_id,
        conversation_id,
        entry_id,
    })
}

fn is_agent(device: &Device) -> bool {
    matches!(device.cert.fields().kind, DeviceKind::Agent(_))
}

/// Opens a record with the key of its version and checks its author: the device that signed it is certified by an
/// account key `roster` pins for `author`, now or before, and was not revoked by `recorded_at`.
pub(crate) fn open_signed(
    place: &Place<'_>,
    version: &Version,
    roster: &Roster,
    revoked_at: impl FnOnce(&DeviceCert) -> Option<u64>,
    author: &str,
    recorded_at: u64,
    block: &[u8],
) -> Result<OpenedRecord> {
    let opened = zeyt_content::open(place, Secret::Ring(&version.key), block)?;
    // In a group chat whoever left stays a former: what their devices signed while they were here still verifies.
    let entry = roster
        .get_author(author)
        .ok_or(MlsError::Unverified("the author is not in this chat"))?;
    let fields = opened.cert.fields();
    if place.kind == Kind::Profile && matches!(fields.kind, DeviceKind::Agent(_)) {
        return Err(MlsError::Unverified("a group's profile sealed by an agent"));
    }
    opened.check_author(
        author,
        |key| entry.has_key(key),
        revoked_at(&opened.cert),
        recorded_at,
    )?;
    Ok(OpenedRecord {
        ring_version: opened.ring_version,
        device_id: fields.device_id,
        cert: opened.cert.to_bytes().to_vec(),
        signature: opened.signature.to_vec(),
        content: opened.content,
    })
}

impl Group {
    /// A new group with this device's account as its owner. Returns the group and what the server keeps for epoch 0:
    /// its group info and its ring.
    pub fn create(
        device: &Device,
        group_id: &[u8],
        owner: RosterEntry,
    ) -> Result<(Self, Outgoing)> {
        let fields = device.cert.fields();
        if owner.account_id != fields.account_id || owner.account_key != *device.cert.account_key()
        {
            return Err(MlsError::Invalid("the owner is this device's account"));
        }
        if owner.role != Role::Owner {
            return Err(MlsError::Invalid("the creator's role"));
        }
        let roster = Roster::new(Purpose::Folder, vec![owner], Vec::new())?;
        Self::create_with(device, group_id, roster)
    }

    /// A new personal chat of this device's account and `peer`: both are members, and the
    /// roster never takes anyone else. The peer's devices and this account's other ones join by
    /// [`Group::add_devices`]; a device that comes later joins by itself.
    pub fn create_conversation(
        device: &Device,
        group_id: &[u8],
        me: RosterEntry,
        peer: RosterEntry,
    ) -> Result<(Self, Outgoing)> {
        let fields = device.cert.fields();
        if me.account_id != fields.account_id || me.account_key != *device.cert.account_key() {
            return Err(MlsError::Invalid("one of the two is this device's account"));
        }
        if peer.account_id == me.account_id {
            return Err(MlsError::Invalid("a personal chat is of two accounts"));
        }
        let roster = Roster::new(Purpose::Conversation, vec![me, peer], Vec::new())?;
        Self::create_with(device, group_id, roster)
    }

    /// This account's own group of its devices: its ring seals «Заметки» and drafts. The account's
    /// other devices join by [`Group::add_devices`] or by themselves.
    pub fn create_own(
        device: &Device,
        group_id: &[u8],
        me: RosterEntry,
    ) -> Result<(Self, Outgoing)> {
        let fields = device.cert.fields();
        if me.account_id != fields.account_id || me.account_key != *device.cert.account_key() {
            return Err(MlsError::Invalid("the account is this device's"));
        }
        let roster = Roster::new(Purpose::Own, vec![me], Vec::new())?;
        Self::create_with(device, group_id, roster)
    }

    /// A new group chat with this device's account as its owner and first member:
    /// people come in by [`Group::add_people`], each with a new ring version, and read only what comes after.
    pub fn create_group(
        device: &Device,
        group_id: &[u8],
        mut me: RosterEntry,
    ) -> Result<(Self, Outgoing)> {
        let fields = device.cert.fields();
        if me.account_id != fields.account_id || me.account_key != *device.cert.account_key() {
            return Err(MlsError::Invalid("the owner is this device's account"));
        }
        me.role = Role::Owner;
        me.joined = 0;
        let roster = Roster::new(Purpose::Group, vec![me], Vec::new())?;
        Self::create_with(device, group_id, roster)
    }

    fn create_with(device: &Device, group_id: &[u8], roster: Roster) -> Result<(Self, Outgoing)> {
        if group_id.is_empty() || group_id.len() > 64 {
            return Err(MlsError::Invalid("group id"));
        }
        device.transact(|provider| {
            let exists: Option<i64> = provider
                .sql()
                .query_row(
                    "SELECT 1 FROM zeyt_groups WHERE group_id = ?1",
                    [group_id],
                    |row| row.get(0),
                )
                .optional()
                .map_err(sql)?;
            if exists.is_some() {
                return Err(MlsError::State("group already exists"));
            }
            let mls = MlsGroup::builder()
                .with_group_id(GroupId::from_slice(group_id))
                .ciphersuite(CIPHERSUITE)
                .with_wire_format_policy(MIXED_PLAINTEXT_WIRE_FORMAT_POLICY)
                .use_ratchet_tree_extension(true)
                .with_capabilities(capabilities())
                .with_leaf_node_extensions(device.leaf_extensions()?)
                .map_err(mls)?
                .with_group_context_extensions(context_extensions(&roster, &device.server_key)?)
                .build(provider, &device.signer, device.credential())
                .map_err(mls)?;
            let mut group = Self {
                mls,
                ring: Some(Ring::first(0)?),
                pending_ring: None,
                kept: Kept::default(),
                restored: false,
                outgoing: None,
                removal_epoch: 0,
                read_revocations: device.own_revocations(),
                stamp: 0,
                last_change: None,
                stashed_proposals: Vec::new(),
            };
            let out = Outgoing {
                commit: Vec::new(),
                welcome: None,
                // The first group info carries its one-leaf tree: the server builds its state from it.
                group_info: group.group_info_with(provider, device, true)?,
                ring: Some(group.seal_ring_with(provider)?),
            };
            group.outgoing = Some(out.clone());
            group.save(provider)?;
            Ok((group, out))
        })
    }

    /// Joins by a welcome: checks the whole group (roster, server, every device) before keeping it. The ring of the
    /// welcome's epoch can come with it or later ([`Group::install_ring`]).
    pub fn join_welcome(device: &Device, welcome: &[u8], ring: Option<&[u8]>) -> Result<Self> {
        Self::join_welcome_with_tree(device, welcome, ring, None)
    }

    /// [`Group::join_welcome`] with the ratchet tree handed apart, as a group chat's welcome comes (its tree is checked
    /// against the tree hash the welcome's group context names).
    pub fn join_welcome_with_tree(
        device: &Device,
        welcome: &[u8],
        ring: Option<&[u8]>,
        tree: Option<&[u8]>,
    ) -> Result<Self> {
        let MlsMessageBodyIn::Welcome(welcome) = read_message(welcome)? else {
            return Err(MlsError::Malformed("welcome"));
        };
        let tree = read_tree(tree)?;
        let tree_inside = tree.is_none();
        // One transaction: a group that breaks the rules leaves nothing behind, not even the used key package.
        device.transact(|provider| {
            let mut builder =
                StagedWelcome::build_from_welcome(provider, &join_config(tree_inside), welcome)
                    .map_err(mls)?
                    .skip_lifetime_validation();
            if let Some(tree) = tree {
                builder = builder.with_ratchet_tree(tree);
            }
            let mls = builder
                .build()
                .map_err(mls)?
                .into_group(provider)
                .map_err(mls)?;
            Self::accept_joined(device, provider, mls, ring)
        })
    }

    /// Joins by itself, with an external commit over the group info the server keeps: a new device of an account that
    /// is already in the roster. The commit goes to the server; until a member seals the ring for
    /// the new epoch, the group has no ring.
    pub fn join_external(device: &Device, group_info: &[u8]) -> Result<(Self, Outgoing)> {
        Self::join_external_with_tree(device, group_info, None)
    }

    /// [`Group::join_external`] with the ratchet tree handed apart, as the server hands a group chat's.
    pub fn join_external_with_tree(
        device: &Device,
        group_info: &[u8],
        tree: Option<&[u8]>,
    ) -> Result<(Self, Outgoing)> {
        let MlsMessageBodyIn::GroupInfo(group_info) = read_message(group_info)? else {
            return Err(MlsError::Malformed("group info"));
        };
        let tree = read_tree(tree)?;
        let tree_inside = tree.is_none();
        // The commit is encrypted to the group's external key before anything else of the group info is checked, and
        // MLS takes a key of any length.
        if group_info.extensions().external_pub().is_some_and(|key| {
            key.external_pub().as_slice().len() != zeyt_mls_rules::HPKE_PUBLIC_KEY_BYTES
        }) {
            return Err(MlsError::Refused(
                "a group info with an external key of the wrong length",
            ));
        }
        let leaf = LeafNodeParameters::builder()
            .with_capabilities(capabilities())
            .with_extensions(device.leaf_extensions()?)
            .build();
        device.transact(|provider| {
            let mut builder = MlsGroup::external_commit_builder()
                .with_config(join_config(tree_inside))
                .skip_lifetime_validation();
            if let Some(tree) = tree {
                builder = builder.with_ratchet_tree(tree);
            }
            let (mls, bundle) = builder
                .build_group(provider, group_info, device.credential())
                .map_err(mls)?
                .leaf_node_parameters(leaf)
                .load_psks(provider.storage())
                .map_err(mls)?
                .build(provider.rand(), provider.crypto(), &device.signer, |_| true)
                .map_err(mls)?
                .finalize(provider)
                .map_err(mls)?;
            // A lost device may still be here, revoked: nobody who could remove it may be left, and this commit may
            // remove no one. It goes with this device's first commit (`commit_with`), as in any group.
            let mut group = Self::accept_joined(device, provider, mls, None)?;
            let (commit, _, group_info) = bundle.into_messages();
            let group_info = match group_info {
                Some(info) => write(&info)?,
                None => group.group_info_with(provider, device, group.tree_inside()?)?,
            };
            let out = Outgoing {
                commit: write(&commit)?,
                welcome: None,
                group_info,
                ring: None,
            };
            group.outgoing = Some(out.clone());
            group.save(provider)?;
            Ok((group, out))
        })
    }

    /// A joined group passes the rules or the transaction that brought it in rolls back.
    fn accept_joined(
        device: &Device,
        provider: &Provider<'_>,
        mls: MlsGroup,
        ring: Option<&[u8]>,
    ) -> Result<Self> {
        let exists: Option<i64> = provider
            .sql()
            .query_row(
                "SELECT 1 FROM zeyt_groups WHERE group_id = ?1",
                [mls.group_id().as_slice()],
                |row| row.get(0),
            )
            .optional()
            .map_err(sql)?;
        if exists.is_some() {
            return Err(MlsError::State("group already exists"));
        }
        policy::check_group(mls.public_group(), &device.cert, &device.server_key)?;
        // The ring a joining device installs is the one sealed for its epoch, after any removal before it.
        let mut group = Self {
            mls,
            ring: None,
            pending_ring: None,
            kept: Kept::default(),
            restored: false,
            outgoing: None,
            removal_epoch: 0,
            // A welcome waits for long, and the group goes on meanwhile: its log is read first.
            read_revocations: 0,
            stamp: 0,
            last_change: None,
            stashed_proposals: Vec::new(),
        };
        if let Some(ring) = ring {
            // Its older versions only open past messages, never push notices ([`Group::newest_since_removal`]).
            group.install_ring_with(provider, ring)?;
        }
        group.save(provider)?;
        Ok(group)
    }

    /// A group this device keeps, as the database has it.
    pub fn load(device: &Device, group_id: &[u8]) -> Result<Self> {
        device.read(|provider| Self::load_with(provider, group_id))
    }

    fn load_with(provider: &Provider<'_>, group_id: &[u8]) -> Result<Self> {
        let mls = MlsGroup::load(provider.storage(), &GroupId::from_slice(group_id))
            .map_err(mls)?
            .ok_or(MlsError::State("no such group on this device"))?;
        type Blob = Option<Vec<u8>>;
        let (
            ring,
            pending_ring,
            kept,
            outgoing,
            restored,
            removal_epoch,
            read_revocations,
            stamp,
            stashed_proposals,
        ): (Blob, Blob, Blob, Blob, bool, i64, i64, i64, Blob) = provider
            .sql()
            .query_row(
                "SELECT ring, pending_ring, kept, outgoing, restored, removal_epoch, read_revocations, stamp, stashed_proposals
                 FROM zeyt_groups WHERE group_id = ?1",
                [group_id],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                        row.get(6)?,
                        row.get(7)?,
                        row.get(8)?,
                    ))
                },
            )
            .optional()
            .map_err(sql)?
            .ok_or(MlsError::Storage("a group without its Zeyt row".to_owned()))?;
        let stashed_proposals: Vec<QueuedProposal> = match stashed_proposals {
            Some(bytes) => serde_json::from_slice(&bytes)
                .map_err(|_| MlsError::Storage("stashed proposals".to_owned()))?,
            None => Vec::new(),
        };
        // A group chat's ring on a device may start above 1 and miss versions (ring.rs).
        let group_chat = policy::roster_of(mls.extensions())
            .is_ok_and(|roster| roster.purpose() == Purpose::Group);
        let read = |bytes: Option<Vec<u8>>| {
            bytes
                .map(|b| {
                    let b = Zeroizing::new(b);
                    if group_chat {
                        Ring::from_plain_part(&b)
                    } else {
                        Ring::from_plain(&b)
                    }
                })
                .transpose()
        };
        Ok(Self {
            mls,
            ring: read(ring)?,
            pending_ring: read(pending_ring)?,
            kept: kept
                .map(|bytes| Kept::from_plain(&Zeroizing::new(bytes)))
                .transpose()?
                .unwrap_or_default(),
            restored,
            outgoing: outgoing
                .map(|bytes| Outgoing::from_stored(&bytes))
                .transpose()?,
            removal_epoch: u64::try_from(removal_epoch)
                .map_err(|_| MlsError::Storage("a stored epoch".to_owned()))?,
            read_revocations: u64::try_from(read_revocations)
                .map_err(|_| MlsError::Storage("a stored count".to_owned()))?,
            stamp,
            last_change: None,
            stashed_proposals,
        })
    }

    /// Writes Zeyt's part of the group in the same transaction as OpenMLS's.
    fn save(&mut self, provider: &Provider<'_>) -> Result<()> {
        let stamp = ring::random_number()?;
        let ring = self.ring.as_ref().map(Ring::to_plain);
        let pending_ring = self.pending_ring.as_ref().map(Ring::to_plain);
        let kept = (!self.kept.0.is_empty()).then(|| self.kept.to_plain());
        let outgoing = self
            .outgoing
            .as_ref()
            .map(Outgoing::to_stored)
            .transpose()?;
        let stashed_proposals = if self.stashed_proposals.is_empty() {
            None
        } else {
            Some(
                serde_json::to_vec(&self.stashed_proposals)
                    .map_err(|_| MlsError::Storage("stashed proposals".to_owned()))?,
            )
        };
        provider
            .sql()
            .execute(
                "INSERT INTO zeyt_groups (group_id, ring, pending_ring, kept, restored, outgoing, removal_epoch, read_revocations, stamp, stashed_proposals)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                 ON CONFLICT (group_id) DO UPDATE SET
                     ring = excluded.ring, pending_ring = excluded.pending_ring, kept = excluded.kept,
                     restored = excluded.restored, outgoing = excluded.outgoing,
                     removal_epoch = excluded.removal_epoch,
                     read_revocations = excluded.read_revocations, stamp = excluded.stamp,
                     stashed_proposals = excluded.stashed_proposals",
                params![
                    self.group_id(),
                    ring.as_deref().map(Vec::as_slice),
                    pending_ring.as_deref().map(Vec::as_slice),
                    kept.as_deref().map(Vec::as_slice),
                    self.restored,
                    outgoing,
                    i64::try_from(self.removal_epoch).map_err(|_| MlsError::Invalid("epoch"))?,
                    i64::try_from(self.read_revocations).map_err(|_| MlsError::Invalid("count"))?,
                    stamp,
                    stashed_proposals
                ],
            )
            .map_err(sql)?;
        self.stamp = stamp;
        Ok(())
    }

    /// The database has the group as this one holds it. Writing over a newer one would bring back its past: the keys
    /// of its later epochs would be gone, and the group with them.
    fn check_current(&self, provider: &Provider<'_>) -> Result<()> {
        let stored: Option<i64> = provider
            .sql()
            .query_row(
                "SELECT stamp FROM zeyt_groups WHERE group_id = ?1",
                [self.group_id()],
                |row| row.get(0),
            )
            .optional()
            .map_err(sql)?;
        if stored != Some(self.stamp) {
            return Err(MlsError::State("the group was changed elsewhere"));
        }
        Ok(())
    }

    /// Runs a change of this group in one transaction with Zeyt's row. If anything fails, the database rolls back and
    /// the group in memory is read again from it, so memory never runs ahead of the disk. Memory behind the disk (the
    /// same group opened twice) is such a failure too ([`Group::check_current`]).
    fn guarded<T>(
        &mut self,
        device: &Device,
        work: impl FnOnce(&mut Self, &Provider<'_>) -> Result<T>,
    ) -> Result<T> {
        let result = device.transact(|provider| {
            self.check_current(provider)?;
            let out = work(self, provider)?;
            self.save(provider)?;
            Ok(out)
        });
        if result.is_err() {
            let id = self.group_id().to_vec();
            if let Ok(fresh) = Self::load(device, &id) {
                *self = fresh;
            }
        }
        result
    }

    /// Forgets the group on this device (it left or was removed): OpenMLS's state and Zeyt's row, in one transaction.
    /// After it this value holds no group and is only to be dropped. If it fails, the group is still on the device and
    /// is read again from the database, as after any failed change ([`Group::guarded`]).
    pub fn delete(&mut self, device: &Device) -> Result<()> {
        let result = device.transact(|provider| {
            self.check_current(provider)?;
            self.mls.delete(provider.storage()).map_err(mls)?;
            provider
                .sql()
                .execute(
                    "DELETE FROM zeyt_groups WHERE group_id = ?1",
                    [self.group_id()],
                )
                .map_err(sql)?;
            Ok(())
        });
        if result.is_err() {
            let id = self.group_id().to_vec();
            if let Ok(fresh) = Self::load(device, &id) {
                *self = fresh;
            }
        }
        result
    }

    /// The group's id.
    pub fn group_id(&self) -> &[u8] {
        self.mls.group_id().as_slice()
    }

    /// The current epoch.
    pub fn epoch(&self) -> u64 {
        self.mls.epoch().as_u64()
    }

    /// The roster: the app compares its account keys with the ones it pinned.
    pub fn roster(&self) -> Result<Roster> {
        Ok(policy::roster_of(self.mls.extensions())?)
    }

    /// Whether this device is still in the group: false once a commit took it out. Such a group is only history on this
    /// device; a welcome back (or joining by itself, when its account is in the roster again) starts it anew.
    pub fn is_active(&self) -> bool {
        self.mls.is_active()
    }

    /// The devices in the group: account and device id of each leaf.
    pub fn devices(&self) -> Result<Vec<(String, [u8; DEVICE_ID_BYTES])>> {
        self.mls
            .members()
            .map(|member| {
                let leaf = self
                    .mls
                    .public_group()
                    .leaf(member.index)
                    .ok_or(MlsError::State("a member without a leaf"))?;
                let cert = policy::check_leaf(leaf, &self.roster()?)?;
                Ok((cert.fields().account_id.clone(), cert.fields().device_id))
            })
            .collect()
    }

    /// The leaf index of a device, as the server names it in a removal proposal.
    pub fn leaf_index(&self, device_id: &[u8; DEVICE_ID_BYTES]) -> Result<Option<u32>> {
        Ok(self
            .leaves_where(|_, id| id == device_id)?
            .first()
            .map(|index| index.u32()))
    }

    /// The group info of the current epoch, with the ratchet tree.
    pub fn group_info(&self, device: &Device) -> Result<Vec<u8>> {
        device.read(|provider| self.group_info_with(provider, device, self.tree_inside()?))
    }

    fn group_info_with(
        &self,
        provider: &Provider<'_>,
        device: &Device,
        with_tree: bool,
    ) -> Result<Vec<u8>> {
        write(
            &self
                .mls
                .export_group_info(provider.crypto(), &device.signer, with_tree)
                .map_err(mls)?,
        )
    }

    /// Whether this group's welcomes and group infos carry the ratchet tree: every group's but a group chat's, whose
    /// tree the server hands out apart ([`join_config`]).
    fn tree_inside(&self) -> Result<bool> {
        Ok(self.roster()?.purpose() != Purpose::Group)
    }

    /// The ratchet tree of the current epoch, as the server hands it out apart from a group chat's welcomes and group
    /// infos (for the tests and the stand: the server exports its own).
    pub fn ratchet_tree(&self) -> Result<Vec<u8>> {
        self.mls
            .export_ratchet_tree()
            .tls_serialize_detached()
            .map_err(mls)
    }

    fn my_role(&self, device: &Device) -> Result<Role> {
        Ok(self
            .roster()?
            .get(&device.cert.fields().account_id)
            .ok_or(MlsError::State("this account is not in the roster"))?
            .role)
    }

    fn key_packages(device: &Device, key_packages: &[Vec<u8>]) -> Result<Vec<KeyPackage>> {
        key_packages
            .iter()
            .map(|bytes| {
                let MlsMessageBodyIn::KeyPackage(package) = read_message(bytes)? else {
                    return Err(MlsError::Malformed("key package"));
                };
                let package = device.read(|provider| {
                    package
                        .validate(provider.crypto(), ProtocolVersion::Mls10)
                        .map_err(|_| MlsError::Refused("an invalid key package"))
                })?;
                // MLS's own checks pass an init key of any length, and the welcome is encrypted to it.
                policy::check_init_key(&package)?;
                Ok(package)
            })
            .collect()
    }

    pub(crate) fn no_pending(&self) -> Result<()> {
        if self.mls.pending_commit().is_some() {
            Err(MlsError::State("a commit is pending"))
        } else {
            Ok(())
        }
    }

    /// Adds people: their roster entries and a key package of each of their devices. Owners and admins only. In a group
    /// chat, someone of the roster with a newer account key comes back as a new member in the same commit: the devices of
    /// the earlier key leave, and nothing from before is read with the new one. Someone of the roster
    /// with the same key is refused: with the join number they have, they would be handed the keys of what was written
    /// while they were out. Whoever was taken out of the chat and still stands in the roster leaves it first, by a commit
    /// of its own ([`Group::remove_people`], [`Group::commit_pending_dropping`]).
    pub fn add_people(
        &mut self,
        device: &Device,
        people: Vec<RosterEntry>,
        key_packages: &[Vec<u8>],
    ) -> Result<Outgoing> {
        self.no_pending()?;
        if is_agent(device) {
            return Err(MlsError::Refused("an agent cannot change the roster"));
        }
        let role = self.my_role(device)?;
        if !role.manages() || (role != Role::Owner && people.iter().any(|p| p.role == Role::Owner))
        {
            return Err(MlsError::Refused("only owners and admins add people"));
        }
        let old = self.roster()?;
        if old.purpose() == Purpose::Group
            && people.iter().any(|new| {
                old.get(&new.account_id)
                    .is_some_and(|was| was.account_key == new.account_key)
            })
        {
            return Err(MlsError::Refused("someone already in the group is added"));
        }
        let back: Vec<String> = people
            .iter()
            .filter(|_| old.purpose() == Purpose::Group)
            .filter(|new| {
                old.get(&new.account_id)
                    .is_some_and(|was| was.account_key != new.account_key)
            })
            .map(|new| new.account_id.clone())
            .collect();
        let back: Vec<&str> = back.iter().map(String::as_str).collect();
        if back
            .iter()
            .any(|id| old.get(id).is_some_and(|was| was.role == Role::Owner))
        {
            return Err(MlsError::Refused("the owner's key is not replaced"));
        }
        let roster = old.changed(people, &back)?;
        let packages = Self::key_packages(device, key_packages)?;
        for package in &packages {
            device.check_new_leaf(package.leaf_node(), &roster)?;
        }
        let leaves = self.leaves_where(|account, _| back.contains(&account))?;
        self.commit(device, packages, leaves, Some(roster), false)
    }

    /// Adds devices of accounts already in the roster (an agent the roster admits, or a person's new device).
    pub fn add_devices(&mut self, device: &Device, key_packages: &[Vec<u8>]) -> Result<Outgoing> {
        self.no_pending()?;
        if is_agent(device) {
            return Err(MlsError::Refused("an agent cannot add devices"));
        }
        let roster = self.roster()?;
        let packages = Self::key_packages(device, key_packages)?;
        for package in &packages {
            device.check_new_leaf(package.leaf_node(), &roster)?;
        }
        self.commit(device, packages, Vec::new(), None, false)
    }

    /// Admits agents into the roster (owners and admins); each joins with [`Group::add_devices`].
    pub fn admit_agents(
        &mut self,
        device: &Device,
        agents: &[[u8; DEVICE_ID_BYTES]],
    ) -> Result<Outgoing> {
        self.no_pending()?;
        if is_agent(device) || !self.my_role(device)?.manages() {
            return Err(MlsError::Refused("only owners and admins admit agents"));
        }
        let roster = self.roster()?.with_agents(agents, &[])?;
        self.commit(device, Vec::new(), Vec::new(), Some(roster), false)
    }

    /// Removes people with all their devices (owners and admins); a new ring version follows.
    pub fn remove_people(&mut self, device: &Device, account_ids: &[&str]) -> Result<Outgoing> {
        self.no_pending()?;
        if is_agent(device) {
            return Err(MlsError::Refused("an agent cannot remove people"));
        }
        let mine = self.my_role(device)?;
        if !mine.manages() {
            return Err(MlsError::Refused("only owners and admins remove people"));
        }
        let roster = self.roster()?;
        if roster.purpose() == Purpose::Group
            && mine != Role::Owner
            && account_ids.iter().any(|id| {
                roster
                    .get(id)
                    .is_some_and(|entry| entry.role == Role::Owner)
            })
        {
            return Err(MlsError::Refused("an admin does not remove the owner"));
        }
        let leaves = self.leaves_where(|account, _| account_ids.contains(&account))?;
        let roster = self.roster()?.changed(Vec::new(), account_ids)?;
        self.commit(device, Vec::new(), leaves, Some(roster), true)
    }

    /// Removes devices: this account's own, or any (owners and admins). A new ring version follows.
    pub fn remove_devices(
        &mut self,
        device: &Device,
        device_ids: &[[u8; DEVICE_ID_BYTES]],
    ) -> Result<Outgoing> {
        self.no_pending()?;
        if is_agent(device) {
            return Err(MlsError::Refused("an agent cannot remove devices"));
        }
        let roster = self.roster()?;
        let own = device.cert.fields().account_id.clone();
        let mine = roster.get(&own).map(|entry| entry.role);
        // Of a group chat's owner, only the owner's own devices take them out.
        let owners = self.leaves_where(|account, id| {
            device_ids.contains(id)
                && account != own
                && roster
                    .get(account)
                    .is_some_and(|entry| entry.role == Role::Owner)
        })?;
        if roster.purpose() == Purpose::Group && !owners.is_empty() && mine != Some(Role::Owner) {
            return Err(MlsError::Refused(
                "an admin does not remove the owner's devices",
            ));
        }
        let leaves = self.leaves_where(|_, id| device_ids.contains(id))?;
        self.commit(device, Vec::new(), leaves, None, true)
    }

    /// In a group chat: changes an account's role. Owners and admins make admins and members;
    /// only the owner hands ownership on, and becomes an admin with it, since a group chat has one owner at most.
    pub fn set_role(&mut self, device: &Device, account_id: &str, role: Role) -> Result<Outgoing> {
        self.no_pending()?;
        if is_agent(device) {
            return Err(MlsError::Refused("an agent cannot change roles"));
        }
        let old = self.roster()?;
        if old.purpose() != Purpose::Group {
            return Err(MlsError::Refused(
                "roles change this way only in a group chat",
            ));
        }
        let mine = self.my_role(device)?;
        let theirs = old
            .get(account_id)
            .ok_or(MlsError::Invalid("an account outside the group"))?
            .role;
        let own_account = &device.cert.fields().account_id;
        if !mine.manages() || account_id == own_account {
            return Err(MlsError::Refused(
                "only owners and admins change others' roles",
            ));
        }
        if (role == Role::Owner || theirs == Role::Owner) && mine != Role::Owner {
            return Err(MlsError::Refused("only the owner hands ownership on"));
        }
        // One owner at most: handing ownership on, the owner becomes an admin in the same commit.
        let mut roster = old.clone();
        if role == Role::Owner {
            roster = roster.with_role(own_account, Role::Admin)?;
        }
        let roster = roster.with_role(account_id, role)?;
        self.commit(device, Vec::new(), Vec::new(), Some(roster), false)
    }

    /// In a group chat with no owner or admin left in its roster (they left, or left with their deleted account): the
    /// member who joined first of those with a device in it makes themselves an admin. An owner or
    /// admin whose devices the server took out still manages it. Every device and the server check that it is them.
    pub fn claim_admin(&mut self, device: &Device) -> Result<Outgoing> {
        self.no_pending()?;
        let roster = self.roster()?;
        if !self.may_claim_admin(device)? {
            return Err(MlsError::Refused(
                "someone else manages this group, or joined first",
            ));
        }
        let roster = roster.with_role(&device.cert.fields().account_id, Role::Admin)?;
        self.commit(device, Vec::new(), Vec::new(), Some(roster), false)
    }

    /// Whether this account may make itself an admin now ([`Group::claim_admin`]).
    pub fn may_claim_admin(&self, device: &Device) -> Result<bool> {
        if is_agent(device) {
            return Ok(false);
        }
        let roster = self.roster()?;
        if roster.purpose() != Purpose::Group {
            return Ok(false);
        }
        let with_devices = self.accounts_with_devices()?;
        let managed = roster.accounts().iter().any(|entry| entry.role.manages());
        let first = roster
            .accounts()
            .iter()
            .filter(|entry| with_devices.contains(&entry.account_id))
            .min_by_key(|entry| entry.joined);
        let own = &device.cert.fields().account_id;
        Ok(!managed && first.is_some_and(|entry| &entry.account_id == own))
    }

    fn accounts_with_devices(&self) -> Result<Vec<String>> {
        Ok(self
            .devices()?
            .into_iter()
            .map(|(account, _)| account)
            .collect())
    }

    /// Whether this account may begin the replacement of a group chat's owner who has no device left in it
    /// ([`Group::begin_succession`]). Not while one is under way.
    pub fn may_begin_succession(&self, device: &Device) -> Result<bool> {
        let roster = self.roster()?;
        Ok(!is_agent(device)
            && roster.succession().is_none()
            && roster.may_succeed(
                &self.accounts_with_devices()?,
                &device.cert.fields().account_id,
            ))
    }

    /// Begins the replacement of the owner of a group chat by this account: written into the
    /// signed roster for everyone to see. It takes effect only with [`Group::finish_succession`], which the server lets
    /// through once the wait is over.
    pub fn begin_succession(&mut self, device: &Device) -> Result<Outgoing> {
        self.no_pending()?;
        if !self.may_begin_succession(device)? {
            return Err(MlsError::Refused("the owner cannot be replaced now"));
        }
        let roster = self.roster()?.with_succession(Some(Succession {
            successor: device.cert.fields().account_id.clone(),
            epoch: self.epoch() + 1,
        }))?;
        self.commit(device, Vec::new(), Vec::new(), Some(roster), false)
    }

    /// Calls the owner's replacement off: the owner who is back, an admin, or whoever was to take over.
    pub fn cancel_succession(&mut self, device: &Device) -> Result<Outgoing> {
        self.no_pending()?;
        let roster = self.roster()?;
        let own = &device.cert.fields().account_id;
        let successor = roster
            .succession()
            .ok_or(MlsError::Invalid("no owner is being replaced"))?
            .successor
            .clone();
        if is_agent(device) || !(self.my_role(device)?.manages() || &successor == own) {
            return Err(MlsError::Refused(
                "a member cannot call off the owner's replacement",
            ));
        }
        let roster = roster.with_succession(None)?;
        self.commit(device, Vec::new(), Vec::new(), Some(roster), false)
    }

    /// Makes this account, the successor, the group chat's owner, and the owner before a plain member. Refused while
    /// the owner has a device in the group: they came back.
    pub fn finish_succession(&mut self, device: &Device) -> Result<Outgoing> {
        self.no_pending()?;
        let roster = self.roster()?;
        let own = &device.cert.fields().account_id;
        let mine = roster
            .succession()
            .is_some_and(|under_way| &under_way.successor == own);
        let owner_here = match roster.owner() {
            Some(owner) => self.accounts_with_devices()?.contains(&owner.account_id),
            None => false,
        };
        if is_agent(device) || !mine || owner_here {
            return Err(MlsError::Refused("the owner cannot be replaced now"));
        }
        let roster = roster.succeeded()?;
        self.commit(device, Vec::new(), Vec::new(), Some(roster), false)
    }

    /// Leaves a group chat: proposals to remove every device of this account, for the server to pass on; the next
    /// commit of another member takes them, and the account stays among the formers. The only
    /// owner or admin hands that on first ([`Group::set_role`]), unless nobody else is left.
    pub fn leave(&mut self, device: &Device) -> Result<Vec<Vec<u8>>> {
        self.leave_with(device, false)
    }

    /// Leaves a group chat for good, as the account is being deleted: the only owner or admin too, without naming
    /// another. Once its account is no longer in the roster, the member who joined first may become an admin
    /// ([`Group::claim_admin`]); the server alone can never bring that about.
    pub fn leave_for_good(&mut self, device: &Device) -> Result<Vec<Vec<u8>>> {
        self.leave_with(device, true)
    }

    fn leave_with(&mut self, device: &Device, for_good: bool) -> Result<Vec<Vec<u8>>> {
        self.no_pending()?;
        if is_agent(device) {
            return Err(MlsError::Refused("an agent cannot leave for its account"));
        }
        let roster = self.roster()?;
        if roster.purpose() != Purpose::Group {
            return Err(MlsError::Refused("only a group chat is left this way"));
        }
        let own = device.cert.fields().account_id.clone();
        let mine = self.my_role(device)?;
        let other_managers = roster
            .accounts()
            .iter()
            .any(|entry| entry.account_id != own && entry.role.manages());
        let others = roster
            .accounts()
            .iter()
            .any(|entry| entry.account_id != own);
        if mine.manages() && !other_managers && others && !for_good {
            return Err(MlsError::Refused(
                "the last owner or admin names another before leaving",
            ));
        }
        let leaves = self.leaves_where(|account, _| account == own)?;
        self.guarded(device, |group, provider| {
            let mut messages = Vec::with_capacity(leaves.len());
            for leaf in leaves {
                // Kept here too, so this device takes the commit that removes it. It commits nothing more itself
                // ([`Group::commit`]): another member takes them.
                let (message, _) = group
                    .mls
                    .propose_remove_member(provider, &device.signer, leaf)
                    .map_err(mls)?;
                messages.push(write(&message)?);
            }
            Ok(messages)
        })
    }

    /// In a group chat: the accounts whose every device leaves by its own proposals among those kept here (they left,
    /// [`Group::leave`]); the commit that takes the proposals makes them formers.
    fn leaving_accounts(&self) -> Result<Vec<String>> {
        let roster = self.roster()?;
        if roster.purpose() != Purpose::Group {
            return Ok(Vec::new());
        }
        let group = self.mls.public_group();
        let mut leaving: Vec<String> = Vec::new();
        let mut removed: Vec<LeafNodeIndex> = Vec::new();
        for queued in self.mls.pending_proposals() {
            if let (Proposal::Remove(remove), Sender::Member(by)) =
                (queued.proposal(), queued.sender())
            {
                let proposer = policy::cert_at(group, *by)?;
                if matches!(proposer.fields().kind, DeviceKind::Agent(_)) {
                    continue;
                }
                let account = policy::account_at(group, remove.removed())?;
                if proposer.fields().account_id == account {
                    removed.push(remove.removed());
                    if !leaving.contains(&account) {
                        leaving.push(account);
                    }
                }
            }
        }
        if leaving.is_empty() {
            return Ok(leaving);
        }
        let leaves = self.leaf_accounts()?;
        let mut gone = Vec::new();
        for account in leaving {
            let all = leaves
                .iter()
                .filter(|(_, of)| *of == account)
                .all(|(leaf, _)| removed.contains(leaf));
            if all {
                gone.push(account);
            }
        }
        Ok(gone)
    }

    /// Every leaf with its account, each certificate checked once: for asking about many accounts at a time, where
    /// [`Group::leaves_where`] would check every leaf again for each of them.
    fn leaf_accounts(&self) -> Result<Vec<(LeafNodeIndex, String)>> {
        let roster = self.roster()?;
        let mut leaves = Vec::new();
        for member in self.mls.members() {
            let leaf = self
                .mls
                .public_group()
                .leaf(member.index)
                .ok_or(MlsError::State("a member without a leaf"))?;
            let cert = policy::check_leaf(leaf, &roster)?;
            leaves.push((member.index, cert.fields().account_id.clone()));
        }
        Ok(leaves)
    }

    fn leaves_where(
        &self,
        pick: impl Fn(&str, &[u8; DEVICE_ID_BYTES]) -> bool,
    ) -> Result<Vec<LeafNodeIndex>> {
        let roster = self.roster()?;
        let mut leaves = Vec::new();
        for member in self.mls.members() {
            let leaf = self
                .mls
                .public_group()
                .leaf(member.index)
                .ok_or(MlsError::State("a member without a leaf"))?;
            let cert = policy::check_leaf(leaf, &roster)?;
            if pick(&cert.fields().account_id, &cert.fields().device_id) {
                leaves.push(member.index);
            }
        }
        Ok(leaves)
    }

    /// Makes the commit the group waits for ([`Group::owes_commit`]): the proposals kept so far (the server's removals),
    /// this account's revoked devices, a new version of a restored ring.
    pub fn commit_pending(&mut self, device: &Device) -> Result<Outgoing> {
        self.commit_pending_dropping(device, &[])
    }

    /// [`Group::commit_pending`] that also makes formers of `gone`: accounts the server took out of the group chat
    /// (removed, banned, deleted), as the chat's member list tells the app. Only those of them whose every device
    /// leaves in this commit, or that have none left, are dropped; the others stay. Every device checks the same
    /// (`zeyt-mls-rules`): a member drops only accounts that keep no device.
    ///
    /// Nothing need be pending: a removal may have gone with someone's other commit, or there was no device to remove.
    /// Whoever it was then still stands in the roster ([`Group::left_behind`]) until a commit like this one.
    pub fn commit_pending_dropping(&mut self, device: &Device, gone: &[&str]) -> Result<Outgoing> {
        self.no_pending()?;
        let removes = self.proposes_removal();
        // Whoever left a group chat becomes a former in the same commit.
        let mut leaving = self.leaving_accounts()?;
        for account in self.left_behind(gone)? {
            if !leaving.contains(&account) {
                leaving.push(account);
            }
        }
        let roster = if leaving.is_empty() {
            None
        } else {
            let names: Vec<&str> = leaving.iter().map(String::as_str).collect();
            Some(self.roster()?.changed(Vec::new(), &names)?)
        };
        self.commit(device, Vec::new(), Vec::new(), roster, removes)
    }

    /// In a group chat: who of `gone`, the accounts the server took out of the chat, is still in the roster and keeps no
    /// device once the removals kept here are made: whom [`Group::commit_pending_dropping`] drops. Never an owner or
    /// admin: they leave the roster by their own proposals, or by [`Group::remove_people`].
    pub fn left_behind(&self, gone: &[&str]) -> Result<Vec<String>> {
        let roster = self.roster()?;
        if roster.purpose() != Purpose::Group || gone.is_empty() {
            return Ok(Vec::new());
        }
        let removed: Vec<LeafNodeIndex> = self
            .mls
            .pending_proposals()
            .filter_map(|queued| match queued.proposal() {
                Proposal::Remove(remove) => Some(remove.removed()),
                _ => None,
            })
            .collect();
        let leaves = self.leaf_accounts()?;
        Ok(roster
            .accounts()
            .iter()
            .filter(|entry| gone.contains(&entry.account_id.as_str()) && !entry.role.manages())
            .filter(|entry| {
                leaves
                    .iter()
                    .filter(|(_, of)| *of == entry.account_id)
                    .all(|(leaf, _)| removed.contains(leaf))
            })
            .map(|entry| entry.account_id.clone())
            .collect())
    }

    /// A commit that only refreshes this device's keys (every 7 days of activity).
    pub fn update(&mut self, device: &Device) -> Result<Outgoing> {
        self.no_pending()?;
        self.commit(device, Vec::new(), Vec::new(), None, false)
    }

    /// [`Group::update`] with a new ring version: a chat's planned refresh, so a ring
    /// that leaked once stops opening what comes after.
    pub fn rotate(&mut self, device: &Device) -> Result<Outgoing> {
        self.no_pending()?;
        self.commit(device, Vec::new(), Vec::new(), None, true)
    }

    /// In a personal chat: replaces the other person's account key with their new one and brings in the devices it
    /// certified. Every device of the old key leaves in the same commit, and
    /// the old key stays in the roster's history, so what those devices signed still verifies. The app calls this
    /// only after the two compared their safety code for the new key.
    pub fn replace_peer_key(
        &mut self,
        device: &Device,
        account_id: &str,
        account_key_version: u32,
        account_key: zeyt_keys::AccountPublic,
        key_packages: &[Vec<u8>],
    ) -> Result<Outgoing> {
        self.no_pending()?;
        if is_agent(device) {
            return Err(MlsError::Refused("an agent cannot replace account keys"));
        }
        let old = self.roster()?;
        if old.purpose() != Purpose::Conversation {
            return Err(MlsError::Refused(
                "only a personal chat replaces a key this way",
            ));
        }
        if account_id == device.cert.fields().account_id {
            return Err(MlsError::Refused("nobody replaces their own account key"));
        }
        let entry = old
            .get(account_id)
            .ok_or(MlsError::Invalid("an account outside the chat"))?;
        let newer = entry.rekeyed(account_key_version, account_key);
        if !entry.is_rekeyed_to(&newer) {
            return Err(MlsError::Refused(
                "a key that is not newer than the pinned one",
            ));
        }
        let roster = old.changed(vec![newer], &[])?;
        let packages = Self::key_packages(device, key_packages)?;
        if packages.is_empty() {
            return Err(MlsError::Invalid("no device of the new key"));
        }
        for package in &packages {
            let cert = device.check_new_leaf(package.leaf_node(), &roster)?;
            if cert.fields().account_id != account_id {
                return Err(MlsError::Refused("a device of another account"));
            }
        }
        let leaves = self.leaves_where(|account, _| account == account_id)?;
        self.commit(device, packages, leaves, Some(roster), true)
    }

    fn commit(
        &mut self,
        device: &Device,
        adds: Vec<KeyPackage>,
        removes: Vec<LeafNodeIndex>,
        roster: Option<Roster>,
        new_version: bool,
    ) -> Result<Outgoing> {
        // A device that proposed its own removal (it leaves) waits for another member's commit: MLS forbids a commit
        // that removes its author.
        let own = self.mls.own_leaf_index();
        let leaving = self.mls.pending_proposals().any(|queued| {
            matches!(queued.proposal(), Proposal::Remove(remove) if remove.removed() == own)
        });
        if leaving {
            return Err(MlsError::State("this device is leaving the group"));
        }
        self.guarded(device, |group, provider| {
            group.commit_with(device, provider, adds, removes, roster, new_version)
        })
    }

    fn commit_with(
        &mut self,
        device: &Device,
        provider: &Provider<'_>,
        adds: Vec<KeyPackage>,
        removes: Vec<LeafNodeIndex>,
        roster: Option<Roster>,
        new_version: bool,
    ) -> Result<Outgoing> {
        // Someone who leaves by their own proposals may also be taken out by the server's for the same devices; MLS keeps
        // one removal per device, and it must be theirs: an owner or admin leaves the roster only by their own word.
        let own_removals: Vec<LeafNodeIndex> = self
            .mls
            .pending_proposals()
            .filter_map(|queued| match (queued.proposal(), queued.sender()) {
                (Proposal::Remove(remove), Sender::Member(_)) => Some(remove.removed()),
                _ => None,
            })
            .collect();
        let doubled: Vec<_> = self
            .mls
            .pending_proposals()
            .filter(|queued| matches!(queued.sender(), Sender::External(_)))
            .filter(|queued| {
                matches!(queued.proposal(), Proposal::Remove(remove) if own_removals.contains(&remove.removed()))
            })
            .cloned()
            .collect();
        self.stashed_proposals.clear();
        for proposal in doubled {
            let reference = proposal.proposal_reference_ref().clone();
            self.mls
                .remove_pending_proposal(provider.storage(), &reference)
                .map_err(|_| MlsError::State("a removal could not be set aside"))?;
            self.stashed_proposals.push(proposal);
        }
        // Every commit seals the ring for its epoch. One that still lacks the version of a removal would leave it out
        // for whoever comes after, or give its number to another key.
        let ring = self.settled_ring()?.clone();
        // Whatever the commit is for, this account's revoked devices go with it: a new version must not reach them.
        // Another account's go by that account's commits or the server's proposals, which every member accepts.
        let mut removes = removes;
        let revoked = self.revoked_own_leaves(device)?;
        for leaf in revoked {
            if leaf == self.mls.own_leaf_index() {
                return Err(MlsError::State("this device was revoked"));
            }
            if !removes.contains(&leaf) {
                removes.push(leaf);
            }
        }
        // A leaf the server already proposed to remove leaves by that proposal, not twice.
        let proposed: Vec<LeafNodeIndex> = self
            .mls
            .pending_proposals()
            .filter_map(|queued| match queued.proposal() {
                Proposal::Remove(remove) => Some(remove.removed()),
                _ => None,
            })
            .collect();
        let removes: Vec<LeafNodeIndex> = removes
            .into_iter()
            .filter(|leaf| !proposed.contains(leaf))
            .collect();
        let new_epoch = self.epoch() + 1;
        let old_roster = self.roster()?;
        // In a group chat a commit that gives join numbers names its own epoch as where the ring is handed on from,
        // and makes the version that starts there: whoever comes in reads nothing older.
        let roster = roster.map(|roster| roster.at_epoch(&old_roster, new_epoch));
        let target = roster.as_ref().unwrap_or(&old_roster);
        let group_chat = target.purpose() == Purpose::Group;
        let joins = target.joins() > old_roster.joins();
        let join_epoch = target.join_epoch();
        let mut builder = self
            .mls
            .commit_builder()
            .consume_proposal_store(true)
            .force_self_update(true)
            .propose_adds(adds)
            .propose_removals(removes);
        if let Some(roster) = roster {
            builder = builder
                .propose_group_context_extensions(context_extensions(&roster, &device.server_key)?)
                .map_err(mls)?;
        }
        let bundle = builder
            .load_psks(provider.storage())
            .map_err(mls)?
            .create_group_info(true)
            .use_ratchet_tree_extension(old_roster.purpose() != Purpose::Group)
            .build(provider.rand(), provider.crypto(), &device.signer, |_| true)
            .map_err(mls)?
            .stage_commit(provider)
            .map_err(mls)?;
        let sealed = {
            let staged = self
                .mls
                .pending_commit()
                .ok_or(MlsError::State("no pending commit"))?;
            let removes = staged.remove_proposals().next().is_some();
            let key = Zeroizing::new(
                staged
                    .export_secret(provider.crypto(), ring::EXPORTER_LABEL, self.group_id(), 32)
                    .map_err(mls)?,
            );
            let ring = if new_version || removes || self.restored || joins {
                ring.advanced(new_epoch)?
            } else {
                ring
            };
            let sealed = if group_chat {
                ring.since(join_epoch)
                    .seal_part(&key, self.group_id(), new_epoch)?
            } else {
                ring.seal(&key, self.group_id(), new_epoch)?
            };
            self.pending_ring = Some(ring);
            sealed
        };
        let (commit, welcome, group_info) = bundle.into_messages();
        let group_info = group_info.ok_or(MlsError::State("a commit without group info"))?;
        let out = Outgoing {
            commit: write(&commit)?,
            welcome: welcome.as_ref().map(write).transpose()?,
            group_info: write(&group_info)?,
            ring: Some(sealed),
        };
        self.outgoing = Some(out.clone());
        Ok(out)
    }

    /// The server accepted this device's pending commit.
    pub fn confirm(&mut self, device: &Device) -> Result<()> {
        let author = device.cert().fields().account_id.clone();
        let before = self.roster().ok();
        self.guarded(device, |group, provider| group.confirm_with(provider))?;
        self.last_change = match (before, self.roster().ok()) {
            (Some(old), Some(new)) => RosterChange::of(&old, &new, Some(author)),
            _ => None,
        };
        Ok(())
    }

    /// What the last commit merged on this device changed in a group chat's people — this device's own, or another's it
    /// read — and whose it was; `None` when it changed nothing of them. Read right after [`Group::confirm`] or
    /// [`Group::process`]: the next one replaces it.
    pub fn last_change(&self) -> Option<RosterChange> {
        self.last_change.clone()
    }

    fn confirm_with(&mut self, provider: &Provider<'_>) -> Result<()> {
        let staged = self
            .mls
            .pending_commit()
            .ok_or(MlsError::State("no pending commit"))?;
        let removes = staged.remove_proposals().next().is_some() || self.brings_in(staged)?;
        self.mls.merge_pending_commit(provider).map_err(mls)?;
        self.outgoing = None;
        if removes {
            self.removal_epoch = self.epoch();
        }
        if let Some(ring) = self.pending_ring.take() {
            let restored = self.restored;
            self.ring = Some(ring);
            self.kept = Kept::default();
            // A restored ring got a new version with this commit, whatever the commit was for.
            self.restored = false;
            if restored {
                self.newest_since_removal();
            }
        }
        self.stashed_proposals.clear();
        Ok(())
    }

    /// The server refused this device's pending commit (another one came first): nothing changed.
    pub fn discard(&mut self, device: &Device) -> Result<()> {
        self.guarded(device, |group, provider| {
            let commit = group.unsent_kind() == Some(UnsentKind::Commit);
            group
                .mls
                .clear_pending_commit(provider.storage())
                .map_err(mls)?;
            for proposal in group.stashed_proposals.drain(..) {
                let known = group.mls.pending_proposals().any(|queued| {
                    queued.proposal_reference_ref() == proposal.proposal_reference_ref()
                });
                if !known {
                    group
                        .mls
                        .store_pending_proposal(provider.storage(), proposal)
                        .map_err(mls)?;
                }
            }
            group.pending_ring = None;
            if commit {
                group.outgoing = None;
            }
            Ok(())
        })
    }

    /// An incoming message of this group: a proposal is kept, a commit is checked against the rules and merged,
    /// application data is decrypted. A refused commit leaves the group as it was.
    pub fn process(&mut self, device: &Device, message: &[u8]) -> Result<Incoming> {
        self.no_pending()?;
        self.guarded(device, |group, provider| {
            group.process_with(device, provider, message)
        })
    }

    fn process_with(
        &mut self,
        device: &Device,
        provider: &Provider<'_>,
        message: &[u8],
    ) -> Result<Incoming> {
        let message = MlsMessageIn::tls_deserialize_exact(message)
            .map_err(|_| MlsError::Malformed("MLS message"))?
            .try_into_protocol_message()
            .map_err(|_| MlsError::Malformed("protocol message"))?;
        let processed = self.mls.process_message(provider, message).map_err(mls)?;
        let sender = processed.sender().clone();
        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(message) => {
                Ok(Incoming::Application(message.into_bytes()))
            }
            ProcessedMessageContent::ProposalMessage(proposal) => {
                let allowed = match &sender {
                    Sender::External(_) => matches!(proposal.proposal(), Proposal::Remove(_)),
                    // A member proposes removing its own devices (leaving); an agent may only propose removing itself.
                    Sender::Member(index) => match proposal.proposal() {
                        Proposal::Remove(remove) => {
                            let sender_cert = policy::cert_at(self.mls.public_group(), *index)?;
                            if matches!(sender_cert.fields().kind, DeviceKind::Agent(_)) {
                                remove.removed() == *index
                            } else {
                                sender_cert.fields().account_id
                                    == policy::account_at(self.mls.public_group(), remove.removed())?
                            }
                        }
                        _ => false,
                    },
                    _ => false,
                };
                if !allowed {
                    return Err(MlsError::Refused("a proposal the rules do not allow"));
                }
                // Read again after a crash, it is the same one: OpenMLS would put it into the commit twice.
                let known = self.mls.pending_proposals().any(|queued| {
                    queued.proposal_reference_ref() == proposal.proposal_reference_ref()
                });
                if !known {
                    self.mls
                        .store_pending_proposal(provider.storage(), *proposal)
                        .map_err(mls)?;
                }
                Ok(Incoming::Proposal)
            }
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                policy::check_commit(
                    self.mls.public_group(),
                    &staged,
                    &sender,
                    &device.server_key,
                )?;
                // Whose it is, as MLS checked it, and the roster before it: what it changed is worded by the apps.
                let author = match &sender {
                    Sender::Member(index) => {
                        policy::account_at(self.mls.public_group(), *index).ok()
                    }
                    _ => None,
                };
                let before = self.roster().ok();
                // In a group chat whoever comes in reads only a version made for them: content waits for it.
                let removes =
                    staged.remove_proposals().next().is_some() || self.brings_in(&staged)?;
                self.mls
                    .merge_staged_commit(provider, *staged)
                    .map_err(mls)?;
                if removes {
                    self.removal_epoch = self.epoch();
                }
                self.last_change = match (before, self.roster().ok()) {
                    (Some(old), Some(new)) => RosterChange::of(&old, &new, author),
                    _ => None,
                };
                Ok(Incoming::Commit {
                    epoch: self.epoch(),
                    ring_from_author: removes,
                })
            }
            ProcessedMessageContent::ExternalJoinProposalMessage(_) => {
                Err(MlsError::Refused("external join proposals"))
            }
            ProcessedMessageContent::OwnPendingCommit
            | ProcessedMessageContent::OwnPrivateMessage => {
                Err(MlsError::State("this device's own message"))
            }
        }
    }

    /// Installs the ring sealed for the current epoch. A ring only grows: one that lost or changed a known version is
    /// refused.
    pub fn install_ring(&mut self, device: &Device, sealed: &[u8]) -> Result<()> {
        self.guarded(device, |group, provider| {
            group.install_ring_with(provider, sealed)
        })
    }

    fn install_ring_with(&mut self, provider: &Provider<'_>, sealed: &[u8]) -> Result<()> {
        let key = Zeroizing::new(
            self.mls
                .export_secret(provider.crypto(), ring::EXPORTER_LABEL, self.group_id(), 32)
                .map_err(mls)?,
        );
        let roster = self.roster()?;
        if roster.purpose() == Purpose::Group {
            return self.install_part(&key, &roster, sealed);
        }
        let ring = Ring::open(sealed, &key, self.group_id(), self.epoch())?;
        if ring
            .versions()
            .iter()
            .any(|version| version.created_epoch > self.epoch())
        {
            return Err(MlsError::Refused("a ring from a future epoch"));
        }
        if !self.restored
            && let Some(known) = &self.ring
            && !known.is_kept_by(&ring)
        {
            return Err(MlsError::Refused("a ring that lost versions"));
        }
        if !self.kept.is_kept_by(&ring) {
            return Err(MlsError::Refused("a ring without a restored key"));
        }
        let first = self.ring.is_none() || self.restored;
        self.ring = Some(ring);
        self.kept = Kept::default();
        self.restored = false;
        if first {
            self.newest_since_removal();
        }
        Ok(())
    }

    /// This device has just got its first ring from a member, or a new version of a ring it had only restored. It
    /// was not here when the older versions were made and cannot tell which of them a removed device knows, so for
    /// [`Group::notice_keys`] only the newest counts as made since the last removal. A removal read meanwhile, whose
    /// ring this device still waits for, stays ahead of it.
    fn newest_since_removal(&mut self) {
        let newest = self
            .ring
            .as_ref()
            .and_then(Ring::newest)
            .map_or(0, |version| version.created_epoch);
        self.removal_epoch = self.removal_epoch.max(newest);
    }

    /// A group chat's part of the ring for this epoch: the versions made since the last join, added to what this device
    /// has. Versions it knows must be the same, the part must reach this device's newest, and it may hold nothing made
    /// before the last join.
    fn install_part(&mut self, key: &[u8], roster: &Roster, sealed: &[u8]) -> Result<()> {
        let part = Ring::open_part(sealed, key, self.group_id(), self.epoch())?;
        if part.versions().iter().any(|version| {
            version.created_epoch < roster.join_epoch() || version.created_epoch > self.epoch()
        }) {
            return Err(MlsError::Refused("a ring part from before the last join"));
        }
        let base = match (&self.ring, self.restored) {
            (Some(ring), false) => ring.clone(),
            _ => {
                // Only keys vouched for by this account's own devices stand against an honest member's ring part;
                // historical pre-join versions strictly older than `part` (which `part` never carries) stay preserved
                // only when they remain strictly ordered with own keys, so a bad peer copy can never drop own keys.
                let first_in_part = part.versions().first();
                let own: Vec<_> = self
                    .kept
                    .0
                    .iter()
                    .filter(|kept| kept.own)
                    .map(|kept| kept.version.clone())
                    .collect();
                let mut preserved = own.clone();
                for kept in self.kept.0.iter().filter(|kept| !kept.own) {
                    if kept.version.created_epoch >= roster.join_epoch() {
                        continue;
                    }
                    if first_in_part.is_some_and(|first| {
                        kept.version.version >= first.version
                            || kept.version.created_epoch >= first.created_epoch
                    }) {
                        continue;
                    }
                    let mut candidate = preserved.clone();
                    candidate.push(kept.version.clone());
                    candidate.sort_by_key(|v| v.version);
                    if Ring::part(candidate.clone()).is_some() {
                        preserved = candidate;
                    }
                }
                Ring::part(preserved)
                    .or_else(|| Ring::part(own))
                    .unwrap_or_default()
            }
        };
        let merged = base
            .merged(&part)
            .ok_or(MlsError::Refused("a ring that lost versions"))?;
        if !self.kept.is_kept_by(&merged) {
            return Err(MlsError::Refused("a ring without a restored key"));
        }
        let first = self.ring.is_none() || self.restored;
        self.ring = Some(merged);
        self.kept = Kept::default();
        self.restored = false;
        if first {
            self.newest_since_removal();
        }
        Ok(())
    }

    /// Whether a commit brings an account into a group chat (gives a join number).
    fn brings_in(&self, staged: &StagedCommit) -> Result<bool> {
        let old = self.roster()?;
        if old.purpose() != Purpose::Group {
            return Ok(false);
        }
        let new = policy::roster_of(staged.group_context().extensions())?;
        Ok(new.joins() > old.joins())
    }

    /// Seals this device's ring for the current epoch, for the server to keep when it has none for it: after an
    /// external join or a commit without removals whose author did not send one. After a removal only the author's
    /// ring has the new version, so this refuses until that ring is installed; and while a revoked device of the
    /// account is in the group, which would open it.
    pub fn seal_ring(&self, device: &Device) -> Result<Vec<u8>> {
        self.ring_to_hand_on(device)?;
        device.read(|provider| self.seal_ring_with(provider))
    }

    fn seal_ring_with(&self, provider: &Provider<'_>) -> Result<Vec<u8>> {
        let ring = self.current_ring()?;
        let key = Zeroizing::new(
            self.mls
                .export_secret(provider.crypto(), ring::EXPORTER_LABEL, self.group_id(), 32)
                .map_err(mls)?,
        );
        let roster = self.roster()?;
        if roster.purpose() == Purpose::Group {
            return ring
                .since(roster.join_epoch())
                .seal_part(&key, self.group_id(), self.epoch());
        }
        ring.seal(&key, self.group_id(), self.epoch())
    }

    /// The ring this device may write with and hand on: current ([`Group::settled_ring`]) and not only restored.
    fn current_ring(&self) -> Result<&Ring> {
        let ring = self.settled_ring()?;
        if self.restored {
            return Err(MlsError::State("a restored ring waits for a new version"));
        }
        Ok(ring)
    }

    /// [`Group::current_ring`], unless a device of this account that was revoked is still in the group: it would read
    /// what is sealed and open what is handed on. The commit that removes it brings a new version, and nothing is
    /// sealed before the server takes it ([`Group::owes_commit`]). Reading goes on meanwhile.
    pub(crate) fn ring_to_hand_on(&self, device: &Device) -> Result<&Ring> {
        let ring = self.current_ring()?;
        self.clear_of_revoked(device)?;
        Ok(ring)
    }

    /// No device of this account that was revoked is in the group, and it was read to its end since this device heard
    /// of the last of them: one that came in before may be in the part that was not read yet.
    fn clear_of_revoked(&self, device: &Device) -> Result<()> {
        if !self.revoked_own_leaves(device)?.is_empty() {
            return Err(MlsError::State("a revoked device is still in the group"));
        }
        if self.read_revocations < device.own_revocations() {
            return Err(MlsError::State("the group is not read since a revocation"));
        }
        Ok(())
    }

    /// Before the app asks the server for the group's log: what [`Group::caught_up`] takes once it was read to its end.
    /// A revocation heard in between, when the answer may be on its way already, counts for the next time.
    pub fn catching_up(&self, device: &Device) -> u64 {
        device.own_revocations()
    }

    /// The log was asked for after [`Group::catching_up`] gave `known`, and read to its end. Whether that was needed:
    /// this device may hand the ring on again, and the server may have none for the epoch.
    pub fn caught_up(&mut self, device: &Device, known: u64) -> Result<bool> {
        if known > device.own_revocations() {
            return Err(MlsError::Invalid("more revocations than there are"));
        }
        if known <= self.read_revocations {
            return Ok(false);
        }
        self.guarded(device, |group, _| {
            group.read_revocations = known;
            Ok(true)
        })
    }

    /// The versions of the ring, and whether it was only put together from copies; `None` without a ring.
    pub(crate) fn ring_to_keep(&self) -> Option<(&[Version], bool)> {
        self.ring
            .as_ref()
            .map(|ring| (ring.versions(), self.restored))
    }

    /// The keys restored without a whole ring.
    pub(crate) fn kept_keys(&self) -> &Kept {
        &self.kept
    }

    /// The ring, with the version made at the last removal.
    pub(crate) fn settled_ring(&self) -> Result<&Ring> {
        let ring = self.ring.as_ref().ok_or(MlsError::State("no ring yet"))?;
        let newest = ring.newest().ok_or(MlsError::State("no ring yet"))?;
        if newest.created_epoch < self.removal_epoch {
            return Err(MlsError::State("waiting for the ring after a removal"));
        }
        Ok(ring)
    }

    /// Seals content with the ring's newest version: returns the version and the sealed bytes.
    pub fn seal_content(
        &self,
        device: &Device,
        entry_id: &[u8],
        plaintext: &[u8],
    ) -> Result<(u32, Vec<u8>)> {
        let ring = self.ring_to_hand_on(device)?;
        ring::seal_entry(ring, self.group_id(), entry_id, plaintext)
    }

    /// Opens content sealed with `version` of the ring.
    pub fn open_content(&self, entry_id: &[u8], version: u32, sealed: &[u8]) -> Result<Vec<u8>> {
        let version = self.version(version)?;
        Ok(ring::open_entry(version, self.group_id(), entry_id, sealed)?.to_vec())
    }

    /// The key of `version` to open with: of the ring, or of those restored without a whole one.
    fn version(&self, version: u32) -> Result<&Version> {
        let key = match &self.ring {
            Some(ring) => ring.get(version),
            None if self.kept.0.is_empty() => return Err(MlsError::State("no ring yet")),
            None => self.kept.get(version),
        };
        key.ok_or(MlsError::Mismatch("ring version"))
    }

    /// The notice keys the app leaves where its notification extension reads, oldest
    /// first: of the ring versions a new message may still be sealed with — those made since a device was last
    /// removed. A notification is only ever of a new message, and a removed device never gets the version made at its
    /// removal: with only these keys kept, what it seals with an older one opens no notification. Empty while this
    /// device waits for the ring after a removal, or for a new version of a restored one: the app then removes what
    /// it kept.
    /// A notice key opens the notices of its version and nothing else: not a message, not a reaction, not a draft.
    pub fn notice_keys(&self) -> Result<Vec<(u32, zeroize::Zeroizing<[u8; 32]>)>> {
        let Some(ring) = self.ring.as_ref().filter(|_| !self.restored) else {
            return Ok(Vec::new());
        };
        ring.versions()
            .iter()
            .filter(|version| version.created_epoch >= self.removal_epoch)
            .map(|version| Ok((version.version, zeyt_content::notice_root(&version.key)?)))
            .collect()
    }

    /// Revoked devices of `account_id` known to `device` and signed by a key this group's roster pins for
    /// `account_id` (now or before): `(device_id, earliest revoked_at)`, sorted by `device_id`. Kept alongside
    /// [`Self::notice_keys`] so notification extensions check revocations against the signing device inside each
    /// opened block.
    pub fn revoked_devices(
        &self,
        device: &Device,
        account_id: &str,
    ) -> Result<Vec<([u8; DEVICE_ID_BYTES], u64)>> {
        let roster = self.roster()?;
        let Some(entry) = roster.get_author(account_id) else {
            return Ok(Vec::new());
        };
        Ok(device.revoked_devices_for(account_id, |key| entry.has_key(key)))
    }

    /// For tests of the rules only: a commit a changed client could send, with none of this crate's own checks —
    /// what the other devices and the server must refuse.
    #[cfg(feature = "forge")]
    #[doc(hidden)]
    pub fn forge(
        &mut self,
        device: &Device,
        roster: Option<Roster>,
        key_packages: &[Vec<u8>],
        remove: &[[u8; DEVICE_ID_BYTES]],
    ) -> Result<Outgoing> {
        let packages = Self::key_packages(device, key_packages)?;
        let leaves = self.leaves_where(|_, id| remove.contains(id))?;
        self.commit(device, packages, leaves, roster, !remove.is_empty())
    }

    /// Seals a record of a chat — a message, its notice, a reaction set, a draft — with the ring's newest version:
    /// padded, signed by this device and bound to its place. `entry_id` is the bytes
    /// of the `client_message_id` exactly as the server will keep it, or 16 random bytes for a reaction or a draft.
    /// Returns the ring version and the block.
    pub fn seal_record(
        &self,
        device: &Device,
        kind: Kind,
        conversation_id: i64,
        entry_id: &[u8],
        content: &[u8],
    ) -> Result<(u32, Vec<u8>)> {
        let roster = self.roster()?;
        let purpose = roster.purpose();
        if kind == Kind::Profile
            && (is_agent(device)
                || !roster
                    .get(&device.cert.fields().account_id)
                    .is_some_and(|entry| entry.role.manages()))
        {
            return Err(MlsError::Refused(
                "only owners and admins seal a group's profile",
            ));
        }
        let place = record_place(purpose, self.group_id(), kind, conversation_id, entry_id)?;
        let newest = self
            .ring_to_hand_on(device)?
            .newest()
            .ok_or(MlsError::State("no ring yet"))?;
        let block = zeyt_content::seal(
            &place,
            newest.version,
            Secret::Ring(&newest.key),
            &device.cert,
            content,
            |message| {
                device
                    .sign(message)
                    .map_err(|_| zeyt_content::ContentError::Failed("signature"))
            },
        )?;
        Ok((newest.version, block))
    }

    /// Opens a record the server gave as written by `author` and recorded at `recorded_at` (Unix seconds), and
    /// checks its author: the device that signed it is certified by an account key this group's roster pins for
    /// `author`, now or before, and was not revoked by then. [`MlsError::Mismatch`] if this device has no such ring
    /// version yet (install the epoch's ring and try again), [`MlsError::Undecryptable`] if the block is not of this
    /// place, [`MlsError::Unverified`] if its author is someone else.
    #[allow(clippy::too_many_arguments)]
    pub fn open_record(
        &self,
        device: &Device,
        kind: Kind,
        conversation_id: i64,
        entry_id: &[u8],
        author: &str,
        recorded_at: u64,
        block: &[u8],
    ) -> Result<OpenedRecord> {
        let roster = self.roster()?;
        let purpose = roster.purpose();
        // A group chat's name, description and photo are its owner's and admins' to seal; a former
        // owner/admin's sealed profile stays valid, while a former regular member never gains profile authority.
        if kind == Kind::Profile
            && !roster
                .get_author(author)
                .is_some_and(|entry| entry.role.manages())
        {
            return Err(MlsError::Unverified(
                "a group's profile sealed by someone who does not manage it",
            ));
        }
        let place = record_place(purpose, self.group_id(), kind, conversation_id, entry_id)?;
        let version = self.version(zeyt_content::ring_version_of(block)?)?;
        open_signed(
            &place,
            version,
            &roster,
            |cert| device.revoked_at_cert(cert),
            author,
            recorded_at,
            block,
        )
    }

    /// Encrypts application data for the group (chats, later).
    pub fn send(&mut self, device: &Device, plaintext: &[u8]) -> Result<Vec<u8>> {
        self.no_pending()?;
        self.clear_of_revoked(device)?;
        self.guarded(device, |group, provider| {
            write(
                &group
                    .mls
                    .create_message(provider, &device.signer, plaintext)
                    .map_err(mls)?,
            )
        })
    }
}
