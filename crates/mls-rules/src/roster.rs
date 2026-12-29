// SPDX-License-Identifier: Apache-2.0
//! The group's roster: the accounts that are members, the account key each one is pinned to, their
//! roles, and the agents the group admits. It lives in the group context as extension `zeyt_roster`, so only commits
//! of members change it and every member sees the same one.
//!
//! ```text
//! roster = 2 (format) | purpose (u8: 1 folder, 2 conversation, 3 self) | accounts (u16 count)
//!         | agents (u16 count, each a device id (16))
//! account = account id (u8 length) | account key version (u32) | account key (32) | role (u8: 1 owner, 2 admin, 3 member)
//!         | previous keys (u8 count, each: version (u32) | key (32)), oldest first
//! ```
//!
//! A group chat (`group`) has format 3: every account carries the number it joined
//! with, and the accounts that left stay, without a role, so what their devices signed still verifies.
//!
//! ```text
//! roster = 3 (format) | 4 (purpose: group) | joins (u32) | join epoch (u64)
//!         | accounts (u16 count, each: account | joined (u32))
//!         | formers (u16 count, each: former) | agents (u16 count, each a device id (16))
//! former = account id (u8 length) | account key version (u32) | account key (32)
//!         | previous keys (u8 count, each: version (u32) | key (32)) | joined (u32)
//! ```
//!
//! While the owner's replacement is under way, the format is 4 and the roster ends with it:
//!
//! ```text
//! succession = account id of who takes over (u8 length) | epoch of the commit that began it (u64)
//! ```
//!
//! `joins` is the highest join number ever given: whoever comes in gets the next one, whoever comes back too. The join
//! epoch is the epoch of the commit that gave the last one: the ring is handed on from the version made there on, so every member and the server know where that is.
//! Accounts and formers are kept sorted by id and agents by device id, so one roster has one spelling.
//!
//! The purpose is part of what members sign, not a label of the server: a personal chat
//! (`conversation`) is exactly two accounts, both members, no agents, for its whole life; an account's own group
//! (`self`) is that one account. An account's earlier keys stay in its entry when its key is replaced, so what its
//! devices signed before still verifies.

use zeyt_keys::{AccountPublic, DEVICE_ID_BYTES};

use crate::{Result, RuleError};

const FORMAT: u8 = 2;
const GROUP_FORMAT: u8 = 3;
/// A group chat's roster while its owner's replacement is under way.
const SUCCESSION_FORMAT: u8 = 4;
const ACCOUNTS_MOST: usize = 5_000;
const FORMERS_MOST: usize = 10_000;
const AGENTS_MOST: usize = 64;
const PREVIOUS_KEYS_MOST: usize = 32;

/// What a group is for. It never changes, and it decides what its roster may look like.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Purpose {
    /// A shared space with owners and admins who add and remove people.
    #[default]
    Folder,
    /// A personal chat: exactly two accounts, both members, no agents; nobody joins or leaves.
    Conversation,
    /// An account's own group of its devices: that one account, its owner.
    Own,
    /// A group chat: owners and admins add and remove people, everyone who joins gets
    /// a number, and whoever left stays among the formers. At most one owner; with no owner or admin left who has a
    /// device in the group, the member who joined first may make themselves an admin.
    Group,
}

impl Purpose {
    fn to_byte(self) -> u8 {
        match self {
            Self::Folder => 1,
            Self::Conversation => 2,
            Self::Own => 3,
            Self::Group => 4,
        }
    }

    fn from_byte(byte: u8) -> Option<Self> {
        Some(match byte {
            1 => Self::Folder,
            2 => Self::Conversation,
            3 => Self::Own,
            4 => Self::Group,
            _ => return None,
        })
    }
}

/// What an account may do in the group's membership.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Role {
    /// Created the space; adds and removes anyone.
    Owner,
    /// Adds and removes people and agents.
    Admin,
    /// Reads and writes; adds only new devices of accounts already in the roster.
    Member,
}

impl Role {
    fn to_byte(self) -> u8 {
        match self {
            Self::Owner => 1,
            Self::Admin => 2,
            Self::Member => 3,
        }
    }

    fn from_byte(byte: u8) -> Option<Self> {
        Some(match byte {
            1 => Self::Owner,
            2 => Self::Admin,
            3 => Self::Member,
            _ => return None,
        })
    }

    /// Whether this role changes who is in the group.
    pub fn manages(self) -> bool {
        matches!(self, Self::Owner | Self::Admin)
    }
}

/// One account of the roster.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RosterEntry {
    /// The account.
    pub account_id: String,
    /// The account key's version.
    pub account_key_version: u32,
    /// The account key every certificate of its devices must be signed with.
    pub account_key: AccountPublic,
    /// Its role.
    pub role: Role,
    /// The keys the account had before in this group, oldest first: version and key. They certify no leaf any more,
    /// only what the account's devices signed while they were current.
    pub previous_keys: Vec<(u32, AccountPublic)>,
    /// In a group chat, the number it joined with (the first is 1); 0 in every other group.
    pub joined: u32,
}

impl RosterEntry {
    /// An entry with no earlier keys.
    pub fn new(
        account_id: impl Into<String>,
        account_key_version: u32,
        account_key: AccountPublic,
        role: Role,
    ) -> Self {
        Self {
            account_id: account_id.into(),
            account_key_version,
            account_key,
            role,
            previous_keys: Vec::new(),
            joined: 0,
        }
    }

    /// Every key the account has had here, with its version, oldest first.
    pub fn history(&self) -> Vec<(u32, AccountPublic)> {
        self.previous_keys
            .iter()
            .copied()
            .chain([(self.account_key_version, self.account_key)])
            .collect()
    }

    /// Whether `key` is this account's key now or was one before in this group.
    pub fn has_key(&self, key: &AccountPublic) -> bool {
        std::iter::once(&self.account_key)
            .chain(self.previous_keys.iter().map(|(_, key)| key))
            .any(|known| crate::same(known.as_bytes(), key.as_bytes()))
    }

    /// The entry after the account's key was replaced: the current key joins the earlier ones.
    pub fn rekeyed(&self, account_key_version: u32, account_key: AccountPublic) -> Self {
        let mut previous_keys = self.previous_keys.clone();
        previous_keys.push((self.account_key_version, self.account_key));
        Self {
            account_id: self.account_id.clone(),
            account_key_version,
            account_key,
            role: self.role,
            previous_keys,
            joined: self.joined,
        }
    }

    /// Whether `newer` is this entry after a key replacement: a higher version, another key never used before, the
    /// same role, and the history grown by exactly the key that was current.
    pub fn is_rekeyed_to(&self, newer: &Self) -> bool {
        newer.account_id == self.account_id
            && newer.role == self.role
            && newer.joined == self.joined
            && newer.account_key_version > self.account_key_version
            && !self.has_key(&newer.account_key)
            && newer.previous_keys.len() == self.previous_keys.len() + 1
            && newer.previous_keys[..self.previous_keys.len()] == self.previous_keys[..]
            && newer.previous_keys.last() == Some(&(self.account_key_version, self.account_key))
    }
}

impl RosterEntry {
    /// In a group chat: whether `newer` is this entry come back with a new account key. The key and
    /// the history grow as in [`Self::is_rekeyed_to`], but it comes as someone new: a plain member with a later join
    /// number, so the ring it gets starts there. Never the owner.
    pub fn is_returned_as(&self, newer: &Self) -> bool {
        let as_it_was = Self {
            role: self.role,
            joined: self.joined,
            ..newer.clone()
        };
        self.role != Role::Owner
            && newer.role == Role::Member
            && newer.joined > self.joined
            && self.is_rekeyed_to(&as_it_was)
    }
}

/// In a group chat whose owner has no device left in it: who takes the ownership over, once the wait is over. In the signed roster, so nobody can begin it unseen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Succession {
    /// The account that becomes the owner.
    pub successor: String,
    /// The epoch of the commit that began it.
    pub epoch: u64,
}

/// The accounts and agents of a group.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Roster {
    purpose: Purpose,
    accounts: Vec<RosterEntry>,
    agents: Vec<[u8; DEVICE_ID_BYTES]>,
    /// In a group chat: the highest join number given so far.
    joins: u32,
    /// In a group chat: the epoch of the commit that gave the last join number.
    join_epoch: u64,
    /// In a group chat: the accounts that left, sorted by id, role `Member`.
    formers: Vec<RosterEntry>,
    /// In a group chat: the owner's replacement under way.
    succession: Option<Succession>,
}

impl Roster {
    /// A roster of these accounts and agents for a group of this purpose. In a group chat, accounts with no join
    /// number get the next ones in the order given.
    pub fn new(
        purpose: Purpose,
        mut accounts: Vec<RosterEntry>,
        agents: Vec<[u8; DEVICE_ID_BYTES]>,
    ) -> Result<Self> {
        let mut joins = 0;
        if purpose == Purpose::Group {
            joins = accounts.iter().map(|entry| entry.joined).max().unwrap_or(0);
            for entry in accounts.iter_mut().filter(|entry| entry.joined == 0) {
                joins = joins
                    .checked_add(1)
                    .ok_or(RuleError::Invalid("join number"))?;
                entry.joined = joins;
            }
        }
        Self::build(purpose, accounts, agents, joins, 0, Vec::new())
    }

    fn build(
        purpose: Purpose,
        mut accounts: Vec<RosterEntry>,
        mut agents: Vec<[u8; DEVICE_ID_BYTES]>,
        joins: u32,
        join_epoch: u64,
        mut formers: Vec<RosterEntry>,
    ) -> Result<Self> {
        accounts.sort_by(|a, b| a.account_id.cmp(&b.account_id));
        formers.sort_by(|a, b| a.account_id.cmp(&b.account_id));
        agents.sort();
        let roster = Self {
            purpose,
            accounts,
            agents,
            joins,
            join_epoch,
            formers,
            succession: None,
        };
        roster.check()?;
        Ok(roster)
    }

    /// What the group is for.
    pub fn purpose(&self) -> Purpose {
        self.purpose
    }

    fn check(&self) -> Result<()> {
        if self.accounts.len() > ACCOUNTS_MOST
            || self.agents.len() > AGENTS_MOST
            || self.formers.len() > FORMERS_MOST
        {
            return Err(RuleError::Invalid("roster size"));
        }
        let sorted = |entries: &[RosterEntry]| {
            entries
                .windows(2)
                .all(|pair| pair[0].account_id < pair[1].account_id)
        };
        let agents_sorted = self.agents.windows(2).all(|pair| pair[0] < pair[1]);
        let ids_ok = self.accounts.iter().chain(&self.formers).all(|entry| {
            !entry.account_id.is_empty() && entry.account_id.len() <= zeyt_keys::ACCOUNT_ID_MOST
        });
        if !sorted(&self.accounts) || !sorted(&self.formers) || !agents_sorted || !ids_ok {
            return Err(RuleError::Invalid("roster"));
        }
        // An account's earlier keys: versions start at 1, grow strictly up to the current one, and no key repeats.
        let history_ok = self.accounts.iter().chain(&self.formers).all(|entry| {
            let history = entry.history();
            entry.previous_keys.len() <= PREVIOUS_KEYS_MOST
                && history.first().is_some_and(|(version, _)| *version >= 1)
                && history.windows(2).all(|pair| pair[0].0 < pair[1].0)
                && history.iter().enumerate().all(|(index, (_, key))| {
                    history[..index]
                        .iter()
                        .all(|(_, earlier)| !crate::same(earlier.as_bytes(), key.as_bytes()))
                })
        });
        if !history_ok {
            return Err(RuleError::Invalid("roster key history"));
        }
        let owners = self
            .accounts
            .iter()
            .filter(|entry| entry.role == Role::Owner)
            .count();
        if self.purpose != Purpose::Group {
            let numbered = self.accounts.iter().any(|entry| entry.joined != 0);
            if self.joins != 0 || self.join_epoch != 0 || !self.formers.is_empty() || numbered {
                return Err(RuleError::Invalid("join numbers outside a group chat"));
            }
        }
        if let Some(under_way) = &self.succession {
            let successor_ok = self
                .get(&under_way.successor)
                .is_some_and(|entry| entry.role != Role::Owner);
            if self.purpose != Purpose::Group || owners != 1 || !successor_ok {
                return Err(RuleError::Invalid("an owner's replacement"));
            }
        }
        match self.purpose {
            Purpose::Folder => {
                if owners == 0 {
                    return Err(RuleError::Invalid("roster without an owner"));
                }
            }
            Purpose::Conversation => {
                let members_only = self.accounts.iter().all(|entry| entry.role == Role::Member);
                if self.accounts.len() != 2 || !members_only || !self.agents.is_empty() {
                    return Err(RuleError::Invalid("roster of a personal chat"));
                }
            }
            Purpose::Own => {
                if self.accounts.len() != 1 || owners != 1 || !self.agents.is_empty() {
                    return Err(RuleError::Invalid("roster of an account's own group"));
                }
            }
            Purpose::Group => self.check_group(owners)?,
        }
        Ok(())
    }

    /// A group chat: someone in it, one owner at most, every join number given once and none above `joins`, formers
    /// without a role and not among the accounts.
    fn check_group(&self, owners: usize) -> Result<()> {
        if self.accounts.is_empty() || owners > 1 {
            return Err(RuleError::Invalid("roster of a group chat"));
        }
        let mut numbers: Vec<u32> = self.accounts.iter().map(|entry| entry.joined).collect();
        numbers.sort_unstable();
        let unique = numbers.windows(2).all(|pair| pair[0] < pair[1]);
        let in_range = self
            .accounts
            .iter()
            .chain(&self.formers)
            .all(|entry| (1..=self.joins).contains(&entry.joined));
        let formers_ok = self
            .formers
            .iter()
            .all(|former| self.get(&former.account_id).is_none());
        if !unique || !in_range || !formers_ok {
            return Err(RuleError::Invalid("join numbers of a group chat"));
        }
        Ok(())
    }

    /// The accounts, sorted by id.
    pub fn accounts(&self) -> &[RosterEntry] {
        &self.accounts
    }

    /// The agents' device ids.
    pub fn agents(&self) -> &[[u8; DEVICE_ID_BYTES]] {
        &self.agents
    }

    /// In a group chat, the highest join number given so far; 0 in any other group.
    pub fn joins(&self) -> u32 {
        self.joins
    }

    /// In a group chat, the epoch of the commit that gave the last join number; 0 in any other group.
    pub fn join_epoch(&self) -> u64 {
        self.join_epoch
    }

    /// The roster of a commit into `epoch`: if it gave join numbers, they were given there.
    pub fn at_epoch(&self, previous: &Roster, epoch: u64) -> Self {
        let mut roster = self.clone();
        if roster.joins > previous.joins {
            roster.join_epoch = epoch;
        }
        roster
    }

    /// In a group chat, the accounts that left, sorted by id; none in any other group.
    pub fn formers(&self) -> &[RosterEntry] {
        &self.formers
    }

    /// In a group chat, the owner's replacement under way.
    pub fn succession(&self) -> Option<&Succession> {
        self.succession.as_ref()
    }

    /// The account that owns the group chat; none if it has no owner.
    pub fn owner(&self) -> Option<&RosterEntry> {
        self.accounts.iter().find(|entry| entry.role == Role::Owner)
    }

    /// The replacement of the owner that this roster takes over from `was`, if it names no other: it goes on only while
    /// the owner is the same one and the successor is as they were, with the same key and role.
    pub fn succession_from(&self, was: &Roster) -> Option<Succession> {
        let under_way = was.succession.as_ref()?;
        let same_owner = match (was.owner(), self.owner()) {
            (Some(old), Some(new)) => old.account_id == new.account_id,
            _ => false,
        };
        let before = was.get(&under_way.successor)?;
        let after = self.get(&under_way.successor)?;
        let same_successor = before.role == after.role
            && before.joined == after.joined
            && before.account_key_version == after.account_key_version
            && crate::same(before.account_key.as_bytes(), after.account_key.as_bytes());
        (same_owner && same_successor).then(|| under_way.clone())
    }

    fn carrying(mut self, was: &Roster) -> Result<Self> {
        self.succession = self.succession_from(was);
        self.check()?;
        Ok(self)
    }

    /// The roster with the owner's replacement begun by the commit into `epoch`, or called off.
    pub fn with_succession(&self, succession: Option<Succession>) -> Result<Self> {
        let mut roster = self.clone();
        roster.succession = succession;
        roster.check()?;
        Ok(roster)
    }

    /// Who may begin the replacement of a group chat's owner: with no device of the owner among
    /// `with_devices` (the accounts that have one in the group), an admin; if the roster has no admin either, the
    /// member who joined first of those.
    pub fn may_succeed(&self, with_devices: &[String], account_id: &str) -> bool {
        let here = |entry: &RosterEntry| with_devices.contains(&entry.account_id);
        let (Some(owner), Some(entry)) = (self.owner(), self.get(account_id)) else {
            return false;
        };
        if self.purpose != Purpose::Group || here(owner) || !here(entry) {
            return false;
        }
        let admins = self.accounts.iter().any(|other| other.role == Role::Admin);
        let first = self
            .accounts
            .iter()
            .filter(|other| here(other))
            .all(|other| other.joined >= entry.joined);
        entry.role == Role::Admin || (!admins && first)
    }

    /// The roster once the replacement is done: the successor owns the group chat, and the one before is a member.
    pub fn succeeded(&self) -> Result<Self> {
        let (Some(under_way), Some(owner)) = (&self.succession, self.owner()) else {
            return Err(RuleError::Invalid("no owner is being replaced"));
        };
        self.with_role(&owner.account_id, Role::Member)?
            .with_role(&under_way.successor, Role::Owner)
    }

    /// The entry of an account.
    pub fn get(&self, account_id: &str) -> Option<&RosterEntry> {
        find(&self.accounts, account_id)
    }

    /// The entry of an account that is in the group or was: whose keys verify what its devices signed here.
    pub fn get_author(&self, account_id: &str) -> Option<&RosterEntry> {
        self.get(account_id)
            .or_else(|| find(&self.formers, account_id))
    }

    /// Whether the roster admits this agent.
    pub fn admits_agent(&self, device_id: &[u8; DEVICE_ID_BYTES]) -> bool {
        self.agents.binary_search(device_id).is_ok()
    }

    /// The roster with these accounts added (or their entries replaced) and these removed.
    ///
    /// In a group chat a removed account becomes a former; an added one gets the next join number, and one that comes
    /// back keeps the keys it had as a former in its history (its new key must be that one or newer). A replaced entry
    /// keeps its join number.
    pub fn changed(
        &self,
        add: impl IntoIterator<Item = RosterEntry>,
        remove: &[&str],
    ) -> Result<Self> {
        let mut accounts: Vec<RosterEntry> = Vec::with_capacity(self.accounts.len());
        let mut formers = self.formers.clone();
        for entry in &self.accounts {
            if !remove.contains(&entry.account_id.as_str()) {
                accounts.push(entry.clone());
            } else if self.purpose == Purpose::Group {
                // Keep the role they had on leaving so a former owner/admin's sealed group profile stays valid while a
                // former regular member cannot forge one.
                formers.push(entry.clone());
            }
        }
        let mut joins = self.joins;
        for mut entry in add {
            if self.purpose == Purpose::Group {
                if let Some(old) = accounts
                    .iter()
                    .find(|old| old.account_id == entry.account_id)
                {
                    entry.joined = old.joined;
                } else {
                    if let Some(at) = formers
                        .iter()
                        .position(|former| former.account_id == entry.account_id)
                    {
                        let former = formers.remove(at);
                        entry.previous_keys = returning_history(&former, &entry)?;
                    }
                    joins = joins
                        .checked_add(1)
                        .ok_or(RuleError::Invalid("join number"))?;
                    entry.joined = joins;
                }
            }
            accounts.retain(|old| old.account_id != entry.account_id);
            accounts.push(entry);
        }
        Self::build(
            self.purpose,
            accounts,
            self.agents.clone(),
            joins,
            self.join_epoch,
            formers,
        )?
        .carrying(self)
    }

    /// The roster with an account's role changed.
    pub fn with_role(&self, account_id: &str, role: Role) -> Result<Self> {
        let mut accounts = self.accounts.clone();
        let entry = accounts
            .iter_mut()
            .find(|entry| entry.account_id == account_id)
            .ok_or(RuleError::Invalid("an account outside the roster"))?;
        entry.role = role;
        Self::build(
            self.purpose,
            accounts,
            self.agents.clone(),
            self.joins,
            self.join_epoch,
            self.formers.clone(),
        )?
        .carrying(self)
    }

    /// The roster with these agents admitted and these no longer.
    pub fn with_agents(
        &self,
        add: &[[u8; DEVICE_ID_BYTES]],
        remove: &[[u8; DEVICE_ID_BYTES]],
    ) -> Result<Self> {
        let mut agents: Vec<_> = self
            .agents
            .iter()
            .filter(|agent| !remove.contains(agent))
            .copied()
            .collect();
        for agent in add {
            if !agents.contains(agent) {
                agents.push(*agent);
            }
        }
        Self::build(
            self.purpose,
            self.accounts.clone(),
            agents,
            self.joins,
            self.join_epoch,
            self.formers.clone(),
        )?
        .carrying(self)
    }

    /// Its bytes for the extension.
    pub fn to_bytes(&self) -> Vec<u8> {
        let group = self.purpose == Purpose::Group;
        let format = match (group, &self.succession) {
            (true, Some(_)) => SUCCESSION_FORMAT,
            (true, None) => GROUP_FORMAT,
            (false, _) => FORMAT,
        };
        let mut out = vec![format, self.purpose.to_byte()];
        if group {
            out.extend_from_slice(&self.joins.to_be_bytes());
            out.extend_from_slice(&self.join_epoch.to_be_bytes());
        }
        out.extend_from_slice(&(self.accounts.len() as u16).to_be_bytes());
        for entry in &self.accounts {
            write_keys(&mut out, entry, Some(entry.role));
            if group {
                out.extend_from_slice(&entry.joined.to_be_bytes());
            }
        }
        if group {
            out.extend_from_slice(&(self.formers.len() as u16).to_be_bytes());
            for former in &self.formers {
                write_keys(&mut out, former, Some(former.role));
                out.extend_from_slice(&former.joined.to_be_bytes());
            }
        }
        out.extend_from_slice(&(self.agents.len() as u16).to_be_bytes());
        for agent in &self.agents {
            out.extend_from_slice(agent);
        }
        if let Some(under_way) = &self.succession {
            out.push(under_way.successor.len() as u8);
            out.extend_from_slice(under_way.successor.as_bytes());
            out.extend_from_slice(&under_way.epoch.to_be_bytes());
        }
        out
    }

    /// Reads the extension strictly: one spelling, no trailing bytes. A group chat's roster has format 3, or 4
    /// while its owner is being replaced, and every other one format 2.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        const BAD: RuleError = RuleError::Malformed("roster");
        let mut reader = Reader(bytes);
        let format = reader.byte()?;
        let purpose = Purpose::from_byte(reader.byte()?).ok_or(BAD)?;
        let group = purpose == Purpose::Group;
        let format_ok = if group {
            matches!(format, GROUP_FORMAT | SUCCESSION_FORMAT)
        } else {
            format == FORMAT
        };
        if !format_ok {
            return Err(BAD);
        }
        let (joins, join_epoch) = if group {
            (
                u32::from_be_bytes(reader.array()?),
                u64::from_be_bytes(reader.array()?),
            )
        } else {
            (0, 0)
        };
        let count = usize::from(u16::from_be_bytes(reader.array()?));
        if count > ACCOUNTS_MOST {
            return Err(BAD);
        }
        let mut accounts = Vec::with_capacity(count);
        for _ in 0..count {
            let mut entry = read_keys(&mut reader, true)?;
            if group {
                entry.joined = u32::from_be_bytes(reader.array()?);
            }
            accounts.push(entry);
        }
        let mut formers = Vec::new();
        if group {
            let count = usize::from(u16::from_be_bytes(reader.array()?));
            if count > FORMERS_MOST {
                return Err(BAD);
            }
            formers.reserve(count);
            for _ in 0..count {
                let mut former = read_keys(&mut reader, true)?;
                former.joined = u32::from_be_bytes(reader.array()?);
                formers.push(former);
            }
        }
        let count = usize::from(u16::from_be_bytes(reader.array()?));
        if count > AGENTS_MOST {
            return Err(BAD);
        }
        let mut agents = Vec::with_capacity(count);
        for _ in 0..count {
            agents.push(reader.array()?);
        }
        let succession = if format == SUCCESSION_FORMAT {
            let length = usize::from(reader.byte()?);
            Some(Succession {
                successor: std::str::from_utf8(reader.take(length)?)
                    .map_err(|_| BAD)?
                    .to_owned(),
                epoch: u64::from_be_bytes(reader.array()?),
            })
        } else {
            None
        };
        if !reader.0.is_empty() {
            return Err(BAD);
        }
        let roster = Self {
            purpose,
            accounts,
            agents,
            joins,
            join_epoch,
            formers,
            succession,
        };
        roster.check().map_err(|_| BAD)?;
        Ok(roster)
    }
}

fn find<'a>(entries: &'a [RosterEntry], account_id: &str) -> Option<&'a RosterEntry> {
    entries
        .binary_search_by(|entry| entry.account_id.as_str().cmp(account_id))
        .ok()
        .and_then(|index| entries.get(index))
}

/// The earlier keys of an account that comes back to a group chat: the former's history, and its current key too if
/// the account comes back with a newer one.
fn returning_history(
    former: &RosterEntry,
    entry: &RosterEntry,
) -> Result<Vec<(u32, AccountPublic)>> {
    let same_key = former.account_key_version == entry.account_key_version
        && crate::same(former.account_key.as_bytes(), entry.account_key.as_bytes());
    if same_key {
        Ok(former.previous_keys.clone())
    } else if entry.account_key_version > former.account_key_version
        && !former.has_key(&entry.account_key)
    {
        Ok(former.history())
    } else {
        Err(RuleError::Invalid("an account back with an older key"))
    }
}

fn write_keys(out: &mut Vec<u8>, entry: &RosterEntry, role: Option<Role>) {
    out.push(entry.account_id.len() as u8);
    out.extend_from_slice(entry.account_id.as_bytes());
    out.extend_from_slice(&entry.account_key_version.to_be_bytes());
    out.extend_from_slice(entry.account_key.as_bytes());
    if let Some(role) = role {
        out.push(role.to_byte());
    }
    out.push(entry.previous_keys.len() as u8);
    for (version, key) in &entry.previous_keys {
        out.extend_from_slice(&version.to_be_bytes());
        out.extend_from_slice(key.as_bytes());
    }
}

fn read_keys(reader: &mut Reader<'_>, with_role: bool) -> Result<RosterEntry> {
    const BAD: RuleError = RuleError::Malformed("roster");
    let length = usize::from(reader.byte()?);
    let account_id = std::str::from_utf8(reader.take(length)?)
        .map_err(|_| BAD)?
        .to_owned();
    let account_key_version = u32::from_be_bytes(reader.array()?);
    let account_key = AccountPublic::from_bytes(&reader.array::<32>()?).map_err(|_| BAD)?;
    let role = if with_role {
        Role::from_byte(reader.byte()?).ok_or(BAD)?
    } else {
        Role::Member
    };
    let previous = usize::from(reader.byte()?);
    if previous > PREVIOUS_KEYS_MOST {
        return Err(BAD);
    }
    let mut previous_keys = Vec::with_capacity(previous);
    for _ in 0..previous {
        let version = u32::from_be_bytes(reader.array()?);
        let key = AccountPublic::from_bytes(&reader.array::<32>()?).map_err(|_| BAD)?;
        previous_keys.push((version, key));
    }
    Ok(RosterEntry {
        account_id,
        account_key_version,
        account_key,
        role,
        previous_keys,
        joined: 0,
    })
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> Result<&'a [u8]> {
        if self.0.len() < count {
            return Err(RuleError::Malformed("roster"));
        }
        let (head, rest) = self.0.split_at(count);
        self.0 = rest;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    fn byte(&mut self) -> Result<u8> {
        Ok(self.array::<1>()?[0])
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn key(byte: u8) -> AccountPublic {
        zeyt_keys::AccountSecret::from_seed(&[byte; 32])
            .unwrap()
            .public()
    }

    fn member(id: &str, byte: u8) -> RosterEntry {
        RosterEntry::new(id, 1, key(byte), Role::Member)
    }

    #[test]
    fn a_roster_has_one_spelling_and_keeps_its_purpose() {
        let chat = Roster::new(
            Purpose::Conversation,
            vec![member("bob", 2), member("alice", 1)],
            vec![],
        )
        .unwrap();
        let bytes = chat.to_bytes();
        assert_eq!(bytes[..2], [2, 2]);
        let read = Roster::parse(&bytes).unwrap();
        assert_eq!(read, chat);
        assert_eq!(read.purpose(), Purpose::Conversation);
        assert_eq!(read.accounts()[0].account_id, "alice");
        // The format before purposes, an unknown purpose, trailing bytes.
        let mut old = bytes.clone();
        old[0] = 1;
        assert!(Roster::parse(&old).is_err());
        let mut unknown = bytes.clone();
        unknown[1] = 4;
        assert!(Roster::parse(&unknown).is_err());
        assert!(Roster::parse(&[&bytes[..], &[0]].concat()).is_err());
        // The same accounts as a folder are not a roster: a folder has an owner. The purpose is not a label to flip.
        let mut folder = bytes;
        folder[1] = 1;
        assert!(Roster::parse(&folder).is_err());
    }

    #[test]
    fn a_replaced_key_stays_in_the_history() {
        let bob = member("bob", 2);
        let newer = bob.rekeyed(2, key(3));
        assert!(bob.is_rekeyed_to(&newer));
        assert!(newer.has_key(&key(2)) && newer.has_key(&key(3)) && !newer.has_key(&key(4)));
        let roster = Roster::new(
            Purpose::Conversation,
            vec![member("alice", 1), newer.clone()],
            vec![],
        )
        .unwrap();
        assert_eq!(Roster::parse(&roster.to_bytes()).unwrap(), roster);

        // Not a replacement: the same version, an older one, a key used before, a changed role, a dropped history.
        assert!(!bob.is_rekeyed_to(&bob.rekeyed(1, key(3))));
        assert!(!newer.is_rekeyed_to(&newer.rekeyed(1, key(4))));
        assert!(!newer.is_rekeyed_to(&newer.rekeyed(3, key(2))));
        let mut promoted = bob.rekeyed(2, key(3));
        promoted.role = Role::Owner;
        assert!(!bob.is_rekeyed_to(&promoted));
        let mut forgetful = newer.rekeyed(3, key(4));
        forgetful.previous_keys.remove(0);
        assert!(!newer.is_rekeyed_to(&forgetful));

        // A history out of order or with a repeated key is no roster.
        let mut backwards = newer.clone();
        backwards.previous_keys = vec![(5, key(2))];
        let mut repeated = newer;
        repeated.previous_keys = vec![(1, key(3))];
        for entry in [backwards, repeated] {
            assert!(
                Roster::new(
                    Purpose::Conversation,
                    vec![member("alice", 1), entry],
                    vec![]
                )
                .is_err()
            );
        }
        // Version 0 is never valid in a roster entry or its previous_keys (K2).
        let mut zero_prev = member("bob", 2);
        zero_prev.previous_keys = vec![(0, key(9))];
        assert!(
            Roster::new(
                Purpose::Conversation,
                vec![member("alice", 1), zero_prev],
                vec![]
            )
            .is_err()
        );
        let zero_cur = RosterEntry::new("bob", 0, key(2), Role::Member);
        assert!(
            Roster::new(
                Purpose::Conversation,
                vec![member("alice", 1), zero_cur],
                vec![]
            )
            .is_err()
        );
    }
}
