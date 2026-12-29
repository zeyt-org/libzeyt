// SPDX-License-Identifier: Apache-2.0
//! What this device has made and the server has not answered yet. It is kept in the same transaction as the change it
//! belongs to, so after a lost answer or a crash at any point the device repeats the same request, byte for byte: the
//! server answers a repeat as it answered the first one. Dropping a change that may have been accepted would lose the
//! group — nobody can read their own accepted commit back out of the log.

use openmls::prelude::*;

use zeyt_mls_rules::policy;

use super::{Group, Outgoing};
use crate::device::Device;
use crate::{MlsError, Result, mls};

const FORMAT: u8 = 1;

/// What the unanswered request is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnsentKind {
    /// The group itself: [`Group::sent`] when the server has it, [`Group::delete`] when it refused.
    Create,
    /// This device's own way in ([`Group::join_external`]): [`Group::sent`] when accepted, [`Group::delete`] when
    /// another commit came first or the server refused; then the device joins anew.
    Join,
    /// A change of the group: [`Group::confirm`] when accepted, [`Group::discard`] when another commit came first or
    /// the server refused.
    Commit,
}

/// A request without an answer: what to send again.
#[derive(Debug, Clone)]
pub struct Unsent {
    /// What it is.
    pub kind: UnsentKind,
    /// The request. Its key copies, if it needs any, are sealed again ([`Group::key_copies`]).
    pub outgoing: Outgoing,
}

impl Outgoing {
    /// ```text
    /// outgoing = 1 (format) | commit | group info | welcome | ring
    ///            each: 0, or 1 | length (u32) | bytes; the commit of a new group is empty
    /// ```
    pub(super) fn to_stored(&self) -> Result<Vec<u8>> {
        let mut out = vec![FORMAT];
        for part in [
            Some(&self.commit),
            Some(&self.group_info),
            self.welcome.as_ref(),
            self.ring.as_ref(),
        ] {
            match part {
                None => out.push(0),
                Some(bytes) => {
                    let length =
                        u32::try_from(bytes.len()).map_err(|_| MlsError::Invalid("a request"))?;
                    out.push(1);
                    out.extend_from_slice(&length.to_be_bytes());
                    out.extend_from_slice(bytes);
                }
            }
        }
        Ok(out)
    }

    pub(super) fn from_stored(bytes: &[u8]) -> Result<Self> {
        let bad = || MlsError::Storage("a stored request".to_owned());
        let (&format, mut rest) = bytes.split_first().ok_or_else(bad)?;
        if format != FORMAT {
            return Err(bad());
        }
        let mut part = || -> Result<Option<Vec<u8>>> {
            let (&present, after) = rest.split_first().ok_or_else(bad)?;
            rest = after;
            match present {
                0 => Ok(None),
                1 => {
                    let (length, after) = rest.split_first_chunk::<4>().ok_or_else(bad)?;
                    let length = u32::from_be_bytes(*length) as usize;
                    if after.len() < length {
                        return Err(bad());
                    }
                    let (bytes, after) = after.split_at(length);
                    rest = after;
                    Ok(Some(bytes.to_vec()))
                }
                _ => Err(bad()),
            }
        };
        let out = Self {
            commit: part()?.ok_or_else(bad)?,
            group_info: part()?.ok_or_else(bad)?,
            welcome: part()?,
            ring: part()?,
        };
        if rest.is_empty() { Ok(out) } else { Err(bad()) }
    }
}

impl Group {
    /// The request this group waits for an answer to, if any. Until there is one, the device changes nothing else in
    /// the group and reads no more of its log.
    pub fn unsent(&self) -> Option<Unsent> {
        let kind = self.unsent_kind()?;
        let outgoing = self.outgoing.clone()?;
        Some(Unsent { kind, outgoing })
    }

    /// What [`Group::unsent`] waits with, without the request itself.
    pub fn unsent_kind(&self) -> Option<UnsentKind> {
        let outgoing = self.outgoing.as_ref()?;
        Some(if self.mls.pending_commit().is_some() {
            UnsentKind::Commit
        } else if outgoing.commit.is_empty() {
            UnsentKind::Create
        } else {
            UnsentKind::Join
        })
    }

    /// The server has this new group, or let this device in.
    pub fn sent(&mut self, device: &Device) -> Result<()> {
        if !matches!(
            self.unsent_kind(),
            Some(UnsentKind::Create | UnsentKind::Join)
        ) {
            return Err(MlsError::State("nothing of this kind was sent"));
        }
        self.guarded(device, |group, _| {
            group.outgoing = None;
            Ok(())
        })
    }

    /// Whether the group waits for a commit any member can make, this device too ([`Group::commit_pending`]): removals
    /// proposed and kept here, a revoked device of this account still in it, a restored ring without a new version.
    pub fn owes_commit(&self, device: &Device) -> Result<bool> {
        if self.restored || self.proposes_removal() {
            return Ok(true);
        }
        Ok(self
            .revoked_own_leaves(device)?
            .into_iter()
            .any(|leaf| leaf != self.mls.own_leaf_index()))
    }

    pub(super) fn proposes_removal(&self) -> bool {
        self.mls
            .pending_proposals()
            .any(|queued| matches!(queued.proposal(), Proposal::Remove(_)))
    }

    /// This account's devices that are in the group though this device knows they were revoked. Asked before anything
    /// is sealed, so a large group costs no more than its leaves' device ids: they are their credentials, as every
    /// leaf was checked to be ([`policy::check_leaf`]).
    pub(super) fn revoked_own_leaves(&self, device: &Device) -> Result<Vec<LeafNodeIndex>> {
        let own = &device.cert.fields().account_id;
        let gone: Vec<_> = device.revoked.iter().filter(|(of, _)| of == own).collect();
        let mut leaves = Vec::new();
        if gone.is_empty() {
            return Ok(leaves);
        }
        for member in self.mls.members() {
            let id = BasicCredential::try_from(member.credential).map_err(mls)?;
            if gone.iter().any(|(_, gone)| gone[..] == *id.identity())
                && policy::account_at(self.mls.public_group(), member.index)? == *own
            {
                leaves.push(member.index);
            }
        }
        Ok(leaves)
    }
}
