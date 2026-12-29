// SPDX-License-Identifier: Apache-2.0
//! The copy of the ring's keys that each account keeps on the server (`zeyt_keys::copy`): whoever
//! makes a version seals it to every account of the group before using it, and a device that joined by itself with no
//! one there to hand it the ring puts it together from its account's copies.

use std::collections::BTreeMap;

use zeyt_keys::copy::{CopyAddress, CopyPlace, CopySecret, OpenedCopy};
use zeyt_keys::{DeviceCert, DeviceKind, KeyError};
use zeyt_mls_rules::policy;

use super::Group;
use crate::device::Device;
use crate::ring::{Kept, KeptKey, Ring, VERSIONS_MOST, Version};
use crate::{MlsError, Purpose, Result, Roster};

/// A version of the ring sealed to an account, for the server to keep.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyCopy {
    /// The account it is sealed to.
    pub account_id: String,
    /// The version of the ring.
    pub ring_version: u32,
    /// The copy (`zeyt_keys::copy`).
    pub sealed: Vec<u8>,
}

/// What [`Group::restore_ring`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Restored {
    /// The whole ring is here: everything opens, and after a new version ([`Group::rotate`]) this device writes.
    /// If not, what the versions below sealed opens, and nothing is written until a member hands out the ring.
    pub whole: bool,
    /// The versions this device has a key of.
    pub versions: Vec<u32>,
    /// The versions no copy gave.
    pub missing: Vec<u32>,
    /// The versions whose copies name different keys: there is no telling which one is right.
    pub conflicting: Vec<u32>,
    /// How many copies were refused: damaged, not of this group or account, or with nobody to vouch for them.
    pub refused: u32,
    /// How many copies a later build of the app wrote, in a format this one does not read: what they give is not
    /// missing, and the app is to be updated.
    pub later: u32,
}

/// The keys copies give for one version, each once.
#[derive(Default)]
struct Found {
    own: Vec<Version>,
    others: Vec<Version>,
}

impl Found {
    fn add(&mut self, version: Version, own: bool) {
        let known = if own { &mut self.own } else { &mut self.others };
        if !known.contains(&version) {
            known.push(version);
        }
    }

    /// The one key to take. The account's own devices go before everyone else; `None` if those who count disagree.
    fn settle(mut self) -> Option<KeptKey> {
        let own = !self.own.is_empty();
        let mut candidates = if own {
            std::mem::take(&mut self.own)
        } else {
            std::mem::take(&mut self.others)
        };
        match (candidates.pop(), candidates.is_empty()) {
            (Some(version), true) => Some(KeptKey { version, own }),
            _ => None,
        }
    }
}

/// Whether a device with this certificate may vouch for the group's keys: its account is in the roster, now or before
/// with this very key. A revoked device still may: after losing every device its owner revokes them all, and theirs
/// are the copies there are. This is why restored keys only open (see [`Group::restore_ring`]).
pub(crate) fn may_vouch(roster: &Roster, cert: &DeviceCert) -> bool {
    let fields = cert.fields();
    !matches!(fields.kind, DeviceKind::Agent(_))
        && roster
            .get(&fields.account_id)
            .is_some_and(|entry| entry.has_key(cert.account_key()))
}

impl Group {
    /// The newest version of the ring this device has; 0 if it has no ring.
    pub fn ring_version(&self) -> u32 {
        self.ring
            .as_ref()
            .and_then(Ring::newest)
            .map_or(0, |newest| newest.version)
    }

    /// Seals every version of the ring after `after` to each of `addresses`, signed by this device. While a change is
    /// pending this is the ring as it will be, so `after: ring_version()` gives just the version the change makes: the
    /// server stores those copies together with the commit, and nothing is sealed with the version before that.
    /// Otherwise the ring must be one this device may write with, and hand on. Only an address with the very account key the
    /// roster pins for its account (as the pending change leaves it) counts, whatever the directory hands out with
    /// it: other addresses get nothing.
    pub fn key_copies(
        &self,
        device: &Device,
        addresses: &[CopyAddress],
        after: u32,
    ) -> Result<Vec<KeyCopy>> {
        let (ring, roster) = match (self.mls.pending_commit(), &self.pending_ring) {
            (Some(staged), Some(ring)) => (
                ring,
                policy::roster_of(staged.group_context().extensions())?,
            ),
            _ => (self.ring_to_hand_on(device)?, self.roster()?),
        };
        let mut copies = Vec::new();
        for address in addresses {
            let pinned = roster.get(address.account_id()).is_some_and(|entry| {
                entry.account_key == *address.account_key()
                    && entry.account_key_version == address.account_key_version()
            });
            if !pinned {
                continue;
            }
            // A group chat hands nobody a version made before the last join, not even through a copy: whoever joined there would get it.
            let since = if roster.purpose() == Purpose::Group {
                roster.join_epoch()
            } else {
                0
            };
            for version in ring
                .versions()
                .iter()
                .filter(|v| v.version > after && v.created_epoch >= since)
            {
                let place = CopyPlace {
                    group_id: self.group_id(),
                    ring_version: version.version,
                    created_epoch: version.created_epoch,
                };
                let sealed = address
                    .seal(&place, &version.key, &device.cert, |message| {
                        device
                            .sign(message)
                            .map_err(|_| KeyError::Failed("signature"))
                    })
                    .map_err(|_| MlsError::Failed("key copy"))?;
                copies.push(KeyCopy {
                    account_id: address.account_id().to_owned(),
                    ring_version: version.version,
                    sealed,
                });
            }
        }
        Ok(copies)
    }

    /// Puts the ring together from the account's copies, on a device that joined by itself and has none. `secret` is
    /// the account's own; `copies` are what the server keeps for this group, all of them; `newest` is the number the
    /// server gives for the group's last version. Nothing vouches for it: it shows if an honest server's copies lack
    /// the last ones, and a dishonest server may hide those too.
    ///
    /// A copy counts only if a device of an account of this group signed it. The account's own devices go before
    /// others; copies of equal standing that disagree leave their version out. Keys restored earlier stay.
    ///
    /// Restored keys open what was written and write nothing: the server, or a revoked device that still signs,
    /// might know the newest of them. With the whole ring this device makes a new version first ([`Group::rotate`]);
    /// until then it neither seals nor hands the ring on, and any commit it makes brings a new version. A ring a
    /// member hands out ([`Group::install_ring`]) ends this too. Without the whole ring, the keys are kept to read with.
    pub fn restore_ring(
        &mut self,
        device: &Device,
        secret: &CopySecret,
        copies: &[Vec<u8>],
        newest: u32,
    ) -> Result<Restored> {
        self.no_pending()?;
        if self.ring.is_some() {
            return Err(MlsError::State("this device already has the ring"));
        }
        let own_account = &device.cert.fields().account_id;
        if secret.account_id() != own_account {
            return Err(MlsError::Mismatch("the copy key of another account"));
        }
        if newest as usize > VERSIONS_MOST {
            return Err(MlsError::Invalid("newest version"));
        }

        let roster = self.roster()?;
        let mut refused = 0u32;
        let mut later = 0u32;
        let mut found: BTreeMap<u32, Found> = BTreeMap::new();
        for KeptKey { version, own } in &self.kept.0 {
            found
                .entry(version.version)
                .or_default()
                .add(version.clone(), *own);
        }
        for copy in copies {
            match secret.open(self.group_id(), copy) {
                Ok(opened) if self.plausible(&opened) && may_vouch(&roster, &opened.cert) => {
                    let own = opened.cert.fields().account_id == *own_account;
                    found.entry(opened.ring_version).or_default().add(
                        Version {
                            version: opened.ring_version,
                            created_epoch: opened.created_epoch,
                            key: opened.key,
                        },
                        own,
                    );
                }
                _ if zeyt_keys::copy::is_later(copy) => later = later.saturating_add(1),
                _ => refused = refused.saturating_add(1),
            }
        }

        let newest = newest
            .max(1)
            .max(found.keys().next_back().copied().unwrap_or(0));
        // A group chat's account starts at the version made for it: what came before was never its to have.
        let group_chat = roster.purpose() == Purpose::Group;
        let first = if group_chat {
            found.keys().next().copied().unwrap_or(newest)
        } else {
            1
        };
        let missing = (first..=newest)
            .filter(|version| !found.contains_key(version))
            .collect();
        let mut conflicting = Vec::new();
        let mut kept = Vec::new();
        for (version, found) in found {
            match found.settle() {
                Some(key) => kept.push(key),
                None => conflicting.push(version),
            }
        }
        let versions: Vec<u32> = kept.iter().map(|key| key.version.version).collect();
        let all: Vec<Version> = kept.iter().map(|key| key.version.clone()).collect();
        // A group chat's ring is whole enough to go on with once it has the newest version: it only ever hands on
        // what was made since the last join, and copies fill in the rest.
        let ring = if group_chat {
            versions
                .contains(&newest)
                .then(|| Ring::part(all))
                .flatten()
        } else {
            (versions.len() == newest as usize)
                .then(|| Ring::whole(all))
                .flatten()
        };
        let restored = Restored {
            whole: ring.is_some(),
            versions,
            missing,
            conflicting,
            refused,
            later,
        };
        self.guarded(device, |group, _| {
            match ring {
                Some(ring) => {
                    group.ring = Some(ring);
                    // Keep per-version standing while `restored` is set so untrusted peer copies (`own == false`)
                    // cannot block a subsequent honest member's `install_ring` / `install_part`.
                    group.kept = Kept(kept);
                    group.restored = true;
                }
                None => group.kept = Kept(kept),
            }
            Ok(())
        })?;
        Ok(restored)
    }

    /// The versions of the ring this device has whose very key another device of this account signed into the
    /// account's copy: one that was in this group, under this group's id, and knew that key. `copies` are what the
    /// server keeps for the group. Only looks, changes nothing.
    ///
    /// Whoever wrote with such a version knew a key the account's own device had. The server does not know it, so it
    /// cannot make up a group whose records open with it.
    ///
    /// This device's own copies say nothing: it may have the ring from whoever brought it into the group. Nor does a
    /// version that two of the account's devices name with different keys. A revoked device still counts, as in
    /// [`Self::restore_ring`]: after every device is lost, theirs are the copies there are.
    pub fn vouched_versions(
        &self,
        device: &Device,
        secret: &CopySecret,
        copies: &[Vec<u8>],
    ) -> Result<Vec<u32>> {
        let own = device.cert.fields();
        if secret.account_id() != own.account_id {
            return Err(MlsError::Mismatch("the copy key of another account"));
        }
        let roster = self.roster()?;
        let mut vouched: BTreeMap<u32, bool> = BTreeMap::new();
        for copy in copies {
            let Ok(opened) = secret.open(self.group_id(), copy) else {
                continue;
            };
            let author = opened.cert.fields();
            if author.account_id != own.account_id
                || author.device_id == own.device_id
                || !self.plausible(&opened)
                || !may_vouch(&roster, &opened.cert)
            {
                continue;
            }
            let Ok(known) = self.version(opened.ring_version) else {
                continue;
            };
            let same = known.created_epoch == opened.created_epoch
                && crate::same(known.key.as_ref(), opened.key.as_ref());
            *vouched.entry(opened.ring_version).or_insert(true) &= same;
        }
        Ok(vouched
            .into_iter()
            .filter_map(|(version, agreed)| agreed.then_some(version))
            .collect())
    }

    /// A version that can be of this group: numbered within bounds and made no later than now.
    fn plausible(&self, opened: &OpenedCopy) -> bool {
        opened.ring_version > 0
            && opened.ring_version as usize <= VERSIONS_MOST
            && opened.created_epoch <= self.epoch()
            && u64::from(opened.ring_version) <= opened.created_epoch.saturating_add(1)
    }
}
