// SPDX-License-Identifier: Apache-2.0
//! Signed revocations, kept as they were signed, so that whoever gets them checks them again.
//!
//! One counts for a device only if the account key that certified the device signed it. Another key of the account
//! says nothing of that device, whoever relays it, so the holder of one key cannot change what an earlier one said.

use std::collections::BTreeMap;

use zeyt_keys::{DEVICE_ID_BYTES, DeviceCert, PUBLIC_KEY_BYTES, Revocation};

use crate::Roster;

/// Whose device, which one, and the account key that signed.
type Of = (String, [u8; DEVICE_ID_BYTES], [u8; PUBLIC_KEY_BYTES]);

/// The earliest revocation of each device by each account key.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Revocations(BTreeMap<Of, Revocation>);

fn of(revocation: &Revocation) -> Of {
    (
        revocation.account_id().to_owned(),
        *revocation.device_id(),
        *revocation.account_key().as_bytes(),
    )
}

/// What comes first counts. Two of one time differ only in what they say of the key's version: one of them, and
/// always the same one.
fn order(revocation: &Revocation) -> (u64, &[u8]) {
    (revocation.revoked_at(), revocation.to_bytes())
}

/// Whether the key that signed was its account's in a group with these people: only then can it have certified any of
/// the group's authors.
fn is_of(revocation: &Revocation, roster: &Roster) -> bool {
    roster
        .get_author(revocation.account_id())
        .is_some_and(|entry| entry.has_key(revocation.account_key()))
}

impl Revocations {
    /// Whether `revocation` would change what is here.
    pub(crate) fn lacks(&self, revocation: &Revocation) -> bool {
        self.0
            .get(&of(revocation))
            .is_none_or(|known| order(revocation) < order(known))
    }

    pub(crate) fn add(&mut self, revocation: Revocation) {
        if self.lacks(&revocation) {
            self.0.insert(of(&revocation), revocation);
        }
    }

    /// When the device of `cert` was revoked, by the word of the key that certified it.
    pub(crate) fn of(&self, cert: &DeviceCert) -> Option<u64> {
        let fields = cert.fields();
        let of = (
            fields.account_id.clone(),
            fields.device_id,
            *cert.account_key().as_bytes(),
        );
        self.0.get(&of).map(Revocation::revoked_at)
    }

    /// Those that can say something of an author in a group with these people.
    pub(crate) fn within(&self, roster: &Roster) -> Self {
        let within = self.0.iter().filter(|(_, one)| is_of(one, roster));
        Self(within.map(|(of, one)| (of.clone(), one.clone())).collect())
    }

    /// Whether `other` says nothing that is not here, and nothing earlier.
    pub(crate) fn cover(&self, other: &Self) -> bool {
        other.0.iter().all(|(of, theirs)| {
            self.0
                .get(of)
                .is_some_and(|mine| mine.revoked_at() <= theirs.revoked_at())
        })
    }

    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }

    /// In the one order they are written in.
    pub(crate) fn iter(&self) -> impl Iterator<Item = &Revocation> {
        self.0.values()
    }

    /// Takes the next one as it was written: after all the others, and of these people. False if it is not.
    pub(crate) fn push(&mut self, revocation: Revocation, roster: &Roster) -> bool {
        let of = of(&revocation);
        let next = self.0.last_key_value().is_none_or(|(last, _)| *last < of);
        let counts = next && is_of(&revocation, roster);
        if counts {
            self.0.insert(of, revocation);
        }
        counts
    }
}
