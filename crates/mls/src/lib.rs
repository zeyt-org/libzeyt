// SPDX-License-Identifier: Apache-2.0
//! Zeyt's MLS groups on OpenMLS: spaces of shared access — folders now, chats later —
//! whose leaves are devices certified by their account keys.
//!
//! What this crate adds to MLS is rules, not cryptography:
//!
//! - every leaf carries its device certificate (extension `zeyt_device_cert`) and is accepted only if the account key
//!   that the group's roster pins signed it ([`Roster`], extension `zeyt_roster` of the group context);
//! - only owners and admins add accounts to the roster; a new device of an account already there joins by itself, by an
//!   external commit;
//! - the server is an external sender that may propose `Remove` and nothing else: it can take access away, never give it;
//! - content is sealed with a ring of lasting keys handed to each epoch anew, so newcomers read the archive and whoever
//!   left does not read what comes after;
//! - a personal chat and an account's own group are groups whose roster never takes anyone
//!   else; their messages, notices, reactions and drafts are records signed by the device and sealed with the ring
//!   (`zeyt-content`).
//!
//! Every incoming commit is checked against these rules before it is merged (`zeyt-mls-rules`, the same code the
//! delivery server runs); a commit that breaks them is
//! refused and the group stays where it was. Messages cross the boundary as the bytes of MLS's own wire format.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod device;
mod group;
mod past;
mod revoked;
mod ring;
mod storage;

pub use device::{Device, DeviceSigner};
pub use group::{
    Group, Incoming, KeyCopy, OpenedRecord, Outgoing, Restored, RosterChange, Unsent, UnsentKind,
};
pub use past::{PastFound, PastGroup};
/// For the bindings: a storage key they are handed is wiped once the database is open.
pub use zeroize::Zeroizing;
pub use zeyt_content::Kind as RecordKind;
pub use zeyt_mls_rules::{
    CIPHERSUITE, DEVICE_CERT_EXTENSION, Purpose, ROSTER_EXTENSION, Role, Roster, RosterEntry,
    RuleError, Succession,
};

/// What can go wrong.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MlsError {
    /// Bytes that are not what they claim: an MLS message, a roster, a ring.
    #[error("malformed {0}")]
    Malformed(&'static str),
    /// A change the protocol's rules do not allow: the group stays where it was.
    #[error("refused: {0}")]
    Refused(&'static str),
    /// Valid, but not for this group, epoch, device or version.
    #[error("mismatch: {0}")]
    Mismatch(&'static str),
    /// Content or a ring that does not open with the keys this device has.
    #[error("cannot decrypt")]
    Undecryptable,
    /// A record that opened but whose author is not who the server says.
    #[error("unverified: {0}")]
    Unverified(&'static str),
    /// A wrong argument.
    #[error("invalid {0}")]
    Invalid(&'static str),
    /// An operation the group's state does not allow now (a commit pending, no ring yet).
    #[error("not now: {0}")]
    State(&'static str),
    /// MLS itself refused or failed; the text is OpenMLS's.
    #[error("mls: {0}")]
    Mls(String),
    /// The random source or a primitive failed.
    #[error("cryptography failed: {0}")]
    Failed(&'static str),
    /// The device's database failed; the text is SQLite's.
    #[error("storage: {0}")]
    Storage(String),
    /// The database does not open with this key (or is not a Zeyt database).
    #[error("the storage key does not open this database")]
    WrongStorageKey,
    /// The device's database is broken past its first page: it will never open again. Said only of opening it, and never
    /// of a file that is busy or cannot be read now.
    #[error("the database is damaged: {0}")]
    Damaged(String),
}

/// The crate's result.
pub type Result<T, E = MlsError> = std::result::Result<T, E>;

impl From<RuleError> for MlsError {
    fn from(error: RuleError) -> Self {
        match error {
            RuleError::Malformed(what) => Self::Malformed(what),
            RuleError::Refused(why) => Self::Refused(why),
            RuleError::Invalid(what) => Self::Invalid(what),
        }
    }
}

impl From<zeyt_content::ContentError> for MlsError {
    fn from(error: zeyt_content::ContentError) -> Self {
        use zeyt_content::ContentError;
        match error {
            ContentError::Malformed(what) => Self::Malformed(what),
            ContentError::Undecryptable => Self::Undecryptable,
            ContentError::Unverified(why) => Self::Unverified(why),
            ContentError::Invalid(what) => Self::Invalid(what),
            ContentError::Failed(what) => Self::Failed(what),
        }
    }
}

fn mls(error: impl std::fmt::Display) -> MlsError {
    MlsError::Mls(error.to_string())
}

/// Equal in time that does not depend on where the slices differ.
fn same(a: &[u8], b: &[u8]) -> bool {
    let diff = a
        .iter()
        .zip(b)
        .fold(0u8, |acc, (x, y)| std::hint::black_box(acc | (x ^ y)));
    a.len() == b.len() && std::hint::black_box(diff) == 0
}
