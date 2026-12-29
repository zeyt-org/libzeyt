// SPDX-License-Identifier: Apache-2.0
//! The records of a Zeyt Docs or Tables document stream and what a client checks before it believes
//! them, whatever the CRDT engine behind them.
//!
//! ```text
//! volume key K_g ─→ epoch key k_e ─┬→ k_upd ─→ edits of CRDT peers, each a chain (p, n, prev)
//!                                  ├→ k_cmt ─→ comment events, a chain per device
//!                                  ├→ k_pres ─→ cursors and heads, never stored
//!                                  └→ k_wrap ─→ a snapshot's key k_s ─→ the blob (libzeyt drive's format)
//! binding: doc_id → the node the document lives in now; the node's attribute `zeyt.doc-id` names the doc_id back
//! ```
//!
//! - Every record names its [`Author`]: the account and the device, signed with the device's storage key.
//! - [`wire`]-level records: [`binding`], [`epoch`], [`update`], [`snapshot`], [`comment`], [`presence`],
//!   [`attribute`]. Each starts with format `1`; an unknown format, kind, engine or event, a field over its bound or a
//!   byte too many is an error, and the encoder refuses rather than cuts.
//! - [`engine`]: what the CRDT engine must tell before its changes are applied.
//! - [`check`]: the client's checks as pure logic over its state, with refusals a screen can name.
//!
//! The primitives are libzeyt drive's — HKDF-SHA256 with the label as salt, AES-256-GCM with a random nonce, Ed25519
//! by the device's storage key over `label | 0 | bytes` — and nothing else.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod attribute;
pub mod binding;
pub mod check;
pub mod comment;
pub mod engine;
pub mod epoch;
pub mod presence;
pub mod snapshot;
pub mod update;

mod crypto;
mod wire;

#[cfg(test)]
mod tests;

/// The plaintext readers, for the fuzzer only: what is inside a body that opened.
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod fuzzing {
    /// Reads an edit's, comment's or presence record's padded plaintext, picked by `which`.
    pub fn read_plain(which: u8, plain: &[u8]) -> bool {
        match which % 3 {
            0 => crate::update::UpdateContent::from_plain(plain).is_ok(),
            1 => crate::comment::CommentContent::from_plain(plain).is_ok(),
            _ => crate::presence::PresenceContent::from_plain(plain).is_ok(),
        }
    }

    /// Writes what [`read_plain`] read, to check it has one spelling.
    pub fn respell(which: u8, plain: &[u8]) -> Option<Vec<u8>> {
        let bytes = match which % 3 {
            0 => crate::update::UpdateContent::from_plain(plain).ok()?.to_plain().ok()?,
            1 => crate::comment::CommentContent::from_plain(plain).ok()?.to_plain().ok()?,
            _ => crate::presence::PresenceContent::from_plain(plain).ok()?.to_plain().ok()?,
        };
        Some(bytes.to_vec())
    }
}

/// A volume's, document's, node's, snapshot's, thread's or blob's id, and a storage device's id: 16 bytes.
pub type Id = [u8; 16];
/// SHA-256.
pub type Hash = [u8; 32];
/// An Ed25519 signature, kept beside the record it covers.
pub type Signature = [u8; 64];

/// The format number every structure starts with.
pub const FORMAT: u8 = 1;
/// Counters and server numbers stay at or below this, as the server keeps them (`i64`).
pub const COUNTER_MOST: u64 = i64::MAX as u64;

/// What a device signs for a record, when the device's key is elsewhere (in the storage
/// extension on Mac and iPhone): Ed25519 over `header | body` under `label` (libzeyt drive's `sign_external`,
/// `zeyt-doc-` labels only). Kept apart so that the signer can read the header — its volume, account and device —
/// with the exact record parser before it signs. The record is complete once the signature is set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToSign {
    /// One of [`labels`], always `zeyt-doc-…`.
    pub label: &'static str,
    /// An edit's, comment's or presence's header; a binding, manifest or epoch whole.
    pub header: Vec<u8>,
    /// The sealed body after the header; empty for a record signed whole.
    pub body: Vec<u8>,
}

impl ToSign {
    /// The bytes signed: `header | body`.
    pub fn message(&self) -> Vec<u8> {
        [self.header.as_slice(), self.body.as_slice()].concat()
    }
}

/// The labels of signatures and keys; none is a label of libzeyt drive or keys.
pub mod labels {
    /// The binding's signature.
    pub const BIND: &str = "zeyt-doc-bind-v1";
    /// The epoch's signature.
    pub const EPOCH: &str = "zeyt-doc-epoch-v1";
    /// The key k_e is sealed with, from K_g.
    pub const EPOCH_KEY: &str = "zeyt-doc-epoch-key-v1";
    /// The edit's signature.
    pub const UPDATE: &str = "zeyt-doc-update-v1";
    /// The edits' key, from k_e.
    pub const UPDATES_KEY: &str = "zeyt-doc-updates-v1";
    /// The comment's signature.
    pub const COMMENT: &str = "zeyt-doc-comment-v1";
    /// The comments' key, from k_e.
    pub const COMMENTS_KEY: &str = "zeyt-doc-comments-v1";
    /// The presence record's signature, and its key from k_e.
    pub const PRESENCE: &str = "zeyt-doc-presence-v1";
    /// The snapshot manifest's signature, and the key k_s is sealed with, from k_e.
    pub const SNAPSHOT: &str = "zeyt-doc-snapshot-v1";
}

/// What can go wrong with bytes and keys; nothing here panics on bytes from the network. What a client refuses to
/// believe is [`check::Refusal`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DocError {
    /// The bytes are not a record of this format.
    #[error("malformed {0}")]
    Malformed(&'static str),
    /// A value to encode is out of its bounds; nothing was cut.
    #[error("invalid {0}")]
    Invalid(&'static str),
    /// Does not open with this key, or was changed.
    #[error("does not open: {0}")]
    Sealed(&'static str),
    /// A signature does not match.
    #[error("bad signature")]
    BadSignature,
    /// A valid structure that is not the expected one.
    #[error("mismatch: {0}")]
    Mismatch(&'static str),
    /// Written by a newer app: a format, engine or event number past the ones this app reads. Not damage — the screen
    /// asks to update the app.
    #[error("newer {0}")]
    Newer(&'static str),
    /// The random source or a primitive failed.
    #[error("cryptography failed: {0}")]
    Failed(&'static str),
}

impl From<zeyt_drive::DriveError> for DocError {
    fn from(error: zeyt_drive::DriveError) -> Self {
        use zeyt_drive::DriveError as D;
        match error {
            D::Malformed(what) => Self::Malformed(what),
            D::BadSignature => Self::BadSignature,
            D::Sealed(what) => Self::Sealed(what),
            D::Mismatch(what) => Self::Mismatch(what),
            D::Invalid(what) => Self::Invalid(what),
            D::Failed(what) => Self::Failed(what),
        }
    }
}

/// The crate's result.
pub type Result<T, E = DocError> = std::result::Result<T, E>;

/// The CRDT engine whose bytes a record carries. The number is in every edit and snapshot, so a change of
/// engine does not change the records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EngineId {
    /// Loro.
    Loro,
    /// Yrs (Yjs in Rust).
    Yrs,
}

impl EngineId {
    /// Its number in the records.
    pub fn number(self) -> u16 {
        match self {
            Self::Loro => 1,
            Self::Yrs => 2,
        }
    }

    /// From its number; any other is an error.
    pub fn from_number(number: u16) -> Result<Self> {
        match number {
            1 => Ok(Self::Loro),
            2 => Ok(Self::Yrs),
            0 => Err(DocError::Malformed("engine")),
            _ => Err(DocError::Newer("engine")),
        }
    }
}

/// Who wrote a record: the account and its storage device, in the signed bytes of every record. Device
/// ids are unique only within an account, so pins, chains and counters are kept by the pair.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Author {
    /// The account: 1–64 bytes of UTF-8, not starting with `org:`. The only author a screen names.
    pub account: String,
    /// The device's id.
    pub device: Id,
}

/// The most bytes of an account.
pub const ACCOUNT_MOST: usize = 64;

impl Author {
    /// Whether the account is one a record may carry.
    pub fn check(&self) -> Result<()> {
        if account_ok(&self.account) { Ok(()) } else { Err(DocError::Invalid("account")) }
    }
}

pub(crate) fn account_ok(account: &str) -> bool {
    !account.is_empty() && account.len() <= ACCOUNT_MOST && !account.starts_with("org:")
}

/// Where every record of a stream belongs: the volume and the document.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Place {
    /// The volume (a share or a personal volume).
    pub volume: Id,
    /// The document's stable id.
    pub doc_id: Id,
}

pub use crypto::sha256;
pub use zeyt_drive::{DeviceKeys, DevicePublic, Key};
