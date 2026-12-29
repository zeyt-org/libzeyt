// SPDX-License-Identifier: Apache-2.0
//! The network client of the document stream: the same in
//! every app, so that each platform only shows what it says.
//!
//! - [`DocStream`]: HTTP to `/drive/v1/docs/{volume}/{doc}/…` — the description, records after a number, snapshots,
//!   and the writes (bindings, epochs, edits, snapshots, comments, the «хранить» mark of a named version).
//! - [`DocLive`]: `…/live`, one per open document: catch-up over HTTP, then the WebSocket — records as they are
//!   written, presence both ways; reconnects with a backoff; [`DocLive::pause`] when the app goes to the background.
//! - [`DocOutbox`]: this device's records not yet accepted, in its own SQLCipher file, sent in order by
//!   [`DocStream::flush`] and sealed again under a new epoch by [`DocStream::reseal`].
//!
//! **Resending.** A record whose answer was lost ([`DocNetCode::UnknownOutcome`]) stays in the queue and goes again
//! with the same bytes: the server answers a repeat of the same `(p, n)` with its first number and anything else at
//! that place with `conflict`, so the same bytes can never land twice. No other request is
//! repeated after an unknown outcome. A short `429` (`Retry-After` ≤ 5 s, at most 3 times) is waited
//! out; a longer one goes up as [`DocNetCode::RateLimited`].
//!
//! **Signatures.** The device's key is never in the app: records are sealed unsigned and
//! signed in batches by the storage extension through [`crate::DocSigner`] — the queue at `flush`, presence by the
//! live connection, at most four a second per document and only while edits leave room in the app's budget of 1200
//! signatures a minute.
//!
//! **Tokens.** The app hands in its own session's access token ([`DocStream::set_token`]) and refreshes it itself: a
//! `401` or a live connection closed for an expired token is [`DocNetCode::Auth`]; this client never refreshes.

// DocNetError is the platforms' error type through UniFFI, its fields the screens read (the move's kind, since, by…):
// boxing it would change the bindings. Its size is the cost of a refusal that happens once per request.
#![allow(clippy::result_large_err)]


mod all;
mod blob;
mod epoch;
mod http;
mod live;
mod mover;
mod outbox;
mod sign;

pub use all::*;
pub use blob::*;
pub use epoch::*;
pub use http::*;
pub use live::*;
pub use mover::*;
pub use outbox::*;
pub use sign::*;

/// What went wrong, as a code the screen has words for (and a few numbers it needs).
/// How the storage moved a document's node: its folder made shared (the same node), or moved into another
/// volume (a new node). A move from before the server said it is `moveBetween`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum DocMoveKind {
    Convert,
    MoveBetween,
}

pub(crate) fn move_kind(v: &serde_json::Value) -> DocMoveKind {
    if v.as_str() == Some("convert") { DocMoveKind::Convert } else { DocMoveKind::MoveBetween }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum DocNetCode {
    /// No connection: the request was not sent. Try again later; the queue keeps what was not sent.
    Offline,
    /// The request went out and no answer came: it may or may not have been taken. A queued record goes again with
    /// the same bytes; nothing else is repeated.
    UnknownOutcome,
    /// The access token is not taken (expired, or the session ended): the app refreshes it and calls `set_token`.
    Auth,
    /// The person may not do this here: not a member any more, or a role below «Правка» for a write.
    Forbidden,
    /// No such document in this volume.
    NotFound,
    /// The document's file is in the bin, or the share was deleted.
    Gone,
    /// The key changed (a new generation, `rotate` or `rekey`): a new epoch is due before the next write, and the
    /// queued records the server did not take are sealed again under it ([`DocStream::reseal`]).
    EpochChanged,
    /// A record is missing before this one (`next` names the number the server expects).
    Gap,
    /// Other bytes are already at this place: another record with this `(p, n)`, or a binding, epoch or snapshot that
    /// another device wrote first.
    Conflict,
    /// The snapshot does not continue the last one, or its cover or heads are not the edits (`snapshot_behind`,
    /// `bad_cover`, `heads`).
    SnapshotBehind,
    /// The volume's quota is used up.
    Quota,
    /// Over the server's bound for this record.
    TooLarge,
    /// Too many writes: wait `retry_after` seconds.
    RateLimited,
    /// The server does not take the record's bytes (a client bug, or a forged record).
    RefusedRecord,
    /// The server failed, or answered something this client does not read.
    Server,
    /// The server does not have this yet (an older drive).
    Unsupported,
    /// The storage extension did not sign (unreachable, or refused): the records wait in the queue unsigned; presence
    /// is not sent.
    Signer,
    /// A mention names people who cannot open the document (`accounts` lists them): «Нет доступа у …», offer to share.
    NoAccess,
    /// A mention names a comment the server does not have as this person's: send the comment first.
    NoComment,
    /// The document is being moved from here to another volume (`moving`): read only for now, «Переносится…».
    Moving,
    /// The document is being moved here from another volume (`moving_in`): only the mover writes it until the commit.
    MovingIn,
    /// The storage moved the node and no device has begun moving the stream yet (`move_pending`): a device with
    /// «Правка» in both volumes may begin.
    MovePending,
    /// The document was moved to another volume: `moved_to` names it for those who can open it (410).
    Moved,
    /// A move's commit is early: the new place lacks its binding, epoch, snapshot or node (`not_ready`).
    NotReady,
    /// This device was removed, its session ended or cut (`device_removed`, `/live` close 4412, or the storage
    /// extension's word through the app's signer, keys or host). Final: nothing is tried again, no copy is offered —
    /// the app wipes Docs' data on the device (`DocOutbox.wipeAll`).
    DeviceRemoved,
}

/// A failure of the network client.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, uniffi::Error)]
pub enum DocNetError {
    /// The server or the network said no.
    #[error("{code:?}: {detail}")]
    Failed {
        code: DocNetCode,
        /// The server's own code (`stale_key`, `gap`, …) or the network's error, for logs.
        detail: String,
        /// For `RateLimited`: seconds to wait.
        retry_after: Option<u32>,
        /// For `Gap` and `Conflict` of an edit or comment: the number the server expects next in the chain.
        next: Option<u64>,
        /// For `EpochChanged`: the key's current generation.
        generation: Option<u32>,
        /// For `NoAccess`: the accounts that cannot open the document.
        accounts: Vec<String>,
        /// For `Moving` and `Moved`: the volume it goes to / went to.
        moved_to: Option<Vec<u8>>,
        /// For `MovingIn` and `MovePending`: the volume it comes from.
        move_from: Option<Vec<u8>>,
        /// For `MovePending`, `Moving` and `MovingIn`: the node in the new volume the storage left («Закончить перенос»).
        move_node: Option<Vec<u8>>,
        /// For `Moving`, `MovePending`, `Moved` and `NotReady`: how the storage moved the node.
        move_kind: Option<DocMoveKind>,
        /// For `Moving` and `MovingIn`: when the mover began (seconds since 1970) — «Вернуть на место» after a day
        /// without a move.
        moving_since: Option<i64>,
        /// For `Moving` and `MovingIn`: the mover's account.
        moving_by: Option<String>,
    },
    /// An argument of the wrong length, or the local queue failed; nothing was sent.
    #[error("invalid {what}")]
    Invalid { what: String },
}

impl DocNetError {
    pub(crate) fn failed(code: DocNetCode, detail: impl Into<String>) -> Self {
        Self::Failed { code, detail: detail.into(), retry_after: None, next: None, generation: None, accounts: Vec::new(), moved_to: None, move_from: None, move_node: None, move_kind: None, moving_since: None, moving_by: None }
    }

    pub(crate) fn invalid(what: impl Into<String>) -> Self {
        Self::Invalid { what: what.into() }
    }

    /// The same failure under another code (a route's own reading of a server's code).
    pub(crate) fn with_code(self, code: DocNetCode) -> Self {
        match self {
            Self::Failed { detail, retry_after, next, generation, accounts, moved_to, move_from, move_node, move_kind, moving_since, moving_by, .. } => {
                Self::Failed { code, detail, retry_after, next, generation, accounts, moved_to, move_from, move_node, move_kind, moving_since, moving_by }
            }
            other => other,
        }
    }

    /// The code, if the network or the server failed.
    pub fn code(&self) -> Option<DocNetCode> {
        match self {
            Self::Failed { code, .. } => Some(*code),
            Self::Invalid { .. } => None,
        }
    }
}

impl From<crate::DocError> for DocNetError {
    fn from(error: crate::DocError) -> Self {
        Self::invalid(error.to_string())
    }
}

pub(crate) type NetOut<T> = Result<T, DocNetError>;

/// A 16-byte id as the server's paths write it (a UUID).
pub(crate) fn uuid(bytes: &[u8], what: &str) -> NetOut<String> {
    let b: [u8; 16] = bytes.try_into().map_err(|_| DocNetError::invalid(what))?;
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    Ok(format!("{}-{}-{}-{}-{}", &hex[0..8], &hex[8..12], &hex[12..16], &hex[16..20], &hex[20..32]))
}

/// A UUID as the server writes it, back to 16 bytes.
pub(crate) fn uuid_bytes(text: &str) -> Option<Vec<u8>> {
    let hex: String = text.chars().filter(|c| *c != '-').collect();
    if hex.len() != 32 {
        return None;
    }
    (0..16).map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()).collect()
}

#[cfg(test)]
mod tests;
