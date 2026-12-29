// SPDX-License-Identifier: Apache-2.0
//! Zeyt Docs and Tables for Swift and Kotlin: the part of libzeyt's `zeyt-doc` that does not depend on the CRDT engine. It is linked into `isomorph-bridge`'s library, beside «Файлы», so
//! the Mac and the phone carry one Rust runtime.
//!
//! - Free functions write the records a document starts with: the node's `zeyt.doc-id` attribute, a binding, an epoch.
//! - [`DocSession`] is one open document: it checks every record the server hands it before anything is shown or
//!   applied, and writes new records under the current epoch.
//! - [`DocEngineHost`] is the CRDT engine as the checks see it; the Loro or yrs wrapper comes after the prototype.
//! - Every refusal is [`DocError::Refused`] with a code and the screen's [`DocNotice`]; the words live in
//!   the apps' string catalogues.
//!
//! Ids are 16 bytes, keys and hashes 32, signatures 64; anything else is [`DocError::Invalid`].
#![forbid(unsafe_code)]

mod model;
pub use model::*;
mod sheet;
pub use sheet::*;
mod net;
pub use net::*;

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};

use zeyt_doc::binding::{Binding, DocKind as Kind};
use zeyt_doc::check::{
    self, Accepted, CheckedSnapshot, Directory, Document, Mark, Notice, Numbered, OpenedNode, Refusal, ServerHead,
    Suggestion, Trust,
};
use zeyt_doc::comment::{Comment, CommentContent, CommentHeader, Event};
use zeyt_doc::engine::{ChangeInfo, DocEngine, EngineError, OpId};
use zeyt_doc::epoch::{Epoch, EpochKey};
use zeyt_doc::presence::{Presence, PresenceContent, PresenceHeader};
use zeyt_doc::snapshot::{Manifest, SnapshotKey, SnapshotState, heads_digest};
use zeyt_doc::update::{Update, UpdateContent, UpdateHeader};
use zeyt_doc::{Author, DeviceKeys, EngineId, Id, Key, Place};

uniffi::setup_scaffolding!();

// --- Errors ---------------------------------------------------------------------------------------------------------

/// What the screen says of a refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum DocNotice {
    /// «Правки … не прошли проверку».
    EditsFailedCheck,
    /// «Две разные правки от одного устройства — обе скрыты».
    TwoEditsHidden,
    /// Not an error yet: missing records are asked for again.
    Waiting,
    /// «Сервер отдал старую версию документа».
    ServerOldVersion,
    /// «Документ не совпадает с файлом» (and «Сделать копией»).
    DocumentNotFile,
    /// The snapshot is not used; the previous checked one and the edits open instead.
    SnapshotNotUsed,
    /// A comment event is not shown.
    CommentFailedCheck,
    /// A repeat: nothing to show.
    Nothing,
    /// «Документ изменён в более новой версии Zeyt — обновите приложение»: written by a newer app, not damaged.
    UpdateApp,
}

/// Which check refused, for logs and for the screen's choice of words beyond [`DocNotice`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum DocRefusalCode {
    Malformed,
    UnknownDevice,
    BadSignature,
    DeviceRemoved,
    WrongPlace,
    UnknownEpoch,
    StaleEpoch,
    DeviceConflict,
    EpochOrder,
    EpochConflict,
    WrongEngine,
    PeerTaken,
    Gap,
    BadPrev,
    Equivocation,
    ChangesMismatch,
    MissingDependencies,
    EngineRefused,
    RollbackStream,
    RollbackBinding,
    RollbackEpoch,
    RollbackSnapshot,
    RollbackComments,
    /// A removed device's cut is not the one this device saw.
    RollbackCut,
    NoBinding,
    BindingChain,
    BindingOtherDocument,
    BindingAttribute,
    BindingOtherNode,
    BindingKind,
    SnapshotHeads,
    SnapshotAhead,
    SnapshotState,
    SnapshotChain,
    CommentGap,
    CommentPrev,
    CommentEquivocation,
    CommentEvent,
    PresenceReplayed,
    UnknownSnapshot,
    /// A record, engine or event of a newer format than this app reads.
    NewerFormat,
}

/// A call's failure.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, uniffi::Error)]
pub enum DocError {
    /// A record the client does not believe, or not yet.
    #[error("refused ({code:?}): {detail}")]
    Refused { code: DocRefusalCode, notice: DocNotice, detail: String },
    /// An argument of the wrong length or out of its bounds; nothing was written.
    #[error("invalid {what}")]
    Invalid { what: String },
}

fn notice(notice: Notice) -> DocNotice {
    match notice {
        Notice::EditsFailedCheck => DocNotice::EditsFailedCheck,
        Notice::TwoEditsHidden => DocNotice::TwoEditsHidden,
        Notice::Waiting => DocNotice::Waiting,
        Notice::ServerOldVersion => DocNotice::ServerOldVersion,
        Notice::DocumentNotFile => DocNotice::DocumentNotFile,
        Notice::SnapshotNotUsed => DocNotice::SnapshotNotUsed,
        Notice::CommentFailedCheck => DocNotice::CommentFailedCheck,
        Notice::Nothing => DocNotice::Nothing,
        Notice::UpdateApp => DocNotice::UpdateApp,
    }
}

fn code(refusal: &Refusal) -> DocRefusalCode {
    use check::{BindingProblem as B, Rollback as R};
    use DocRefusalCode as C;
    match refusal {
        Refusal::Record(zeyt_doc::DocError::Newer(_)) => C::NewerFormat,
        Refusal::Engine(reason) if *reason == zeyt_doc::engine::NEWER => C::NewerFormat,
        Refusal::Record(_) => C::Malformed,
        Refusal::UnknownDevice => C::UnknownDevice,
        Refusal::BadSignature => C::BadSignature,
        Refusal::DeviceRemoved => C::DeviceRemoved,
        Refusal::WrongPlace => C::WrongPlace,
        Refusal::UnknownEpoch => C::UnknownEpoch,
        Refusal::StaleEpoch => C::StaleEpoch,
        Refusal::DeviceConflict => C::DeviceConflict,
        Refusal::EpochOrder { .. } => C::EpochOrder,
        Refusal::EpochConflict(_) => C::EpochConflict,
        Refusal::WrongEngine => C::WrongEngine,
        Refusal::PeerTaken(_) => C::PeerTaken,
        Refusal::Gap { .. } => C::Gap,
        Refusal::BadPrev(_) => C::BadPrev,
        Refusal::Equivocation { .. } => C::Equivocation,
        Refusal::ChangesMismatch(_) => C::ChangesMismatch,
        Refusal::MissingDependencies(_) => C::MissingDependencies,
        Refusal::Engine(_) => C::EngineRefused,
        Refusal::Rollback(R::Stream) => C::RollbackStream,
        Refusal::Rollback(R::Binding) => C::RollbackBinding,
        Refusal::Rollback(R::Epoch) => C::RollbackEpoch,
        Refusal::Rollback(R::Snapshot) => C::RollbackSnapshot,
        Refusal::Rollback(R::Comments) => C::RollbackComments,
        Refusal::Rollback(R::Cut) => C::RollbackCut,
        Refusal::NotThisFile(B::None) => C::NoBinding,
        Refusal::NotThisFile(B::Chain) => C::BindingChain,
        Refusal::NotThisFile(B::OtherDocument) => C::BindingOtherDocument,
        Refusal::NotThisFile(B::Attribute) => C::BindingAttribute,
        Refusal::NotThisFile(B::OtherNode) => C::BindingOtherNode,
        Refusal::NotThisFile(B::Kind) => C::BindingKind,
        Refusal::SnapshotHeads => C::SnapshotHeads,
        Refusal::SnapshotAhead => C::SnapshotAhead,
        Refusal::SnapshotState => C::SnapshotState,
        Refusal::SnapshotChain => C::SnapshotChain,
        Refusal::CommentGap { .. } => C::CommentGap,
        Refusal::CommentPrev => C::CommentPrev,
        Refusal::CommentEquivocation(_) => C::CommentEquivocation,
        Refusal::CommentEvent(_) => C::CommentEvent,
        Refusal::PresenceReplayed => C::PresenceReplayed,
    }
}

impl From<Refusal> for DocError {
    fn from(refusal: Refusal) -> Self {
        DocError::Refused { code: code(&refusal), notice: notice(refusal.notice()), detail: refusal.to_string() }
    }
}

impl From<zeyt_doc::DocError> for DocError {
    fn from(error: zeyt_doc::DocError) -> Self {
        match error {
            zeyt_doc::DocError::Invalid(what) => DocError::Invalid { what: what.into() },
            other => Refusal::from(other).into(),
        }
    }
}

impl From<zeyt_drive::DriveError> for DocError {
    fn from(error: zeyt_drive::DriveError) -> Self {
        zeyt_doc::DocError::from(error).into()
    }
}

type Out<T> = Result<T, DocError>;

fn invalid(what: &str) -> DocError {
    DocError::Invalid { what: what.into() }
}

fn array<const N: usize>(bytes: &[u8], what: &str) -> Out<[u8; N]> {
    bytes.try_into().map_err(|_| invalid(what))
}

fn key(bytes: &[u8], what: &str) -> Out<Key> {
    Key::from_bytes(bytes).map_err(|_| invalid(what))
}

fn device(seed: &[u8]) -> Out<DeviceKeys> {
    DeviceKeys::from_seed(seed).map_err(|_| invalid("device seed"))
}

fn engine_id(number: u16) -> Out<EngineId> {
    EngineId::from_number(number).map_err(|_| invalid("engine"))
}

// --- Plain values ---------------------------------------------------------------------------------------------------

/// The kind of a document's node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum DocKind {
    /// Zeyt Docs.
    Doc,
    /// Zeyt Tables.
    Sheet,
}

impl From<DocKind> for Kind {
    fn from(kind: DocKind) -> Self {
        match kind {
            DocKind::Doc => Kind::Doc,
            DocKind::Sheet => Kind::Sheet,
        }
    }
}

/// A record with its signature beside it, and its hash (what the next link, edit or comment names).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DocRecord {
    pub bytes: Vec<u8>,
    pub signature: Vec<u8>,
    pub hash: Vec<u8>,
}

/// A record with a header and a sealed body: an edit, a comment, a presence record.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DocSealed {
    pub header: Vec<u8>,
    pub body: Vec<u8>,
    pub signature: Vec<u8>,
    /// SHA(header | body).
    pub hash: Vec<u8>,
}

/// A record as the server hands it, with its number.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DocNumbered {
    pub seq: u64,
    pub bytes: Vec<u8>,
    pub signature: Vec<u8>,
}

/// The node's attribute `zeyt.doc-id`, as the storage keeps it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DocAttribute {
    pub name_hash: Vec<u8>,
    pub sealed: Vec<u8>,
}

/// A new epoch: the record to send, and k_e for the device's own store.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DocNewEpoch {
    pub record: DocRecord,
    pub epoch_key: Vec<u8>,
}

/// A new snapshot: the manifest to send, and k_s, the content key the blob is sealed with (libzeyt drive's blob format).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DocNewSnapshot {
    pub manifest: DocRecord,
    pub snapshot_key: Vec<u8>,
    /// The blob's plaintext head and the engine's state after it: what is sealed into the blob.
    pub state_plain: Vec<u8>,
}

/// What this device signs for a record: Ed25519 over `header | body` under `label`, always a
/// `zeyt-doc-` label. On Mac and iPhone the device's key is only in the storage extension, which signs (`signDoc`
/// takes these three fields as they are and reads the header before it signs).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DocToSign {
    pub label: String,
    /// An edit's, comment's or presence's header; a binding or manifest whole.
    pub header: Vec<u8>,
    /// The sealed body after the header; empty for a binding or manifest.
    pub body: Vec<u8>,
    /// The volume the header names (16 bytes): which extension signs it — `signDoc` is tied to its volume. The
    /// extension reads the header itself as well; this only routes the batch.
    pub volume: Vec<u8>,
    /// The document the header names (16 bytes).
    pub doc_id: Vec<u8>,
}

impl DocToSign {
    /// A record to sign, its place read from its header: every header of Docs starts `1 | volume | doc_id`.
    pub(crate) fn new(label: String, header: Vec<u8>, body: Vec<u8>) -> Self {
        let place = |from: usize| header.get(from..from + 16).map(<[u8]>::to_vec).unwrap_or_default();
        let (volume, doc_id) = (place(1), place(17));
        Self { label, header, body, volume, doc_id }
    }
}

impl From<zeyt_doc::ToSign> for DocToSign {
    fn from(to: zeyt_doc::ToSign) -> Self {
        Self::new(to.label.to_owned(), to.header, to.body)
    }
}

/// An edit, comment or presence sealed and not yet signed: `signature` of the sealed record is `signer.sign([toSign])`.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DocUnsigned {
    pub header: Vec<u8>,
    pub body: Vec<u8>,
    /// SHA(header | body): it does not depend on the signature.
    pub hash: Vec<u8>,
    pub to_sign: DocToSign,
}

/// A binding or a snapshot's manifest, not yet signed.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DocUnsignedRecord {
    pub bytes: Vec<u8>,
    pub hash: Vec<u8>,
    pub to_sign: DocToSign,
}

/// A new snapshot whose manifest is not yet signed, and k_s, the content key its blob is sealed with.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DocUnsignedSnapshot {
    pub manifest: DocUnsignedRecord,
    pub snapshot_key: Vec<u8>,
    /// What is sealed into the blob (`docSnapshotPack`).
    pub state_plain: Vec<u8>,
}

/// The node the person opened.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DocNode {
    pub volume: Vec<u8>,
    pub node: Vec<u8>,
    pub kind: DocKind,
    /// From the node's attribute ([`doc_attribute_open`]).
    pub doc_id: Vec<u8>,
}

/// Who writes a record: the account and its storage device. Device ids are unique only within an
/// account.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DocAuthor {
    pub account: String,
    pub device: Vec<u8>,
}

impl DocAuthor {
    fn checked(&self) -> Out<Author> {
        let author = Author { account: self.account.clone(), device: array(&self.device, "device id")? };
        author.check().map_err(|_| invalid("account"))?;
        Ok(author)
    }
}

/// A member's device: its record as the storage lists it, checked here against the account key the app pinned.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DocDevice {
    pub record: Vec<u8>,
    pub account: String,
    pub account_key: Vec<u8>,
    /// If removed: its cut in this document, the server number of its last record taken before the removal
    /// (`removedAt` of the storage's `docMembers`). Its records up to it are believed, later ones refused; a cut that
    /// changes from what this device saw is `rollbackCut`.
    pub removed_at: Option<u64>,
}

/// One peer's head.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DocHead {
    pub peer: u64,
    pub next: u64,
    pub hash: Vec<u8>,
}

/// An edit or comment that passed.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DocAccepted {
    /// The account of the signing device: the only author to show. None for a repeat.
    pub author: Option<String>,
    /// The same record again: nothing changed.
    pub repeat: bool,
}

/// A snapshot whose manifest passed.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DocSnapshot {
    pub snapshot_id: Vec<u8>,
    pub covered: u64,
    pub blob: Vec<u8>,
    /// The blob's content key.
    pub snapshot_key: Vec<u8>,
    /// A newcomer's snapshot: «История до … — по снимку» of this account. None: checked against the edits.
    pub trusted_author: Option<String>,
}

/// What a comment event does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum DocEvent {
    Create,
    Reply,
    Edit,
    Resolve,
    Reopen,
    Accept,
    Reject,
    Delete,
    /// Opens a suggestion thread: the only kind that can be accepted or rejected.
    Suggest,
    /// Names a version: `thread` = the snapshot's id, `target` = its `H(manifest)`, `text` = the
    /// name, 1–128 characters on one line. Renames it, if it has a name.
    NameVersion,
    /// Takes the name off a version: `thread` and `target` as for `NameVersion`, no text.
    UnnameVersion,
    /// A comment of an imported file, written by the person who imports it: the first of a thread
    /// opens it (its anchor — `DocImportedComment.anchor`), the next are replies. `DocCommentEvent.fromFile` holds the
    /// file's name and date of its author; no mentions.
    FromFile,
}

impl From<DocEvent> for Event {
    fn from(event: DocEvent) -> Self {
        match event {
            DocEvent::Create => Event::Create,
            DocEvent::Reply => Event::Reply,
            DocEvent::Edit => Event::Edit,
            DocEvent::Resolve => Event::Resolve,
            DocEvent::Reopen => Event::Reopen,
            DocEvent::Accept => Event::Accept,
            DocEvent::Reject => Event::Reject,
            DocEvent::Delete => Event::Delete,
            DocEvent::Suggest => Event::Suggest,
            DocEvent::NameVersion => Event::NameVersion,
            DocEvent::UnnameVersion => Event::UnnameVersion,
            DocEvent::FromFile => Event::FromFile,
        }
    }
}

/// A comment event to write.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DocCommentEvent {
    pub thread: Vec<u8>,
    pub event: DocEvent,
    /// The entry an edit or delete is about (its record's hash); empty otherwise.
    pub target: Vec<u8>,
    pub text: String,
    /// Accounts to mention.
    pub mentions: Vec<String>,
    /// For `FromFile` only, and needed there: what the file says of the comment's author.
    #[uniffi(default = None)]
    pub from_file: Option<DocFromFile>,
}

/// What an imported file says of a comment's author: shown as «Автор в файле: {author}, {at}», never as an account.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DocFromFile {
    /// The name the file gives, at most 255 bytes; may be empty.
    pub author: String,
    /// The file's date (seconds since 1970); none if it gives none.
    pub at: Option<i64>,
}

/// A thread's suggestion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum DocSuggestion {
    Open,
    Accepted,
    Rejected,
}

/// An entry of a thread.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DocEntry {
    pub hash: Vec<u8>,
    pub author: String,
    pub text: String,
    pub mentions: Vec<String>,
    pub edited: bool,
    pub deleted: bool,
    /// The stream's number of the record that wrote it.
    pub seq: u64,
    /// The server's time (seconds) of its last change — written, edited or deleted — for «7:21 / вчера»; none when the
    /// record came through `acceptComment` without a time. For a carried entry, when it was written in the earlier place.
    pub at: Option<i64>,
    /// Brought by a move: who moved it — the author and time are that person's word («перенесено <кем>»).
    pub carried_by: Option<String>,
    /// A comment of an imported file: «Автор в файле: {author}, {at}»; `author` above is the person who imported it.
    pub from_file: Option<DocFromFile>,
}

/// A thread: the fold of its signed events.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DocThread {
    pub id: Vec<u8>,
    pub entries: Vec<DocEntry>,
    pub resolved: bool,
    /// None for a plain thread.
    pub suggestion: Option<DocSuggestion>,
}

/// An older snapshot, checked (signature, device, place, epoch) and its key opened: what a version is opened with —
/// the model's `openVersion(heads)` if its history reaches them, else the blob (`getDocBlob` → `docSnapshotUnpack`)
/// and `openSnapshotVersion(state)`. Its author is believed for its history.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DocKnownSnapshot {
    pub snapshot_id: Vec<u8>,
    pub manifest_hash: Vec<u8>,
    pub covered: u64,
    pub heads: Vec<DocHead>,
    pub blob: Vec<u8>,
    pub snapshot_key: Vec<u8>,
    /// Who made it.
    pub author: String,
}

/// The last edit a session read: who, which record, when.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DocLastEdit {
    pub account: String,
    pub device: Vec<u8>,
    pub seq: u64,
    /// The server's time, seconds, if the screen noted it (`noteTime`, `acceptCommentAt`).
    pub at: Option<i64>,
}

/// A version a move brought: its own blob and key here, the name it had, the original times.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DocCarriedVersion {
    pub id: Vec<u8>,
    pub blob: Vec<u8>,
    pub key: Vec<u8>,
    /// Empty for an unnamed one.
    pub name: String,
    /// Who made it there (the mover's word).
    pub author: String,
    /// Who moved the document.
    pub carried_by: String,
    /// When it was made there, seconds.
    pub at: i64,
    /// When a later one replaced it there: an unnamed one goes 30 days after.
    pub superseded_at: Option<i64>,
}

/// A named version: a snapshot the client knows, with the name its last event gives.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DocNamedVersion {
    pub snapshot_id: Vec<u8>,
    /// `H(manifest)`: the target of an event that renames it or takes the name off.
    pub manifest_hash: Vec<u8>,
    /// The version to show and to open: the manifest's heads.
    pub heads: Vec<DocHead>,
    pub covered: u64,
    pub name: String,
    /// Who named it last.
    pub author: String,
    /// The server number of that event.
    pub seq: u64,
}

/// Another device's presence.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DocSeen {
    pub account: String,
    pub device: Vec<u8>,
    pub applied: u64,
    /// Apart for minutes: «Возможно, вы видите не все последние правки».
    pub same_heads: bool,
    pub selection: Vec<u8>,
}

/// The current epoch: what new records are written under.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DocEpoch {
    pub number: u32,
    pub hash: Vec<u8>,
}

// --- The engine -----------------------------------------------------------------------------------------------------

/// An operation of the CRDT.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct DocOp {
    pub peer: u64,
    pub counter: u64,
}

/// One change in an edit, as the engine reads it without applying it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DocChange {
    pub peer: u64,
    pub start: u64,
    pub len: u64,
    pub deps: Vec<DocOp>,
}

/// A peer and its next counter in a snapshot's state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct DocVersion {
    pub peer: u64,
    pub next: u64,
}

/// The engine refused bytes.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, uniffi::Error)]
pub enum DocEngineError {
    #[error("engine refused: {why}")]
    Refused { why: String },
}

/// The CRDT engine as the checks see it (`zeyt_doc::engine::DocEngine`): it must say each change's peer, counters and
/// dependencies before anything is applied. A Rust trait only: the platforms never hand an engine in (model review,
/// finding 13); the model's DocText implements it and calls the checks.
pub trait DocEngineHost: Send + Sync {
    /// 1 — Loro, 2 — yrs.
    fn engine(&self) -> u16;
    fn describe(&self, changes: Vec<u8>) -> Result<Vec<DocChange>, DocEngineError>;
    fn contains(&self, op: DocOp) -> bool;
    fn apply(&self, changes: Vec<u8>) -> Result<(), DocEngineError>;
    fn state_version(&self, state: Vec<u8>) -> Result<Vec<DocVersion>, DocEngineError>;
    /// Whether the state's content is the engine's own at `version`: the deep value, not the export's bytes.
    fn same_state(&self, state: Vec<u8>, version: Vec<DocVersion>) -> Result<bool, DocEngineError>;
}

struct Engine<'a>(&'a dyn DocEngineHost);

impl DocEngine for Engine<'_> {
    fn engine(&self) -> EngineId {
        // An engine number this crate does not know is never the document's, so its edits are refused.
        EngineId::from_number(self.0.engine()).unwrap_or(EngineId::Yrs)
    }

    fn describe(&self, changes: &[u8]) -> Result<Vec<ChangeInfo>, EngineError> {
        let list = self.0.describe(changes.to_vec()).map_err(|_| EngineError("describe"))?;
        Ok(list
            .into_iter()
            .map(|c| ChangeInfo {
                peer: c.peer,
                start: c.start,
                len: c.len,
                deps: c.deps.into_iter().map(|d| OpId { peer: d.peer, counter: d.counter }).collect(),
            })
            .collect())
    }

    fn contains(&self, op: OpId) -> bool {
        self.0.contains(DocOp { peer: op.peer, counter: op.counter })
    }

    fn apply(&mut self, changes: &[u8]) -> Result<(), EngineError> {
        self.0.apply(changes.to_vec()).map_err(|_| EngineError("apply"))
    }

    fn state_version(&self, state: &[u8]) -> Result<Vec<(u64, u64)>, EngineError> {
        let list = self.0.state_version(state.to_vec()).map_err(|_| EngineError("state"))?;
        Ok(list.into_iter().map(|v| (v.peer, v.next)).collect())
    }

    fn same_state(&self, state: &[u8], version: &[(u64, u64)]) -> Result<bool, EngineError> {
        let version = version.iter().map(|&(peer, next)| DocVersion { peer, next }).collect();
        self.0.same_state(state.to_vec(), version).map_err(|_| EngineError("same state"))
    }
}

// --- Records a document starts with ---------------------------------------------------------------------------------

/// Seals the node's attribute `zeyt.doc-id`: `node_key` seals the value (in a share K_g), `names_key` hashes the name
/// (in a share its names key of generation 1; in a personal volume both are the node key).
#[uniffi::export]
pub fn doc_attribute_seal(node_key: Vec<u8>, names_key: Vec<u8>, node: Vec<u8>, doc_id: Vec<u8>) -> Out<DocAttribute> {
    let (hash, sealed) = zeyt_doc::attribute::seal(
        &key(&node_key, "node key")?,
        &key(&names_key, "names key")?,
        &array(&node, "node")?,
        &array(&doc_id, "doc id")?,
    )?;
    Ok(DocAttribute { name_hash: hash.to_vec(), sealed })
}

/// Opens the node's attribute `zeyt.doc-id` and returns the doc_id.
#[uniffi::export]
pub fn doc_attribute_open(node_key: Vec<u8>, names_key: Vec<u8>, node: Vec<u8>, attribute: DocAttribute) -> Out<Vec<u8>> {
    let doc_id = zeyt_doc::attribute::open(
        &key(&node_key, "node key")?,
        &key(&names_key, "names key")?,
        &array(&node, "node")?,
        &array(&attribute.name_hash, "name hash")?,
        &attribute.sealed,
    )?;
    Ok(doc_id.to_vec())
}

/// The keyed hash the storage keeps the attribute under.
#[uniffi::export]
pub fn doc_attribute_name_hash(names_key: Vec<u8>) -> Out<Vec<u8>> {
    Ok(zeyt_doc::attribute::name_hash(&key(&names_key, "names key")?)?.to_vec())
}

/// The engine's state inside a snapshot's plaintext (`docSnapshotUnpack(…).state`), for `DocText.open` /
/// `SheetBook.open` once the model's `checkSnapshotState` and the session's `takeSnapshot` passed.
#[uniffi::export]
pub fn doc_snapshot_model_state(state_plain: Vec<u8>) -> Out<Vec<u8>> {
    Ok(SnapshotState::from_bytes(&state_plain)?.state)
}

/// A binding of the document to `node`, link `b` after the link whose hash is `prev` (empty at `b = 0`), not yet
/// signed: the signature is the signer's over `toSign`.
#[uniffi::export]
#[allow(clippy::too_many_arguments)]
pub fn doc_binding_seal(
    author: DocAuthor,
    volume: Vec<u8>,
    doc_id: Vec<u8>,
    node: Vec<u8>,
    kind: DocKind,
    b: u32,
    prev: Vec<u8>,
) -> Out<DocUnsignedRecord> {
    let binding = binding_of(author, volume, doc_id, node, kind, b, prev)?;
    Ok(DocUnsignedRecord { bytes: binding.to_bytes()?, hash: binding.hash()?.to_vec(), to_sign: binding.to_sign()?.into() })
}

#[allow(clippy::too_many_arguments)]
fn binding_of(author: DocAuthor, volume: Vec<u8>, doc_id: Vec<u8>, node: Vec<u8>, kind: DocKind, b: u32, prev: Vec<u8>) -> Out<Binding> {
    let prev = if prev.is_empty() { [0; 32] } else { array(&prev, "prev")? };
    Ok(Binding {
        place: Place { volume: array(&volume, "volume")?, doc_id: array(&doc_id, "doc id")? },
        node: array(&node, "node")?,
        kind: kind.into(),
        author: author.checked()?,
        b,
        prev,
    })
}

/// A binding signed with the device's key itself. Rust only, for tests and for the storage extension, which holds the
/// key; the apps seal with [`doc_binding_seal`] and sign through [`DocSigner`].
#[allow(clippy::too_many_arguments)]
pub fn doc_binding_make(
    device_seed: Vec<u8>,
    author: DocAuthor,
    volume: Vec<u8>,
    doc_id: Vec<u8>,
    node: Vec<u8>,
    kind: DocKind,
    b: u32,
    prev: Vec<u8>,
) -> Out<DocRecord> {
    let binding = binding_of(author, volume, doc_id, node, kind, b, prev)?;
    let signature = binding.sign(&device(&device_seed)?)?;
    Ok(DocRecord { bytes: binding.to_bytes()?, signature: signature.to_vec(), hash: binding.hash()?.to_vec() })
}

/// A new epoch `epoch` with a new random k_e sealed under the volume key K_g of `generation`: in a share its seal key,
/// in a personal volume the root's key of that generation. Rust only, for tests and for the storage extension, which
/// holds K_g and the device's key (its `sealDocEpoch`); the apps never do this ([`DocStream::change_epoch`]).
pub fn doc_epoch_make(
    device_seed: Vec<u8>,
    author: DocAuthor,
    volume_key: Vec<u8>,
    volume: Vec<u8>,
    doc_id: Vec<u8>,
    epoch: u32,
    generation: u32,
) -> Out<DocNewEpoch> {
    let place = Place { volume: array(&volume, "volume")?, doc_id: array(&doc_id, "doc id")? };
    let k_e = EpochKey::generate()?;
    let record =
        Epoch::seal(&key(&volume_key, "volume key")?, place, epoch, generation, author.checked()?, &k_e)?;
    let signature = record.sign(&device(&device_seed)?)?;
    Ok(DocNewEpoch {
        record: DocRecord { bytes: record.to_bytes()?, signature: signature.to_vec(), hash: record.hash()?.to_vec() },
        epoch_key: k_e.as_bytes().to_vec(),
    })
}

// --- One open document ----------------------------------------------------------------------------------------------

struct Inner {
    doc: Document,
    checked: HashMap<Id, CheckedSnapshot>,
    /// The server's time of records, by number, as `acceptCommentAt` and `noteTime` gave it.
    times: HashMap<u64, i64>,
    /// The last edit applied in this session: its author and number.
    last_edit: Option<(zeyt_doc::Author, u64)>,
    /// The last snapshot taken: its author and number — «Изменён» when no edit came after it.
    snapshot_edit: Option<(zeyt_doc::Author, u64)>,
    /// The number each checked snapshot came with.
    checked_seq: HashMap<Id, u64>,
    /// Records refused for now — an unknown device, a gap, dependencies missing, a newer format — not taken since: the
    /// mark keeps the lowest, so the next opening reads from there again whatever `after` the screen saves.
    held: std::collections::BTreeSet<u64>,
}

/// A mark as the bridge keeps it: `HELD | lowest held number (u64) | the core's mark`, or the core's mark alone (none
/// held, or saved before). The core's starts with its own version (1–3), never this.
const HELD: u8 = 0xB1;

/// The core's mark inside a saved one, and the lowest number to read again from (0: none).
pub(crate) fn held_mark(mark: &[u8]) -> (&[u8], u64) {
    match mark.split_first() {
        Some((&HELD, rest)) if rest.len() >= 8 => (&rest[8..], u64::from_be_bytes(rest[..8].try_into().unwrap_or([0; 8]))),
        _ => (mark, 0),
    }
}

/// Refusals that may pass later: the record is to be read again, not skipped.
fn held_back(error: &DocError) -> bool {
    use DocRefusalCode as C;
    matches!(
        error,
        DocError::Refused {
            code: C::UnknownDevice | C::Gap | C::MissingDependencies | C::SnapshotAhead | C::CommentGap | C::NewerFormat | C::UnknownEpoch,
            ..
        }
    )
}

/// One open document: its checks and its writing under the current epoch. One per opening of a document.
#[derive(uniffi::Object)]
pub struct DocSession {
    inner: Mutex<Inner>,
    /// Where fresh devices come from when a record names one the session does not know (a member who joined while the
    /// document was open): the platform's `docDevices` for this document.
    devices: Mutex<Option<Arc<dyn crate::net::DocDevicesSource>>>,
    /// When devices were last asked for, overall and for each unknown author: the bound on asking.
    asked: Mutex<(Option<std::time::Instant>, HashMap<zeyt_doc::Author, std::time::Instant>)>,
}

/// The least time between two askings for devices, and between two for the same unknown author: a record of an author
/// nobody added does not make the session ask the storage again and again.
const ASK_EVERY: std::time::Duration = std::time::Duration::from_secs(2);
const ASK_AUTHOR_EVERY: std::time::Duration = std::time::Duration::from_secs(60);

impl std::fmt::Debug for DocSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DocSession(..)")
    }
}

fn numbered<T>(seq: u64, record: T, signature: &[u8]) -> Out<Numbered<T>> {
    Ok(Numbered { seq, record, signature: array(signature, "signature")? })
}

fn sealed(header: &[u8], body: &[u8], signature: &[u8], hash: [u8; 32]) -> DocSealed {
    DocSealed { header: header.to_vec(), body: body.to_vec(), signature: signature.to_vec(), hash: hash.to_vec() }
}

fn accepted(accepted: Accepted) -> DocAccepted {
    match accepted {
        Accepted::Applied { author } => DocAccepted { author: Some(author), repeat: false },
        Accepted::Repeat => DocAccepted { author: None, repeat: true },
    }
}

impl DocSession {
    /// Remembers a record refused for now, forgets one taken.
    fn hold<T>(&self, seq: u64, result: &Out<T>) {
        let mut inner = self.lock();
        match result {
            Ok(_) => {
                inner.held.remove(&seq);
            }
            Err(e) if held_back(e) => {
                inner.held.insert(seq);
            }
            Err(_) => {}
        }
    }

    /// Runs a check; if it refused an unknown device, asks the platform for the devices once (within the bounds),
    /// adds the new ones and checks again. Still unknown — the refusal goes to the screen by its code.
    fn knowing<T>(&self, author: &Author, check: impl Fn() -> Out<T>) -> Out<T> {
        match check() {
            Err(DocError::Refused { code: DocRefusalCode::UnknownDevice, .. }) if self.may_ask(author) => {
                let source = self.devices.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
                if let Some(source) = source
                    && let Ok(devices) = source.devices()
                {
                    self.add_devices(devices)?;
                }
                check()
            }
            other => other,
        }
    }

    fn may_ask(&self, author: &Author) -> bool {
        let now = std::time::Instant::now();
        let mut asked = self.asked.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if asked.0.is_some_and(|t| now.duration_since(t) < ASK_EVERY) {
            return false;
        }
        if asked.1.get(author).is_some_and(|t| now.duration_since(*t) < ASK_AUTHOR_EVERY) {
            return false;
        }
        if asked.1.len() > 1024 {
            asked.1.clear();
        }
        asked.0 = Some(now);
        asked.1.insert(author.clone(), now);
        true
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        // A panic inside a check leaves nothing half-written that a later call would believe: every check changes the
        // state only after it passed. So a poisoned lock is taken as it is.
        self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The volume and document.
    pub(crate) fn place(&self) -> Place {
        self.lock().doc.place()
    }

    /// Where a CRDT peer stands in what this session applied: its next counter and its last edit's hash.
    pub(crate) fn peer_head(&self, peer: u64) -> Option<(u64, Vec<u8>)> {
        self.lock().doc.heads().into_iter().find(|h| h.peer == peer).map(|h| (h.next, h.hash.to_vec()))
    }

    /// Where this device's chain of comments stands in what this session read.
    /// A comment record from its content as the core holds it (a move's events 12 and 13), not yet signed: Rust only.
    pub(crate) fn seal_content(&self, author: DocAuthor, n: u64, prev: Vec<u8>, content: &CommentContent) -> Out<DocUnsigned> {
        let inner = self.lock();
        let (_, epoch, keys) = Self::current(&inner)?;
        let prev = if prev.is_empty() { [0; 32] } else { array(&prev, "prev")? };
        let header = CommentHeader { place: inner.doc.place(), epoch, author: author.checked()?, n, prev };
        let comment = Comment::seal_unsigned(&keys, header, content)?;
        Ok(unsigned(comment.header.to_bytes()?, comment.body.clone(), comment.hash()?, comment.to_sign()?))
    }

    /// See [`zeyt_doc::check::Document::forget_unsent_epochs`].
    pub(crate) fn forget_unsent_epochs(&self) -> Out<()> {
        self.lock().doc.forget_unsent_epochs()?;
        Ok(())
    }

    pub(crate) fn comment_chain(&self, author: &DocAuthor) -> Out<(u64, Vec<u8>)> {
        let (next, last) = self.lock().doc.comment_chain(&author.checked()?);
        Ok((next, last.to_vec()))
    }

    fn current(inner: &Inner) -> Out<(u32, [u8; 32], zeyt_doc::epoch::EpochKeys)> {
        let (number, hash, keys) = inner.doc.current_epoch().ok_or_else(|| invalid("no epoch"))?;
        Ok((number, hash, keys.clone()))
    }
    // The engine stays inside Rust (model review, finding 13): the platforms reach these only through the model's
    // DocText, which holds the engine. They are not exported to Swift or Kotlin.

    /// Checks an edit and, only if it passes, has the engine apply it. Rust only.
    pub fn accept_update(&self, seq: u64, header: Vec<u8>, body: Vec<u8>, signature: Vec<u8>, engine: Arc<dyn DocEngineHost>) -> Out<DocAccepted> {
        let update = Update::from_parts(&header, &body, &signature)?;
        let author = update.header.author.clone();
        let record = Numbered { seq, signature: update.signature, record: update };
        let result = self.knowing(&author, || Ok(self.lock().doc.accept_update(&record, &mut Engine(engine.as_ref()))?));
        self.hold(seq, &result);
        let result = result?;
        let mut inner = self.lock();
        if matches!(result, zeyt_doc::check::Accepted::Applied { .. }) && inner.last_edit.as_ref().is_none_or(|(_, at)| *at < seq) {
            inner.last_edit = Some((author, seq));
        }
        Ok(accepted(result))
    }

    /// Checks the opened blob's plaintext against the snapshot's heads, before the engine loads it. Rust only.
    pub fn check_snapshot_state(&self, snapshot_id: Vec<u8>, state_plain: Vec<u8>, engine: Arc<dyn DocEngineHost>) -> Out<()> {
        let inner = self.lock();
        let checked = inner.checked.get(&array(&snapshot_id, "snapshot id")?).ok_or_else(unknown_snapshot)?;
        let state = SnapshotState::from_bytes(&state_plain)?;
        inner.doc.check_state(checked, &state, &Engine(engine.as_ref()))?;
        Ok(())
    }
}

#[uniffi::export]
impl DocSession {
    /// Opens the document of `node`: the bindings from `b = 0`, the devices of the members,
    /// the device's mark from its encrypted store (empty for a document never opened here) and the engine's number.
    #[uniffi::constructor]
    pub fn open(node: DocNode, bindings: Vec<DocNumbered>, devices: Vec<DocDevice>, mark: Vec<u8>, engine: u16) -> Out<Arc<Self>> {
        let opened = OpenedNode {
            volume: array(&node.volume, "volume")?,
            node: array(&node.node, "node")?,
            kind: node.kind.into(),
            doc_id: array(&node.doc_id, "doc id")?,
        };
        let mut directory = Directory::new();
        for d in &devices {
            let account_key = zeyt_keys::AccountPublic::from_bytes(&d.account_key).map_err(|_| invalid("account key"))?;
            let record = zeyt_drive::DeviceRecord::verify(&d.record, &d.account, &account_key)
                .map_err(|_| DocError::from(Refusal::BadSignature))?;
            directory.add(&record)?;
            if let Some(at) = d.removed_at {
                directory.remove(&Author { account: d.account.clone(), device: *record.device_id() }, at);
            }
        }
        let mark = if mark.is_empty() { Mark::default() } else { Mark::from_bytes(held_mark(&mark).0)? };
        let links = bindings
            .iter()
            .map(|b| numbered(b.seq, Binding::from_bytes(&b.bytes)?, &b.signature))
            .collect::<Out<Vec<_>>>()?;
        let last = check::check_bindings(&opened, &links, &directory, mark.bindings)?;
        let doc = Document::open(&opened, &last, engine_id(engine)?, directory, mark)?;
        Ok(Arc::new(Self {
            inner: Mutex::new(Inner {
                doc,
                checked: HashMap::new(),
                times: HashMap::new(),
                last_edit: None,
                snapshot_edit: None,
                checked_seq: HashMap::new(),
                held: std::collections::BTreeSet::new(),
            }),
            devices: Mutex::new(None),
            asked: Mutex::new((None, HashMap::new())),
        }))
    }

    /// Where the session gets the document's devices again when a record names an unknown one (a member who joined
    /// while it was open). Without it such a record is refused `unknownDevice`.
    pub fn set_devices_source(&self, source: Arc<dyn crate::net::DocDevicesSource>) {
        *self.devices.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(source);
    }

    /// Devices of the document that came after opening: each record checked against its account's key; a known one
    /// with a new cut is removed at it. How many were new.
    pub fn add_devices(&self, devices: Vec<DocDevice>) -> Out<u32> {
        let mut added = 0;
        for d in devices {
            let account_key = zeyt_keys::AccountPublic::from_bytes(&d.account_key).map_err(|_| invalid("account key"))?;
            let record = zeyt_drive::DeviceRecord::verify(&d.record, &d.account, &account_key)
                .map_err(|_| DocError::from(Refusal::BadSignature))?;
            let author = Author { account: d.account.clone(), device: *record.device_id() };
            let mut inner = self.lock();
            let known = inner.doc.directory.get(&author).is_some();
            inner.doc.directory.add(&record)?;
            if !known {
                added += 1;
            }
            if let Some(at) = d.removed_at {
                drop(inner);
                self.remove_device(DocAuthor { account: author.account.clone(), device: author.device.to_vec() }, at)?;
            }
        }
        Ok(added)
    }

    /// A device removed after the document opened, with its cut in this document (as `DocDevice.removedAt`).
    pub fn remove_device(&self, author: DocAuthor, at: u64) -> Out<()> {
        self.lock().doc.remove_device(&author.checked()?, at)?;
        Ok(())
    }

    /// Checks an epoch and opens its key with the volume key of its generation; earlier epochs first, from 1.
    pub fn add_epoch(&self, epoch: DocNumbered, volume_key: Vec<u8>) -> Out<()> {
        let record = numbered(epoch.seq, Epoch::from_bytes(&epoch.bytes)?, &epoch.signature)?;
        self.lock().doc.add_epoch(&record, &key(&volume_key, "volume key")?)?;
        Ok(())
    }

    /// An epoch whose k_e the storage client of this device opened (`open_doc_epoch` over XPC on Apple's systems, the
    /// bridge on Android): the app never holds the volume's key. The record's checks — place, signer, order — are made
    /// here as for [`DocSession::add_epoch`].
    pub fn add_epoch_key(&self, epoch: DocNumbered, epoch_key: Vec<u8>) -> Out<()> {
        let record = numbered(epoch.seq, Epoch::from_bytes(&epoch.bytes)?, &epoch.signature)?;
        let key = EpochKey::from_bytes(&epoch_key).map_err(|_| invalid("epoch key"))?;
        self.lock().doc.add_epoch_key(&record, &key)?;
        Ok(())
    }

    /// Compares the stream's head as the server gives it with what this device saw.
    pub fn check_server(&self, last: u64, bindings: u32, epoch: u32) -> Out<()> {
        self.lock().doc.check_server(ServerHead { last, bindings, epoch })?;
        Ok(())
    }

    /// Checks a snapshot's manifest. `newcomer`: the device has applied nothing of the stream and trusts the author for
    /// the history. The snapshot is kept until [`DocSession::take_snapshot`].
    pub fn check_snapshot(&self, snapshot: DocNumbered, newcomer: bool) -> Out<DocSnapshot> {
        let record = numbered(snapshot.seq, Manifest::from_bytes(&snapshot.bytes)?, &snapshot.signature)?;
        let mut inner = self.lock();
        let checked = if newcomer { inner.doc.trust_manifest(&record)? } else { inner.doc.check_manifest(&record)? };
        let out = DocSnapshot {
            snapshot_id: checked.manifest.snapshot.to_vec(),
            covered: checked.manifest.covered,
            blob: checked.manifest.blob.to_vec(),
            snapshot_key: checked.key.as_bytes().to_vec(),
            trusted_author: match &checked.trust {
                Trust::Checked => None,
                Trust::BySnapshot { author } => Some(author.clone()),
            },
        };
        inner.checked_seq.insert(checked.manifest.snapshot, snapshot.seq);
        inner.checked.insert(checked.manifest.snapshot, checked);
        Ok(out)
    }

    /// This device's own snapshot, right after `postSnapshot` took it (`posted.seq`): checked and taken now, not when
    /// its echo comes over `…/live` — so the next snapshot names it as `prev` and is not `snapshotBehind`. The echo
    /// then checks as a repeat.
    pub fn take_own_snapshot(&self, seq: u64, manifest: Vec<u8>, signature: Vec<u8>) -> Out<()> {
        let checked = self.check_snapshot(DocNumbered { seq, bytes: manifest, signature }, false)?;
        self.take_snapshot(checked.snapshot_id)
    }

    /// The server's time of a record (`DocStreamRecord.at`), for `lastEdit` — note it for edits and snapshots as they
    /// come; comments take theirs through `acceptCommentAt`.
    pub fn note_time(&self, seq: u64, at: i64) {
        self.lock().times.insert(seq, at);
    }

    /// «Изменён» in «Сведения»: who made the last edit this session read (at opening, after the snapshot, and over
    /// live), its number and server time (if noted); with no edit read after the snapshot, the snapshot's author.
    pub fn last_edit(&self) -> Option<DocLastEdit> {
        let inner = self.lock();
        let (author, seq) = inner.last_edit.as_ref().or(inner.snapshot_edit.as_ref())?;
        Some(DocLastEdit {
            account: author.account.clone(),
            device: author.device.to_vec(),
            seq: *seq,
            at: inner.times.get(seq).copied(),
        })
    }

    /// Takes a snapshot that passed both checks.
    pub fn take_snapshot(&self, snapshot_id: Vec<u8>) -> Out<()> {
        let mut inner = self.lock();
        let id = array(&snapshot_id, "snapshot id")?;
        let checked = inner.checked.remove(&id).ok_or_else(unknown_snapshot)?;
        inner.doc.take_snapshot(&checked)?;
        if let Some(seq) = inner.checked_seq.remove(&id)
            && inner.snapshot_edit.as_ref().is_none_or(|(_, at)| *at < seq)
        {
            inner.snapshot_edit = Some((checked.manifest.author.clone(), seq));
        }
        Ok(())
    }

    /// An older snapshot a version may name: its manifest's signature, device, place and epoch are checked, not its
    /// place in the chain (it is not loaded). Its names show in [`DocSession::named_versions`] from now on.
    pub fn know_snapshot(&self, snapshot: DocNumbered) -> Out<()> {
        let record = numbered(snapshot.seq, Manifest::from_bytes(&snapshot.bytes)?, &snapshot.signature)?;
        self.lock().doc.know_snapshot(&record)?;
        Ok(())
    }

    /// `H(manifest)` of the last snapshot this session checked and took: the `prev` of the next one it makes. Empty
    /// before the first.
    pub fn last_snapshot(&self) -> Vec<u8> {
        let hash = self.lock().doc.mark().snapshot;
        if hash == [0; 32] { Vec::new() } else { hash.to_vec() }
    }

    /// Whether this device (with «Правка») should make a snapshot now: 500 edits or 1 MiB of their changes since the
    /// last snapshot, over what this opening applied.
    pub fn snapshot_due(&self) -> bool {
        self.lock().doc.snapshot_due()
    }

    /// [`DocSession::know_snapshot`], and what opens that version: its heads, blob and key.
    pub fn known_snapshot(&self, snapshot: DocNumbered) -> Out<DocKnownSnapshot> {
        let record = numbered(snapshot.seq, Manifest::from_bytes(&snapshot.bytes)?, &snapshot.signature)?;
        let key = self.lock().doc.known_snapshot(&record)?;
        let m = &record.record;
        Ok(DocKnownSnapshot {
            snapshot_id: m.snapshot.to_vec(),
            manifest_hash: m.hash()?.to_vec(),
            covered: m.covered,
            heads: m.heads.iter().map(|h| DocHead { peer: h.peer, next: h.next, hash: h.hash.to_vec() }).collect(),
            blob: m.blob.to_vec(),
            snapshot_key: key.as_bytes().to_vec(),
            author: m.author.account.clone(),
        })
    }

    /// The named versions, oldest naming first: only names whose `H(manifest)` is the known snapshot's.
    /// Snapshots a move brought from the document's earlier place (event 13): open one with
    /// `getDocBlob(blob)` → `docSnapshotUnpack(container:, snapshotKey: key)` → `docSnapshotModelState` →
    /// `openSnapshotVersion`. An empty name is an unnamed one, gone at its original time.
    pub fn carried_versions(&self) -> Vec<DocCarriedVersion> {
        self.lock()
            .doc
            .carried_versions()
            .into_iter()
            .map(|v| DocCarriedVersion {
                id: v.id.to_vec(),
                blob: v.blob.to_vec(),
                key: v.key.to_vec(),
                name: v.name,
                author: v.author,
                carried_by: v.carried_by,
                at: v.at as i64,
                superseded_at: (v.superseded_at > 0).then_some(v.superseded_at as i64),
            })
            .collect()
    }

    pub fn named_versions(&self) -> Vec<DocNamedVersion> {
        self.lock()
            .doc
            .versions()
            .into_iter()
            .map(|v| DocNamedVersion {
                snapshot_id: v.snapshot.to_vec(),
                manifest_hash: v.manifest.to_vec(),
                heads: v.heads.into_iter().map(|h| DocHead { peer: h.peer, next: h.next, hash: h.hash.to_vec() }).collect(),
                covered: v.covered,
                name: v.name,
                author: v.author,
                seq: v.seq,
            })
            .collect()
    }

    /// Checks a comment record and folds it into its thread.
    pub fn accept_comment(&self, seq: u64, header: Vec<u8>, body: Vec<u8>, signature: Vec<u8>) -> Out<DocAccepted> {
        let comment = Comment::from_parts(&header, &body, &signature)?;
        let author = comment.header.author.clone();
        let record = Numbered { seq, signature: comment.signature, record: comment };
        let result = self.knowing(&author, || Ok(self.lock().doc.accept_comment(&record)?));
        self.hold(seq, &result);
        Ok(accepted(result?))
    }

    /// [`DocSession::accept_comment`] with the record's server time (`DocStreamRecord.at`): the entries it writes or
    /// changes show it as their `at`.
    pub fn accept_comment_at(&self, seq: u64, at: i64, header: Vec<u8>, body: Vec<u8>, signature: Vec<u8>) -> Out<DocAccepted> {
        let accepted = self.accept_comment(seq, header, body, signature)?;
        self.lock().times.insert(seq, at);
        Ok(accepted)
    }

    /// Who wrote a CRDT peer's edits (checked from their signed headers), for «Показать изменения» and
    /// co-authors' labels; none for a peer not seen in this session (one known only from a snapshot).
    pub fn author_of(&self, peer: u64) -> Option<DocAuthor> {
        self.lock().doc.author_of(peer).map(|a| DocAuthor { account: a.account.clone(), device: a.device.to_vec() })
    }

    /// After the comment records are read to the stream's end: no device's chain ends before what this device saw.
    pub fn check_comments(&self) -> Out<()> {
        self.lock().doc.check_comments()?;
        Ok(())
    }

    /// The threads, by id.
    pub fn threads(&self) -> Vec<DocThread> {
        let inner = self.lock();
        inner
            .doc
            .threads()
            .all()
            .values()
            .map(|t| DocThread {
                id: t.id.to_vec(),
                entries: t
                    .entries
                    .iter()
                    .map(|e| DocEntry {
                        hash: e.hash.to_vec(),
                        author: e.author.clone(),
                        text: e.text.clone(),
                        mentions: e.mentions.clone(),
                        edited: e.edited,
                        deleted: e.deleted,
                        seq: e.seq,
                        at: e.carried_at.map(|t| t as i64).or_else(|| inner.times.get(&e.changed).copied()),
                        carried_by: e.carried_by.clone(),
                        from_file: e.from_file.as_ref().map(|f| DocFromFile { author: f.author.clone(), at: f.at.map(|t| t as i64) }),
                    })
                    .collect(),
                resolved: t.resolved,
                suggestion: t.suggestion.map(|state| match state {
                    Suggestion::Open => DocSuggestion::Open,
                    Suggestion::Accepted => DocSuggestion::Accepted,
                    Suggestion::Rejected => DocSuggestion::Rejected,
                }),
            })
            .collect()
    }

    /// Checks another device's presence.
    pub fn check_presence(&self, header: Vec<u8>, body: Vec<u8>, signature: Vec<u8>) -> Out<DocSeen> {
        let presence = Presence::from_parts(&header, &body, &signature)?;
        let seen = self.knowing(&presence.header.author, || Ok(self.lock().doc.check_presence(&presence)?))?;
        Ok(DocSeen {
            account: seen.account,
            device: seen.device.to_vec(),
            applied: seen.applied,
            same_heads: seen.same_heads,
            selection: seen.selection,
        })
    }

    /// The heads of the applied state.
    pub fn heads(&self) -> Vec<DocHead> {
        self.lock().doc.heads().into_iter().map(|h| DocHead { peer: h.peer, next: h.next, hash: h.hash.to_vec() }).collect()
    }

    /// What to keep in the device's encrypted store until the next opening.
    pub fn mark(&self) -> Out<Vec<u8>> {
        let inner = self.lock();
        let core = inner.doc.mark().to_bytes()?;
        Ok(match inner.held.first() {
            Some(&held) => [&[HELD][..], &held.to_be_bytes(), &core].concat(),
            None => core,
        })
    }

    /// The last checked epoch, if any: new records are written under it.
    pub fn current_epoch(&self) -> Option<DocEpoch> {
        self.lock().doc.current_epoch().map(|(number, hash, _)| DocEpoch { number, hash: hash.to_vec() })
    }

    /// Seals an edit of `peer`, counters `[n, n + len)`, after the edit whose hash is `prev` (empty at n = 0), not yet
    /// signed. The queue does this itself (`DocOutbox.queueEdits`).
    #[allow(clippy::too_many_arguments)]
    pub fn seal_update(&self, author: DocAuthor, peer: u64, n: u64, len: u32, prev: Vec<u8>, changes: Vec<u8>) -> Out<DocUnsigned> {
        let update = self.update_of(author, peer, n, len, prev, changes)?;
        Ok(unsigned(update.header.to_bytes()?, update.body.clone(), update.hash()?, update.to_sign()?))
    }

    /// Seals a comment event, record `n` of this device after the one whose hash is `prev` (empty at n = 0), not yet
    /// signed. The queue does this itself (`DocOutbox.queueComment`).
    pub fn seal_comment(&self, author: DocAuthor, n: u64, prev: Vec<u8>, event: DocCommentEvent) -> Out<DocUnsigned> {
        let comment = self.comment_of(author, n, prev, event)?;
        Ok(unsigned(comment.header.to_bytes()?, comment.body.clone(), comment.hash()?, comment.to_sign()?))
    }

    /// Seals this device's presence (its session, counter, the engine's selection and its own heads), not yet signed.
    /// `DocLive.setPresence` does this itself.
    pub fn seal_presence(&self, author: DocAuthor, session: u64, counter: u64, selection: Vec<u8>) -> Out<DocUnsigned> {
        let presence = self.presence_of(author, session, counter, selection)?;
        let head = presence.header.to_bytes()?;
        let hash = zeyt_doc::sha256(&[&head, &presence.body]);
        Ok(unsigned(head, presence.body.clone(), hash, presence.to_sign()?))
    }

    /// A snapshot of the applied state, its manifest not yet signed: it covers what this session applied, with its
    /// heads; `state` is the engine's export with history; `prev` is the previous manifest's hash (`lastSnapshot()`).
    pub fn seal_snapshot(&self, author: DocAuthor, snapshot_id: Vec<u8>, blob: Vec<u8>, prev: Vec<u8>, state: Vec<u8>) -> Out<DocUnsignedSnapshot> {
        self.state_is_the_heads(&state)?;
        let (manifest, k_s, state_plain) = self.snapshot_of(author, snapshot_id, blob, prev, state)?;
        Ok(DocUnsignedSnapshot {
            manifest: DocUnsignedRecord { bytes: manifest.to_bytes()?, hash: manifest.hash()?.to_vec(), to_sign: manifest.to_sign()?.into() },
            snapshot_key: k_s.as_bytes().to_vec(),
            state_plain,
        })
    }
}

fn unsigned(header: Vec<u8>, body: Vec<u8>, hash: [u8; 32], to_sign: zeyt_doc::ToSign) -> DocUnsigned {
    DocUnsigned { header, body, hash: hash.to_vec(), to_sign: to_sign.into() }
}

// The device's key itself: Rust only — for tests, and for the storage extension, which holds the key. The apps seal
// with `seal_*` and sign through `DocSigner`; none of these is exported to Swift or Kotlin.
impl DocSession {
    fn update_of(&self, author: DocAuthor, peer: u64, n: u64, len: u32, prev: Vec<u8>, changes: Vec<u8>) -> Out<Update> {
        let inner = self.lock();
        let (_, epoch, keys) = Self::current(&inner)?;
        let prev = if prev.is_empty() { [0; 32] } else { array(&prev, "prev")? };
        let header = UpdateHeader { place: inner.doc.place(), epoch, author: author.checked()?, peer, n, len, prev };
        let content = UpdateContent { engine: inner.doc.engine(), changes };
        Ok(Update::seal_unsigned(&keys, header, &content)?)
    }

    fn comment_of(&self, author: DocAuthor, n: u64, prev: Vec<u8>, event: DocCommentEvent) -> Out<Comment> {
        let inner = self.lock();
        let (_, epoch, keys) = Self::current(&inner)?;
        let prev = if prev.is_empty() { [0; 32] } else { array(&prev, "prev")? };
        let header = CommentHeader { place: inner.doc.place(), epoch, author: author.checked()?, n, prev };
        let carried = match (event.event, &event.from_file) {
            (DocEvent::FromFile, Some(f)) => Some(zeyt_doc::comment::Carried {
                author: f.author.clone(),
                at: f.at.unwrap_or(0).max(0) as u64,
                resolved: false,
                edited: false,
                blob: [0; 16],
                key: [0; 32],
                superseded_at: 0,
            }),
            (DocEvent::FromFile, None) => return Err(DocError::Invalid { what: "fromFile for a comment of a file".into() }),
            (_, Some(_)) => return Err(DocError::Invalid { what: "fromFile for another event".into() }),
            (_, None) => None,
        };
        let content = CommentContent { carried,
            thread: array(&event.thread, "thread")?,
            event: event.event.into(),
            target: if event.target.is_empty() { [0; 32] } else { array(&event.target, "target")? },
            text: event.text,
            mentions: event.mentions,
        };
        Ok(Comment::seal_unsigned(&keys, header, &content)?)
    }

    fn presence_of(&self, author: DocAuthor, session: u64, counter: u64, selection: Vec<u8>) -> Out<Presence> {
        let inner = self.lock();
        let (_, epoch, keys) = Self::current(&inner)?;
        let header = PresenceHeader { place: inner.doc.place(), epoch, author: author.checked()?, session, counter };
        let content = PresenceContent { applied: inner.doc.mark().applied, heads: heads_digest(&inner.doc.heads()), selection };
        Ok(Presence::seal_unsigned(&keys, header, &content)?)
    }

    /// A snapshot's state must be exactly what the session accepted (its heads): one that holds this device's unsent
    /// edits would name content no edit up to `covered` has, and every other client refuses it. Refused here, so the
    /// screen sees it: the state comes from `DocText.snapshotState(session:)`.
    fn state_is_the_heads(&self, state: &[u8]) -> Out<()> {
        // Only a Loro state is read here (the stand-in engines of the tests keep their own bytes); any other is refused
        // by every client's check_state anyway.
        let Ok(mut version) = zeyt_doc_model::engine::state_version(state) else { return Ok(()) };
        version.sort_unstable();
        let mut heads: Vec<(u64, u64)> = self.lock().doc.heads().iter().map(|h| (h.peer, h.next)).collect();
        heads.sort_unstable();
        if version != heads {
            return Err(invalid("a snapshot's state with edits the stream has not accepted: take it from snapshotState"));
        }
        Ok(())
    }

    fn snapshot_of(&self, author: DocAuthor, snapshot_id: Vec<u8>, blob: Vec<u8>, prev: Vec<u8>, state: Vec<u8>) -> Out<(Manifest, SnapshotKey, Vec<u8>)> {
        let inner = self.lock();
        let (_, epoch, keys) = Self::current(&inner)?;
        let place = inner.doc.place();
        let id: Id = array(&snapshot_id, "snapshot id")?;
        let k_s = SnapshotKey::generate()?;
        let manifest = Manifest {
            place,
            epoch,
            author: author.checked()?,
            snapshot: id,
            prev: if prev.is_empty() { [0; 32] } else { array(&prev, "prev")? },
            covered: inner.doc.mark().applied,
            blob: array(&blob, "blob")?,
            heads: inner.doc.heads(),
            sealed_key: Manifest::seal_key(&keys, &place, &epoch, &id, &k_s)?,
        };
        let state_plain = SnapshotState { engine: inner.doc.engine(), state }.to_bytes();
        Ok((manifest, k_s, state_plain))
    }

    /// Seals and signs an edit with the device's key itself (Rust only: tests, the extension).
    #[allow(clippy::too_many_arguments)]
    pub fn write_update(&self, device_seed: Vec<u8>, author: DocAuthor, peer: u64, n: u64, len: u32, prev: Vec<u8>, changes: Vec<u8>) -> Out<DocSealed> {
        let mut update = self.update_of(author, peer, n, len, prev, changes)?;
        update.signature = sign_here(&device_seed, update.to_sign()?)?;
        Ok(sealed(&update.header.to_bytes()?, &update.body, &update.signature, update.hash()?))
    }

    /// Seals and signs a comment event with the device's key itself (Rust only: tests, the extension).
    pub fn write_comment(&self, device_seed: Vec<u8>, author: DocAuthor, n: u64, prev: Vec<u8>, event: DocCommentEvent) -> Out<DocSealed> {
        let mut comment = self.comment_of(author, n, prev, event)?;
        comment.signature = sign_here(&device_seed, comment.to_sign()?)?;
        Ok(sealed(&comment.header.to_bytes()?, &comment.body, &comment.signature, comment.hash()?))
    }

    /// Seals and signs a presence with the device's key itself (Rust only: tests, the extension).
    pub fn write_presence(&self, device_seed: Vec<u8>, author: DocAuthor, session: u64, counter: u64, selection: Vec<u8>) -> Out<DocSealed> {
        let mut presence = self.presence_of(author, session, counter, selection)?;
        presence.signature = sign_here(&device_seed, presence.to_sign()?)?;
        let head = presence.header.to_bytes()?;
        let hash = zeyt_doc::sha256(&[&head, &presence.body]);
        Ok(sealed(&head, &presence.body, &presence.signature, hash))
    }

    /// A snapshot signed with the device's key itself (Rust only: tests, the extension).
    pub fn write_snapshot(&self, device_seed: Vec<u8>, author: DocAuthor, snapshot_id: Vec<u8>, blob: Vec<u8>, prev: Vec<u8>, state: Vec<u8>) -> Out<DocNewSnapshot> {
        let (manifest, k_s, state_plain) = self.snapshot_of(author, snapshot_id, blob, prev, state)?;
        let signature = sign_here(&device_seed, manifest.to_sign()?)?;
        Ok(DocNewSnapshot {
            manifest: DocRecord { bytes: manifest.to_bytes()?, signature: signature.to_vec(), hash: manifest.hash()?.to_vec() },
            snapshot_key: k_s.as_bytes().to_vec(),
            state_plain,
        })
    }
}

fn sign_here(device_seed: &[u8], to: zeyt_doc::ToSign) -> Out<[u8; 64]> {
    device(device_seed)?.sign_external(to.label, &to.message()).map_err(|_| invalid("signature"))
}

fn unknown_snapshot() -> DocError {
    DocError::Refused {
        code: DocRefusalCode::UnknownSnapshot,
        notice: DocNotice::SnapshotNotUsed,
        detail: "no checked snapshot with this id".into(),
    }
}

#[cfg(test)]
mod tests;
