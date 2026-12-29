// SPDX-License-Identifier: Apache-2.0
//! What a client checks before it shows or applies anything of a document stream, as pure logic
//! over its own state: no network, no clock, no disk. The caller hands records in with the server's number, and keeps
//! the [`Mark`] in its encrypted store between openings.
//!
//! Every refusal is a [`Refusal`]; [`Refusal::notice`] says which of the screen's honest sentences it
//! is. The author shown for anything is the account of the device whose signature was checked, never a CRDT peer id
//! from a body or a snapshot (§3.4 p. 7).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

use zeyt_drive::{DevicePublic, DeviceRecord, Key};

use crate::binding::{Binding, DocKind};
use crate::comment::{Comment, CommentContent, Event};
use crate::engine::{DocEngine, OpId};
use crate::epoch::{Epoch, EpochKey, EpochKeys};
use crate::presence::Presence;
use crate::snapshot::{Head, Manifest, SnapshotKey, SnapshotState, heads_digest};
use crate::update::Update;
use crate::wire::{Reader, Writer};
use crate::{DocError, Hash, Id, Place, Result, Signature};

/// What the screen can honestly say. The words live in the apps' string catalogues.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Notice {
    /// «Правки … не прошли проверку»: an edit or record was refused and is not shown.
    EditsFailedCheck,
    /// «Две разные правки от одного устройства — обе скрыты»: equivocation.
    TwoEditsHidden,
    /// Not an error yet: edits or dependencies are missing and are asked for again.
    Waiting,
    /// «Сервер отдал старую версию документа»: the server rolled back; the device keeps what it saw.
    ServerOldVersion,
    /// «Документ не совпадает с файлом» (and «Сделать копией» where it applies).
    DocumentNotFile,
    /// The snapshot is not used; the previous checked one and the edits are opened instead.
    SnapshotNotUsed,
    /// A comment event is refused and is not shown.
    CommentFailedCheck,
    /// Nothing to show: a repeat the client already has.
    Nothing,
    /// «Документ изменён в более новой версии Zeyt — обновите приложение»: a record of a newer format; nothing of it is
    /// applied and the screen offers the update.
    UpdateApp,
}

/// Why the binding chain does not hold for the opened node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BindingProblem {
    /// No binding at all.
    None,
    /// The chain does not start at 0, skips a number or a `prev` does not match.
    Chain,
    /// A link names another volume or doc_id.
    OtherDocument,
    /// The node's attribute names another doc_id.
    Attribute,
    /// The last link names another node: the document lives elsewhere now.
    OtherNode,
    /// The last link's kind is not the node's.
    Kind,
}

/// Why something was rolled back.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Rollback {
    /// The stream's last number is below what the device applied.
    Stream,
    /// Fewer bindings than the device saw.
    Binding,
    /// An older last epoch than the device saw.
    Epoch,
    /// An older snapshot than the device checked.
    Snapshot,
    /// A device's comment chain ends before what the device saw: the server hides its last comments.
    Comments,
    /// A removed device's cut is not the one the device saw (another number, or none): the server would let in, or
    /// take back, records of a removed device.
    Cut,
}

/// A record the client does not believe, or not yet.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// The bytes are not a record of this format, or do not open.
    #[error("malformed or sealed: {0}")]
    Record(DocError),
    /// No checked device record of this device.
    #[error("unknown device")]
    UnknownDevice,
    /// The device's signature does not match.
    #[error("bad signature")]
    BadSignature,
    /// The device was removed before the server numbered the record.
    #[error("device removed")]
    DeviceRemoved,
    /// The record names another volume or document than the one open.
    #[error("another document")]
    WrongPlace,
    /// The record names an epoch the client has not checked.
    #[error("unknown epoch")]
    UnknownEpoch,
    /// The record is under epoch e but numbered after epoch e + 1: written with a key a removed member still knows.
    #[error("under an epoch that was replaced")]
    StaleEpoch,
    /// A second device record with an id the client already knows for another account or another key: device ids
    /// are chosen by whoever issues the record, so one could take another's.
    #[error("device id taken by another record")]
    DeviceConflict,
    /// Epochs go 1, 2, 3…; this one skips or goes back.
    #[error("epoch {got}, expected {expected}")]
    EpochOrder {
        /// The next epoch.
        expected: u32,
        /// The record's.
        got: u32,
    },
    /// Two different records of one epoch.
    #[error("two records of epoch {0}")]
    EpochConflict(u32),
    /// The record is of another CRDT engine than the document's.
    #[error("another engine")]
    WrongEngine,
    /// The peer was pinned to another device by its first edit.
    #[error("peer {0:#x} belongs to another device")]
    PeerTaken(u64),
    /// An edit of the peer is missing before this one; it is asked for again.
    #[error("peer {peer:#x}: counter {got}, expected {expected}")]
    Gap {
        /// The peer.
        peer: u64,
        /// Its next counter.
        expected: u64,
        /// The edit's.
        got: u64,
    },
    /// `prev` is not the hash of the peer's last accepted edit.
    #[error("peer {0:#x}: prev does not match")]
    BadPrev(u64),
    /// Two different edits with one `(p, n)`: the peer is frozen.
    #[error("peer {peer:#x}: two edits at counter {n}")]
    Equivocation {
        /// The peer.
        peer: u64,
        /// The counter.
        n: u64,
    },
    /// The engine's changes are not exactly the header's peer and counters.
    #[error("changes do not match the header of peer {0:#x}")]
    ChangesMismatch(u64),
    /// Changes depend on operations the document does not have yet; the edit waits.
    #[error("{} dependencies missing", .0.len())]
    MissingDependencies(Vec<OpId>),
    /// The engine refused the bytes.
    #[error("engine refused: {0}")]
    Engine(&'static str),
    /// The server hands less than the device already saw.
    #[error("rollback: {0:?}")]
    Rollback(Rollback),
    /// The stream is not the opened file's.
    #[error("not this file: {0:?}")]
    NotThisFile(BindingProblem),
    /// The snapshot's heads are not the edits it claims to cover.
    #[error("snapshot heads do not match the edits")]
    SnapshotHeads,
    /// The snapshot covers edits the client does not have yet; they are asked for first.
    #[error("snapshot ahead of the edits")]
    SnapshotAhead,
    /// The snapshot's `prev` is not the manifest of the last snapshot the client checked (zeros if none).
    #[error("snapshot chain does not continue")]
    SnapshotChain,
    /// The snapshot's state is not the version its heads name.
    #[error("snapshot state does not match its heads")]
    SnapshotState,
    /// A comment record of the device is missing before this one.
    #[error("comment chain: {got}, expected {expected}")]
    CommentGap {
        /// The device's next number.
        expected: u64,
        /// The record's.
        got: u64,
    },
    /// The comment's `prev` is not the device's last record.
    #[error("comment chain: prev does not match")]
    CommentPrev,
    /// Two different comment records with one number: the device's comments are frozen.
    #[error("two comment records at {0}")]
    CommentEquivocation(u64),
    /// The event does not fit the thread's state (a reply without a thread, an edit of another's entry…).
    #[error("comment event: {0}")]
    CommentEvent(&'static str),
    /// A presence record not newer than one already seen in its session.
    #[error("presence replayed")]
    PresenceReplayed,
}

impl From<DocError> for Refusal {
    fn from(error: DocError) -> Self {
        match error {
            DocError::BadSignature => Self::BadSignature,
            other => Self::Record(other),
        }
    }
}

impl Refusal {
    /// What the screen says.
    pub fn notice(&self) -> Notice {
        match self {
            Self::Gap { .. } | Self::MissingDependencies(_) | Self::SnapshotAhead | Self::CommentGap { .. } => Notice::Waiting,
            Self::Equivocation { .. } | Self::CommentEquivocation(_) => Notice::TwoEditsHidden,
            Self::Rollback(_) => Notice::ServerOldVersion,
            Self::NotThisFile(_) => Notice::DocumentNotFile,
            Self::SnapshotHeads | Self::SnapshotState | Self::SnapshotChain => Notice::SnapshotNotUsed,
            Self::CommentPrev | Self::CommentEvent(_) => Notice::CommentFailedCheck,
            Self::PresenceReplayed => Notice::Nothing,
            Self::Record(DocError::Newer(_)) => Notice::UpdateApp,
            Self::Engine(reason) if *reason == crate::engine::NEWER => Notice::UpdateApp,
            Self::Record(_)
            | Self::UnknownDevice
            | Self::BadSignature
            | Self::DeviceRemoved
            | Self::WrongPlace
            | Self::UnknownEpoch
            | Self::StaleEpoch
            | Self::DeviceConflict
            | Self::EpochOrder { .. }
            | Self::EpochConflict(_)
            | Self::WrongEngine
            | Self::PeerTaken(_)
            | Self::BadPrev(_)
            | Self::ChangesMismatch(_)
            | Self::Engine(_) => Notice::EditsFailedCheck,
        }
    }
}

/// The client's result.
pub type Checked<T> = std::result::Result<T, Refusal>;

pub use crate::Author;

/// A device of a member, as its account key certified it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    /// Its storage signing key.
    pub public: DevicePublic,
    /// Its cut in this document, if removed: the server number of its last record taken before the removal. Its records
    /// numbered up to the cut are believed, later ones (and its presence) refused.
    pub removed_at: Option<u64>,
}

/// The devices whose records the client believes: from device records checked with the account keys
/// (`DeviceRecord::verify`) and signed removals.
#[derive(Debug, Clone, Default)]
pub struct Directory {
    devices: HashMap<Author, Device>,
}

impl Directory {
    /// An empty directory.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a device from its record, already checked against its account's key with `DeviceRecord::verify`: the
    /// record names the account and the id, the pair that records name as their author. Another
    /// account may have a device with the same id. The same record again changes nothing; another key for a known
    /// pair is refused and changes nothing: the first stays, and so does the authorship of everything it signed.
    pub fn add(&mut self, record: &DeviceRecord) -> Checked<()> {
        let author = Author { account: record.account_id().to_owned(), device: *record.device_id() };
        match self.devices.get(&author) {
            Some(known) if known.public != record.public() => Err(Refusal::DeviceConflict),
            Some(_) => Ok(()),
            None => {
                self.devices.insert(author, Device { public: record.public(), removed_at: None });
                Ok(())
            }
        }
    }

    /// The removed devices and their cuts.
    pub fn removed(&self) -> impl Iterator<Item = (&Author, u64)> {
        self.devices.iter().filter_map(|(author, d)| d.removed_at.map(|at| (author, at)))
    }

    /// Records a checked removal of the device, its cut `at` in this document as the server gives it. An earlier
    /// removal stays.
    pub fn remove(&mut self, author: &Author, at: u64) {
        if let Some(entry) = self.devices.get_mut(author) {
            entry.removed_at = Some(entry.removed_at.map_or(at, |earlier| earlier.min(at)));
        }
    }

    /// The device, if known.
    pub fn get(&self, author: &Author) -> Option<&Device> {
        self.devices.get(author)
    }

    /// The author a record numbered `seq` names, after the signature checks with that author's certified key.
    fn signer(&self, author: &Author, seq: Option<u64>, verify: impl FnOnce(&DevicePublic) -> Result<()>) -> Checked<Author> {
        let entry = self.devices.get(author).ok_or(Refusal::UnknownDevice)?;
        verify(&entry.public).map_err(|_| Refusal::BadSignature)?;
        match (entry.removed_at, seq) {
            (Some(at), Some(seq)) if seq > at => Err(Refusal::DeviceRemoved),
            (Some(_), None) => Err(Refusal::DeviceRemoved),
            _ => Ok(author.clone()),
        }
    }
}

/// A record handed in with the server's number and its signature.
#[derive(Debug, Clone)]
pub struct Numbered<T> {
    /// The server's number in the document.
    pub seq: u64,
    /// The record.
    pub record: T,
    /// Its signature.
    pub signature: Signature,
}

/// What the device remembers of a document between openings, in its encrypted store: the highest
/// it has seen, so the server cannot hand it less.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Mark {
    /// The last server number applied.
    pub applied: u64,
    /// How many bindings it checked (the last `b` + 1).
    pub bindings: u32,
    /// The last epoch it checked.
    pub epoch: u32,
    /// The covered number of the last snapshot it checked.
    pub snapshot_covered: u64,
    /// `H(manifest)` of that snapshot; zeros if none.
    pub snapshot: Hash,
    /// Each peer's head and the author it is pinned to (none: a newcomer's peer from a snapshot, not yet continued).
    pub peers: Vec<(Head, Option<Author>)>,
    /// Peers caught equivocating: none of their edits is applied again.
    pub frozen: Vec<u64>,
    /// Each author's comment chain: its next number and the hash of its last record.
    pub comments: Vec<(Author, u64, Hash)>,
    /// Authors caught equivocating in comments.
    pub comments_frozen: Vec<Author>,
    /// Removed devices and the cut the device saw for each: the server may not show another later.
    pub cuts: Vec<(Author, u64)>,
    /// Checked epochs and the server number each was seen at: the server cannot inflate `Epoch.seq` on reopen to
    /// accept stale-epoch edits.
    pub epochs: Vec<(u32, u64)>,
}

const MARK_VERSION: u8 = 4;

fn write_author(writer: &mut Writer, author: &Author) -> Result<()> {
    writer.short(author.account.as_bytes(), "account")?;
    writer.bytes(&author.device);
    Ok(())
}

fn read_author(reader: &mut Reader<'_>) -> Result<Author> {
    let account = String::from_utf8(reader.short()?.to_vec()).map_err(|_| reader.malformed())?;
    Ok(Author { account, device: reader.array()? })
}

impl Mark {
    /// Its bytes, for the device's own encrypted store.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut writer = Writer::new();
        writer.u8(MARK_VERSION).u64(self.applied).u32(self.bindings).u32(self.epoch).u64(self.snapshot_covered).bytes(&self.snapshot);
        writer.count(self.peers.len(), usize::MAX, "peers")?;
        for (head, author) in &self.peers {
            writer.u64(head.peer).u64(head.next).bytes(&head.hash);
            match author {
                Some(author) => {
                    writer.u8(1);
                    write_author(&mut writer, author)?;
                }
                None => {
                    writer.u8(0);
                }
            }
        }
        writer.count(self.frozen.len(), usize::MAX, "frozen")?;
        for peer in &self.frozen {
            writer.u64(*peer);
        }
        writer.count(self.comments.len(), usize::MAX, "comments")?;
        for (author, next, last) in &self.comments {
            write_author(&mut writer, author)?;
            writer.u64(*next).bytes(last);
        }
        writer.count(self.comments_frozen.len(), usize::MAX, "comments frozen")?;
        for author in &self.comments_frozen {
            write_author(&mut writer, author)?;
        }
        writer.count(self.cuts.len(), usize::MAX, "cuts")?;
        for (author, cut) in &self.cuts {
            write_author(&mut writer, author)?;
            writer.u64(*cut);
        }
        writer.count(self.epochs.len(), usize::MAX, "epochs")?;
        for (epoch, seq) in &self.epochs {
            writer.u32(*epoch).u64(*seq);
        }
        Ok(writer.finish())
    }

    /// Reads [`Mark::to_bytes`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(bytes, "mark");
        // Version 2 had no cuts; version 3 had no epoch seqs.
        let version = reader.u8()?;
        if !(2..=MARK_VERSION).contains(&version) {
            return Err(reader.malformed());
        }
        let applied = reader.u64()?;
        let bindings = reader.u32()?;
        let epoch = reader.u32()?;
        let snapshot_covered = reader.u64()?;
        let snapshot = reader.array()?;
        let count = reader.count(usize::MAX, 49)?;
        let mut peers = Vec::with_capacity(count);
        for _ in 0..count {
            let head = Head { peer: reader.u64()?, next: reader.u64()?, hash: reader.array()? };
            let author = match reader.u8()? {
                0 => None,
                1 => Some(read_author(&mut reader)?),
                _ => return Err(reader.malformed()),
            };
            peers.push((head, author));
        }
        let count = reader.count(usize::MAX, 8)?;
        let mut frozen = Vec::with_capacity(count);
        for _ in 0..count {
            frozen.push(reader.u64()?);
        }
        let count = reader.count(usize::MAX, 57)?;
        let mut comments = Vec::with_capacity(count);
        for _ in 0..count {
            comments.push((read_author(&mut reader)?, reader.u64()?, reader.array()?));
        }
        let count = reader.count(usize::MAX, 17)?;
        let mut comments_frozen = Vec::with_capacity(count);
        for _ in 0..count {
            comments_frozen.push(read_author(&mut reader)?);
        }
        let mut cuts = Vec::new();
        if version >= 3 {
            let count = reader.count(usize::MAX, 25)?;
            cuts.reserve(count);
            for _ in 0..count {
                cuts.push((read_author(&mut reader)?, reader.u64()?));
            }
        }
        let mut epochs = Vec::new();
        if version >= 4 {
            let count = reader.count(usize::MAX, 12)?;
            epochs.reserve(count);
            for _ in 0..count {
                epochs.push((reader.u32()?, reader.u64()?));
            }
        }
        reader.end()?;
        Ok(Self { applied, bindings, epoch, snapshot_covered, snapshot, peers, frozen, comments, comments_frozen, cuts, epochs })
    }
}

/// What the server says the stream is now, to compare with the [`Mark`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerHead {
    /// The last server number in the stream.
    pub last: u64,
    /// How many bindings it lists.
    pub bindings: u32,
    /// The last epoch it lists.
    pub epoch: u32,
}

/// The node the client opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenedNode {
    /// The volume.
    pub volume: Id,
    /// The node's id.
    pub node: Id,
    /// Its `node_kind`.
    pub kind: DocKind,
    /// The doc_id its attribute `zeyt.doc-id` names ([`crate::attribute::open`]).
    pub doc_id: Id,
}

/// Checks the binding chain for the opened node: from `b = 0` without gaps, each signed by a
/// known device not removed, all of one volume and doc_id, which is the attribute's; the last names this node and its
/// kind; no fewer links than the device saw before. Returns the last link.
pub fn check_bindings(node: &OpenedNode, bindings: &[Numbered<Binding>], directory: &Directory, seen: u32) -> Checked<Binding> {
    let place = Place { volume: node.volume, doc_id: node.doc_id };
    let mut prev = [0u8; 32];
    for (index, link) in bindings.iter().enumerate() {
        let binding = &link.record;
        if binding.place != place {
            return Err(Refusal::NotThisFile(if binding.place.volume == place.volume {
                BindingProblem::Attribute
            } else {
                BindingProblem::OtherDocument
            }));
        }
        if u32::try_from(index).ok() != Some(binding.b) || binding.prev != prev {
            return Err(Refusal::NotThisFile(BindingProblem::Chain));
        }
        directory.signer(&binding.author, Some(link.seq), |key| binding.verify(key, &link.signature))?;
        prev = binding.hash()?;
    }
    let count = u32::try_from(bindings.len()).map_err(|_| Refusal::NotThisFile(BindingProblem::Chain))?;
    if count < seen {
        return Err(Refusal::Rollback(Rollback::Binding));
    }
    let last = bindings.last().ok_or(Refusal::NotThisFile(BindingProblem::None))?.record.clone();
    if last.node != node.node {
        return Err(Refusal::NotThisFile(BindingProblem::OtherNode));
    }
    if last.kind != node.kind {
        return Err(Refusal::NotThisFile(BindingProblem::Kind));
    }
    Ok(last)
}

#[derive(Debug, Clone)]
struct EpochState {
    hash: Hash,
    keys: EpochKeys,
    /// The volume key generation this epoch was sealed under.
    generation: u32,
    /// The server's number of the epoch record.
    seq: u64,
}

#[derive(Debug, Clone)]
struct Peer {
    /// Who the peer is pinned to; none for a newcomer's peer from a snapshot, pinned to the first author that continues
    /// it.
    owner: Option<Author>,
    next: u64,
    last: Hash,
}

#[derive(Debug, Clone, Copy)]
struct Logged {
    seq: u64,
    peer: u64,
    next: u64,
    hash: Hash,
    /// The changes' bytes: the tail a snapshot would fold in.
    bytes: usize,
}

/// A snapshot is due after this many edits past the last one…
pub const SNAPSHOT_EDITS: usize = 500;
/// …or this many bytes of their changes.
pub const SNAPSHOT_BYTES: usize = 1024 * 1024;

/// What became of an edit that passed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Accepted {
    /// Applied; the author is this account.
    Applied {
        /// The signing device's account.
        author: String,
    },
    /// The same edit again: nothing to do.
    Repeat,
}

/// How far the client trusts a snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Trust {
    /// Checked against the edits the client has.
    Checked,
    /// A newcomer without the history: «История до … — по снимку …» with this account.
    BySnapshot {
        /// The snapshot author's account.
        author: String,
    },
}

/// A manifest that passed its checks, with the opened snapshot key.
#[derive(Debug, Clone)]
pub struct CheckedSnapshot {
    /// The manifest.
    pub manifest: Manifest,
    /// k_s, the blob's content key.
    pub key: SnapshotKey,
    /// How far it is trusted.
    pub trust: Trust,
}

/// What another device's presence says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seen {
    /// The device's account.
    pub account: String,
    /// The device.
    pub device: Id,
    /// The last server number it applied.
    pub applied: u64,
    /// Whether its heads are this client's. Apart for minutes: «Возможно, вы видите не все последние правки».
    pub same_heads: bool,
    /// The engine's cursor and selection.
    pub selection: Vec<u8>,
}

/// The suggestion of a thread, if it carries one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Suggestion {
    /// Neither accepted nor rejected.
    Open,
    /// Accepted (the change itself is the accepter's signed edit).
    Accepted,
    /// Rejected.
    Rejected,
}

/// An entry of a thread.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The record's hash: what an edit or delete targets.
    pub hash: Hash,
    /// The author's account.
    pub author: String,
    /// The text, empty once deleted.
    pub text: String,
    /// Mentioned accounts.
    pub mentions: Vec<String>,
    /// Changed after it was written.
    pub edited: bool,
    /// Deleted by its author.
    pub deleted: bool,
    /// The server's number of the record that wrote it.
    pub seq: u64,
    /// The server's number of the record that last changed it (written, edited or deleted): the time the screen shows.
    pub changed: u64,
    /// Brought by a move (event 12): who moved it — the author and `at` are that person's word, not signatures checked
    /// here; the screen says «перенесено <кем>».
    pub carried_by: Option<String>,
    /// For a carried entry: when it was written in the earlier place, seconds.
    pub carried_at: Option<u64>,
    /// A comment of an imported file (event 14): the name and date the file gives — the importer's word; the author
    /// above is the importer.
    pub from_file: Option<FromFile>,
}

/// What an imported file says of a comment (event 14).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FromFile {
    /// The name the file gives its author: text, not an account.
    pub author: String,
    /// The file's date, seconds; none if the file gives none.
    pub at: Option<u64>,
}

/// A thread as the fold of its signed events.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Thread {
    /// Its id, the anchor's mark in the CRDT.
    pub id: Id,
    /// The entries: the opening one first.
    pub entries: Vec<Entry>,
    /// Resolved.
    pub resolved: bool,
    /// The suggestion's state, for a thread opened as a suggestion (event 9); none for a plain thread.
    pub suggestion: Option<Suggestion>,
}

/// All threads of a document.
#[derive(Debug, Clone, Default)]
pub struct Threads {
    threads: BTreeMap<Id, Thread>,
    entries: HashMap<Hash, Id>,
    /// Where an entry sits in its thread, by the thread and the record's hash: the first one with that hash, which
    /// stays where it is — entries are only added.
    places: HashMap<(Id, Hash), usize>,
    /// Threads that have received any live event (create, reply, edit, delete, resolve, reopen, suggest, accept, reject).
    live: HashSet<Id>,
}

impl Threads {
    /// The threads by id.
    pub fn all(&self) -> &BTreeMap<Id, Thread> {
        &self.threads
    }

    /// One thread.
    pub fn get(&self, id: &Id) -> Option<&Thread> {
        self.threads.get(id)
    }

    /// Folds one checked event in: the record's hash and its server number.
    pub fn apply(&mut self, hash: Hash, seq: u64, author: &str, content: &CommentContent) -> Checked<()> {
        let entry = || Entry {
            hash,
            author: author.to_owned(),
            text: content.text.clone(),
            mentions: content.mentions.clone(),
            edited: false,
            deleted: false,
            seq,
            changed: seq,
            carried_by: None,
            carried_at: None,
            from_file: None,
        };
        if content.event == Event::FromFile {
            let Some(file) = &content.carried else { return Err(Refusal::CommentEvent("no part from the file")) };
            // A thread that is not live holds only what events 12 and 14 brought, each let in by this check or the one
            // below: all its entries are of one kind and one bringer, so the first speaks for every one of them.
            if self.live.contains(&content.thread)
                || self.threads.get(&content.thread).is_some_and(|t| {
                    t.entries.first().is_some_and(|e| e.from_file.is_none() || e.author != author)
                })
            {
                return Err(Refusal::CommentEvent("cannot import into a live thread"));
            }
            let entry = Entry { from_file: Some(FromFile { author: file.author.clone(), at: (file.at > 0).then_some(file.at) }), ..entry() };
            let thread = self.threads.entry(content.thread).or_insert_with(|| Thread {
                id: content.thread,
                entries: Vec::new(),
                resolved: false,
                suggestion: None,
            });
            self.places.entry((content.thread, hash)).or_insert(thread.entries.len());
            thread.entries.push(entry);
            thread.resolved = file.resolved;
            self.entries.insert(hash, content.thread);
            return Ok(());
        }
        if content.event == Event::Carried {
            let Some(carried) = &content.carried else { return Err(Refusal::CommentEvent("no carried part")) };
            if self.live.contains(&content.thread)
                || self.threads.get(&content.thread).is_some_and(|t| {
                    t.entries.first().is_some_and(|e| e.carried_by.as_deref() != Some(author))
                })
            {
                return Err(Refusal::CommentEvent("cannot carry into a live thread"));
            }
            let entry = Entry {
                author: carried.author.clone(),
                edited: carried.edited,
                carried_by: Some(author.to_owned()),
                carried_at: Some(carried.at),
                ..entry()
            };
            let thread = self.threads.entry(content.thread).or_insert_with(|| Thread {
                id: content.thread,
                entries: Vec::new(),
                resolved: false,
                suggestion: None,
            });
            self.places.entry((content.thread, hash)).or_insert(thread.entries.len());
            thread.entries.push(entry);
            thread.resolved = carried.resolved;
            self.entries.insert(hash, content.thread);
            return Ok(());
        }
        if matches!(content.event, Event::Create | Event::Suggest) {
            if self.threads.contains_key(&content.thread) {
                return Err(Refusal::CommentEvent("thread exists"));
            }
            self.threads.insert(
                content.thread,
                Thread { id: content.thread, entries: vec![entry()], resolved: false,
                    suggestion: (content.event == Event::Suggest).then_some(Suggestion::Open),
                },
            );
            self.entries.insert(hash, content.thread);
            self.places.entry((content.thread, hash)).or_insert(0);
            self.live.insert(content.thread);
            return Ok(());
        }
        let thread = self.threads.get_mut(&content.thread).ok_or(Refusal::CommentEvent("no such thread"))?;
        match content.event {
            Event::Create | Event::Suggest | Event::Reply => {
                self.places.entry((content.thread, hash)).or_insert(thread.entries.len());
                thread.entries.push(entry());
                self.entries.insert(hash, content.thread);
            }
            Event::Edit | Event::Delete => {
                if self.entries.get(&content.target) != Some(&content.thread) {
                    return Err(Refusal::CommentEvent("no such entry in the thread"));
                }
                let at = *self
                    .places
                    .get(&(content.thread, content.target))
                    .ok_or(Refusal::CommentEvent("no such entry in the thread"))?;
                let target = thread.entries.get_mut(at).ok_or(Refusal::CommentEvent("no such entry in the thread"))?;
                if target.author != author {
                    return Err(Refusal::CommentEvent("another author's entry"));
                }
                if target.deleted {
                    return Err(Refusal::CommentEvent("entry deleted"));
                }
                target.changed = seq;
                if content.event == Event::Edit {
                    target.text = content.text.clone();
                    target.mentions = content.mentions.clone();
                    target.edited = true;
                } else {
                    target.text.clear();
                    target.mentions.clear();
                    target.deleted = true;
                }
            }
            Event::Carried | Event::FromFile => unreachable!("folded above"),
            Event::Resolve => thread.resolved = true,
            Event::Reopen => thread.resolved = false,
            Event::NameVersion | Event::UnnameVersion | Event::CarriedVersion => return Err(Refusal::CommentEvent("a version event")),
            Event::Accept | Event::Reject => {
                if thread.suggestion.is_none() {
                    return Err(Refusal::CommentEvent("not a suggestion"));
                }
                thread.suggestion =
                    Some(if content.event == Event::Accept { Suggestion::Accepted } else { Suggestion::Rejected });
            }
        }
        self.live.insert(content.thread);
        Ok(())
    }
}

/// A named version: a snapshot the client knows, with the name its last event gives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedVersion {
    /// The snapshot's id.
    pub snapshot: Id,
    /// `H(manifest)` of the snapshot.
    pub manifest: Hash,
    /// The version to show: the manifest's heads, not the event's.
    pub heads: Vec<Head>,
    /// The edits it covers, by server number.
    pub covered: u64,
    /// The name.
    pub name: String,
    /// Who named it last.
    pub author: String,
    /// The server number of that event.
    pub seq: u64,
}

/// The names of versions: the fold of events 10 and 11, apart from the threads. An event counts only for the snapshot
/// whose id and `H(manifest)` it names, and only once the client knows that manifest; the last event by server number
/// wins, whoever with «Правка» wrote it (the server takes comment records from «Правка» and up only).
#[derive(Debug, Clone, Default)]
pub struct Versions {
    /// Snapshots whose manifests passed their checks: id → `H(manifest)`, heads and covered number.
    known: BTreeMap<Id, (Hash, Vec<Head>, u64)>,
    /// The last event of each (snapshot id, `H(manifest)`): its server number, the name (none: taken off), author.
    events: HashMap<(Id, Hash), (u64, Option<String>, String)>,
    /// Snapshots a move brought (event 13), in the order they came.
    carried: Vec<CarriedVersion>,
    /// The ids of `carried`: what a second event for a snapshot is told by.
    carried_ids: HashSet<Id>,
}

/// A snapshot brought from the document's earlier place: its own blob and key, the name it had (empty:
/// an unnamed one, kept for its original 30 days), the original times; opened as any version, by its state.
#[derive(Clone, PartialEq, Eq)]
pub struct CarriedVersion {
    /// The event's thread: the snapshot's id in the earlier place — a second event for it changes nothing.
    pub id: Id,
    /// Its new blob in this volume.
    pub blob: Id,
    /// The blob's key.
    pub key: [u8; 32],
    /// The name it had there; empty for an unnamed one.
    pub name: String,
    /// Who made it there (the mover's word).
    pub author: String,
    /// Who moved it.
    pub carried_by: String,
    /// When it was made there, seconds.
    pub at: u64,
    /// When a later snapshot replaced it there, seconds; 0 — it was the last.
    pub superseded_at: u64,
    /// The server number of the event here.
    pub seq: u64,
}

impl std::fmt::Debug for CarriedVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CarriedVersion")
            .field("id", &self.id)
            .field("blob", &self.blob)
            .field("name", &self.name)
            .field("author", &self.author)
            .field("carried_by", &self.carried_by)
            .field("at", &self.at)
            .field("superseded_at", &self.superseded_at)
            .field("seq", &self.seq)
            .finish_non_exhaustive()
    }
}

impl Versions {
    /// A snapshot the client checked: its events may count now.
    pub fn know(&mut self, manifest: &Manifest) -> Result<()> {
        let hash = manifest.hash()?;
        self.known.insert(manifest.snapshot, (hash, manifest.heads.clone(), manifest.covered));
        Ok(())
    }

    /// Folds one checked event 10 or 11 in.
    pub fn apply(&mut self, seq: u64, author: &str, content: &CommentContent) -> Checked<()> {
        let name = match content.event {
            Event::NameVersion => Some(content.text.clone()),
            Event::UnnameVersion => None,
            Event::CarriedVersion => {
                let Some(c) = &content.carried else { return Err(Refusal::CommentEvent("no carried part")) };
                if self.carried_ids.insert(content.thread) {
                    self.carried.push(CarriedVersion {
                        id: content.thread,
                        blob: c.blob,
                        key: c.key,
                        name: content.text.clone(),
                        author: c.author.clone(),
                        carried_by: author.to_owned(),
                        at: c.at,
                        superseded_at: c.superseded_at,
                        seq,
                    });
                }
                return Ok(());
            }
            _ => return Err(Refusal::CommentEvent("not a version event")),
        };
        let slot = self.events.entry((content.thread, content.target)).or_insert((0, None, String::new()));
        if seq >= slot.0 {
            *slot = (seq, name, author.to_owned());
        }
        Ok(())
    }

    /// The snapshots a move brought, in the order they came.
    pub fn carried(&self) -> &[CarriedVersion] {
        &self.carried
    }

    /// The named versions, oldest naming first. A name whose `H(manifest)` is not the known snapshot's is not shown.
    pub fn named(&self) -> Vec<NamedVersion> {
        let mut out: Vec<NamedVersion> = self
            .known
            .iter()
            .filter_map(|(id, (hash, heads, covered))| {
                let (seq, name, author) = self.events.get(&(*id, *hash))?;
                Some(NamedVersion {
                    snapshot: *id,
                    manifest: *hash,
                    heads: heads.clone(),
                    covered: *covered,
                    name: name.clone()?,
                    author: author.clone(),
                    seq: *seq,
                })
            })
            .collect();
        out.sort_by_key(|v| v.seq);
        out
    }
}

/// One open document: its checked epochs, the chains of its CRDT peers and comment devices, and the high-water mark.
#[derive(Debug)]
pub struct Document {
    place: Place,
    engine: crate::EngineId,
    /// The devices whose records are believed.
    pub directory: Directory,
    epochs: BTreeMap<u32, EpochState>,
    by_hash: HashMap<Hash, u32>,
    peers: BTreeMap<u64, Peer>,
    seen: HashMap<(u64, u64), Hash>,
    frozen: BTreeSet<u64>,
    /// The state the history starts from: the stream's start, a trusted snapshot or the last [`Mark`].
    base: u64,
    base_heads: BTreeMap<u64, (u64, Hash)>,
    log: Vec<Logged>,
    mark: Mark,
    comments: HashMap<Author, (u64, Hash)>,
    comments_seen: HashMap<(Author, u64), Hash>,
    comments_frozen: BTreeSet<Author>,
    /// The comment chains the device saw before this opening: what the stream must reach again.
    comments_seen_before: HashMap<Author, (u64, Hash)>,
    threads: Threads,
    versions: Versions,
    presence: HashMap<(Author, u64), u64>,
    presence_order: VecDeque<(Author, u64)>,
}

/// Cap tracked presence sessions per author and overall to prevent unbounded memory growth from random session ids.
const PRESENCE_SESSIONS_PER_AUTHOR: usize = 16;
const PRESENCE_MOST: usize = 2048;

impl Document {
    /// Opens the document of a node whose bindings passed [`check_bindings`], from the device's [`Mark`] (or the
    /// default one, for a document never opened here).
    pub fn open(node: &OpenedNode, last_binding: &Binding, engine: crate::EngineId, directory: Directory, mark: Mark) -> Checked<Self> {
        let place = Place { volume: node.volume, doc_id: node.doc_id };
        if last_binding.place != place || last_binding.node != node.node {
            return Err(Refusal::NotThisFile(BindingProblem::OtherNode));
        }
        let mut mark = mark;
        mark.bindings = mark.bindings.max(last_binding.b.saturating_add(1));
        // Every cut the device saw is still the server's; a removal it had not seen is remembered from now.
        for (author, cut) in &mark.cuts {
            if directory.get(author).and_then(|d| d.removed_at) != Some(*cut) {
                return Err(Refusal::Rollback(Rollback::Cut));
            }
        }
        for (author, cut) in directory.removed() {
            if !mark.cuts.iter().any(|(a, _)| a == author) {
                mark.cuts.push((author.clone(), cut));
            }
        }
        let peers: BTreeMap<u64, Peer> = mark
            .peers
            .iter()
            .map(|(head, owner)| (head.peer, Peer { owner: owner.clone(), next: head.next, last: head.hash }))
            .collect();
        let frozen = mark.frozen.iter().copied().collect();
        let comments_frozen = mark.comments_frozen.iter().cloned().collect();
        let comments_seen_before = mark.comments.iter().map(|(author, next, last)| (author.clone(), (*next, *last))).collect();
        let base_heads = mark.peers.iter().map(|(head, _)| (head.peer, (head.next, head.hash))).collect();
        Ok(Self {
            place,
            engine,
            directory,
            epochs: BTreeMap::new(),
            by_hash: HashMap::new(),
            peers,
            seen: HashMap::new(),
            frozen,
            base: mark.applied,
            base_heads,
            log: Vec::new(),
            mark,
            comments: HashMap::new(),
            comments_seen: HashMap::new(),
            comments_frozen,
            comments_seen_before,
            threads: Threads::default(),
            versions: Versions::default(),
            presence: HashMap::new(),
            presence_order: VecDeque::new(),
        })
    }

    /// A device removed while the document is open, with its cut in this document: records of it numbered after the
    /// cut are refused from now on. Another cut than one the device saw is a rollback.
    pub fn remove_device(&mut self, author: &Author, cut: u64) -> Checked<()> {
        if let Some((_, seen)) = self.mark.cuts.iter().find(|(a, _)| a == author) {
            if *seen != cut {
                return Err(Refusal::Rollback(Rollback::Cut));
            }
            // The cut may have been heard before the device's record was: it is set on the device all the same, or
            // the device, added since, would be believed past its cut.
            self.directory.remove(author, cut);
            return Ok(());
        }
        self.directory.remove(author, cut);
        self.mark.cuts.push((author.clone(), cut));
        Ok(())
    }

    /// The volume and document.
    pub fn place(&self) -> Place {
        self.place
    }

    /// The document's CRDT engine.
    pub fn engine(&self) -> crate::EngineId {
        self.engine
    }

    /// What to keep in the device's store until the next opening.
    pub fn mark(&self) -> Mark {
        let mut mark = self.mark.clone();
        mark.peers = self.peers.iter().map(|(&peer, p)| (Head { peer, next: p.next, hash: p.last }, p.owner.clone())).collect();
        mark.frozen = self.frozen.iter().copied().collect();
        let mut comments = self.comments_seen_before.clone();
        for (author, &(next, last)) in &self.comments {
            if comments.get(author).is_none_or(|&(before, _)| next >= before) {
                comments.insert(author.clone(), (next, last));
            }
        }
        let mut comments: Vec<(Author, u64, Hash)> = comments.into_iter().map(|(a, (n, h))| (a, n, h)).collect();
        comments.sort();
        mark.comments = comments;
        mark.comments_frozen = self.comments_frozen.iter().cloned().collect();
        mark.cuts.sort();
        mark.epochs.sort_by_key(|(e, _)| *e);
        mark
    }

    /// The heads of the applied state, by peer ascending.
    pub fn heads(&self) -> Vec<Head> {
        self.peers.iter().map(|(&peer, p)| Head { peer, next: p.next, hash: p.last }).collect()
    }

    /// The threads.
    pub fn threads(&self) -> &Threads {
        &self.threads
    }

    /// The keys of a checked epoch, by `H(epoch)`.
    pub fn epoch_keys(&self, hash: &Hash) -> Option<&EpochKeys> {
        self.by_hash.get(hash).and_then(|e| self.epochs.get(e)).map(|state| &state.keys)
    }

    /// The keys of epoch `hash` for a record numbered `seq`: refused if the record comes after the next epoch's record,
    /// and, for presence (no number), if the epoch is not the last.
    fn keys_for(&self, hash: &Hash, seq: Option<u64>) -> Checked<&EpochKeys> {
        let number = *self.by_hash.get(hash).ok_or(Refusal::UnknownEpoch)?;
        let state = self.epochs.get(&number).ok_or(Refusal::UnknownEpoch)?;
        if let Some(next) = self.epochs.get(&number.saturating_add(1)) {
            match seq {
                Some(seq) if seq <= next.seq => {}
                _ => return Err(Refusal::StaleEpoch),
            }
        }
        Ok(&state.keys)
    }

    /// The last checked epoch: its number, `H(epoch)` and keys, what new records are written under.
    pub fn current_epoch(&self) -> Option<(u32, Hash, &EpochKeys)> {
        self.epochs.iter().next_back().map(|(&e, state)| (e, state.hash, &state.keys))
    }

    /// Compares what the server says the stream is with what the device saw.
    pub fn check_server(&self, head: ServerHead) -> Checked<()> {
        if head.last < self.mark.applied {
            return Err(Refusal::Rollback(Rollback::Stream));
        }
        if head.bindings < self.mark.bindings {
            return Err(Refusal::Rollback(Rollback::Binding));
        }
        if head.epoch < self.mark.epoch {
            return Err(Refusal::Rollback(Rollback::Epoch));
        }
        Ok(())
    }

    /// Checks an epoch and opens its key with the volume key of its generation, which the caller picks by
    /// `epoch.generation` from the share's or root's key history. Epochs come in order from 1; the device's earlier
    /// ones are handed again on every opening.
    pub fn add_epoch(&mut self, epoch: &Numbered<Epoch>, volume_key: &Key) -> Checked<()> {
        self.add_epoch_with(epoch, |record| Ok(record.open_key(volume_key)?))
    }

    /// A new document made without a network: its epoch 1 was sealed here under the volume's generation known then, and
    /// the server refused it (the generation moved on). The epochs this session took are forgotten — only while it has
    /// accepted nothing from the stream — so a fresh epoch 1 can take their place.
    pub fn forget_unsent_epochs(&mut self) -> Checked<()> {
        if self.mark.applied != 0 || !self.log.is_empty() || !self.peers.is_empty() {
            return Err(Refusal::EpochOrder { expected: 0, got: 1 });
        }
        self.epochs.clear();
        self.by_hash.clear();
        self.mark.epoch = 0;
        self.mark.epochs.clear();
        Ok(())
    }

    /// [`Document::add_epoch`] with k_e already opened by the storage client of this device (its `open_doc_epoch`, in
    /// the File Provider extension's process): the app never holds the volume's key. The record's own checks — place,
    /// signer, order, one record per number — are made here all the same.
    pub fn add_epoch_key(&mut self, epoch: &Numbered<Epoch>, key: &EpochKey) -> Checked<()> {
        self.add_epoch_with(epoch, |_| Ok(key.clone()))
    }

    fn add_epoch_with(&mut self, epoch: &Numbered<Epoch>, open: impl FnOnce(&Epoch) -> Checked<EpochKey>) -> Checked<()> {
        let record = &epoch.record;
        if record.place != self.place {
            return Err(Refusal::WrongPlace);
        }
        self.directory.signer(&record.author, Some(epoch.seq), |key| record.verify(key, &epoch.signature))?;
        let hash = record.hash()?;
        if let Some(known) = self.epochs.get(&record.epoch) {
            if known.hash != hash {
                return Err(Refusal::EpochConflict(record.epoch));
            }
            return if known.seq == epoch.seq { Ok(()) } else { Err(Refusal::Rollback(Rollback::Epoch)) };
        }
        if self
            .epochs
            .get(&record.epoch.saturating_sub(1))
            .is_some_and(|previous| previous.seq >= epoch.seq || record.generation < previous.generation)
        {
            return Err(Refusal::EpochOrder { expected: record.epoch.saturating_add(1), got: record.epoch });
        }
        if let Some(&(_, seen_seq)) = self.mark.epochs.iter().find(|(e, _)| *e == record.epoch)
            && epoch.seq != seen_seq
        {
            return Err(Refusal::Rollback(Rollback::Epoch));
        }
        let expected = self.epochs.keys().next_back().map_or(1, |last| last.saturating_add(1));
        if record.epoch != expected {
            return Err(Refusal::EpochOrder { expected, got: record.epoch });
        }
        let keys = open(record)?.derive(&self.place, record.epoch)?;
        self.epochs.insert(record.epoch, EpochState { hash, keys, generation: record.generation, seq: epoch.seq });
        self.by_hash.insert(hash, record.epoch);
        self.mark.epoch = self.mark.epoch.max(record.epoch);
        if !self.mark.epochs.iter().any(|(e, _)| *e == record.epoch) {
            self.mark.epochs.push((record.epoch, epoch.seq));
        }
        Ok(())
    }

    /// Checks an edit and applies it: signature and device; place, epoch, opening; the peer pinned to
    /// the device, `(p, n, prev)` continuing its chain, no equivocation; the engine's changes exactly the header's peer
    /// and counters, their dependencies known. Only then the engine applies it.
    pub fn accept_update(&mut self, update: &Numbered<Update>, engine: &mut dyn DocEngine) -> Checked<Accepted> {
        let header = &update.record.header;
        if header.place != self.place {
            return Err(Refusal::WrongPlace);
        }
        let author = self.directory.signer(&header.author, Some(update.seq), |key| update.record.verify(key))?;
        let hash = update.record.hash()?;
        let peer = header.peer;
        // The peer's owner first, before anything is held against the peer: what another device signs under a pinned
        // peer is that device's forgery, not a second edit of the owner's, and must not freeze the owner's peer.
        if self.peers.get(&peer).is_some_and(|state| state.owner.as_ref().is_some_and(|owner| *owner != author)) {
            return Err(Refusal::PeerTaken(peer));
        }
        if self.frozen.contains(&peer) {
            return Err(Refusal::Equivocation { peer, n: header.n });
        }
        if let Some(&known) = self.seen.get(&(peer, header.n)) {
            if known == hash {
                return Ok(Accepted::Repeat);
            }
            self.frozen.insert(peer);
            return Err(Refusal::Equivocation { peer, n: header.n });
        }
        match self.peers.get(&peer) {
            // The last edit before the head, not seen in this opening: it must be the one the head names.
            Some(state) if header.end() == state.next && hash != state.last => {
                self.frozen.insert(peer);
                return Err(Refusal::Equivocation { peer, n: header.n });
            }
            // Overlapping range extending past the head: equivocation rather than a harmless repeat.
            Some(state) if header.n < state.next && header.end() > state.next => {
                self.frozen.insert(peer);
                return Err(Refusal::Equivocation { peer, n: header.n });
            }
            // Further below the head: covered by the mark or a snapshot, whose hashes of older edits the client no
            // longer has. The server keeps one edit per (p, n); a second spelling would have been its `conflict`.
            Some(state) if header.n < state.next => return Ok(Accepted::Repeat),
            Some(state) if header.n > state.next => return Err(Refusal::Gap { peer, expected: state.next, got: header.n }),
            Some(state) if header.prev != state.last => return Err(Refusal::BadPrev(peer)),
            None if header.n != 0 => return Err(Refusal::Gap { peer, expected: 0, got: header.n }),
            _ => {}
        }
        let keys = self.keys_for(&header.epoch, Some(update.seq))?;
        let content = update.record.open(keys)?;
        if content.engine != self.engine || engine.engine() != self.engine {
            return Err(Refusal::WrongEngine);
        }
        let changes = engine.describe(&content.changes).map_err(|e| Refusal::Engine(e.0))?;
        check_changes(header.peer, header.n, header.end(), &changes, engine)?;
        engine.apply(&content.changes).map_err(|e| Refusal::Engine(e.0))?;
        self.peers.insert(peer, Peer { owner: Some(author.clone()), next: header.end(), last: hash });
        self.seen.insert((peer, header.n), hash);
        self.log.push(Logged { seq: update.seq, peer, next: header.end(), hash, bytes: content.changes.len() });
        self.mark.applied = self.mark.applied.max(update.seq);
        Ok(Accepted::Applied { author: author.account })
    }

    /// Checks a snapshot's manifest: signature and device, place and epoch, k_s opens, not
    /// older than the last checked one, and — for a client with the history — heads exactly the ends of the edits
    /// numbered up to `covered`.
    pub fn check_manifest(&self, snapshot: &Numbered<Manifest>) -> Checked<CheckedSnapshot> {
        let manifest = &snapshot.record;
        if manifest.place != self.place {
            return Err(Refusal::WrongPlace);
        }
        self.directory.signer(&manifest.author, Some(snapshot.seq), |key| manifest.verify(key, &snapshot.signature))?;
        let keys = self.keys_for(&manifest.epoch, Some(snapshot.seq))?;
        let key = manifest.open_key(keys)?;
        if manifest.covered < self.mark.snapshot_covered {
            return Err(Refusal::Rollback(Rollback::Snapshot));
        }
        if manifest.covered < self.base {
            // Older than the state the client's history starts from: it cannot be checked, and is not needed.
            return Err(Refusal::Rollback(Rollback::Snapshot));
        }
        // Snapshots are a chain: each names the manifest of the one before, the first names zeros. A client with the
        // history checks every snapshot in order, so the one before is the last it checked.
        if manifest.hash()? != self.mark.snapshot && manifest.prev != self.mark.snapshot {
            return Err(Refusal::SnapshotChain);
        }
        self.compare_heads(manifest)?;
        Ok(CheckedSnapshot { manifest: manifest.clone(), key, trust: Trust::Checked })
    }

    /// A newcomer's snapshot: the device has applied nothing of the stream and cannot check the
    /// heads, so it trusts the author for the history up to `covered`. Signature, device, place, epoch and k_s are
    /// checked as for [`Document::check_manifest`]; the state still has to pass [`Document::check_state`].
    pub fn trust_manifest(&self, snapshot: &Numbered<Manifest>) -> Checked<CheckedSnapshot> {
        let manifest = &snapshot.record;
        if manifest.place != self.place {
            return Err(Refusal::WrongPlace);
        }
        if self.mark.applied != 0 || !self.log.is_empty() || !self.peers.is_empty() {
            return self.check_manifest(snapshot);
        }
        let author = self.directory.signer(&manifest.author, Some(snapshot.seq), |key| manifest.verify(key, &snapshot.signature))?.account;
        let keys = self.keys_for(&manifest.epoch, Some(snapshot.seq))?;
        let key = manifest.open_key(keys)?;
        if manifest.covered < self.mark.snapshot_covered {
            return Err(Refusal::Rollback(Rollback::Snapshot));
        }
        Ok(CheckedSnapshot { manifest: manifest.clone(), key, trust: Trust::BySnapshot { author } })
    }

    fn compare_heads(&self, manifest: &Manifest) -> Checked<()> {
        let mut expected = self.base_heads.clone();
        for logged in self.log.iter().filter(|l| l.seq <= manifest.covered) {
            let entry = expected.entry(logged.peer).or_insert((0, [0; 32]));
            if logged.next > entry.0 {
                *entry = (logged.next, logged.hash);
            }
        }
        let claimed: BTreeMap<u64, (u64, Hash)> = manifest.heads.iter().map(|h| (h.peer, (h.next, h.hash))).collect();
        if claimed == expected {
            return Ok(());
        }
        // The client may only lack edits the server has not handed it yet: every difference is then a peer the
        // snapshot has further along. Anything else — a head behind, another hash at the same counter, a peer left
        // out — is a snapshot that hides or forges edits.
        let mut behind = false;
        for (peer, &(next, hash)) in &expected {
            match claimed.get(peer) {
                None => return Err(Refusal::SnapshotHeads),
                Some(&(c_next, c_hash)) if c_next < next || (c_next == next && c_hash != hash) => return Err(Refusal::SnapshotHeads),
                Some(&(c_next, _)) if c_next > next => behind = true,
                Some(_) => {}
            }
        }
        if claimed.keys().any(|peer| !expected.contains_key(peer)) {
            behind = true;
        }
        // An honest server hands edits in order: once the client applied past `covered`, nothing at or below it is
        // still on its way, and a head further along is one the server hid or the author made up.
        if behind && manifest.covered > self.mark.applied {
            return Err(Refusal::SnapshotAhead);
        }
        Err(Refusal::SnapshotHeads)
    }

    /// Checks the snapshot's state against its heads before it is loaded: the engine's version of the state is exactly
    /// each head's peer and next counter; and, for a client with the history ([`Trust::Checked`]), the state's content
    /// is the one the engine has at that version. A newcomer has nothing to compare with.
    pub fn check_state(&self, snapshot: &CheckedSnapshot, state: &SnapshotState, engine: &dyn DocEngine) -> Checked<()> {
        if state.engine != self.engine || engine.engine() != self.engine {
            return Err(Refusal::WrongEngine);
        }
        let mut version = engine.state_version(&state.state).map_err(|e| Refusal::Engine(e.0))?;
        version.sort_unstable();
        let heads: Vec<(u64, u64)> = snapshot.manifest.heads.iter().map(|h| (h.peer, h.next)).collect();
        if version != heads {
            return Err(Refusal::SnapshotState);
        }
        if snapshot.trust == Trust::Checked && !engine.same_state(&state.state, &heads).map_err(|e| Refusal::Engine(e.0))? {
            return Err(Refusal::SnapshotState);
        }
        Ok(())
    }

    /// Takes a snapshot that passed [`Document::check_manifest`] and [`Document::check_state`]: remembered as the last
    /// checked one; for a newcomer, also the state its history starts from. A newcomer's peers from the snapshot are
    /// pinned to the first device that continues them, the limit of.
    pub fn take_snapshot(&mut self, snapshot: &CheckedSnapshot) -> Checked<()> {
        let manifest = &snapshot.manifest;
        if let Trust::BySnapshot { .. } = snapshot.trust {
            self.base = manifest.covered;
            self.base_heads = manifest.heads.iter().map(|h| (h.peer, (h.next, h.hash))).collect();
            self.mark.applied = self.mark.applied.max(manifest.covered);
            for head in &manifest.heads {
                self.peers.insert(head.peer, Peer { owner: None, next: head.next, last: head.hash });
            }
        }
        self.mark.snapshot_covered = manifest.covered;
        self.mark.snapshot = manifest.hash()?;
        self.versions.know(manifest)?;
        Ok(())
    }

    /// An older snapshot a version may name: its manifest's signature and device, place and epoch
    /// are checked, not its place in the chain — the client does not load it. Named versions show it from now on.
    pub fn know_snapshot(&mut self, snapshot: &Numbered<Manifest>) -> Checked<()> {
        self.known_snapshot(snapshot).map(|_| ())
    }

    /// [`Document::know_snapshot`], and the snapshot's key k_s opened under its epoch: what an older version is opened
    /// with (its blob, then the model's `openSnapshotVersion`). Its author is believed for its history: the client cannot check an old snapshot against edits it no longer has.
    pub fn known_snapshot(&mut self, snapshot: &Numbered<Manifest>) -> Checked<SnapshotKey> {
        let manifest = &snapshot.record;
        if manifest.place != self.place {
            return Err(Refusal::WrongPlace);
        }
        self.directory.signer(&manifest.author, Some(snapshot.seq), |key| manifest.verify(key, &snapshot.signature))?;
        let key = manifest.open_key(self.keys_for(&manifest.epoch, Some(snapshot.seq))?)?;
        self.versions.know(manifest)?;
        Ok(key)
    }

    /// Who wrote a CRDT peer's edits (the first signed edit binds the peer to its account and device);
    /// none for a peer never seen here or known only from a newcomer's snapshot.
    pub fn author_of(&self, peer: u64) -> Option<&Author> {
        self.peers.get(&peer).and_then(|p| p.owner.as_ref())
    }

    /// Where a device's chain of comments stands in what was read: the next number and the last record's hash (0 and
    /// zeros before its first). What the device's next comment continues, unless it has some not yet taken.
    pub fn comment_chain(&self, author: &Author) -> (u64, Hash) {
        self.comments.get(author).copied().unwrap_or((0, [0; 32]))
    }

    /// The edits applied in this opening past the last snapshot the client checked, and their changes' bytes.
    pub fn tail(&self) -> (usize, usize) {
        let past = self.log.iter().filter(|l| l.seq > self.mark.snapshot_covered);
        past.fold((0, 0), |(edits, bytes), l| (edits + 1, bytes + l.bytes))
    }

    /// Whether a device with «Правка» should make a snapshot now: [`SNAPSHOT_EDITS`] edits or [`SNAPSHOT_BYTES`] of tail
    /// since the last one. Counted over what this opening applied; any device may make it, the server takes one.
    pub fn snapshot_due(&self) -> bool {
        let (edits, bytes) = self.tail();
        edits >= SNAPSHOT_EDITS || bytes >= SNAPSHOT_BYTES
    }

    /// The snapshots a move brought here (event 13).
    pub fn carried_versions(&self) -> Vec<CarriedVersion> {
        self.versions.carried().to_vec()
    }

    /// The named versions.
    pub fn versions(&self) -> Vec<NamedVersion> {
        self.versions.named()
    }

    /// Checks a comment record and folds it into its thread: signature and device, place and epoch,
    /// the device's chain `(n, prev)` without equivocation, then the event against the thread.
    pub fn accept_comment(&mut self, comment: &Numbered<Comment>) -> Checked<Accepted> {
        let header = &comment.record.header;
        if header.place != self.place {
            return Err(Refusal::WrongPlace);
        }
        let author = self.directory.signer(&header.author, Some(comment.seq), |key| comment.record.verify(key))?;
        let hash = comment.record.hash()?;
        if self.comments_frozen.contains(&author) {
            return Err(Refusal::CommentEquivocation(header.n));
        }
        if let Some(&known) = self.comments_seen.get(&(author.clone(), header.n)) {
            if known == hash {
                return Ok(Accepted::Repeat);
            }
            self.comments_frozen.insert(author);
            return Err(Refusal::CommentEquivocation(header.n));
        }
        // The last record the device saw of this chain before must be the same one now.
        if self.comments_seen_before.get(&author).is_some_and(|&(next, last)| header.n.saturating_add(1) == next && hash != last) {
            self.comments_frozen.insert(author);
            return Err(Refusal::CommentEquivocation(header.n));
        }
        let (next, last) = self.comments.get(&author).copied().unwrap_or((0, [0; 32]));
        if header.n != next {
            return Err(Refusal::CommentGap { expected: next, got: header.n });
        }
        if header.prev != last {
            return Err(Refusal::CommentPrev);
        }
        let keys = self.keys_for(&header.epoch, Some(comment.seq))?;
        let content = comment.record.open(keys)?;
        // The chain moves on even if the event does not fit: the record is the device's, signed and in order.
        self.comments.insert(author.clone(), (next.saturating_add(1), hash));
        self.comments_seen.insert((author.clone(), header.n), hash);
        self.mark.applied = self.mark.applied.max(comment.seq);
        if content.event.is_version() {
            self.versions.apply(comment.seq, &author.account, &content)?;
        } else {
            self.threads.apply(hash, comment.seq, &author.account, &content)?;
        }
        Ok(Accepted::Applied { author: author.account })
    }

    /// After the comment records are read to the stream's end: every chain reaches at least what the device saw
    /// before, or the server hides the last comments.
    pub fn check_comments(&self) -> Checked<()> {
        for (author, &(next, _)) in &self.comments_seen_before {
            if self.comments_frozen.contains(author) {
                continue;
            }
            if self.comments.get(author).map_or(0, |&(now, _)| now) < next {
                return Err(Refusal::Rollback(Rollback::Comments));
            }
        }
        Ok(())
    }

    /// Checks a presence record: signature and device, place and epoch, newer than the last of its
    /// session; and whether its heads are this client's.
    pub fn check_presence(&mut self, presence: &Presence) -> Checked<Seen> {
        let header = &presence.header;
        if header.place != self.place {
            return Err(Refusal::WrongPlace);
        }
        let account = self.directory.signer(&header.author, None, |key| presence.verify(key))?.account;
        let keys = self.keys_for(&header.epoch, None)?;
        let content = presence.open(keys)?;
        let key = (header.author.clone(), header.session);
        if let Some(last) = self.presence.get_mut(&key) {
            if header.counter < *last {
                return Err(Refusal::PresenceReplayed);
            }
            *last = header.counter.saturating_add(1);
            if let Some(pos) = self.presence_order.iter().position(|k| k == &key) {
                self.presence_order.remove(pos);
            }
            self.presence_order.push_back(key);
        } else {
            let author_count = self.presence.keys().filter(|(a, _)| a == &header.author).count();
            if author_count >= PRESENCE_SESSIONS_PER_AUTHOR
                && let Some(pos) = self.presence_order.iter().position(|(a, _)| a == &header.author)
                && let Some(evicted) = self.presence_order.remove(pos)
            {
                self.presence.remove(&evicted);
            }
            if self.presence.len() >= PRESENCE_MOST
                && let Some(evicted) = self.presence_order.pop_front()
            {
                self.presence.remove(&evicted);
            }
            self.presence.insert(key.clone(), header.counter.saturating_add(1));
            self.presence_order.push_back(key);
        }
        Ok(Seen {
            account,
            device: header.author.device,
            applied: content.applied,
            same_heads: content.heads == heads_digest(&self.heads()),
            selection: content.selection,
        })
    }
}

/// The engine's changes are exactly peer `peer`, counters `[start, end)`, and depend only on what the document has or on
/// earlier counters of the same edit.
fn check_changes(peer: u64, start: u64, end: u64, changes: &[crate::engine::ChangeInfo], engine: &dyn DocEngine) -> Checked<()> {
    let mut sorted: Vec<&crate::engine::ChangeInfo> = changes.iter().collect();
    sorted.sort_by_key(|c| c.start);
    let mut at = start;
    for change in &sorted {
        if change.peer != peer || change.len == 0 || change.start != at {
            return Err(Refusal::ChangesMismatch(peer));
        }
        at = change.start.checked_add(change.len).ok_or(Refusal::ChangesMismatch(peer))?;
    }
    if at != end || sorted.is_empty() {
        return Err(Refusal::ChangesMismatch(peer));
    }
    let mut missing = BTreeSet::new();
    for change in &sorted {
        for dep in &change.deps {
            if dep.peer == peer && dep.counter >= start {
                if dep.counter >= change.start {
                    return Err(Refusal::ChangesMismatch(peer));
                }
            } else if !engine.contains(*dep) {
                missing.insert(*dep);
            }
        }
    }
    if !missing.is_empty() {
        return Err(Refusal::MissingDependencies(missing.into_iter().collect()));
    }
    Ok(())
}
