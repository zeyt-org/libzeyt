// SPDX-License-Identifier: Apache-2.0
//! A document's move to another volume, done by one
//! device, D: it begins the move on the server (the old stream read only), reads the old place whole, and writes the
//! new place as a stream of its own — the binding to the node the storage brought, epoch 1 of the new volume, the
//! content as D's first edits (no history, no other authors), a snapshot, the comments (event 12) and the snapshots
//! still kept (event 13, each in a new blob under a new key) — then commits, and the extension's event is confirmed.
//!
//! Every step looks at what the new place already holds, so a move stopped anywhere (the app closed, the network gone)
//! continues where it stood with another call: nothing is written twice, and the server refuses a second mover.

use std::collections::HashSet;
use std::sync::Arc;

use zeyt_doc::comment::{Carried, CommentContent, Event};

use super::{DocNetCode, DocNetError, DocOutbox, DocStream, NetOut, PAGE_MOST};
use crate::model::DocText;
use crate::sheet::SheetBook;
use crate::{DocAuthor, DocDevice, DocEpochKeys, DocKind, DocNode, DocNumbered, DocRecordKind, DocSession, DocSigner};

/// What the extension of this device gives a move: the members' devices of each volume, its blobs, the event's end.
#[uniffi::export(with_foreign)]
pub trait DocMoveHost: Send + Sync {
    /// The document's devices in `volume`, as `DocSession.open` takes them (`docDevices` of the extension).
    fn devices(&self, volume: Vec<u8>, doc_id: Vec<u8>) -> Result<Vec<DocDevice>, DocNetError>;
    /// Uploads a sealed container to `volume` (`putDocBlob`): its blob id. No room — `Failed { code: Quota }`.
    fn put_blob(&self, volume: Vec<u8>, container: Vec<u8>) -> Result<Vec<u8>, DocNetError>;
    /// A blob of `volume` (`getDocBlob`). The old volume not reachable (a shared folder taken out of «Файлы») —
    /// `Failed { code: Forbidden }`: «подключите папку обратно».
    fn get_blob(&self, volume: Vec<u8>, blob: Vec<u8>) -> Result<Vec<u8>, DocNetError>;
    /// How far the move is: steps done of all.
    fn progress(&self, done: u32, total: u32);
    /// The move is committed: the extension's event «документы перенесены» for this document is confirmed (XPC).
    fn confirm(&self, doc_id: Vec<u8>);
}

/// A document the storage moved (the extension's event, or a node opened in the new volume with no move begun).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DocMoveEvent {
    pub doc_id: Vec<u8>,
    pub from_volume: Vec<u8>,
    pub to_volume: Vec<u8>,
    /// The node in the new volume: the same one (convert) or a new one (a move between volumes). Used only when the
    /// server names none: the binding names the node the server's begin answers (`moveNode` of `moving`).
    pub node: Vec<u8>,
}

/// What a finished move did.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DocMoved {
    /// The new stream's head after the commit.
    pub head: u64,
    /// Comment entries carried (event 12).
    pub comments: u32,
    /// Snapshots carried (event 13).
    pub versions: u32,
    /// Older unnamed snapshots left out for want of room in the new volume: «часть старых версий не перенесена».
    pub versions_left_out: u32,
    /// How the storage moved the node.
    pub kind: super::DocMoveKind,
}

/// The old document's model, of either kind.
enum Model {
    Text(Arc<DocText>),
    Book(Arc<SheetBook>),
}

impl Model {
    fn join(kind: DocKind, peer: u64) -> NetOut<Self> {
        Ok(match kind {
            DocKind::Doc => Model::Text(DocText::join(peer).map_err(model)?),
            DocKind::Sheet => Model::Book(SheetBook::join(peer).map_err(sheet)?),
        })
    }

    fn open(kind: DocKind, state: Vec<u8>, peer: u64) -> NetOut<Self> {
        Ok(match kind {
            DocKind::Doc => Model::Text(DocText::open(state, peer).map_err(model)?),
            DocKind::Sheet => Model::Book(SheetBook::open(state, peer).map_err(sheet)?),
        })
    }

    fn check_snapshot_state(&self, session: &Arc<DocSession>, id: Vec<u8>, plain: Vec<u8>) -> NetOut<()> {
        match self {
            Model::Text(t) => t.check_snapshot_state(session.clone(), id, plain)?,
            Model::Book(b) => b.check_snapshot_state(session.clone(), id, plain)?,
        }
        Ok(())
    }

    fn accept(&self, session: &Arc<DocSession>, r: &crate::DocStreamRecord) -> NetOut<()> {
        let (h, b, s) = (r.header.clone(), r.body.clone(), r.signature.clone());
        match self {
            Model::Text(t) => t.accept_update(session.clone(), r.seq, h, b, s)?,
            Model::Book(m) => m.accept_update(session.clone(), r.seq, h, b, s)?,
        };
        Ok(())
    }

    /// The content now as a new document of `peer`: no history, no other author.
    fn copy(&self, peer: u64) -> NetOut<Self> {
        Ok(match self {
            Model::Text(t) => {
                let state = t.open_version(t.version()).map_err(model)?.save_copy(peer).map_err(model)?;
                Model::Text(DocText::create_from(state, peer).map_err(model)?)
            }
            Model::Book(b) => {
                let state = b.open_version(b.version()).map_err(sheet)?.save_copy(peer).map_err(sheet)?;
                Model::Book(SheetBook::create_from(state, peer).map_err(sheet)?)
            }
        })
    }

    /// The uploaded pictures the content names, each blob once (a book has none).
    fn picture_blobs(&self) -> Vec<Vec<u8>> {
        let ids: std::collections::BTreeSet<Vec<u8>> = match self {
            Model::Text(t) => t.images().into_iter().filter_map(|i| super::doc_image_blob_id(i.image)).collect(),
            Model::Book(_) => Default::default(),
        };
        ids.into_iter().collect()
    }

    fn take_outgoing(&self) -> NetOut<Vec<crate::model::DocOutgoing>> {
        match self {
            Model::Text(t) => t.take_outgoing().map_err(model),
            Model::Book(b) => b.take_outgoing().map_err(sheet),
        }
    }

    fn snapshot_state(&self, session: &Arc<DocSession>) -> NetOut<Vec<u8>> {
        match self {
            Model::Text(t) => t.snapshot_state(session.clone()).map_err(model),
            // A book read back from its stream holds exactly what the stream accepted.
            Model::Book(b) => b.state().map_err(sheet),
        }
    }
}

fn model(e: crate::model::DocModelError) -> DocNetError {
    DocNetError::invalid(format!("document: {e}"))
}

fn sheet(e: crate::sheet::SheetModelError) -> DocNetError {
    DocNetError::invalid(format!("book: {e}"))
}

fn kind_of(kind: &str) -> NetOut<DocKind> {
    match kind {
        "doc" => Ok(DocKind::Doc),
        "sheet" => Ok(DocKind::Sheet),
        _ => Err(DocNetError::invalid("document kind")),
    }
}

fn random16() -> NetOut<Vec<u8>> {
    let seed = zeyt_drive::ContentKey::generate().map_err(|_| DocNetError::invalid("random"))?;
    Ok(zeyt_doc::sha256(&[seed.as_bytes()])[..16].to_vec())
}

fn random_peer() -> NetOut<u64> {
    let bytes = random16()?;
    Ok(u64::from_be_bytes(bytes[..8].try_into().unwrap_or([1; 8])) | 1)
}

/// Opens a session of one place from what its server describes, its epochs' keys from the extension.
fn open_place(
    stream: &DocStream,
    described: &super::DocDescription,
    volume: &[u8],
    doc_id: &[u8],
    keys: &dyn DocEpochKeys,
    host: &dyn DocMoveHost,
) -> NetOut<(Arc<DocSession>, DocKind)> {
    let kind = kind_of(&described.kind)?;
    let node = DocNode { volume: volume.to_vec(), node: described.node.clone(), kind, doc_id: doc_id.to_vec() };
    let bindings = described.bindings.iter().map(|b| DocNumbered { seq: b.seq, bytes: b.record.clone(), signature: b.signature.clone() }).collect();
    let session = DocSession::open(node, bindings, host.devices(volume.to_vec(), doc_id.to_vec())?, vec![], 1)?;
    for e in &described.epochs {
        let key = keys.open_doc_epoch(volume.to_vec(), e.record.clone(), e.signature.clone())?;
        session.add_epoch_key(DocNumbered { seq: e.seq, bytes: e.record.clone(), signature: e.signature.clone() }, key)?;
    }
    let _ = stream;
    Ok((session, kind))
}

/// Reads a place whole into a model: from its last snapshot (a newcomer's way) and the edits after it, and every
/// comment from the stream's start.
fn read_place(
    stream: &DocStream,
    described: &super::DocDescription,
    session: &Arc<DocSession>,
    kind: DocKind,
    volume: &[u8],
    host: &dyn DocMoveHost,
) -> NetOut<Model> {
    let peer = random_peer()?;
    let (model, mut after) = match &described.snapshot {
        Some(snap) => {
            let checked = session.check_snapshot(DocNumbered { seq: snap.seq, bytes: snap.manifest.clone(), signature: snap.signature.clone() }, true)?;
            let container = host.get_blob(volume.to_vec(), checked.blob.clone())?;
            let plain = super::doc_snapshot_unpack(container, checked.snapshot_key.clone())?.state;
            let joined = Model::join(kind, peer)?;
            joined.check_snapshot_state(session, checked.snapshot_id.clone(), plain.clone())?;
            session.take_snapshot(checked.snapshot_id)?;
            (Model::open(kind, crate::doc_snapshot_model_state(plain)?, peer)?, checked.covered)
        }
        None => (Model::join(kind, peer)?, 0),
    };
    while after < described.head {
        let page = stream.records(after, PAGE_MOST)?;
        let Some(last) = page.records.last().map(|r| r.seq) else { break };
        for r in &page.records {
            if r.kind == DocRecordKind::Update {
                model.accept(session, r)?;
            }
        }
        after = last;
    }
    stream.catch_up_comments(session.clone(), described.head)?;
    Ok(model)
}

/// Signs and posts one comment content of D's on the new place, next in D's chain there.
fn post_content(
    stream: &DocStream,
    session: &Arc<DocSession>,
    signer: &dyn DocSigner,
    author: &DocAuthor,
    content: &CommentContent,
) -> NetOut<()> {
    let (n, prev) = session.comment_chain(author)?;
    let sealed = session.seal_content(author.clone(), n, prev, content)?;
    let signature = signer.sign(vec![sealed.to_sign.clone()])?.into_iter().next().ok_or_else(|| DocNetError::failed(DocNetCode::Signer, "no signature"))?;
    let posted = stream.post_comment(sealed.header.clone(), sealed.body.clone(), signature.clone())?;
    // D's own record, taken by its session at once: the chain moves on, the fold shows it.
    session.accept_comment(posted.seq, sealed.header, sealed.body, signature)?;
    Ok(())
}

/// A carried comment entry, as both places name it: thread, author, time, text, whether it is of a file.
type EntryKey = (Vec<u8>, String, Option<i64>, String, bool);

/// The documents a move runs for in this process: a second call for the same one waits its turn by refusing (`moving`),
/// so two calls at once never both write the content (found by the fuzz: the text came twice).
static RUNNING: std::sync::Mutex<Vec<Vec<u8>>> = std::sync::Mutex::new(Vec::new());

struct Running(Vec<u8>);

impl Running {
    fn take(doc: &[u8]) -> NetOut<Self> {
        let mut running = RUNNING.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if running.iter().any(|d| d.as_slice() == doc) {
            return Err(DocNetError::failed(DocNetCode::Moving, "a move of this document already runs on this device"));
        }
        running.push(doc.to_vec());
        Ok(Self(doc.to_vec()))
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        RUNNING.lock().unwrap_or_else(std::sync::PoisonError::into_inner).retain(|d| d != &self.0);
    }
}

/// Moves one document (see the module). Call it again after any failure: it continues. `author` is this device;
/// `signer` signs for the NEW volume (every record the move writes is the new place's); `keys` open and seal epochs of
/// both volumes by the volume they are given.
#[uniffi::export]
#[allow(clippy::too_many_arguments)]
pub fn doc_move(
    base: String,
    token: String,
    event: DocMoveEvent,
    author: DocAuthor,
    outbox: Arc<DocOutbox>,
    signer: Arc<dyn DocSigner>,
    keys: Arc<dyn DocEpochKeys>,
    host: Arc<dyn DocMoveHost>,
) -> NetOut<DocMoved> {
    let (from, to, doc) = (event.from_volume.clone(), event.to_volume.clone(), event.doc_id.clone());
    let _running = Running::take(&doc)?;
    let old = DocStream::new(base.clone(), token.clone(), from.clone(), doc.clone())?;
    let new = DocStream::new(base, token, to.clone(), doc.clone())?;

    // 1. Begin: the old stream turns read only. Moved already (by this device before a lost answer, or another one):
    //    the event is confirmed and nothing more is done.
    // The binding names the node the storage left there (begin's answer), not the caller's: a device finishing another's
    // move builds its event from what it was told, and only the server knows the node for sure.
    let node = match old.move_begin(to.clone()) {
        Ok(begun) => begun.node.filter(|n| n.len() == 16).unwrap_or_else(|| event.node.clone()),
        Err(DocNetError::Failed { code: DocNetCode::Moved, moved_to: Some(v), move_kind, .. }) if v == to => {
            host.confirm(doc.clone());
            let head = new.describe()?.head;
            let kind = move_kind.unwrap_or(super::DocMoveKind::MoveBetween);
            return Ok(DocMoved { head, comments: 0, versions: 0, versions_left_out: 0, kind });
        }
        Err(e) => return Err(e),
    };

    // 2. The old place, whole.
    let old_described = old.describe()?;
    let (old_session, kind) = open_place(&old, &old_described, &from, &doc, keys.as_ref(), host.as_ref())?;
    let old_model = read_place(&old, &old_described, &old_session, kind, &from, host.as_ref())?;
    let old_threads = old_session.threads();
    let mut snapshots = old.snapshots()?;
    // Every snapshot still kept, known to the session: a name counts only for a snapshot it knows.
    for snap in &snapshots {
        old_session.know_snapshot(DocNumbered { seq: snap.seq, bytes: snap.manifest.clone(), signature: snap.signature.clone() })?;
    }
    let named: std::collections::HashMap<Vec<u8>, String> =
        old_session.named_versions().into_iter().map(|v| (v.snapshot_id, v.name)).collect();
    // Named first, then the unnamed from the newest to the oldest (the order for want of room).
    snapshots.sort_by_key(|s| (!named.contains_key(&s.id), std::cmp::Reverse(s.at)));
    let pictures = old_model.picture_blobs();
    let total = 3 + pictures.len() as u32 + old_threads.iter().map(|t| t.entries.iter().filter(|e| !e.deleted).count() as u32).sum::<u32>() + snapshots.len() as u32;
    let mut done = 0;
    let mut step = |n: u32| {
        done += n;
        host.progress(done, total);
    };

    // 3. The new place: binding b = 0 to the node from the event, epoch 1 of the new volume.
    let mut described = match new.describe() {
        Ok(d) => Some(d),
        Err(DocNetError::Failed { code: DocNetCode::NotFound | DocNetCode::Moving | DocNetCode::MovingIn | DocNetCode::MovePending, .. }) => None,
        Err(e) => return Err(e),
    };
    if described.as_ref().is_none_or(|d| d.bindings.is_empty()) {
        let binding = crate::doc_binding_seal(author.clone(), to.clone(), doc.clone(), node.clone(), kind, 0, vec![])?;
        let signature = signer.sign(vec![binding.to_sign])?.into_iter().next().ok_or_else(|| DocNetError::failed(DocNetCode::Signer, "no signature"))?;
        new.post_binding(binding.bytes, signature)?;
        described = Some(new.describe()?);
    }
    if described.as_ref().is_some_and(|d| d.epochs.is_empty()) {
        let epoch = keys.seal_doc_epoch(to.clone(), doc.clone(), 1)?;
        match new.post_epoch(epoch.record, epoch.signature) {
            Ok(_) | Err(DocNetError::Failed { code: DocNetCode::Conflict, .. }) => {}
            Err(e) => return Err(e),
        }
        described = Some(new.describe()?);
    }
    let described = described.ok_or_else(|| DocNetError::invalid("the new place"))?;
    let (new_session, _) = open_place(&new, &described, &to, &doc, keys.as_ref(), host.as_ref())?;
    step(1);

    // 4. The content as D's first edits — unless the new place has them, or they wait in the queue from an earlier try.
    // Records queued by an earlier try may be sealed under an epoch an abort deleted with the new place (found by the
    // fuzz): taken ones leave the queue, the rest are sealed again under the epoch of now.
    if !outbox.pending(to.clone(), doc.clone())?.is_empty() {
        new.reseal(outbox.clone(), new_session.clone(), 0, author.clone())?;
    }
    let had_edits = new.records(0, PAGE_MOST)?.records.iter().any(|r| r.kind == DocRecordKind::Update);
    if !had_edits && outbox.pending(to.clone(), doc.clone())?.is_empty() {
        let copy = old_model.copy(random_peer()?)?;
        outbox.queue_edits(new_session.clone(), copy.take_outgoing()?, author.clone())?;
    }
    new.flush(outbox.clone(), signer.clone())?;
    // What the new place holds, read back: its edits into a reader, its comments and snapshots into the session.
    let reader = Model::join(kind, random_peer()?)?;
    let mut after = 0;
    loop {
        let page = new.records(after, PAGE_MOST)?;
        let Some(last) = page.records.last().map(|r| r.seq) else { break };
        for r in &page.records {
            match r.kind {
                DocRecordKind::Update => reader.accept(&new_session, r)?,
                DocRecordKind::Comment => {
                    // Already taken when D posted it in this run; an earlier run's — taken now.
                    let _ = new_session.accept_comment_at(r.seq, r.at, r.header.clone(), r.body.clone(), r.signature.clone());
                }
                DocRecordKind::Snapshot => {
                    let checked = new_session.check_snapshot(DocNumbered { seq: r.seq, bytes: r.body.clone(), signature: r.signature.clone() }, false)?;
                    new_session.take_snapshot(checked.snapshot_id)?;
                }
                _ => {}
            }
        }
        after = last;
    }
    step(1);

    // 4b. Pictures: each one the content names goes to the new volume as it is — the same container,
    //     the same id, so the text's references stay — and is named there; the old ones are let go at the commit.
    //     Named already (an earlier try) — skipped; one the old volume no longer has was missing there too.
    let named_pictures: HashSet<Vec<u8>> = new.images()?.into_iter().map(|i| i.blob).collect();
    for id in &pictures {
        if !named_pictures.contains(id) {
            match host.get_blob(from.clone(), id.clone()) {
                Ok(container) => {
                    if host.put_blob(to.clone(), container)? != *id {
                        return Err(DocNetError::invalid("a picture's blob came back under another id"));
                    }
                    new.name_image(id.clone())?;
                }
                Err(DocNetError::Failed { code: DocNetCode::NotFound, .. }) => {}
                Err(e) => return Err(e),
            }
        }
        step(1);
    }

    // 5. A snapshot of the new place (the commit needs one): exactly what its stream holds.
    if new_session.last_snapshot().is_empty() {
        let (id, blob) = (random16()?, random16()?);
        let state = reader.snapshot_state(&new_session)?;
        let sealed = new_session.seal_snapshot(author.clone(), id, blob.clone(), vec![], state)?;
        let container = super::doc_snapshot_pack(blob, sealed.snapshot_key.clone(), sealed.state_plain.clone())?;
        host.put_blob(to.clone(), container)?;
        let signature = signer.sign(vec![sealed.manifest.to_sign.clone()])?.into_iter().next().ok_or_else(|| DocNetError::failed(DocNetCode::Signer, "no signature"))?;
        let posted = new.post_snapshot(sealed.manifest.bytes.clone(), signature.clone())?;
        new_session.take_own_snapshot(posted.seq, sealed.manifest.bytes, signature)?;
    }
    step(1);

    // 6. Comments: each entry still there (not deleted) as event 12, in thread order; the thread's resolved state on
    //    its last entry. Entries the new place has (an earlier try) are skipped.
    // A comment of an imported file goes as one again (event 14): the file's name and date stay, the mover writes it.
    // Its key there and here: the file's name and date, not the writer and the server's time.
    let key = |thread: &[u8], e: &crate::DocEntry| match &e.from_file {
        Some(f) => (thread.to_vec(), f.author.clone(), f.at, e.text.clone(), true),
        None => (thread.to_vec(), e.author.clone(), e.at, e.text.clone(), false),
    };
    let have: HashSet<EntryKey> = new_session
        .threads()
        .into_iter()
        .flat_map(|t| t.entries.iter().filter(|e| e.carried_by.is_some() || e.from_file.is_some()).map(|e| key(&t.id, e)).collect::<Vec<_>>())
        .collect();
    let mut comments = 0;
    for thread in &old_threads {
        let live: Vec<_> = thread.entries.iter().filter(|e| !e.deleted).collect();
        for (i, entry) in live.iter().enumerate() {
            if !have.contains(&key(&thread.id, entry)) {
                let resolved = i + 1 == live.len() && thread.resolved;
                let (event, written_by, at, edited) = match &entry.from_file {
                    Some(f) => (Event::FromFile, f.author.clone(), f.at, false),
                    None => (Event::Carried, entry.author.clone(), entry.at, entry.edited),
                };
                let content = CommentContent {
                    thread: thread.id.as_slice().try_into().map_err(|_| DocNetError::invalid("thread"))?,
                    event,
                    target: [0; 32],
                    text: entry.text.clone(),
                    mentions: vec![],
                    carried: Some(Carried {
                        author: written_by,
                        at: at.unwrap_or(0).max(0) as u64,
                        resolved,
                        edited,
                        blob: [0; 16],
                        key: [0; 32],
                        superseded_at: 0,
                    }),
                };
                post_content(&new, &new_session, signer.as_ref(), &author, &content)?;
            }
            comments += 1;
            step(1);
        }
    }

    // 7. Snapshots still kept there, as event 13: each state sealed anew in a new blob of the new volume. No room — the
    //    rest of the unnamed ones are left out, the move goes on.
    // A carried version names its snapshot there by id (the event's thread): unique, unlike its name and second.
    let have_versions: HashSet<Vec<u8>> = new_session.carried_versions().into_iter().map(|v| v.id).collect();
    let (mut versions, mut left_out) = (0, 0);
    let mut room = true;
    for snap in &snapshots {
        let name = named.get(&snap.id).cloned().unwrap_or_default();
        if have_versions.contains(&snap.id) {
            versions += 1;
            step(1);
            continue;
        }
        if !room && !named.contains_key(&snap.id) {
            left_out += 1;
            step(1);
            continue;
        }
        let known = old_session.known_snapshot(DocNumbered { seq: snap.seq, bytes: snap.manifest.clone(), signature: snap.signature.clone() })?;
        let container = host.get_blob(from.clone(), snap.blob.clone())?;
        let plain = super::doc_snapshot_unpack(container, known.snapshot_key)?.state;
        let key = zeyt_drive::ContentKey::generate().map_err(|_| DocNetError::invalid("key"))?;
        let blob = random16()?;
        let sealed = super::doc_snapshot_pack(blob.clone(), key.as_bytes().to_vec(), plain)?;
        match host.put_blob(to.clone(), sealed) {
            Ok(_) => {}
            Err(DocNetError::Failed { code: DocNetCode::Quota, .. }) => {
                room = false;
                left_out += 1;
                step(1);
                continue;
            }
            Err(e) => return Err(e),
        }
        let content = CommentContent {
            thread: snap.id.as_slice().try_into().map_err(|_| DocNetError::invalid("snapshot id"))?,
            event: Event::CarriedVersion,
            target: [0; 32],
            text: name.clone(),
            mentions: vec![],
            carried: Some(Carried {
                author: known.author.clone(),
                at: snap.at.max(0) as u64,
                resolved: false,
                edited: false,
                blob: blob.as_slice().try_into().map_err(|_| DocNetError::invalid("blob"))?,
                key: *key.as_bytes(),
                superseded_at: snap.superseded_at.unwrap_or(0).max(0) as u64,
            }),
        };
        post_content(&new, &new_session, signer.as_ref(), &author, &content)?;
            // The blob's retention by its original date, or kept as a named version: without it an unnamed one would go 30
        // days after its upload. A server without the route refuses the move here, by its code.
        new.move_carried(blob, snap.superseded_at.unwrap_or(0).max(0) as u64, !name.is_empty())?;
        versions += 1;
        step(1);
    }

    // 8. Commit, then the extension's event is confirmed.
    let committed = new.move_commit(from, old_described.head)?;
    // What was left out stays on this device past a restart, for the screen's line.
    outbox.save_moved_note(&to, &doc, left_out)?;
    host.confirm(doc);
    Ok(DocMoved { head: committed.head, comments, versions, versions_left_out: left_out, kind: committed.kind })
}


/// Opening a document on its new place (the storage moved its node) when the place answers `movePending`: no device has
/// begun moving its stream — the storage's event may never have reached one (a document the moving device did not
/// know of). This device moves it now, with the same arguments and rules as `docMove`, from what the server says: the
/// old volume (`moveFrom`), the node there (`moveNode`). `volume` and `docId` are the new place's.
/// Answers: the move done; none — the place is not pending (live, or moved: open it as usual). A move another device
/// already runs comes back as its code (`moving`, `movingIn`): the screen waits, and «Закончить перенос» stays a
/// person's choice after a day — nothing is stopped from here. No «Правки» in both volumes — `forbidden`, waits.
/// Again on every opening: it does nothing twice (one move per document on the server and in this process).
#[uniffi::export]
#[allow(clippy::too_many_arguments)]
pub fn doc_open_move_pending(
    base: String,
    token: String,
    volume: Vec<u8>,
    doc_id: Vec<u8>,
    author: DocAuthor,
    outbox: Arc<DocOutbox>,
    signer: Arc<dyn DocSigner>,
    keys: Arc<dyn DocEpochKeys>,
    host: Arc<dyn DocMoveHost>,
) -> NetOut<Option<DocMoved>> {
    let place = DocStream::new(base.clone(), token.clone(), volume.clone(), doc_id.clone())?;
    match place.describe() {
        Err(DocNetError::Failed { code: DocNetCode::MovePending, move_from: Some(from), move_node: Some(node), .. }) => {
            let event = DocMoveEvent { doc_id, from_volume: from, to_volume: volume, node };
            doc_move(base, token, event, author, outbox, signer, keys, host).map(Some)
        }
        Ok(_) | Err(DocNetError::Failed { code: DocNetCode::Moved, .. }) => Ok(None),
        Err(e) => Err(e),
    }
}

/// «Закончить перенос»: a move another device began and left (more than a day without a step, or its device removed) is
/// finished by this one — its move is stopped (`docMoveAbort`: the new place it wrote goes), this device begins it again
/// and carries it to the end (`docMove`). Repeatable like `docMove`: a move this device already runs is continued, never
/// stopped. The mover's unsent edits stay in its own queue: on its return they meet `moved`, and its device keeps them as
/// a copy «{имя} (изменения без сети)». Not yet allowed (the mover is still within its day) — `forbidden` from the abort.
#[uniffi::export]
#[allow(clippy::too_many_arguments)]
pub fn doc_move_take_over(
    base: String,
    token: String,
    event: DocMoveEvent,
    author: DocAuthor,
    outbox: Arc<DocOutbox>,
    signer: Arc<dyn DocSigner>,
    keys: Arc<dyn DocEpochKeys>,
    host: Arc<dyn DocMoveHost>,
) -> NetOut<DocMoved> {
    match doc_move(base.clone(), token.clone(), event.clone(), author.clone(), outbox.clone(), signer.clone(), keys.clone(), host.clone()) {
        // The server's `moving` (it names the mover): another device holds the move. This device's own call already
        // running is refused here by the process (no mover named) and is left alone.
        Err(DocNetError::Failed { code: DocNetCode::Moving, moving_by: Some(_), .. }) => {
            match doc_move_abort(base.clone(), token.clone(), event.doc_id.clone(), event.from_volume.clone()) {
                // Stopped now, or by someone else since (not moving any more): begun again here either way.
                Ok(()) | Err(DocNetError::Failed { code: DocNetCode::Conflict, .. }) => {}
                Err(e) => return Err(e),
            }
            doc_move(base, token, event, author, outbox, signer, keys, host)
        }
        other => other,
    }
}

/// Stops a move begun from `from_volume` — the step `docMoveTakeOver` takes (no «Вернуть на место» since 05.12): the
/// new place is deleted, the old stream is written again, and the storage's row stays `pending`. Who may: the mover,
/// the owner and «Управление» of the old volume at any time; «Правка» after 24 hours without a step of the mover, or at
/// once when its device is removed. Otherwise `forbidden`; no move under way — `conflict` (`not_moving`); a repeat — done.
#[uniffi::export]
pub fn doc_move_abort(base: String, token: String, doc_id: Vec<u8>, from_volume: Vec<u8>) -> NetOut<()> {
    DocStream::new(base, token, from_volume, doc_id)?.move_abort()
}
