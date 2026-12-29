// SPDX-License-Identifier: Apache-2.0
//! This device's records the server has not taken yet: edits and comment events, sealed and signed, in the order they
//! were made, in a SQLCipher file of the app's own (not the storage's: that one lives in the File Provider extension's
//! process). The key is 32 random bytes the app keeps in the Keychain or Keystore; on sign-out the app wipes the file
//! ([`doc_outbox_wipe`]) and the key, as the other caches of an account.
//!
//! What was made goes in before it is sent, so a record is never lost to a crash or a closed app; it leaves only when
//! the server took it. Each keeps what it was sealed from (the edit's changes, the comment's event): under a new epoch
//! the record is sealed again from it ([`super::DocStream::reseal`]) — only a record the server never took: the ones
//! it did take, whatever their answer, are found in the stream and leave the queue first.
//!
//! Beside the queue it keeps each document's mark: what the device saw, for the next opening's checks.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};

use super::{DocNetError, NetOut};
use crate::{DocAuthor, DocCommentEvent, DocEvent, DocSealed, DocSession};

/// Records signed in one call of the signer, at most.
const SIGN_BATCH: usize = 64;

/// A queued row as `reseal` reads it: id, kind, peer, n, len, prev, hash, source.
type Queued = (i64, i64, i64, i64, i64, Vec<u8>, Vec<u8>, Vec<u8>);

/// What a queued record is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum DocPendingKind {
    Update,
    Comment,
    /// A new document's binding `b = 0`, made without a network (signed already).
    Binding,
    /// A new document's epoch 1, sealed by the extension without a network (signed already).
    Epoch,
}

/// A queued record.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DocPendingRecord {
    /// Its place in the queue.
    pub id: i64,
    pub kind: DocPendingKind,
    /// The CRDT peer of an edit; zero for a comment.
    pub peer: u64,
    /// The edit's first counter, or the comment's number in this device's chain.
    pub n: u64,
    pub header: Vec<u8>,
    pub body: Vec<u8>,
    pub signature: Vec<u8>,
    /// SHA(header | body).
    pub hash: Vec<u8>,
}

/// A document's local copy: the model's state and the CRDT peer this device writes it as (its counters go on).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DocLocalCopy {
    pub state: Vec<u8>,
    pub peer: u64,
}

/// A document's place: its volume and id.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DocPlace {
    pub volume: Vec<u8>,
    pub doc_id: Vec<u8>,
}

/// What the device kept of a document between openings.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DocKept {
    /// `DocSession.mark()`, for `DocSession.open`.
    pub mark: Vec<u8>,
    /// For `DocLive.start`.
    pub after: u64,
}

/// A record put in the queue.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DocQueued {
    pub id: i64,
    /// SHA(header | body).
    pub hash: Vec<u8>,
}

/// The queue: one file for all of the account's documents.
#[derive(uniffi::Object)]
pub struct DocOutbox {
    db: Mutex<Connection>,
}

impl std::fmt::Debug for DocOutbox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DocOutbox").finish_non_exhaustive()
    }
}

fn db_error(e: rusqlite::Error) -> DocNetError {
    DocNetError::invalid(format!("outbox: {e}"))
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS pending (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    volume    BLOB NOT NULL,
    doc       BLOB NOT NULL,
    kind      INTEGER NOT NULL,   -- 1 edit, 2 comment, 3 a new document's binding, 4 its epoch 1
    peer      INTEGER NOT NULL,
    n         INTEGER NOT NULL,
    len       INTEGER NOT NULL,
    prev      BLOB NOT NULL,
    header    BLOB NOT NULL,
    body      BLOB NOT NULL,
    signature BLOB NOT NULL,
    hash      BLOB NOT NULL,
    source    BLOB NOT NULL       -- the edit's changes, or the comment's event as JSON
);
CREATE INDEX IF NOT EXISTS pending_doc ON pending (volume, doc, id);
CREATE TABLE IF NOT EXISTS marks (
    volume BLOB NOT NULL,
    doc    BLOB NOT NULL,
    mark   BLOB NOT NULL,     -- DocSession.mark(): what the device saw, for the next opening's checks
    after  INTEGER NOT NULL,  -- the stream's number the device applied up to: where live starts next time
    PRIMARY KEY (volume, doc)
);
DROP TABLE IF EXISTS copies;
CREATE TABLE IF NOT EXISTS local_copies (
    volume BLOB NOT NULL,
    doc    BLOB NOT NULL,
    state  BLOB NOT NULL,     -- the model's state as this device has it (DocText/SheetBook.state()), own unsent edits in
    peer   INTEGER NOT NULL,  -- the CRDT peer this device writes the document as: its counters go on from the state
    PRIMARY KEY (volume, doc)
);
CREATE TABLE IF NOT EXISTS views (
    volume BLOB NOT NULL,
    doc    BLOB NOT NULL,
    view   BLOB NOT NULL,     -- the view's id (16 bytes)
    bytes  BLOB NOT NULL,     -- SheetBook.personalView(): 1 | doc_id | view_id | the filters (API.md T5)
    PRIMARY KEY (volume, doc, view)
);
CREATE TABLE IF NOT EXISTS moved_notes (
    volume BLOB NOT NULL,     -- the new volume of a document this device moved
    doc    BLOB NOT NULL,
    versions_left_out INTEGER NOT NULL,  -- DocMoved.versionsLeftOut: «Часть старых версий не перемещена» (UX §14.9 п. 5)
    PRIMARY KEY (volume, doc)
);
PRAGMA user_version = 1;
";

/// The most a personal view takes here: far past any the book makes (200 sheets of filters), short of filling the
/// base by mistake.
const VIEW_MOST: usize = 16 * 1024 * 1024;

#[uniffi::export]
impl DocOutbox {
    /// Opens (or makes) the queue at `path` with its 32-byte key.
    #[uniffi::constructor]
    pub fn open(path: String, key: Vec<u8>) -> NetOut<Arc<Self>> {
        if key.len() != 32 {
            return Err(DocNetError::invalid("outbox key"));
        }
        let db = Connection::open(&path).map_err(db_error)?;
        let mut hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
        let mut pragma = format!("PRAGMA key = \"x'{hex}'\";");
        let keyed = db.execute_batch(&pragma);
        // Scrub the hex key material from heap strings in place immediately after handing it to SQLCipher.
        hex.replace_range(.., &"0".repeat(hex.len()));
        pragma.replace_range(.., &"0".repeat(pragma.len()));
        std::hint::black_box((&hex, &pragma));
        keyed.map_err(db_error)?;
        #[cfg(any(target_vendor = "apple", windows, target_os = "android"))]
        {
            let cipher: String = db
                .query_row("PRAGMA cipher_version;", [], |r| r.get(0))
                .map_err(|_| DocNetError::invalid("SQLCipher is not active"))?;
            if cipher.trim().is_empty() {
                return Err(DocNetError::invalid("SQLCipher is not active"));
            }
        }
        // SQLite's temporary tables and sorts stay in memory, and deleted rows are overwritten in place.
        db.execute_batch("PRAGMA temp_store = MEMORY; PRAGMA secure_delete = ON;").map_err(db_error)?;
        // A wrong key shows on the first read.
        db.query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get::<_, i64>(0)).map_err(db_error)?;
        db.execute_batch(SCHEMA).map_err(db_error)?;
        Ok(Arc::new(Self { db: Mutex::new(db) }))
    }

    /// Every document with records still in the queue, the longest waiting first: what `docFlushAll` sends, so an edit
    /// made without a network reaches the co-authors even if the document is not opened here again.
    pub fn documents_with_pending(&self) -> NetOut<Vec<DocPlace>> {
        let db = self.lock();
        let mut query = db.prepare("SELECT volume, doc FROM pending GROUP BY volume, doc ORDER BY min(id)").map_err(db_error)?;
        let rows = query
            .query_map([], |r| Ok(DocPlace { volume: r.get(0)?, doc_id: r.get(1)? }))
            .map_err(db_error)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(db_error)?;
        Ok(rows)
    }

    /// A document's queued records, in order.
    pub fn pending(&self, volume: Vec<u8>, doc_id: Vec<u8>) -> NetOut<Vec<DocPendingRecord>> {
        let db = self.lock();
        let mut query = db
            .prepare("SELECT id, kind, peer, n, header, body, signature, hash FROM pending WHERE volume = ?1 AND doc = ?2 ORDER BY id")
            .map_err(db_error)?;
        let rows = query
            .query_map(params![volume, doc_id], |r| {
                Ok(DocPendingRecord {
                    id: r.get(0)?,
                    kind: match r.get::<_, i64>(1)? {
                        1 => DocPendingKind::Update,
                        3 => DocPendingKind::Binding,
                        4 => DocPendingKind::Epoch,
                        _ => DocPendingKind::Comment,
                    },
                    peer: r.get::<_, i64>(2)? as u64,
                    n: r.get::<_, i64>(3)? as u64,
                    header: r.get(4)?,
                    body: r.get(5)?,
                    signature: r.get(6)?,
                    hash: r.get(7)?,
                })
            })
            .map_err(db_error)?;
        rows.collect::<Result<_, _>>().map_err(db_error)
    }

    /// The server took it.
    pub fn remove(&self, id: i64) -> NetOut<()> {
        self.lock().execute("DELETE FROM pending WHERE id = ?1", params![id]).map_err(db_error)?;
        Ok(())
    }

    /// Seals this device's new edits (`DocText.takeOutgoing`, `SheetBook.takeOutgoing`) and queues them unsigned
    /// (signed in a batch at `flush`, by the storage extension through `DocSigner`), each
    /// continuing its peer's chain: after the peer's last queued edit, or after what the session applied of it. An edit
    /// that does not start where its peer's chain stands is refused before anything is queued. Returns the queue ids.
    pub fn queue_edits(
        &self,
        session: Arc<DocSession>,
        outgoing: Vec<crate::DocOutgoing>,
        author: DocAuthor,
    ) -> NetOut<Vec<i64>> {
        let place = session.place();
        let (volume, doc) = (place.volume.to_vec(), place.doc_id.to_vec());
        let mut ids = Vec::with_capacity(outgoing.len());
        for edit in outgoing {
            let last: Option<(i64, i64, Vec<u8>)> = self
                .lock()
                .query_row(
                    "SELECT n, len, hash FROM pending WHERE volume = ?1 AND doc = ?2 AND kind = 1 AND peer = ?3 ORDER BY id DESC LIMIT 1",
                    params![volume, doc, edit.peer as i64],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()
                .map_err(db_error)?;
            let (next, prev) = match last {
                Some((n, len, hash)) => ((n + len) as u64, hash),
                None => session.peer_head(edit.peer).unwrap_or((0, Vec::new())),
            };
            if edit.n != next {
                return Err(DocNetError::invalid(format!("edit of peer {} at {} where its chain stands at {next}", edit.peer, edit.n)));
            }
            let sealed = unsigned_sealed(session.seal_update(author.clone(), edit.peer, edit.n, edit.len, prev.clone(), edit.changes.clone())?);
            ids.push(self.add_update(volume.clone(), doc.clone(), edit.peer, edit.n, edit.len, prev, edit.changes, sealed)?);
        }
        Ok(ids)
    }

    /// Seals a comment event of this device and queues it, continuing the device's chain of comments: after its last
    /// queued one, or after what the session read of it. Returns the queue id and the record's hash (an edit or delete
    /// of this entry later names it).
    pub fn queue_comment(&self, session: Arc<DocSession>, event: DocCommentEvent, author: DocAuthor) -> NetOut<DocQueued> {
        let place = session.place();
        let (volume, doc) = (place.volume.to_vec(), place.doc_id.to_vec());
        let last: Option<(i64, Vec<u8>)> = self
            .lock()
            .query_row(
                "SELECT n, hash FROM pending WHERE volume = ?1 AND doc = ?2 AND kind = 2 ORDER BY id DESC LIMIT 1",
                params![volume, doc],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(db_error)?;
        let (n, prev) = match last {
            Some((n, hash)) => ((n + 1) as u64, hash),
            None => session.comment_chain(&author)?,
        };
        let sealed = unsigned_sealed(session.seal_comment(author, n, prev.clone(), event.clone())?);
        let hash = sealed.hash.clone();
        let id = self.add_comment(volume, doc, n, prev, event, sealed)?;
        Ok(DocQueued { id, hash })
    }

    /// Keeps what the device saw of a document (`DocSession.mark()`) and the number it applied up to, until the next
    /// opening: encrypted, as the queue. Save it after applying records and on closing.
    pub fn save_mark(&self, volume: Vec<u8>, doc_id: Vec<u8>, mark: Vec<u8>, after: u64) -> NetOut<()> {
        // Never past a record the session refused for now (an unknown device, a gap, a newer format): the next opening
        // reads it again, whatever the screen asked.
        let held = crate::held_mark(&mark).1;
        let after = if held > 0 { after.min(held - 1) } else { after };
        self.lock()
            .execute(
                "INSERT INTO marks (volume, doc, mark, after) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT (volume, doc) DO UPDATE SET mark = excluded.mark, after = excluded.after",
                params![volume, doc_id, mark, after as i64],
            )
            .map_err(db_error)?;
        Ok(())
    }

    /// What [`DocOutbox::save_mark`] kept, if the document was opened here before.
    pub fn mark(&self, volume: Vec<u8>, doc_id: Vec<u8>) -> NetOut<Option<DocKept>> {
        self.lock()
            .query_row("SELECT mark, after FROM marks WHERE volume = ?1 AND doc = ?2", params![volume, doc_id], |r| {
                Ok(DocKept { mark: r.get(0)?, after: r.get::<_, i64>(1)? as u64 })
            })
            .optional()
            .map_err(db_error)
    }

    /// Keeps this person's view of a table (`SheetBook.personalView`: the filters, with the texts of cells in them) on
    /// this device only, encrypted with the queue, in place of the one kept before. The bytes
    /// must name this document and view: the object is ready to move as it is to the storage's `appdata/tables`.
    pub fn save_personal_view(&self, volume: Vec<u8>, doc_id: Vec<u8>, view_id: Vec<u8>, view: Vec<u8>) -> NetOut<()> {
        if doc_id.len() != 16 || view_id.len() != 16 {
            return Err(DocNetError::invalid("personal view ids"));
        }
        if view.len() > VIEW_MOST || view.len() < 33 || view[0] != 1 || view[1..17] != doc_id[..] || view[17..33] != view_id[..] {
            return Err(DocNetError::invalid("personal view of another document or view"));
        }
        self.lock()
            .execute(
                "INSERT INTO views (volume, doc, view, bytes) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT (volume, doc, view) DO UPDATE SET bytes = excluded.bytes",
                params![volume, doc_id, view_id, view],
            )
            .map_err(db_error)?;
        Ok(())
    }

    /// Keeps a document's local copy — the model's `state` with this device's own edits — encrypted with the queue, in place of the one kept before: never in a file of its own. Opened next time with
    /// `DocText.open(state:)` / `SheetBook.open(state:)`.
    pub fn save_local_copy(&self, volume: Vec<u8>, doc_id: Vec<u8>, copy: DocLocalCopy) -> NetOut<()> {
        if copy.state.len() > zeyt_doc_model::MAX_STATE {
            return Err(DocNetError::invalid("local copy size"));
        }
        self.lock()
            .execute(
                "INSERT INTO local_copies (volume, doc, state, peer) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT (volume, doc) DO UPDATE SET state = excluded.state, peer = excluded.peer",
                params![volume, doc_id, copy.state, copy.peer as i64],
            )
            .map_err(db_error)?;
        Ok(())
    }

    /// The local copy [`DocOutbox::save_local_copy`] kept, if any: open it with `DocText.open(state:, peer:)`.
    pub fn local_copy(&self, volume: Vec<u8>, doc_id: Vec<u8>) -> NetOut<Option<DocLocalCopy>> {
        self.lock()
            .query_row("SELECT state, peer FROM local_copies WHERE volume = ?1 AND doc = ?2", params![volume, doc_id], |r| {
                Ok(DocLocalCopy { state: r.get(0)?, peer: r.get::<_, i64>(1)? as u64 })
            })
            .optional()
            .map_err(db_error)
    }

    /// What this device's move of the document left out: the number of older unnamed versions not
    /// moved for want of room, kept by `docMove` at its commit; 0 — nothing, or not moved by this device. By the new
    /// volume. Survives a restart; `forget` and `docOutboxWipe` drop it.
    pub fn moved_note(&self, volume: Vec<u8>, doc_id: Vec<u8>) -> NetOut<u32> {
        let left: Option<i64> = self
            .lock()
            .query_row("SELECT versions_left_out FROM moved_notes WHERE volume = ?1 AND doc = ?2", params![volume, doc_id], |r| r.get(0))
            .optional()
            .map_err(db_error)?;
        Ok(left.map_or(0, |n| u32::try_from(n).unwrap_or(u32::MAX)))
    }

    /// The view [`DocOutbox::save_personal_view`] kept, for `SheetBook.setPersonalView` on opening.
    pub fn personal_view(&self, volume: Vec<u8>, doc_id: Vec<u8>, view_id: Vec<u8>) -> NetOut<Option<Vec<u8>>> {
        self.lock()
            .query_row(
                "SELECT bytes FROM views WHERE volume = ?1 AND doc = ?2 AND view = ?3",
                params![volume, doc_id, view_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(db_error)
    }

    /// A document made without a network: its binding `b = 0` to the node and its epoch 1 — sealed by the
    /// extension under the volume's generation it knows, both signed — queued ahead of its edits, which the session
    /// opened from them (`DocSession.open` with the binding as number 1, `addEpochKey` with the epoch as number 2)
    /// seals as usual. `flush` and `docFlushAll` send them first, once the node is on the server. If the server refuses
    /// the epoch (the generation moved on), `changeEpoch` puts a fresh epoch 1 in its place.
    pub fn queue_new_document(
        &self,
        volume: Vec<u8>,
        doc_id: Vec<u8>,
        binding: Vec<u8>,
        binding_signature: Vec<u8>,
        epoch: Vec<u8>,
        epoch_signature: Vec<u8>,
    ) -> NetOut<()> {
        if !self.pending(volume.clone(), doc_id.clone())?.is_empty() {
            return Err(DocNetError::invalid("a new document's queue that is not empty"));
        }
        let db = self.lock();
        for (kind, record, signature) in [(3i64, binding, binding_signature), (4, epoch, epoch_signature)] {
            let hash = zeyt_doc::sha256(&[&record]).to_vec();
            db.execute(
                "INSERT INTO pending (volume, doc, kind, peer, n, len, prev, header, body, signature, hash, source)
                 VALUES (?1, ?2, ?3, 0, 0, 0, x'', ?4, x'', ?5, ?6, x'')",
                params![volume, doc_id, kind, record, signature, hash],
            )
            .map_err(db_error)?;
        }
        Ok(())
    }

    /// A removed device (`deviceRemoved`, the design of 02.12: least for a thief): everything of Docs in this
    /// base goes — every document's unsent records, marks, personal views, local copies and moved notes — with SQLite's
    /// `secure_delete` and a `VACUUM`, so the freed pages hold nothing. From then on this outbox refuses everything:
    /// a screen racing the wipe cannot put anything back. A repeat does nothing. A backstop only: the app then lets go
    /// of this outbox, removes its file (`docOutboxWipe`) and destroys the key in the Keychain / Keystore (README).
    pub fn wipe_all(&self) -> NetOut<()> {
        let mut db = self.lock();
        let wiped = db.query_row("SELECT count(*) FROM sqlite_master WHERE name = 'pending'", [], |r| r.get::<_, i64>(0)).map_err(db_error)? == 0;
        if wiped {
            return Ok(());
        }
        db.execute_batch(
            "PRAGMA secure_delete = ON;
             DELETE FROM pending; DELETE FROM marks; DELETE FROM views; DELETE FROM local_copies; DELETE FROM moved_notes;
             VACUUM;",
        )
        .map_err(db_error)?;
        // An empty base in memory takes its place: every later call fails (`outbox: no such table`).
        let gone = std::mem::replace(&mut *db, Connection::open_in_memory().map_err(db_error)?);
        drop(gone);
        Ok(())
    }

    /// Drops a document's queue, mark, personal views, local copy and moved note (the document was deleted, or the person
    /// left it).
    pub fn forget(&self, volume: Vec<u8>, doc_id: Vec<u8>) -> NetOut<()> {
        let db = self.lock();
        db.execute("DELETE FROM pending WHERE volume = ?1 AND doc = ?2", params![volume, doc_id]).map_err(db_error)?;
        db.execute("DELETE FROM marks WHERE volume = ?1 AND doc = ?2", params![volume, doc_id]).map_err(db_error)?;
        db.execute("DELETE FROM views WHERE volume = ?1 AND doc = ?2", params![volume, doc_id]).map_err(db_error)?;
        db.execute("DELETE FROM local_copies WHERE volume = ?1 AND doc = ?2", params![volume, doc_id]).map_err(db_error)?;
        db.execute("DELETE FROM moved_notes WHERE volume = ?1 AND doc = ?2", params![volume, doc_id]).map_err(db_error)?;
        Ok(())
    }
}

impl DocOutbox {
    /// Kept by `docMove` at its commit (see [`DocOutbox::moved_note`]).
    pub(crate) fn save_moved_note(&self, volume: &[u8], doc_id: &[u8], versions_left_out: u32) -> NetOut<()> {
        self.lock()
            .execute(
                "INSERT INTO moved_notes (volume, doc, versions_left_out) VALUES (?1, ?2, ?3)
                 ON CONFLICT (volume, doc) DO UPDATE SET versions_left_out = excluded.versions_left_out",
                params![volume, doc_id, i64::from(versions_left_out)],
            )
            .map_err(db_error)?;
        Ok(())
    }
}

impl DocOutbox {
    /// Queues a sealed edit (signed, or not yet: an empty signature, signed at `flush`) of `peer`, counters `[n, n + len)` after `prev`, with the changes it was sealed from.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn add_update(
        &self,
        volume: Vec<u8>,
        doc_id: Vec<u8>,
        peer: u64,
        n: u64,
        len: u32,
        prev: Vec<u8>,
        changes: Vec<u8>,
        sealed: DocSealed,
    ) -> NetOut<i64> {
        self.add(volume, doc_id, 1, peer, n, len, prev, sealed, changes)
    }

    /// Queues a sealed comment event, record `n` of this device after `prev`, with the event it was sealed from.
    pub(crate) fn add_comment(&self, volume: Vec<u8>, doc_id: Vec<u8>, n: u64, prev: Vec<u8>, event: DocCommentEvent, sealed: DocSealed) -> NetOut<i64> {
        let source = event_json(&event).to_string().into_bytes();
        self.add(volume, doc_id, 2, 0, n, 0, prev, sealed, source)
    }

    /// Signs, in batches through `signer`, every queued record of a document that has no signature yet, as far as the
    /// minute's budget goes; whether all are signed now. A refusal of the signer is an error; what was signed before
    /// stays signed.
    pub(crate) fn sign_pending(&self, volume: &[u8], doc_id: &[u8], signer: &dyn crate::DocSigner) -> NetOut<bool> {
        let unsigned: Vec<(i64, i64, Vec<u8>, Vec<u8>)> = {
            let db = self.lock();
            let mut query = db
                .prepare("SELECT id, kind, header, body FROM pending WHERE volume = ?1 AND doc = ?2 AND length(signature) = 0 ORDER BY id")
                .map_err(db_error)?;
            let rows = query
                .query_map(params![volume, doc_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
                .map_err(db_error)?;
            rows.collect::<Result<_, _>>().map_err(db_error)?
        };
        for batch in unsigned.chunks(SIGN_BATCH) {
            let to_sign = batch
                .iter()
                .map(|(_, kind, header, body)| {
                    let label = if *kind == 1 { zeyt_doc::labels::UPDATE } else { zeyt_doc::labels::COMMENT };
                    crate::DocToSign::new(label.to_owned(), header.clone(), body.clone())
                })
                .collect();
            // As many as the minute has room for: the rest stay unsigned, and nothing after them is sent.
            let signatures = super::sign::BUDGET.sign_records(signer, to_sign)?;
            let complete = signatures.len() == batch.len();
            {
                let db = self.lock();
                for ((id, ..), signature) in batch.iter().zip(signatures) {
                    db.execute("UPDATE pending SET signature = ?2 WHERE id = ?1", params![id, signature]).map_err(db_error)?;
                }
            }
            if !complete {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Under a new epoch (the session's current one): every queued record of the session's document is sealed again
    /// from what it was made of, with the same `(p, n)`, and chained to the records sealed again before it. Safe only
    /// for records the server never took — [`super::DocStream::reseal`] removes the taken ones first.
    pub(crate) fn reseal_unsent(&self, session: Arc<DocSession>, author: DocAuthor) -> NetOut<u32> {
        let place = session.place();
        let rows: Vec<Queued> = {
            let db = self.lock();
            let mut query = db
                .prepare("SELECT id, kind, peer, n, len, prev, hash, source FROM pending WHERE volume = ?1 AND doc = ?2 ORDER BY id")
                .map_err(db_error)?;
            let rows = query
                .query_map(params![place.volume.to_vec(), place.doc_id.to_vec()], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?))
                })
                .map_err(db_error)?;
            rows.collect::<Result<_, _>>().map_err(db_error)?
        };
        let mut renamed: HashMap<Vec<u8>, Vec<u8>> = HashMap::new();
        let mut count = 0;
        for (id, kind, peer, n, len, prev, old_hash, source) in rows {
            // A new document's binding and epoch are not sealed under an epoch: they stay as they are.
            if kind >= 3 {
                continue;
            }
            let prev = renamed.get(&prev).cloned().unwrap_or(prev);
            let sealed = if kind == 1 {
                unsigned_sealed(session.seal_update(author.clone(), peer as u64, n as u64, len as u32, prev.clone(), source)?)
            } else {
                let event = event_from_json(&source).ok_or_else(|| DocNetError::invalid("queued comment"))?;
                unsigned_sealed(session.seal_comment(author.clone(), n as u64, prev.clone(), event)?)
            };
            self.lock()
                .execute(
                    "UPDATE pending SET prev = ?2, header = ?3, body = ?4, signature = ?5, hash = ?6 WHERE id = ?1",
                    params![id, prev, sealed.header, sealed.body, sealed.signature, sealed.hash],
                )
                .map_err(db_error)?;
            renamed.insert(old_hash, sealed.hash);
            count += 1;
        }
        Ok(count)
    }

    /// Removes the queued records of a document whose `SHA(header | body)` is among `taken`; returns how many.
    pub(crate) fn remove_taken(&self, volume: &[u8], doc_id: &[u8], taken: &std::collections::HashSet<Vec<u8>>) -> NetOut<u32> {
        let mut removed = 0;
        for record in self.pending(volume.to_vec(), doc_id.to_vec())? {
            if taken.contains(&record.hash) {
                self.remove(record.id)?;
                removed += 1;
            }
        }
        Ok(removed)
    }

    /// Whether a new document's epoch 1 still waits in the queue.
    pub(crate) fn has_new_epoch(&self, volume: &[u8], doc_id: &[u8]) -> NetOut<bool> {
        let count: i64 = self
            .lock()
            .query_row("SELECT count(*) FROM pending WHERE volume = ?1 AND doc = ?2 AND kind = 4", params![volume, doc_id], |r| r.get(0))
            .map_err(db_error)?;
        Ok(count > 0)
    }

    /// Drops a new document's queued epoch 1 the server refused.
    pub(crate) fn drop_new_epoch(&self, volume: &[u8], doc_id: &[u8]) -> NetOut<u32> {
        let removed = self
            .lock()
            .execute("DELETE FROM pending WHERE volume = ?1 AND doc = ?2 AND kind = 4", params![volume, doc_id])
            .map_err(db_error)?;
        Ok(removed as u32)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.db.lock().unwrap_or_else(|e| e.into_inner())
    }

    #[allow(clippy::too_many_arguments)]
    fn add(
        &self,
        volume: Vec<u8>,
        doc_id: Vec<u8>,
        kind: i64,
        peer: u64,
        n: u64,
        len: u32,
        prev: Vec<u8>,
        sealed: DocSealed,
        source: Vec<u8>,
    ) -> NetOut<i64> {
        if volume.len() != 16 || doc_id.len() != 16 {
            return Err(DocNetError::invalid("volume or doc id"));
        }
        let prev = if prev.is_empty() { vec![0; 32] } else { prev };
        let db = self.lock();
        // The same record queued twice (an app that retries its own call) stays once.
        let known: Option<i64> =
            db.query_row("SELECT id FROM pending WHERE hash = ?1", params![sealed.hash], |r| r.get(0)).optional().map_err(db_error)?;
        if let Some(id) = known {
            return Ok(id);
        }
        db.execute(
            "INSERT INTO pending (volume, doc, kind, peer, n, len, prev, header, body, signature, hash, source)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![volume, doc_id, kind, peer as i64, n as i64, len, prev, sealed.header, sealed.body, sealed.signature, sealed.hash, source],
        )
        .map_err(db_error)?;
        Ok(db.last_insert_rowid())
    }
}

/// A sealed record not yet signed, as the queue keeps it: an empty signature until `flush` signs it.
fn unsigned_sealed(u: crate::DocUnsigned) -> DocSealed {
    DocSealed { header: u.header, body: u.body, signature: Vec::new(), hash: u.hash }
}

/// Removes the queue's file (sign-out): the app deletes the key from the Keychain or Keystore too.
#[uniffi::export]
pub fn doc_outbox_wipe(path: String) -> NetOut<()> {
    for file in [path.clone(), format!("{path}-wal"), format!("{path}-shm"), format!("{path}-journal")] {
        match std::fs::remove_file(&file) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(DocNetError::invalid(format!("outbox: {e}"))),
        }
    }
    Ok(())
}

fn event_number(event: DocEvent) -> u8 {
    zeyt_doc::comment::Event::from(event).number()
}

fn event_json(event: &DocCommentEvent) -> Value {
    json!({
        "thread": event.thread, "event": event_number(event.event), "target": event.target,
        "text": event.text, "mentions": event.mentions,
        "from_file": event.from_file.as_ref().map(|f| json!({ "author": f.author, "at": f.at })),
    })
}

fn event_from_json(source: &[u8]) -> Option<DocCommentEvent> {
    let v: Value = serde_json::from_slice(source).ok()?;
    let list = |v: &Value| -> Option<Vec<u8>> { v.as_array()?.iter().map(|x| x.as_u64().map(|b| b as u8)).collect() };
    let number = v["event"].as_u64()? as u8;
    let event = [
        DocEvent::Create,
        DocEvent::Reply,
        DocEvent::Edit,
        DocEvent::Resolve,
        DocEvent::Reopen,
        DocEvent::Accept,
        DocEvent::Reject,
        DocEvent::Delete,
        DocEvent::Suggest,
        DocEvent::NameVersion,
        DocEvent::UnnameVersion,
        DocEvent::FromFile,
    ]
    .into_iter()
    .find(|e| event_number(*e) == number)?;
    Some(DocCommentEvent {
        thread: list(&v["thread"])?,
        event,
        target: list(&v["target"])?,
        text: v["text"].as_str()?.to_owned(),
        mentions: v["mentions"].as_array()?.iter().map(|m| m.as_str().map(str::to_owned)).collect::<Option<_>>()?,
        from_file: match &v["from_file"] {
            Value::Null => None,
            f => Some(crate::DocFromFile { author: f["author"].as_str()?.to_owned(), at: f["at"].as_i64() }),
        },
    })
}
