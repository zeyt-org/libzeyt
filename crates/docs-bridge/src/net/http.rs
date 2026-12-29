// SPDX-License-Identifier: Apache-2.0
//! HTTP to the document stream: what the server keeps, read and written. Bytes go as base64 (standard), as the drive
//! writes them; refusals come as `{code, detail}`.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use reqwest::StatusCode;
use reqwest::blocking::{Client, RequestBuilder};
use serde_json::{Value, json};

use super::{DocNetCode, DocNetError, DocOutbox, NetOut, uuid, uuid_bytes};

/// A short `429` is waited out this many times at most.
const SHORT_WAITS: u32 = 3;
/// A `Retry-After` this long or shorter is waited out; a longer one goes up.
const SHORT_WAIT_MOST: u64 = 5;
/// The most records one page brings (the server's bound).
pub const PAGE_MOST: u32 = 500;

/// The kind of a record of the stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum DocRecordKind {
    Binding,
    Epoch,
    Update,
    Snapshot,
    Comment,
}

/// A record as the stream hands it, by its running number. For a binding or an epoch `body` is the record (no
/// header); for a snapshot `body` is the manifest and `blob` the content's blob; for an edit or comment, header and
/// sealed body.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DocStreamRecord {
    pub seq: u64,
    pub kind: DocRecordKind,
    /// The author's account and device (hex), as the server read them.
    pub account: String,
    pub author: String,
    pub header: Vec<u8>,
    pub body: Vec<u8>,
    pub signature: Vec<u8>,
    pub blob: Option<Vec<u8>>,
    /// When the server took it, seconds since 1970.
    pub at: i64,
}

/// What [`DocStream::move_begin`] answered.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DocMoveBegun {
    /// The node in the new volume the binding names, as the storage left it.
    pub node: Option<Vec<u8>>,
    pub kind: super::DocMoveKind,
}

/// What [`DocStream::name_image`] answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct DocImageNamed {
    /// The blob's size, bytes.
    pub size: u64,
    /// It was named before.
    pub repeat: bool,
}

/// A picture the document names, with its blob's size.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DocImageSize {
    pub blob: Vec<u8>,
    pub size: u64,
}

/// A document's size for «Сведения», bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct DocSize {
    /// Now: the last snapshot, the edits after it, the comments and the pictures the text names now.
    pub current: u64,
    /// With versions, as «Место» counts it.
    pub with_versions: u64,
}

/// What [`DocStream::move_commit`] answered.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DocMoveCommitted {
    pub head: u64,
    pub kind: super::DocMoveKind,
}

/// What [`DocStream::mention`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct DocMentioned {
    /// People who get the push now.
    pub mentioned: u32,
    /// People this comment had mentioned before: nothing sent again.
    pub repeat: u32,
}

/// What [`DocStream::catch_up_comments`] took.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct DocCaughtUp {
    /// Comment records checked and taken.
    pub comments: u32,
    /// Comment records the checks refused (left out).
    pub refused: u32,
}

/// A page of records.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DocPage {
    /// The stream's last number now.
    pub head: u64,
    pub records: Vec<DocStreamRecord>,
}

/// A binding or epoch as the description lists it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DocListed {
    /// `b` of a binding, the epoch's number of an epoch.
    pub number: u32,
    pub seq: u64,
    pub account: String,
    pub author: String,
    pub record: Vec<u8>,
    pub signature: Vec<u8>,
    /// An epoch's key generation; zero for a binding.
    pub generation: u32,
}

/// A snapshot as the server lists it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DocServerSnapshot {
    pub seq: u64,
    pub id: Vec<u8>,
    pub account: String,
    pub author: String,
    pub covered: u64,
    pub blob: Vec<u8>,
    pub manifest: Vec<u8>,
    pub signature: Vec<u8>,
    pub at: i64,
    /// A later snapshot replaced it: gone 30 days after, unless it is kept.
    pub superseded_at: Option<i64>,
}

/// What a device opens a document with.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DocDescription {
    pub node: Vec<u8>,
    /// `doc` or `sheet`.
    pub kind: String,
    pub head: u64,
    /// The node is in the bin.
    pub gone: bool,
    /// The key's current generation.
    pub generation: u32,
    pub bindings: Vec<DocListed>,
    pub epochs: Vec<DocListed>,
    pub snapshot: Option<DocServerSnapshot>,
}

/// What a write got.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct DocPosted {
    pub seq: u64,
    /// The same bytes were taken before: this is their first number.
    pub repeat: bool,
}

/// What [`DocStream::flush`] did: every queued record went.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct DocFlushed {
    /// Records the server took (or had taken).
    pub sent: u32,
    /// Records still in the queue: none after a flush that returned.
    pub left: u32,
}

/// What [`DocStream::reseal`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct DocResealed {
    /// Queued records the stream shows the server took (their answers were lost): they left the queue as they are.
    pub taken: u32,
    /// The rest, sealed again under the new epoch.
    pub resealed: u32,
}

/// One document's stream on one drive, for one session's token.
#[derive(Debug, uniffi::Object)]
pub struct DocStream {
    base: String,
    path: String,
    token: Mutex<String>,
    client: Client,
    pub(crate) volume: Vec<u8>,
    pub(crate) doc: Vec<u8>,
}

#[uniffi::export]
impl DocStream {
    /// `base`: the drive's address with its prefix, as the storage's client has it (`https://api.zeyt.org/drive/v1`).
    #[uniffi::constructor]
    pub fn new(base: String, token: String, volume: Vec<u8>, doc_id: Vec<u8>) -> NetOut<Arc<Self>> {
        let path = format!("/docs/{}/{}", uuid(&volume, "volume")?, uuid(&doc_id, "doc id")?);
        let client = Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(60))
            .build()
            .map_err(|e| DocNetError::failed(DocNetCode::Server, e.to_string()))?;
        Ok(Arc::new(Self { base: base.trim_end_matches('/').to_owned(), path, token: Mutex::new(token), client, volume, doc: doc_id }))
    }

    /// The app refreshed its session's token.
    pub fn set_token(&self, token: String) {
        *self.token.lock().unwrap_or_else(|e| e.into_inner()) = token;
    }

    /// What a device opens the document with: bindings, epochs, the last snapshot, the head.
    pub fn describe(&self) -> NetOut<DocDescription> {
        let v = self.get("")?;
        let listed = |items: &Value, number: &str| -> NetOut<Vec<DocListed>> {
            items
                .as_array()
                .ok_or_else(bad_answer)?
                .iter()
                .map(|x| {
                    Ok(DocListed {
                        number: num(&x[number])? as u32,
                        seq: num(&x["seq"])?,
                        account: text(&x["account"])?,
                        author: text(&x["author"])?,
                        record: bytes(&x["record"])?,
                        signature: bytes(&x["signature"])?,
                        generation: x["generation"].as_u64().unwrap_or(0) as u32,
                    })
                })
                .collect()
        };
        Ok(DocDescription {
            node: uuid_bytes(&text(&v["node"])?).ok_or_else(bad_answer)?,
            kind: text(&v["kind"])?,
            head: num(&v["head"])?,
            gone: v["gone"].as_bool().unwrap_or(false),
            generation: num(&v["generation"])? as u32,
            bindings: listed(&v["bindings"], "b")?,
            epochs: listed(&v["epochs"], "epoch")?,
            snapshot: if v["snapshot"].is_null() { None } else { Some(snapshot(&v["snapshot"])?) },
        })
    }

    /// The records after number `after`, every kind in order, at most `limit` (≤ 500).
    pub fn records(&self, after: u64, limit: u32) -> NetOut<DocPage> {
        self.records_of(after, limit, false)
    }

    /// After a comment record the server took (`flush` sent it; its number is the record's `seq`): a push «упомянул(а)
    /// вас» to each account it names — the server learns who, never the text. Once per comment and person: a repeat
    /// sends nothing (`repeat`). `NoAccess` lists those who cannot open the document; `NoComment` — send the comment
    /// first. Not retried by itself.
    pub fn mention(&self, comment_seq: u64, accounts: Vec<String>) -> NetOut<DocMentioned> {
        if accounts.is_empty() {
            return Ok(DocMentioned { mentioned: 0, repeat: 0 });
        }
        let v = self.send(|c, url| c.post(url).json(&json!({ "comment": comment_seq, "accounts": accounts })), "/mentions", true)?;
        let count = |v: &Value| v.as_u64().or_else(|| v.as_array().map(|a| a.len() as u64)).unwrap_or(0) as u32;
        Ok(DocMentioned { mentioned: count(&v["mentioned"]), repeat: count(&v["repeat"]) })
    }

    /// A device opening the document from a snapshot: the comments and version names written before it. They live as
    /// long as the node (the snapshot carries the text, not the threads), so the stream is read from its start up to
    /// `up_to` — the snapshot's `covered` — and every comment record is checked and taken by `session`
    /// (`acceptCommentAt`, with its time); edits are skipped, the snapshot has them. A record the checks refuse is
    /// counted and left out, as live leaves it. Then `DocLive.start(after: up_to)`.
    pub fn catch_up_comments(&self, session: Arc<crate::DocSession>, up_to: u64) -> NetOut<DocCaughtUp> {
        let mut caught = DocCaughtUp { comments: 0, refused: 0 };
        let mut after = 0;
        // Only the comment records where the server can (`?kind=comment`); an older one says `bad_kind` and the whole
        // stream is read, its edits skipped.
        let mut only = true;
        while after < up_to {
            let page = match self.records_of(after, PAGE_MOST, only) {
                Err(DocNetError::Failed { detail, .. }) if only && detail == "bad_kind" => {
                    only = false;
                    continue;
                }
                other => other?,
            };
            let Some(last) = page.records.last().map(|r| r.seq) else { break };
            for r in page.records.into_iter().take_while(|r| r.seq <= up_to) {
                if r.kind == DocRecordKind::Comment {
                    match session.accept_comment_at(r.seq, r.at, r.header, r.body, r.signature) {
                        Ok(_) => caught.comments += 1,
                        Err(_) => caught.refused += 1,
                    }
                }
            }
            after = last;
        }
        Ok(caught)
    }

    /// A move to the volume `to` begins: this device becomes the mover, the old stream read only. The same
    /// device again gets the same answer; another one `moving`; a document already moved `moved`.
    pub fn move_begin(&self, to: Vec<u8>) -> NetOut<DocMoveBegun> {
        let to = uuid(&to, "volume")?;
        let v = self.send(|c, url| c.post(url).json(&json!({ "to": to })), "/move/begin", true)?;
        Ok(DocMoveBegun { node: v["node"].as_str().and_then(uuid_bytes), kind: super::move_kind(&v["kind"]) })
    }

    /// On the new place: its stream swaps in for the old one (`from`) that the mover read up to `old_head`. A repeat
    /// answers the same.
    pub fn move_commit(&self, from: Vec<u8>, old_head: u64) -> NetOut<DocMoveCommitted> {
        let from = uuid(&from, "volume")?;
        let v = self.send(|c, url| c.post(url).json(&json!({ "from": from, "old_head": old_head })), "/move/commit", true)?;
        Ok(DocMoveCommitted { head: num(&v["head"])?, kind: super::move_kind(&v["kind"]) })
    }

    /// On the old place: the move stops, the new stream goes, the old one is written again (the mover at any time;
    /// others by the rules of).
    pub fn move_abort(&self) -> NetOut<()> {
        self.send(|c, url| c.post(url).json(&json!({})), "/move/abort", true)?;
        Ok(())
    }

    /// On the new place, before commit: a carried snapshot's blob keeps its original retention (`superseded_at`, 0 —
    /// none) or is kept as a named version (`keep`). A repeat answers the same.
    pub fn move_carried(&self, blob: Vec<u8>, superseded_at: u64, keep: bool) -> NetOut<()> {
        let blob = uuid(&blob, "blob")?;
        // The last snapshot there was replaced by nothing but the move itself: its 30 days count from now.
        let at = if superseded_at > 0 {
            superseded_at
        } else {
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
        };
        self.send(|c, url| c.post(url).json(&json!({ "blob": blob, "superseded_at": at, "keep": keep })), "/carried", true)?;
        Ok(())
    }

    /// Names a picture's blob as this document's (`POST …/images`) right after `putDocBlob`: until then the blob is no
    /// document's and the storage lets it go. «Правка» and up; a repeat answers the same (`repeat`); one blob may be
    /// named by several documents (a copy in the same volume). Codes: `notFound` — no whole blob of this volume with
    /// the id (`no_blob`); `conflict` — the blob is a snapshot's, a carried version's or a file's (`blob_used`);
    /// `tooLarge` — the document names 10 000 pictures (`limit`); on a move's new place, the mover's alone.
    pub fn name_image(&self, blob: Vec<u8>) -> NetOut<DocImageNamed> {
        let id = uuid(&blob, "blob")?;
        let v = self.send(|c, url| c.post(url).json(&json!({ "blob": id })), "/images", true).map_err(|e| match e {
            DocNetError::Failed { code: _, ref detail, .. } if detail == "no_blob" => e.with_code(DocNetCode::NotFound),
            DocNetError::Failed { code: _, ref detail, .. } if detail == "limit" => e.with_code(DocNetCode::TooLarge),
            e => e,
        })?;
        Ok(DocImageNamed { size: num(&v["size"])?, repeat: v["repeat"].as_bool().unwrap_or(false) })
    }

    /// The pictures this document names, with their blobs' sizes (`GET …/images`).
    pub fn images(&self) -> NetOut<Vec<DocImageSize>> {
        let v = self.get("/images")?;
        v["images"]
            .as_array()
            .ok_or_else(bad_answer)?
            .iter()
            .map(|i| Ok(DocImageSize { blob: i["blob"].as_str().and_then(uuid_bytes).ok_or_else(bad_answer)?, size: num(&i["size"])? }))
            .collect()
    }

    /// «Сведения»: the document's size now — its last snapshot, the edits after it, the comments (the
    /// server's `/size`) and the pictures `images` names (`DocText.images`; none for a book), each blob once, by the
    /// sizes the server lists; and with versions, as «Место» counts it (every picture the document names included).
    /// Nothing is downloaded.
    pub fn size(&self, images: Vec<crate::model::DocImageRef>) -> NetOut<DocSize> {
        let v = self.get("/size")?;
        let (current, with_versions) = (num(&v["bytes_current"])?, num(&v["bytes_with_versions"])?);
        let named: std::collections::HashMap<Vec<u8>, u64> = if images.is_empty() {
            std::collections::HashMap::new()
        } else {
            self.images()?.into_iter().map(|i| (i.blob, i.size)).collect()
        };
        let ids: std::collections::BTreeSet<Vec<u8>> = images.into_iter().filter_map(super::doc_image_blob_id).collect();
        let pictures: u64 = ids.iter().filter_map(|id| named.get(id)).sum();
        Ok(DocSize { current: current + pictures, with_versions })
    }

    /// The document's snapshots, newest first: the earlier ones for 30 days, the kept ones while they are kept.
    pub fn snapshots(&self) -> NetOut<Vec<DocServerSnapshot>> {
        let v = self.get("/snapshots")?;
        v["snapshots"].as_array().ok_or_else(bad_answer)?.iter().map(snapshot).collect()
    }

    /// Writes a binding.
    pub fn post_binding(&self, record: Vec<u8>, signature: Vec<u8>) -> NetOut<DocPosted> {
        self.post("/bindings", json!({ "record": STANDARD.encode(record), "signature": STANDARD.encode(signature) }))
    }

    /// Writes an epoch.
    pub fn post_epoch(&self, record: Vec<u8>, signature: Vec<u8>) -> NetOut<DocPosted> {
        self.post("/epochs", json!({ "record": STANDARD.encode(record), "signature": STANDARD.encode(signature) }))
    }

    /// Writes an edit. A lost answer leaves the outcome unknown: send the same bytes again (the queue does).
    pub fn post_update(&self, header: Vec<u8>, body: Vec<u8>, signature: Vec<u8>) -> NetOut<DocPosted> {
        self.post("/updates", signed(&header, &body, &signature))
    }

    /// Writes a comment event.
    pub fn post_comment(&self, header: Vec<u8>, body: Vec<u8>, signature: Vec<u8>) -> NetOut<DocPosted> {
        self.post("/comments", signed(&header, &body, &signature))
    }

    /// Writes a snapshot's manifest (its blob is uploaded first, as the storage's blobs are).
    pub fn post_snapshot(&self, manifest: Vec<u8>, signature: Vec<u8>) -> NetOut<DocPosted> {
        self.post("/snapshots", json!({ "manifest": STANDARD.encode(manifest), "signature": STANDARD.encode(signature) }))
    }

    /// The «хранить» mark of a named version: set with event 10, taken off with the last 11.
    /// Not signed: it only keeps the snapshot from being freed. Idempotent.
    pub fn keep_snapshot(&self, snapshot_id: Vec<u8>, keep: bool) -> NetOut<()> {
        let path = format!("/snapshots/{}/keep", uuid(&snapshot_id, "snapshot id")?);
        self.send(|c, url| c.post(url).json(&json!({ "keep": keep })), &path, true).map(|_| ())
    }

    /// Signs this document's queued records that have no signature yet (in batches, through `signer`; if it fails,
    /// nothing is sent: `Signer`), then sends them in order until one is refused or the network fails. A record the server
    /// took (or had taken: a repeat) leaves the queue; one whose answer was lost stays, to go again with the same
    /// bytes. The error of the record that stopped it is returned; it and the ones after it wait in the queue.
    pub fn flush(&self, outbox: Arc<DocOutbox>, signer: Arc<dyn crate::DocSigner>) -> NetOut<DocFlushed> {
        let complete = outbox.sign_pending(&self.volume, &self.doc, signer.as_ref())?;
        let pending = outbox.pending(self.volume.clone(), self.doc.clone())?;
        let mut sent = 0;
        for record in &pending {
            // The signed head of the queue goes; the rest waits for the next minute's signatures.
            if record.signature.is_empty() {
                break;
            }
            let posted = match record.kind {
                super::DocPendingKind::Update => {
                    self.post_update(record.header.clone(), record.body.clone(), record.signature.clone())
                }
                super::DocPendingKind::Comment => {
                    self.post_comment(record.header.clone(), record.body.clone(), record.signature.clone())
                }
                super::DocPendingKind::Binding => self.post_binding(record.header.clone(), record.signature.clone()),
                super::DocPendingKind::Epoch => self.post_epoch(record.header.clone(), record.signature.clone()),
            };
            posted?;
            outbox.remove(record.id)?;
            sent += 1;
        }
        if !complete {
            return Err(DocNetError::failed(DocNetCode::Signer, format!("{sent} sent; the minute's signatures are used, the rest waits")));
        }
        Ok(DocFlushed { sent, left: 0 })
    }

    /// After the key changed and a new epoch is in the session (`post_epoch`, `DocSession::add_epoch`): the queue is
    /// first checked against the stream after `after` — the number the device had read up to when its oldest queued
    /// record was made (0 reads it all) — and every queued record the server did take (an answer lost, even under the
    /// old epoch) leaves the queue as it is. Only the others, which the server never took, are sealed again under the
    /// new epoch with the same `(p, n)`, unsigned until the next `flush`: so no `(p, n)` ever gets two different
    /// records. A stream that cannot be read to its end stops it before anything is sealed again.
    pub fn reseal(
        &self,
        outbox: Arc<DocOutbox>,
        session: Arc<crate::DocSession>,
        after: u64,
        author: crate::DocAuthor,
    ) -> NetOut<DocResealed> {
        let place = session.place();
        if place.volume.as_slice() != self.volume.as_slice() || place.doc_id.as_slice() != self.doc.as_slice() {
            return Err(DocNetError::invalid("the session is another document's"));
        }
        let mut taken = std::collections::HashSet::new();
        let mut from = after;
        loop {
            let page = self.records(from, PAGE_MOST)?;
            for record in &page.records {
                from = from.max(record.seq);
                if matches!(record.kind, DocRecordKind::Update | DocRecordKind::Comment) {
                    taken.insert(zeyt_doc::sha256(&[&record.header, &record.body]).to_vec());
                }
            }
            if page.records.is_empty() || from >= page.head {
                break;
            }
        }
        let taken = outbox.remove_taken(&self.volume, &self.doc, &taken)?;
        let resealed = outbox.reseal_unsent(session, author)?;
        Ok(DocResealed { taken, resealed })
    }
}

impl DocStream {
    pub(crate) fn url(&self, rest: &str) -> String {
        format!("{}{}{rest}", self.base, self.path)
    }

    pub(crate) fn token(&self) -> String {
        self.token.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn get(&self, rest: &str) -> NetOut<Value> {
        self.send(|c, url| c.get(url), rest, false)
    }

    /// A page of records; `comments`: only the comment records (`?kind=comment`).
    fn records_of(&self, after: u64, limit: u32, comments: bool) -> NetOut<DocPage> {
        let kind = if comments { "&kind=comment" } else { "" };
        let v = self.get(&format!("/records?after={after}&limit={}{kind}", limit.clamp(1, PAGE_MOST)))?;
        let records = v["records"].as_array().ok_or_else(bad_answer)?.iter().map(record).collect::<NetOut<_>>()?;
        Ok(DocPage { head: num(&v["head"])?, records })
    }

    fn post(&self, rest: &str, body: Value) -> NetOut<DocPosted> {
        let v = self.send(|c, url| c.post(url).json(&body), rest, true)?;
        Ok(DocPosted { seq: num(&v["seq"])?, repeat: v["repeat"].as_bool().unwrap_or(false) })
    }

    /// One request; a short `429` is waited out (the server took nothing). `write`: a request that changes the stream,
    /// whose lost answer is an unknown outcome rather than a plain failure to reach the server.
    fn send(&self, make: impl Fn(&Client, String) -> RequestBuilder, rest: &str, write: bool) -> NetOut<Value> {
        let mut waits = 0;
        loop {
            let reply = make(&self.client, self.url(rest)).bearer_auth(self.token()).send();
            let reply = match reply {
                Ok(reply) => reply,
                Err(e) => {
                    // Not connected: nothing went out. Anything later (a timeout, a connection cut) may have reached it.
                    let code = if e.is_connect() || !write { DocNetCode::Offline } else { DocNetCode::UnknownOutcome };
                    return Err(DocNetError::failed(code, e.to_string()));
                }
            };
            let status = reply.status();
            let retry_after =
                reply.headers().get(reqwest::header::RETRY_AFTER).and_then(|v| v.to_str().ok()?.trim().parse::<u64>().ok());
            if status == StatusCode::TOO_MANY_REQUESTS
                && let Some(wait) = retry_after.filter(|&w| w <= SHORT_WAIT_MOST)
                && waits < SHORT_WAITS
            {
                waits += 1;
                std::thread::sleep(Duration::from_secs(wait.max(1)));
                continue;
            }
            let body = match reply.text() {
                Ok(body) => body,
                Err(e) if write => return Err(DocNetError::failed(DocNetCode::UnknownOutcome, e.to_string())),
                Err(e) => return Err(DocNetError::failed(DocNetCode::Offline, e.to_string())),
            };
            let value: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
            if status.is_success() {
                return Ok(value);
            }
            return Err(refusal(status, &value, retry_after));
        }
    }
}

/// A refusal as a code for the screen.
pub(crate) fn refusal(status: StatusCode, value: &Value, retry_after: Option<u64>) -> DocNetError {
    let code = value["code"].as_str().unwrap_or("");
    let detail = &value["detail"];
    let net = match (status.as_u16(), code) {
        (401, _) => DocNetCode::Auth,
        (429, _) => DocNetCode::RateLimited,
        (413, _) | (_, "too_large") => DocNetCode::TooLarge,
        (_, "stale_key" | "rotate" | "rekey") => DocNetCode::EpochChanged,
        (_, "gap") => DocNetCode::Gap,
        (_, "conflict" | "binding_behind" | "epoch_exists" | "epoch_order" | "blob_used" | "peer_taken" | "not_moving") => DocNetCode::Conflict,
        (_, "snapshot_behind" | "bad_cover" | "heads" | "no_blob") => DocNetCode::SnapshotBehind,
        (_, "no_access") => DocNetCode::NoAccess,
        // Only the server's explicit word: the device is wiped on it, so no other status or failure may read as it.
        (403, "device_removed") => DocNetCode::DeviceRemoved,
        (_, "moving") => DocNetCode::Moving,
        (_, "moving_in") => DocNetCode::MovingIn,
        (_, "move_pending") => DocNetCode::MovePending,
        (_, "moved") => DocNetCode::Moved,
        (_, "not_ready") => DocNetCode::NotReady,
        (_, "no_comment") => DocNetCode::NoComment,
        (_, "quota") => DocNetCode::Quota,
        (_, "node_gone" | "share_deleted") | (410, _) => DocNetCode::Gone,
        (_, "no_document") | (404, _) => DocNetCode::NotFound,
        (403, _) => DocNetCode::Forbidden,
        (400, _) => DocNetCode::RefusedRecord,
        (405 | 501, _) => DocNetCode::Unsupported,
        _ => DocNetCode::Server,
    };
    DocNetError::Failed {
        code: net,
        detail: if code.is_empty() { status.to_string() } else { code.to_owned() },
        retry_after: (net == DocNetCode::RateLimited)
            .then(|| retry_after.or_else(|| detail["retry_after"].as_u64()).unwrap_or(1) as u32),
        next: detail["next"].as_u64(),
        generation: detail["generation"].as_u64().map(|g| g as u32),
        accounts: detail["accounts"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_owned)).collect()).unwrap_or_default(),
        moved_to: detail["to"].as_str().and_then(uuid_bytes).filter(|_| matches!(code, "moved" | "moving")),
        move_from: detail["from"].as_str().and_then(uuid_bytes).filter(|_| matches!(code, "moving_in" | "move_pending")),
        move_node: detail["node"].as_str().and_then(uuid_bytes).filter(|_| matches!(code, "move_pending" | "moving" | "moving_in")),
        move_kind: matches!(code, "moving" | "moving_in" | "move_pending" | "moved" | "not_ready")
            .then(|| super::move_kind(&detail["kind"])),
        moving_since: detail["since"].as_i64().filter(|_| matches!(code, "moving" | "moving_in")),
        moving_by: detail["by"]["account"].as_str().map(str::to_owned).filter(|_| matches!(code, "moving" | "moving_in")),
    }
}

fn signed(header: &[u8], body: &[u8], signature: &[u8]) -> Value {
    json!({ "header": STANDARD.encode(header), "body": STANDARD.encode(body), "signature": STANDARD.encode(signature) })
}

fn bad_answer() -> DocNetError {
    DocNetError::failed(DocNetCode::Server, "unreadable answer")
}

fn num(v: &Value) -> NetOut<u64> {
    v.as_u64().ok_or_else(bad_answer)
}

fn text(v: &Value) -> NetOut<String> {
    v.as_str().map(str::to_owned).ok_or_else(bad_answer)
}

fn bytes(v: &Value) -> NetOut<Vec<u8>> {
    STANDARD.decode(v.as_str().ok_or_else(bad_answer)?).map_err(|_| bad_answer())
}

fn snapshot(v: &Value) -> NetOut<DocServerSnapshot> {
    Ok(DocServerSnapshot {
        seq: num(&v["seq"])?,
        id: uuid_bytes(&text(&v["id"])?).ok_or_else(bad_answer)?,
        account: text(&v["account"])?,
        author: text(&v["author"])?,
        covered: num(&v["covered"])?,
        blob: uuid_bytes(&text(&v["blob"])?).ok_or_else(bad_answer)?,
        manifest: bytes(&v["manifest"])?,
        signature: bytes(&v["signature"])?,
        at: v["at"].as_i64().unwrap_or(0),
        superseded_at: v["superseded_at"].as_i64(),
    })
}

/// A record of a page or of `…/live`.
pub(crate) fn record(v: &Value) -> NetOut<DocStreamRecord> {
    let kind = match v["type"].as_str() {
        Some("binding") => DocRecordKind::Binding,
        Some("epoch") => DocRecordKind::Epoch,
        Some("update") => DocRecordKind::Update,
        Some("snapshot") => DocRecordKind::Snapshot,
        Some("comment") => DocRecordKind::Comment,
        _ => return Err(bad_answer()),
    };
    let (header, body, blob) = match kind {
        DocRecordKind::Binding | DocRecordKind::Epoch => (Vec::new(), bytes(&v["record"])?, None),
        DocRecordKind::Snapshot => {
            (Vec::new(), bytes(&v["manifest"])?, v["blob"].as_str().and_then(uuid_bytes))
        }
        DocRecordKind::Update | DocRecordKind::Comment => (bytes(&v["header"])?, bytes(&v["body"])?, None),
    };
    Ok(DocStreamRecord {
        seq: num(&v["seq"])?,
        kind,
        account: text(&v["account"])?,
        author: text(&v["author"])?,
        header,
        body,
        signature: bytes(&v["signature"])?,
        blob,
        at: v["at"].as_i64().unwrap_or(0),
    })
}
