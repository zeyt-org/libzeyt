// SPDX-License-Identifier: Apache-2.0
//! The network client against a scripted server on 127.0.0.1: refusals as codes, a short 429 waited out, a lost
//! answer kept for the same bytes, the queue sent in order and sealed again under a new epoch.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use super::*;
use crate::tests::{Fake, fake_changes};
use crate::*;

/// What the scripted server does with one request.
enum Reply {
    /// Status, extra header lines, JSON body.
    With(u16, &'static str, String),
    /// Reads the request, then closes without a word: the answer is lost.
    Drop,
}

struct Server {
    base: String,
    /// Every request: its first line and body.
    seen: Arc<Mutex<Vec<(String, String)>>>,
}

fn serve(script: Vec<Reply>) -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}/drive/v1", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    std::thread::spawn(move || {
        for reply in script {
            let Ok((stream, _)) = listener.accept() else { return };
            let mut reader = BufReader::new(stream);
            let mut first = String::new();
            reader.read_line(&mut first).unwrap();
            let mut length = 0;
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if line == "\r\n" || line.is_empty() {
                    break;
                }
                if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = v.trim().parse().unwrap();
                }
            }
            let mut body = vec![0; length];
            reader.read_exact(&mut body).unwrap();
            log.lock().unwrap().push((first.trim().to_owned(), String::from_utf8(body).unwrap()));
            let mut stream = reader.into_inner();
            if let Reply::With(status, headers, body) = reply {
                let text = format!(
                    "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n{headers}\r\n{body}",
                    body.len()
                );
                stream.write_all(text.as_bytes()).unwrap();
            }
        }
    });
    Server { base, seen }
}

fn stream(server: &Server) -> Arc<DocStream> {
    DocStream::new(server.base.clone(), "token".into(), vec![0x10; 16], vec![0x20; 16]).unwrap()
}

/// The storage extension's signDoc in the tests: the device's key from its seed, every record of the batch.
struct Signs(zeyt_drive::DeviceKeys);

impl DocSigner for Signs {
    fn sign(&self, batch: Vec<DocToSign>) -> Result<Vec<Vec<u8>>, DocNetError> {
        Ok(batch.iter().map(|r| self.0.sign_external(&r.label, &[r.header.as_slice(), r.body.as_slice()].concat()).unwrap().to_vec()).collect())
    }
}

/// An extension that is not there.
struct Away;

impl DocSigner for Away {
    fn sign(&self, _batch: Vec<DocToSign>) -> Result<Vec<Vec<u8>>, DocNetError> {
        Err(DocNetError::failed(DocNetCode::Signer, "no extension"))
    }
}

pub(super) fn signer(seed: &[u8]) -> Arc<dyn DocSigner> {
    Arc::new(Signs(zeyt_drive::DeviceKeys::from_seed(seed).unwrap()))
}

fn code(result: NetOut<impl std::fmt::Debug>) -> DocNetError {
    result.expect_err("refused")
}

#[test]
fn refusals_are_codes_for_the_screen() {
    let server = serve(vec![
        Reply::With(409, "", r#"{"code":"gap","detail":{"next":7}}"#.into()),
        Reply::With(409, "", r#"{"code":"stale_key","detail":{"generation":3,"epoch":1}}"#.into()),
        Reply::With(409, "", r#"{"code":"rotate","detail":{"generation":4}}"#.into()),
        Reply::With(401, "", r#"{"code":"unauthorized"}"#.into()),
        Reply::With(403, "", r#"{"code":"forbidden"}"#.into()),
        Reply::With(410, "", r#"{"code":"node_gone"}"#.into()),
        Reply::With(404, "", r#"{"code":"no_document"}"#.into()),
        Reply::With(429, "retry-after: 60\r\n", r#"{"code":"rate_limited","detail":{"retry_after":60}}"#.into()),
        Reply::With(413, "", r#"{"code":"too_large"}"#.into()),
        Reply::With(409, "", r#"{"code":"snapshot_behind","detail":{"last":null}}"#.into()),
        Reply::With(500, "", "{}".into()),
    ]);
    let s = stream(&server);
    let post = || s.post_update(vec![1], vec![2], vec![3; 64]);
    let expect = |e: DocNetError, want: DocNetCode| {
        assert_eq!(e.code(), Some(want), "{e:?}");
        e
    };
    match expect(code(post()), DocNetCode::Gap) {
        DocNetError::Failed { next, .. } => assert_eq!(next, Some(7)),
        other => panic!("{other:?}"),
    }
    match expect(code(post()), DocNetCode::EpochChanged) {
        DocNetError::Failed { generation, detail, .. } => assert_eq!((generation, detail.as_str()), (Some(3), "stale_key")),
        other => panic!("{other:?}"),
    }
    expect(code(post()), DocNetCode::EpochChanged);
    expect(code(post()), DocNetCode::Auth);
    expect(code(post()), DocNetCode::Forbidden);
    expect(code(post()), DocNetCode::Gone);
    expect(code(post()), DocNetCode::NotFound);
    match expect(code(post()), DocNetCode::RateLimited) {
        DocNetError::Failed { retry_after, .. } => assert_eq!(retry_after, Some(60)),
        other => panic!("{other:?}"),
    }
    expect(code(post()), DocNetCode::TooLarge);
    expect(code(post()), DocNetCode::SnapshotBehind);
    expect(code(post()), DocNetCode::Server);
    // Bytes go as standard base64, with the session's token.
    let seen = server.seen.lock().unwrap();
    assert_eq!(seen[0].0, "POST /drive/v1/docs/10101010-1010-1010-1010-101010101010/20202020-2020-2020-2020-202020202020/updates HTTP/1.1");
    let body: serde_json::Value = serde_json::from_str(&seen[0].1).unwrap();
    assert_eq!((body["header"].as_str(), body["body"].as_str()), (Some("AQ=="), Some("Ag==")));
}

#[test]
fn a_short_429_is_waited_out_and_a_lost_answer_is_unknown() {
    let server = serve(vec![
        Reply::With(429, "retry-after: 1\r\n", r#"{"code":"rate_limited"}"#.into()),
        Reply::With(200, "", r#"{"seq":5}"#.into()),
        Reply::Drop,
        Reply::Drop,
    ]);
    let s = stream(&server);
    assert_eq!(s.post_update(vec![1], vec![2], vec![3; 64]).unwrap(), DocPosted { seq: 5, repeat: false });
    assert_eq!(server.seen.lock().unwrap().len(), 2, "the refused request went once more");
    // A write whose answer is lost: unknown, never repeated by itself.
    assert_eq!(code(s.post_comment(vec![1], vec![2], vec![3; 64])).code(), Some(DocNetCode::UnknownOutcome));
    // A read whose answer is lost is only a failed read.
    assert_eq!(code(s.records(0, 10)).code(), Some(DocNetCode::Offline));
    assert_eq!(server.seen.lock().unwrap().len(), 4);
    // Nobody there: offline, nothing sent.
    let closed = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = closed.local_addr().unwrap();
    drop(closed);
    let gone = DocStream::new(format!("http://{address}"), "t".into(), vec![1; 16], vec![2; 16]).unwrap();
    assert_eq!(code(gone.post_update(vec![1], vec![2], vec![3; 64])).code(), Some(DocNetCode::Offline));
}

#[test]
fn records_and_descriptions_are_read() {
    let record = r#"{"seq":3,"type":"update","account":"anna","author":"31","signature":"AAAA","at":10,"header":"AQI=","body":"Aw=="}"#;
    let snapshot = r#"{"seq":4,"id":"55555555-5555-5555-5555-555555555555","account":"anna","author":"31","covered":3,
        "blob":"66666666-6666-6666-6666-666666666666","manifest":"BQ==","signature":"AAAA","at":11,"superseded_at":null}"#;
    let server = serve(vec![
        Reply::With(200, "", format!(r#"{{"head":4,"records":[{record},{{"seq":4,"type":"snapshot","account":"anna","author":"31","signature":"AAAA","at":11,"manifest":"BQ==","blob":"66666666-6666-6666-6666-666666666666"}}]}}"#)),
        Reply::With(200, "", format!(
            r#"{{"doc":"x","node":"30303030-3030-3030-3030-303030303030","kind":"doc","head":4,"gone":false,"generation":1,
            "bindings":[{{"b":0,"seq":1,"account":"anna","author":"31","record":"AQ==","signature":"AAAA"}}],
            "epochs":[{{"epoch":1,"generation":1,"seq":2,"account":"anna","author":"31","record":"Ag==","signature":"AAAA"}}],
            "snapshot":{snapshot}}}"#
        )),
    ]);
    let s = stream(&server);
    let page = s.records(2, 900).unwrap();
    assert!(server.seen.lock().unwrap()[0].0.contains("/records?after=2&limit=500"));
    assert_eq!((page.head, page.records.len()), (4, 2));
    assert_eq!((page.records[0].kind, page.records[0].header.clone(), page.records[0].body.clone()), (DocRecordKind::Update, vec![1, 2], vec![3]));
    assert_eq!((page.records[1].kind, page.records[1].blob.clone()), (DocRecordKind::Snapshot, Some(vec![0x66; 16])));
    let d = s.describe().unwrap();
    assert_eq!((d.node, d.kind.as_str(), d.head, d.bindings[0].number, d.epochs[0].number, d.epochs[0].generation), (vec![0x30; 16], "doc", 4, 0, 1, 1));
    assert_eq!(d.snapshot.unwrap().id, vec![0x55; 16]);
}

/// A session of Anna's document with epoch `epoch` current, for sealing.
pub(super) fn session_with(epochs: &[(u32, Vec<u8>)]) -> (Arc<DocSession>, Vec<u8>, DocAuthor) {
    let account_key = zeyt_keys::AccountSecret::from_seed(&[0x31; 32]).unwrap();
    let seed = vec![0x32; 32];
    let keys = zeyt_drive::DeviceKeys::from_seed(&seed).unwrap();
    let record = zeyt_drive::DeviceRecord::issue(&account_key, "anna", [0x31; 16], keys.public()).unwrap();
    let device = DocDevice {
        record: record.to_bytes().to_vec(),
        account: "anna".into(),
        account_key: account_key.public().as_bytes().to_vec(),
        removed_at: None,
    };
    let author = DocAuthor { account: "anna".into(), device: vec![0x31; 16] };
    let (volume, doc, node) = (vec![0x10; 16], vec![0x20; 16], vec![0x30; 16]);
    let binding = doc_binding_make(seed.clone(), author.clone(), volume.clone(), doc.clone(), node.clone(), DocKind::Doc, 0, vec![]).unwrap();
    let session = DocSession::open(
        DocNode { volume: volume.clone(), node, kind: DocKind::Doc, doc_id: doc.clone() },
        vec![DocNumbered { seq: 1, bytes: binding.bytes, signature: binding.signature }],
        vec![device],
        vec![],
        1,
    )
    .unwrap();
    for (i, (number, volume_key)) in epochs.iter().enumerate() {
        let epoch = doc_epoch_make(seed.clone(), author.clone(), volume_key.clone(), volume.clone(), doc.clone(), *number, *number).unwrap();
        session.add_epoch(DocNumbered { seq: 2 + i as u64, bytes: epoch.record.bytes, signature: epoch.record.signature }, volume_key.clone()).unwrap();
    }
    (session, seed, author)
}

fn outbox() -> (Arc<DocOutbox>, std::path::PathBuf) {
    let path = std::env::temp_dir().join(format!("zeyt-outbox-{}-{:?}.db", std::process::id(), std::thread::current().id()));
    let _ = doc_outbox_wipe(path.display().to_string());
    (DocOutbox::open(path.display().to_string(), vec![7; 32]).unwrap(), path)
}

#[test]
fn the_queue_goes_in_order_and_a_lost_answer_goes_again_with_the_same_bytes() {
    let (session, seed, author) = session_with(&[(1, vec![0x51; 32])]);
    let (queue, path) = outbox();
    let (volume, doc) = (vec![0x10; 16], vec![0x20; 16]);
    let mut prev = vec![];
    let mut sealed = Vec::new();
    for n in 0..3u64 {
        let changes = vec![n as u8; 4];
        let s = session.write_update(seed.clone(), author.clone(), 0xaa, n, 1, prev.clone(), changes.clone()).unwrap();
        queue.add_update(volume.clone(), doc.clone(), 0xaa, n, 1, prev.clone(), changes, s.clone()).unwrap();
        // Queued twice by an app retrying its own call: once.
        queue.add_update(volume.clone(), doc.clone(), 0xaa, n, 1, prev.clone(), vec![n as u8; 4], s.clone()).unwrap();
        prev = s.hash.clone();
        sealed.push(s);
    }
    assert_eq!(queue.pending(volume.clone(), doc.clone()).unwrap().len(), 3);

    // The first is taken, the second was taken before (a repeat), the third's answer is lost.
    let server = serve(vec![
        Reply::With(200, "", r#"{"seq":3}"#.into()),
        Reply::With(200, "", r#"{"seq":4,"repeat":true}"#.into()),
        Reply::Drop,
        Reply::With(200, "", r#"{"seq":5,"repeat":true}"#.into()),
    ]);
    let s = stream(&server);
    assert_eq!(code(s.flush(queue.clone(), signer(&seed))).code(), Some(DocNetCode::UnknownOutcome));
    let left = queue.pending(volume.clone(), doc.clone()).unwrap();
    assert_eq!((left.len(), left[0].n, left[0].hash.clone()), (1, 2, sealed[2].hash.clone()));
    // The next flush sends the very same bytes: the server answers it as a repeat.
    assert_eq!(s.flush(queue.clone(), signer(&seed)).unwrap(), DocFlushed { sent: 1, left: 0 });
    let seen = server.seen.lock().unwrap();
    assert_eq!(seen[2].1, seen[3].1, "the same bytes went again");
    assert!(queue.pending(volume, doc).unwrap().is_empty());
    drop(queue);
    doc_outbox_wipe(path.display().to_string()).unwrap();
    assert!(!path.exists());
}

#[test]
fn under_a_new_epoch_the_queue_is_sealed_again_and_chained() {
    let (session, seed, author) = session_with(&[(1, vec![0x51; 32])]);
    let (queue, path) = outbox();
    let (volume, doc) = (vec![0x10; 16], vec![0x20; 16]);
    let (ab, c) = (fake_changes(0xaa, 0, 2, &[], "ab"), fake_changes(0xaa, 2, 1, &[], "c"));
    let e0 = session.write_update(seed.clone(), author.clone(), 0xaa, 0, 2, vec![], ab.clone()).unwrap();
    queue.add_update(volume.clone(), doc.clone(), 0xaa, 0, 2, vec![], ab, e0.clone()).unwrap();
    let e1 = session.write_update(seed.clone(), author.clone(), 0xaa, 2, 1, e0.hash.clone(), c.clone()).unwrap();
    queue.add_update(volume.clone(), doc.clone(), 0xaa, 2, 1, e0.hash.clone(), c, e1.clone()).unwrap();
    // A comment of an imported file: what the file says of its author must come through the queue's resealing.
    let from_file = DocFromFile { author: "Иванов И. И.".into(), at: Some(1_796_119_200) };
    let event = DocCommentEvent { thread: vec![0x77; 16], event: DocEvent::FromFile, target: vec![], text: "Проверьте".into(), mentions: vec![], from_file: Some(from_file.clone()) };
    let c0 = session.write_comment(seed.clone(), author.clone(), 0, vec![], event.clone()).unwrap();
    queue.add_comment(volume.clone(), doc.clone(), 0, vec![], event, c0.clone()).unwrap();

    // The key changed: epoch 2, and the queue sealed again under it.
    let (fresh, ..) = session_with(&[(1, vec![0x51; 32]), (2, vec![0x52; 32])]);
    assert_eq!(fresh.current_epoch().unwrap().number, 2);
    let server = serve(vec![Reply::With(200, "", r#"{"head":2,"records":[]}"#.into())]);
    assert_eq!(
        stream(&server).reseal(queue.clone(), fresh.clone(), 2, author.clone()).unwrap(),
        DocResealed { taken: 0, resealed: 3 }
    );
    assert!(server.seen.lock().unwrap()[0].0.contains("/records?after=2&"));
    // Sealed again and not yet signed: the extension signs them at the next flush.
    assert!(queue.pending(volume.clone(), doc.clone()).unwrap().iter().all(|r| r.signature.is_empty()));
    queue.sign_pending(&volume, &doc, signer(&seed).as_ref()).unwrap();
    let again = queue.pending(volume.clone(), doc.clone()).unwrap();
    assert_eq!(again.iter().map(|r| (r.kind, r.peer, r.n)).collect::<Vec<_>>(), [
        (DocPendingKind::Update, 0xaa, 0),
        (DocPendingKind::Update, 0xaa, 2),
        (DocPendingKind::Comment, 0, 0)
    ]);
    for (old, new) in [&e0, &e1, &c0].iter().zip(&again) {
        assert_ne!(old.hash, new.hash, "new records, not the old bytes");
    }
    // The new records check under the new epoch, the second chained to the first as sealed again.
    let engine: Arc<dyn DocEngineHost> = Arc::new(Fake::default());
    for (seq, record) in [(5, &again[0]), (6, &again[1])] {
        fresh.accept_update(seq, record.header.clone(), record.body.clone(), record.signature.clone(), engine.clone()).unwrap();
    }
    fresh.accept_comment(7, again[2].header.clone(), again[2].body.clone(), again[2].signature.clone()).unwrap();
    let entry = &fresh.threads()[0].entries[0];
    assert_eq!((entry.text.as_str(), entry.author.as_str(), entry.from_file.as_ref()), ("Проверьте", author.account.as_str(), Some(&from_file)));
    drop(queue);
    doc_outbox_wipe(path.display().to_string()).unwrap();
}

#[test]
fn a_wrong_key_does_not_open_the_queue() {
    let (queue, path) = outbox();
    drop(queue);
    if cfg!(target_vendor = "apple") {
        assert!(DocOutbox::open(path.display().to_string(), vec![8; 32]).is_err());
    }
    assert!(DocOutbox::open(path.display().to_string(), vec![8; 31]).is_err());
    doc_outbox_wipe(path.display().to_string()).unwrap();
}

/// an edit whose answer was lost was in fact taken under epoch 1. After the key changes it must not be
/// sealed again (another record at its `(p, n)` would be a forgery to the server and to co-authors): it is found in the
/// stream and leaves the queue as it is; the edit after it is sealed again, chained to the one the server has.
#[test]
fn a_record_the_server_took_is_not_sealed_again() {
    use base64::Engine as _;
    let (session, seed, author) = session_with(&[(1, vec![0x51; 32])]);
    let (queue, path) = outbox();
    let (volume, doc) = (vec![0x10; 16], vec![0x20; 16]);
    let (first, second) = (fake_changes(0xaa, 0, 1, &[], "a"), fake_changes(0xaa, 1, 1, &[], "b"));
    let taken = session.write_update(seed.clone(), author.clone(), 0xaa, 0, 1, vec![], first.clone()).unwrap();
    queue.add_update(volume.clone(), doc.clone(), 0xaa, 0, 1, vec![], first, taken.clone()).unwrap();
    let waiting = session.write_update(seed.clone(), author.clone(), 0xaa, 1, 1, taken.hash.clone(), second.clone()).unwrap();
    queue.add_update(volume.clone(), doc.clone(), 0xaa, 1, 1, taken.hash.clone(), second, waiting.clone()).unwrap();

    // The stream after 2 has the first edit (its answer was lost), and someone's comment.
    let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
    let page = format!(
        r#"{{"head":4,"records":[
            {{"seq":3,"type":"update","account":"anna","author":"31","signature":"{}","at":1,"header":"{}","body":"{}"}},
            {{"seq":4,"type":"comment","account":"boris","author":"41","signature":"AAAA","at":2,"header":"AQ==","body":"Ag=="}}]}}"#,
        b64(&taken.signature), b64(&taken.header), b64(&taken.body)
    );
    let server = serve(vec![Reply::With(200, "", page)]);
    // The key changed: epoch 2 (number 4 in the stream, after the taken edit) in the same session.
    let epoch = doc_epoch_make(seed.clone(), author.clone(), vec![0x52; 32], volume.clone(), doc.clone(), 2, 2).unwrap();
    session.add_epoch(DocNumbered { seq: 4, bytes: epoch.record.bytes, signature: epoch.record.signature }, vec![0x52; 32]).unwrap();
    let fresh = session.clone();
    let done = stream(&server).reseal(queue.clone(), fresh.clone(), 2, author.clone()).unwrap();
    assert_eq!(done, DocResealed { taken: 1, resealed: 1 });
    queue.sign_pending(&volume, &doc, signer(&seed).as_ref()).unwrap();
    let left = queue.pending(volume.clone(), doc.clone()).unwrap();
    assert_eq!((left.len(), left[0].n), (1, 1), "only the edit the server never took stays");
    assert_ne!(left[0].hash, waiting.hash, "sealed again under epoch 2");
    // It chains to the edit the server has: both check, in order, as a co-author reads them.
    let engine: Arc<dyn DocEngineHost> = Arc::new(Fake::default());
    fresh.accept_update(3, taken.header.clone(), taken.body.clone(), taken.signature.clone(), engine.clone()).unwrap();
    fresh.accept_update(5, left[0].header.clone(), left[0].body.clone(), left[0].signature.clone(), engine).unwrap();
    // Another session's document is refused before anything is read.
    let other = DocStream::new(server.base.clone(), "t".into(), vec![0x11; 16], vec![0x20; 16]).unwrap();
    assert!(matches!(other.reseal(queue.clone(), fresh, 0, author), Err(DocNetError::Invalid { .. })));
    drop(queue);
    doc_outbox_wipe(path.display().to_string()).unwrap();
}

/// What the screens call: the model's outgoing edits and a comment event are sealed and queued, each chain continued
/// from the queue or from what the session applied; an edit out of its chain's place is refused.
#[test]
fn edits_and_comments_are_queued_on_their_chains() {
    let (session, seed, author) = session_with(&[(1, vec![0x51; 32])]);
    let (queue, path) = outbox();
    let (volume, doc) = (vec![0x10; 16], vec![0x20; 16]);
    let out = |n, len, text: &str| DocOutgoing { peer: 0xaa, n, len, changes: fake_changes(0xaa, n, u64::from(len), &[], text) };
    let ids = queue.queue_edits(session.clone(), vec![out(0, 2, "ab"), out(2, 1, "c")], author.clone()).unwrap();
    assert_eq!(ids.len(), 2);
    let bad = queue.queue_edits(session.clone(), vec![out(5, 1, "x")], author.clone());
    assert!(matches!(bad, Err(DocNetError::Invalid { .. })), "a gap in the chain");
    let event = DocCommentEvent { thread: vec![0x77; 16], event: DocEvent::Create, target: vec![], text: "Да".into(), mentions: vec![], from_file: None };
    let first = queue.queue_comment(session.clone(), event.clone(), author.clone()).unwrap();
    let reply = DocCommentEvent { event: DocEvent::Reply, text: "И я".into(), ..event };
    let second = queue.queue_comment(session.clone(), reply, author.clone()).unwrap();
    queue.sign_pending(&volume, &doc, signer(&seed).as_ref()).unwrap();
    let pending = queue.pending(volume.clone(), doc.clone()).unwrap();
    assert_eq!(pending.iter().map(|r| (r.kind, r.n)).collect::<Vec<_>>(), [
        (DocPendingKind::Update, 0),
        (DocPendingKind::Update, 2),
        (DocPendingKind::Comment, 0),
        (DocPendingKind::Comment, 1)
    ]);
    assert_eq!((pending[2].hash.clone(), pending[3].hash.clone()), (first.hash, second.hash));
    // They check as they come back from the stream, in order: the chains are right.
    let engine: Arc<dyn DocEngineHost> = Arc::new(Fake::default());
    for (seq, r) in pending.iter().enumerate() {
        let seq = 3 + seq as u64;
        match r.kind {
            DocPendingKind::Update => session.accept_update(seq, r.header.clone(), r.body.clone(), r.signature.clone(), engine.clone()).map(|_| ()),
            DocPendingKind::Comment => session.accept_comment(seq, r.header.clone(), r.body.clone(), r.signature.clone()).map(|_| ()),
            DocPendingKind::Binding | DocPendingKind::Epoch => unreachable!("not queued here"),
        }
        .unwrap();
        queue.remove(r.id).unwrap();
    }
    // With the queue empty, the next ones continue from what the session applied.
    queue.queue_edits(session.clone(), vec![out(3, 1, "d")], author.clone()).unwrap();
    let next = DocCommentEvent { thread: vec![0x78; 16], event: DocEvent::Create, target: vec![], text: "Ещё".into(), mentions: vec![], from_file: None };
    queue.queue_comment(session.clone(), next, author.clone()).unwrap();
    queue.sign_pending(&volume, &doc, signer(&seed).as_ref()).unwrap();
    let pending = queue.pending(volume.clone(), doc.clone()).unwrap();
    assert_eq!(pending.iter().map(|r| r.n).collect::<Vec<_>>(), [3, 2]);
    session.accept_update(7, pending[0].header.clone(), pending[0].body.clone(), pending[0].signature.clone(), engine).unwrap();
    session.accept_comment(8, pending[1].header.clone(), pending[1].body.clone(), pending[1].signature.clone()).unwrap();
    // The mark is kept for the next opening, and forgotten with the document.
    assert_eq!(queue.mark(volume.clone(), doc.clone()).unwrap(), None);
    queue.save_mark(volume.clone(), doc.clone(), session.mark().unwrap(), 8).unwrap();
    queue.save_mark(volume.clone(), doc.clone(), session.mark().unwrap(), 9).unwrap();
    assert_eq!(queue.mark(volume.clone(), doc.clone()).unwrap(), Some(DocKept { mark: session.mark().unwrap(), after: 9 }));
    queue.forget(volume.clone(), doc.clone()).unwrap();
    assert_eq!(queue.mark(volume, doc).unwrap(), None);
    drop(queue);
    doc_outbox_wipe(path.display().to_string()).unwrap();
}

/// The snapshot's blob in the container agreed with the storage: back as it went, several blocks; another key, a block
/// changed, cut or swapped does not open.
#[test]
fn a_snapshot_blob_goes_in_the_agreed_container() {
    let id = vec![0x66; 16];
    let k_s = vec![0x77; 32];
    let state: Vec<u8> = (0..(zeyt_drive::BLOCK_BYTES + 1000)).map(|i| (i % 251) as u8).collect();
    let packed = doc_snapshot_pack(id.clone(), k_s.clone(), state.clone()).unwrap();
    assert_eq!((packed[0], &packed[1..17], u32::from_be_bytes(packed[17..21].try_into().unwrap())), (1, id.as_slice(), 2));
    assert_eq!(doc_snapshot_unpack(packed.clone(), k_s.clone()).unwrap(), DocSnapshotBlob { blob_id: id.clone(), state: state.clone() });
    assert!(doc_snapshot_unpack(packed.clone(), vec![0x78; 32]).is_err(), "another key");
    let mut changed = packed.clone();
    changed[40] ^= 1;
    assert!(doc_snapshot_unpack(changed, k_s.clone()).is_err(), "a byte of a block");
    assert!(doc_snapshot_unpack(packed[..packed.len() - 1].to_vec(), k_s.clone()).is_err(), "cut");
    let mut longer = packed.clone();
    longer.push(0);
    assert!(doc_snapshot_unpack(longer, k_s.clone()).is_err(), "a byte too many");
    // Another id in the header: the blocks are tied to theirs.
    let mut other = packed;
    other[1] ^= 1;
    assert!(doc_snapshot_unpack(other, k_s.clone()).is_err(), "another id");
    assert!(doc_snapshot_pack(id, k_s, Vec::new()).is_err(), "empty");
}

/// An epoch whose k_e the storage client opened: checked as any epoch, no volume key in the app.
#[test]
fn an_epoch_comes_in_with_its_key_alone() {
    let (session, seed, author) = session_with(&[]);
    let (volume, doc) = (vec![0x10; 16], vec![0x20; 16]);
    let epoch = doc_epoch_make(seed.clone(), author.clone(), vec![0x51; 32], volume.clone(), doc.clone(), 1, 1).unwrap();
    let numbered = DocNumbered { seq: 2, bytes: epoch.record.bytes.clone(), signature: epoch.record.signature.clone() };
    // A forged signature is refused before the key is used.
    let forged = DocNumbered { signature: vec![0; 64], ..numbered.clone() };
    assert!(session.add_epoch_key(forged, epoch.epoch_key.clone()).is_err());
    session.add_epoch_key(numbered.clone(), epoch.epoch_key.clone()).unwrap();
    assert_eq!(session.current_epoch().unwrap().number, 1);
    // Records sealed under it check.
    let sealed = session.write_update(seed, author, 0xaa, 0, 1, vec![], fake_changes(0xaa, 0, 1, &[], "a")).unwrap();
    let engine: Arc<dyn DocEngineHost> = Arc::new(Fake::default());
    session.accept_update(3, sealed.header, sealed.body, sealed.signature, engine).unwrap();
    assert!(matches!(session.add_epoch_key(numbered, vec![1; 31]), Err(DocError::Invalid { .. })), "a key of the wrong length");
}

/// The storage extension in the test: a fixed volume key, sealing and opening as the extension will.
struct FixedKeys {
    seed: Vec<u8>,
    author: DocAuthor,
    volume_key: Vec<u8>,
}

impl DocEpochKeys for FixedKeys {
    fn seal_doc_epoch(&self, volume: Vec<u8>, doc_id: Vec<u8>, epoch: u32) -> Result<DocSealedEpoch, DocNetError> {
        // Its own account and device: the app does not name the author.
        let made = doc_epoch_make(self.seed.clone(), self.author.clone(), self.volume_key.clone(), volume, doc_id, epoch, epoch)?;
        Ok(DocSealedEpoch { record: made.record.bytes, signature: made.record.signature, epoch_key: made.epoch_key })
    }
    fn open_doc_epoch(&self, _volume: Vec<u8>, record: Vec<u8>, _signature: Vec<u8>) -> Result<Vec<u8>, DocNetError> {
        let record = zeyt_doc::epoch::Epoch::from_bytes(&record).map_err(|e| DocNetError::invalid(e.to_string()))?;
        let key = zeyt_drive::Key::from_bytes(&self.volume_key).unwrap();
        Ok(record.open_key(&key).map_err(|e| DocNetError::invalid(e.to_string()))?.as_bytes().to_vec())
    }
}

/// `EpochChanged` in one call: the extension seals epoch 2, it is written and taken, the queue sealed again and sent;
/// or another device wrote epoch 2 first, and its record is taken through the extension instead.
#[test]
fn the_epoch_changes_in_one_call() {
    let (session, seed, author) = session_with(&[(1, vec![0x51; 32])]);
    let (queue, path) = outbox();
    let out = |n| DocOutgoing { peer: 0xaa, n, len: 1, changes: fake_changes(0xaa, n, 1, &[], "x") };
    queue.queue_edits(session.clone(), vec![out(0), out(1)], author.clone()).unwrap();
    let keys: Arc<dyn DocEpochKeys> = Arc::new(FixedKeys { seed: seed.clone(), author: author.clone(), volume_key: vec![0x52; 32] });
    let server = serve(vec![
        Reply::With(200, "", r#"{"seq":5}"#.into()),
        Reply::With(200, "", r#"{"head":5,"records":[]}"#.into()),
        Reply::With(200, "", r#"{"seq":6}"#.into()),
        Reply::With(200, "", r#"{"seq":7}"#.into()),
    ]);
    let done = stream(&server).change_epoch(session.clone(), queue.clone(), keys.clone(), signer(&seed), 2, author.clone()).unwrap();
    assert_eq!(done, DocEpochChanged { epoch: 2, ours: true, resealed: DocResealed { taken: 0, resealed: 2 }, sent: 2 });
    assert!(server.seen.lock().unwrap()[0].0.contains("/epochs "));
    assert!(queue.pending(vec![0x10; 16], vec![0x20; 16]).unwrap().is_empty());

    // Another device was first: the server has epoch 2 already; it is taken, opened by the extension.
    let (late, ..) = session_with(&[(1, vec![0x51; 32])]);
    let theirs = doc_epoch_make(seed.clone(), author.clone(), vec![0x52; 32], vec![0x10; 16], vec![0x20; 16], 2, 2).unwrap();
    use base64::Engine as _;
    let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
    let described = format!(
        r#"{{"doc":"x","node":"30303030-3030-3030-3030-303030303030","kind":"doc","head":9,"gone":false,"generation":2,
        "bindings":[],"epochs":[{{"epoch":2,"generation":2,"seq":9,"account":"anna","author":"31","record":"{}","signature":"{}"}}],
        "snapshot":null}}"#,
        b64(&theirs.record.bytes),
        b64(&theirs.record.signature)
    );
    let server = serve(vec![
        Reply::With(409, "", r#"{"code":"epoch_exists","detail":{}}"#.into()),
        Reply::With(200, "", described),
        Reply::With(200, "", r#"{"head":9,"records":[]}"#.into()),
    ]);
    let done = stream(&server).change_epoch(late.clone(), queue.clone(), keys, signer(&seed), 9, author.clone()).unwrap();
    assert_eq!((done.epoch, done.ours, done.sent), (2, false, 0));
    assert_eq!(late.current_epoch().unwrap(), DocEpoch { number: 2, hash: theirs.record.hash });
    drop(queue);
    doc_outbox_wipe(path.display().to_string()).unwrap();
}

/// The device's key is never in the app: the queue is signed in batches at flush. With the extension away, nothing is
/// sent and the records wait unsigned; with it back, they are signed and go, and their signatures check.
#[test]
fn the_queue_is_signed_by_the_extension_at_flush() {
    let (session, seed, author) = session_with(&[(1, vec![0x51; 32])]);
    let (queue, path) = outbox();
    let (volume, doc) = (vec![0x10; 16], vec![0x20; 16]);
    let out = |n| DocOutgoing { peer: 0xaa, n, len: 1, changes: fake_changes(0xaa, n, 1, &[], "x") };
    queue.queue_edits(session.clone(), (0..70).map(out).collect(), author.clone()).unwrap();
    let server = serve((0..70).map(|i| Reply::With(200, "", format!(r#"{{"seq":{}}}"#, 3 + i))).collect());
    let s = stream(&server);
    assert_eq!(code(s.flush(queue.clone(), Arc::new(Away))).code(), Some(DocNetCode::Signer));
    assert!(server.seen.lock().unwrap().is_empty(), "nothing went out unsigned");
    assert_eq!(queue.pending(volume.clone(), doc.clone()).unwrap().len(), 70);
    // A signer that answers one signature short is refused as well.
    struct Short;
    impl DocSigner for Short {
        fn sign(&self, batch: Vec<DocToSign>) -> Result<Vec<Vec<u8>>, DocNetError> {
            Ok(vec![vec![0; 64]; batch.len() - 1])
        }
    }
    assert_eq!(code(s.flush(queue.clone(), Arc::new(Short))).code(), Some(DocNetCode::Signer));
    // Back: 70 records in two batches (64 + 6), each signature the device's over its label and bytes.
    struct Counting(Signs, Mutex<Vec<usize>>);
    impl DocSigner for Counting {
        fn sign(&self, batch: Vec<DocToSign>) -> Result<Vec<Vec<u8>>, DocNetError> {
            self.1.lock().unwrap().push(batch.len());
            assert!(batch.iter().all(|r| r.label == "zeyt-doc-update-v1"));
            self.0.sign(batch)
        }
    }
    let counting = Arc::new(Counting(Signs(zeyt_drive::DeviceKeys::from_seed(&seed).unwrap()), Mutex::new(Vec::new())));
    let pending = queue.pending(volume.clone(), doc.clone()).unwrap();
    assert_eq!(s.flush(queue.clone(), counting.clone()).unwrap().sent, 70);
    assert_eq!(*counting.1.lock().unwrap(), [64, 6]);
    use base64::Engine as _;
    let seen = server.seen.lock().unwrap();
    let first: serde_json::Value = serde_json::from_str(&seen[0].1).unwrap();
    let signature = base64::engine::general_purpose::STANDARD.decode(first["signature"].as_str().unwrap()).unwrap();
    let engine: Arc<dyn DocEngineHost> = Arc::new(Fake::default());
    session.accept_update(3, pending[0].header.clone(), pending[0].body.clone(), signature, engine).unwrap();
    drop(queue);
    doc_outbox_wipe(path.display().to_string()).unwrap();
}

/// A table's personal view: kept encrypted with the queue, by document and view, replaced
/// on saving, refused when it names another document or view, forgotten with the document, and read back from a real
/// book's bytes into another book.
#[test]
fn a_personal_view_is_kept_in_the_encrypted_base() {
    let (queue, path) = outbox();
    let (volume, doc, view, other) = (vec![1; 16], vec![2; 16], vec![3; 16], vec![4; 16]);
    let book = crate::sheet::SheetBook::create(1, "Лист 1".into()).unwrap();
    let sheet = book.sheets()[0].id.clone();
    book.set_input(sheet.clone(), 0, 0, "Аренда".into()).unwrap();
    book.set_filter(sheet.clone(), 0, Some(crate::sheet::SheetFilter::Values { values: vec!["Аренда".into()] })).unwrap();
    let bytes = book.personal_view(doc.clone(), view.clone()).unwrap();
    assert_eq!(queue.personal_view(volume.clone(), doc.clone(), view.clone()).unwrap(), None);
    queue.save_personal_view(volume.clone(), doc.clone(), view.clone(), bytes.clone()).unwrap();
    assert_eq!(queue.personal_view(volume.clone(), doc.clone(), view.clone()).unwrap(), Some(bytes.clone()));
    // Bytes of another document or view are not kept under this one.
    assert!(queue.save_personal_view(volume.clone(), other.clone(), view.clone(), bytes.clone()).is_err());
    assert!(queue.save_personal_view(volume.clone(), doc.clone(), other.clone(), bytes.clone()).is_err());
    assert!(queue.save_personal_view(volume.clone(), doc.clone(), view.clone(), vec![1; 10]).is_err());
    // The same table opened again here takes the filter back.
    let again = crate::sheet::SheetBook::open(book.state().unwrap(), 1).unwrap();
    again.set_personal_view(doc.clone(), view.clone(), queue.personal_view(volume.clone(), doc.clone(), view.clone()).unwrap().unwrap()).unwrap();
    assert_eq!(again.personal_view(doc.clone(), view.clone()).unwrap(), bytes);
    // A newer one replaces it; the file holds no cell's text in the clear.
    book.set_filter(sheet, 0, None).unwrap();
    let cleared = book.personal_view(doc.clone(), view.clone()).unwrap();
    queue.save_personal_view(volume.clone(), doc.clone(), view.clone(), cleared.clone()).unwrap();
    assert_eq!(queue.personal_view(volume.clone(), doc.clone(), view.clone()).unwrap(), Some(cleared));
    queue.save_personal_view(volume.clone(), doc.clone(), view.clone(), bytes).unwrap();
    drop(queue);
    let raw = std::fs::read(&path).unwrap();
    assert!(!raw.windows("Аренда".len()).any(|w| w == "Аренда".as_bytes()));
    let queue = DocOutbox::open(path.display().to_string(), vec![7; 32]).unwrap();
    assert!(queue.personal_view(volume.clone(), doc.clone(), view.clone()).unwrap().is_some());
    queue.forget(volume.clone(), doc.clone()).unwrap();
    assert_eq!(queue.personal_view(volume, doc, view).unwrap(), None);
    drop(queue);
    doc_outbox_wipe(path.display().to_string()).unwrap();
}

/// A document's picture: sealed under its own key in a new blob each time, opened only with its reference, its type
/// checked both ways; an import's picture is pointed at its upload by `setImageBlob`.
#[test]
fn a_picture_is_sealed_for_its_document() {
    // A 1 × 1 PNG.
    let png: Vec<u8> = vec![
        0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 13, b'I', b'H', b'D', b'R', 0, 0, 0, 1, 0, 0, 0, 1, 8, 6, 0,
        0, 0, 0x1F, 0x15, 0xC4, 0x89, 0, 0, 0, 10, b'I', b'D', b'A', b'T', 0x78, 0x9C, 0x63, 0, 1, 0, 0, 5, 0, 1, 0x0D,
        0x0A, 0x2D, 0xB4, 0, 0, 0, 0, b'I', b'E', b'N', b'D', 0xAE, 0x42, 0x60, 0x82,
    ];
    let a = doc_image_pack(png.clone(), "Схема".into()).unwrap();
    let b = doc_image_pack(png.clone(), String::new()).unwrap();
    assert_ne!(a.blob_id, b.blob_id, "a new blob each time");
    assert_ne!(a.image.blob, b.image.blob, "and a key of its own");
    assert_eq!((a.image.mime.as_str(), a.image.width, a.image.height, a.image.alt.as_str()), ("image/png", 1, 1, "Схема"));
    assert!(a.image.blob.starts_with("zb1:"));
    assert_eq!(doc_image_blob_id(a.image.clone()), Some(a.blob_id.clone()));
    assert_eq!(doc_image_unpack(a.container.clone(), a.image.clone()).unwrap(), png);
    // Another picture's blob, another key, a type the reference does not say: refused.
    assert!(doc_image_unpack(b.container.clone(), a.image.clone()).is_err());
    let wrong_type = crate::model::DocImageRef { mime: "image/jpeg".into(), ..a.image.clone() };
    assert!(doc_image_unpack(a.container.clone(), wrong_type).is_err());
    // Not a picture, or too large: not packed.
    assert!(doc_image_pack(b"<svg/>".to_vec(), String::new()).is_err());
    assert!(doc_image_pack(vec![0xFF, 0xD8, 0xFF], String::new()).is_err(), "no size in the header");
    let local = crate::model::DocImageRef { blob: "local:1".into(), ..a.image.clone() };
    assert_eq!(doc_image_blob_id(local), None);
    // An import's key pointed at the upload.
    let text = crate::model::DocText::create(1).unwrap();
    let key = crate::model::DocImageRef { blob: "docx-image-1".into(), ..a.image.clone() };
    text.insert_image(0, key).unwrap();
    assert_eq!(text.set_image_blob("docx-image-1".into(), a.image.clone()).unwrap(), 1);
    assert_eq!(text.set_image_blob("docx-image-1".into(), a.image.clone()).unwrap(), 0);
}

/// Mentions after a comment the server took: the push once per person, the people without access named, a missing
/// comment told apart; nothing goes for an empty list.
#[test]
fn mentions_name_people_or_say_who_cannot_open() {
    let server = serve(vec![
        Reply::With(200, "", r#"{"mentioned":["boris"],"repeat":["vera"]}"#.into()),
        Reply::With(409, "", r#"{"code":"no_access","detail":{"accounts":["gleb"]}}"#.into()),
        Reply::With(404, "", r#"{"code":"no_comment"}"#.into()),
    ]);
    let s = stream(&server);
    assert_eq!(s.mention(12, vec![]).unwrap(), DocMentioned { mentioned: 0, repeat: 0 });
    assert_eq!(s.mention(12, vec!["boris".into(), "vera".into()]).unwrap(), DocMentioned { mentioned: 1, repeat: 1 });
    match code(s.mention(12, vec!["gleb".into()])) {
        DocNetError::Failed { code: DocNetCode::NoAccess, accounts, .. } => assert_eq!(accounts, ["gleb"]),
        other => panic!("{other:?}"),
    }
    assert_eq!(code(s.mention(99, vec!["boris".into()])).code(), Some(DocNetCode::NoComment));
    let seen = server.seen.lock().unwrap();
    assert!(seen[0].0.starts_with("POST /drive/v1/docs/") && seen[0].0.contains("/mentions"), "{:?}", seen[0]);
    assert_eq!(serde_json::from_str::<serde_json::Value>(&seen[0].1).unwrap(), serde_json::json!({"comment": 12, "accounts": ["boris", "vera"]}));
}

/// A newcomer's comments: only the comment records where the server filters them; an older server's `bad_kind` and the
/// whole stream is read.
#[test]
fn catching_up_comments_asks_for_comments_only() {
    let server = serve(vec![
        Reply::With(400, "", r#"{"code":"bad_kind"}"#.into()),
        Reply::With(200, "", r#"{"head":3,"records":[]}"#.into()),
    ]);
    let s = stream(&server);
    let (session, _, _) = session_with(&[]);
    assert_eq!(s.catch_up_comments(session, 3).unwrap(), DocCaughtUp { comments: 0, refused: 0 });
    let seen = server.seen.lock().unwrap();
    assert!(seen[0].0.contains("&kind=comment"), "{:?}", seen[0]);
    assert!(!seen[1].0.contains("kind="), "the fallback reads everything: {:?}", seen[1]);
}

/// A seeded fuzz of pictures (FUZZ_ROUNDS, FUZZ_FROM): a container or reference damaged anywhere — a byte flipped, cut,
/// lengthened, another picture's blob, another key, another type — opens to the original bytes or not at all, and never
/// panics. Random bytes are never packed as a picture.
#[test]
fn fuzz_pictures() {
    let rounds: u64 = std::env::var("FUZZ_ROUNDS").ok().and_then(|s| s.parse().ok()).unwrap_or(200);
    let from: u64 = std::env::var("FUZZ_FROM").ok().and_then(|s| s.parse().ok()).unwrap_or(1);
    let png: Vec<u8> = vec![
        0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 13, b'I', b'H', b'D', b'R', 0, 0, 0, 1, 0, 0, 0, 1, 8, 6, 0,
        0, 0, 0x1F, 0x15, 0xC4, 0x89, 0, 0, 0, 10, b'I', b'D', b'A', b'T', 0x78, 0x9C, 0x63, 0, 1, 0, 0, 5, 0, 1, 0x0D,
        0x0A, 0x2D, 0xB4, 0, 0, 0, 0, b'I', b'E', b'N', b'D', 0xAE, 0x42, 0x60, 0x82,
    ];
    let other = doc_image_pack(png.clone(), String::new()).unwrap();
    for seed in from..from + rounds {
        let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15).max(1);
        let mut rnd = |n: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            if n == 0 { 0 } else { x % n }
        };
        // Random bytes, with a picture's signature now and then: never packed unless they are one.
        let mut junk: Vec<u8> = (0..rnd(64)).map(|_| rnd(256) as u8).collect();
        if rnd(2) == 0 {
            let head: &[u8] = [&[0xFF, 0xD8, 0xFF][..], &png[..8], b"GIF89a"][rnd(3) as usize];
            junk.splice(0..0, head.iter().copied());
        }
        if let Ok(packed) = doc_image_pack(junk.clone(), String::new()) {
            assert_eq!(doc_image_unpack(packed.container, packed.image).unwrap(), junk, "seed {seed}");
        }
        let packed = doc_image_pack(png.clone(), "схема".into()).unwrap();
        let (mut container, mut image) = (packed.container.clone(), packed.image.clone());
        match rnd(7) {
            0 => {
                let i = rnd(container.len() as u64) as usize;
                container[i] ^= 1 << rnd(8);
            }
            1 => container.truncate(rnd(container.len() as u64) as usize),
            2 => container.extend((0..1 + rnd(16)).map(|_| rnd(256) as u8)),
            3 => container = other.container.clone(),
            4 => image.blob = other.image.blob.clone(),
            5 => image.mime = ["image/jpeg", "image/gif", "image/svg+xml", ""][rnd(4) as usize].into(),
            _ => {
                let mut blob = image.blob.into_bytes();
                let i = rnd(blob.len() as u64) as usize;
                blob[i] = b"0123456789abcdef.:_-zbA"[rnd(23) as usize];
                image.blob = String::from_utf8(blob).unwrap();
            }
        }
        match std::panic::catch_unwind(|| doc_image_unpack(container, image)) {
            Ok(Ok(bytes)) => assert_eq!(bytes, png, "seed {seed}: opened to something else"),
            Ok(Err(_)) => {}
            Err(_) => panic!("seed {seed}: panicked"),
        }
    }
}

/// A blob of a document is read only within its limit: a snapshot's container past the model's largest state (17 blocks)
/// and a picture's past 20 MiB are refused before anything is opened.
#[test]
fn blobs_past_their_limit_are_refused_unopened() {
    let key = vec![7u8; 32];
    let id = vec![1u8; 16];
    // The largest state packs and opens; a container claiming more blocks, or longer, does not open.
    assert!(doc_snapshot_pack(id.clone(), key.clone(), vec![0; 18 * 4 * 1024 * 1024]).is_err(), "past 17 blocks");
    let fits = doc_snapshot_pack(id.clone(), key.clone(), vec![3; 64 * 1024 * 1024 + 8]).unwrap();
    assert!((fits.len() as u64) <= doc_blob_most());
    assert_eq!(doc_snapshot_unpack(fits.clone(), key.clone()).unwrap().state.len(), 64 * 1024 * 1024 + 8);
    let mut longer = fits;
    longer.resize(doc_blob_most() as usize + 1, 0);
    assert!(doc_snapshot_unpack(longer, key.clone()).is_err());
    let mut many = vec![1u8];
    many.extend_from_slice(&id);
    many.extend_from_slice(&1000u32.to_be_bytes());
    assert!(doc_snapshot_unpack(many, key).is_err(), "too many blocks named");
    // A picture's container past 20 MiB is not opened.
    let ref_ = crate::model::DocImageRef { blob: format!("zb1:{}.{}", "01".repeat(16), "A".repeat(43)), mime: "image/png".into(), width: 1, height: 1, alt: String::new() };
    assert!(doc_image_unpack(vec![0; 22 * 1024 * 1024], ref_).is_err());
}

/// A document's local copy is kept encrypted with the queue: back as it went, replaced, forgotten with the document, and
/// none of its text in the clear in the file.
#[test]
fn a_local_copy_is_kept_in_the_encrypted_base() {
    let (queue, path) = outbox();
    let (volume, doc) = (vec![1; 16], vec![2; 16]);
    let text = crate::model::DocText::create(1).unwrap();
    text.replace(0, 0, "Секретный черновик".into()).unwrap();
    assert_eq!(queue.local_copy(volume.clone(), doc.clone()).unwrap(), None);
    queue.save_local_copy(volume.clone(), doc.clone(), DocLocalCopy { state: text.state().unwrap(), peer: text.peer() }).unwrap();
    let kept = queue.local_copy(volume.clone(), doc.clone()).unwrap().unwrap();
    assert_eq!(kept.peer, 1);
    let back = crate::model::DocText::open(kept.state, kept.peer).unwrap();
    assert_eq!(back.plain_text(), text.plain_text());
    // The peer's counters go on from the copy: a new edit is numbered after the old ones.
    back.replace(0, 0, "x".into()).unwrap();
    let next = back.take_outgoing().unwrap();
    assert!(next.iter().all(|o| o.peer == 1) && next[0].n > 0, "{next:?}");
    drop(queue);
    let raw = std::fs::read(&path).unwrap();
    assert!(!raw.windows("Секретный".len()).any(|w| w == "Секретный".as_bytes()), "no text in the clear");
    let queue = DocOutbox::open(path.display().to_string(), vec![7; 32]).unwrap();
    queue.forget(volume.clone(), doc.clone()).unwrap();
    assert_eq!(queue.local_copy(volume, doc).unwrap(), None);
    drop(queue);
    doc_outbox_wipe(path.display().to_string()).unwrap();
}

/// «Часть старых версий не перемещена»: what a move left out stays past a restart, by the new volume;
/// `forget` and the wipe drop it.
#[test]
fn a_moves_note_outlives_a_restart() {
    let (queue, path) = outbox();
    let (to, doc) = (vec![3; 16], vec![4; 16]);
    assert_eq!(queue.moved_note(to.clone(), doc.clone()).unwrap(), 0, "not moved by this device");
    queue.save_moved_note(&to, &doc, 2).unwrap();
    queue.save_moved_note(&to, &doc, 3).unwrap();
    drop(queue);
    let queue = DocOutbox::open(path.display().to_string(), vec![7; 32]).unwrap();
    assert_eq!(queue.moved_note(to.clone(), doc.clone()).unwrap(), 3, "the last move's, after a restart");
    assert_eq!(queue.moved_note(vec![9; 16], doc.clone()).unwrap(), 0, "another volume's");
    queue.forget(to.clone(), doc.clone()).unwrap();
    assert_eq!(queue.moved_note(to.clone(), doc.clone()).unwrap(), 0);
    queue.save_moved_note(&to, &doc, 1).unwrap();
    drop(queue);
    doc_outbox_wipe(path.display().to_string()).unwrap();
    let queue = DocOutbox::open(path.display().to_string(), vec![7; 32]).unwrap();
    assert_eq!(queue.moved_note(to, doc).unwrap(), 0, "wiped");
    drop(queue);
    doc_outbox_wipe(path.display().to_string()).unwrap();
}

/// «Сведения»: the size now adds the pictures the text names, each blob once, by the sizes the server lists — a
/// picture not named there counts nothing, one named but no longer in the text counts nothing; with versions is the
/// server's. Naming a picture: the server's codes read for the screen.
#[test]
fn a_documents_size_adds_the_pictures_its_text_names() {
    let (a, b, gone) = ([0xa1u8; 16], [0xb2u8; 16], [0xc3u8; 16]);
    let hex = |id: [u8; 16]| uuid::Uuid::from_bytes(id).to_string();
    let image = |id: [u8; 16]| crate::model::DocImageRef {
        blob: format!("zb1:{}.{}", id.iter().map(|x| format!("{x:02x}")).collect::<String>(), "A".repeat(43)),
        mime: "image/png".into(),
        width: 1,
        height: 1,
        alt: String::new(),
    };
    let listed = format!(r#"{{"images":[{{"blob":"{}","size":100}},{{"blob":"{}","size":7}}]}}"#, hex(a), hex(gone));
    let server = serve(vec![
        Reply::With(200, "", r#"{"bytes_current":1000,"bytes_with_versions":5000}"#.into()),
        Reply::With(200, "", listed),
        Reply::With(200, "", r#"{"bytes_current":1000,"bytes_with_versions":5000}"#.into()),
        Reply::With(409, "", r#"{"code":"no_blob"}"#.into()),
        Reply::With(409, "", r#"{"code":"limit","detail":{"most":10000}}"#.into()),
        Reply::With(200, "", r#"{"blob":"x","size":100,"repeat":true}"#.into()),
    ]);
    let s = stream(&server);
    // `a` twice in the text, `b` not named on the server, `gone` named but not in the text, a local one not uploaded.
    let local = crate::model::DocImageRef { blob: "local:1".into(), ..image(a) };
    assert_eq!(s.size(vec![image(a), image(a), image(b), local]).unwrap(), DocSize { current: 1100, with_versions: 5000 });
    assert_eq!(s.size(vec![]).unwrap(), DocSize { current: 1000, with_versions: 5000 }, "no pictures: no /images");
    assert_eq!(s.name_image(a.to_vec()).unwrap_err().code(), Some(DocNetCode::NotFound));
    assert_eq!(s.name_image(a.to_vec()).unwrap_err().code(), Some(DocNetCode::TooLarge));
    assert_eq!(s.name_image(a.to_vec()).unwrap(), DocImageNamed { size: 100, repeat: true });
    let seen = server.seen.lock().unwrap();
    assert!(seen[0].0.starts_with("GET /drive/v1/docs/") && seen[0].0.contains("/size "), "{:?}", seen[0]);
    assert!(seen[1].0.contains("/images "), "{:?}", seen[1]);
    assert!(seen[3].0.starts_with("POST ") && seen[3].1.contains(&hex(a)), "{:?}", seen[3]);
}

/// The role the connection says: the four of the server, and nothing for another message or a role this
/// client does not know (a newer server's); writing from `Edit` up.
#[test]
fn the_connections_role_is_read() {
    use super::live::role_of;
    for (text, role) in [("view", DocRole::View), ("edit", DocRole::Edit), ("manage", DocRole::Manage), ("owner", DocRole::Owner)] {
        assert_eq!(role_of(&serde_json::json!({ "type": "role", "role": text })), Some(role));
    }
    assert_eq!(role_of(&serde_json::json!({ "type": "role", "role": "comment" })), None, "unknown: no guess");
    assert_eq!(role_of(&serde_json::json!({ "type": "presence", "role": "edit" })), None);
    assert_eq!(role_of(&serde_json::json!({ "type": "role" })), None);
    assert_eq!(
        [DocRole::View, DocRole::Edit, DocRole::Manage, DocRole::Owner].map(doc_role_may_write),
        [false, true, true, true]
    );
}

/// A removed device: the server's `device_removed` is its own code, not «Нет доступа»; a plain 403 stays
/// `forbidden`. A signer that says so (the storage extension's word) stops a flush: nothing sent, nothing tried again.
#[test]
fn a_removed_device_is_told_apart() {
    let server = serve(vec![
        Reply::With(403, "", r#"{"code":"device_removed"}"#.into()),
        Reply::With(403, "", r#"{"code":"forbidden"}"#.into()),
    ]);
    assert_eq!(stream(&server).describe().unwrap_err().code(), Some(DocNetCode::DeviceRemoved));
    assert_eq!(stream(&server).describe().unwrap_err().code(), Some(DocNetCode::Forbidden));
    // The device is wiped on it: nothing but the explicit 403 `device_removed` reads as it — not a server's failure
    // with the same word, not a 403 without a body, not a lost answer, not a network down.
    let lookalikes = serve(vec![
        Reply::With(500, "", r#"{"code":"device_removed"}"#.into()),
        Reply::With(503, "", String::new()),
        Reply::With(403, "", String::new()),
        Reply::With(401, "", r#"{"code":"device_removed"}"#.into()),
        Reply::Drop,
    ]);
    let codes: Vec<Option<DocNetCode>> = (0..5).map(|_| stream(&lookalikes).describe().unwrap_err().code()).collect();
    assert!(codes.iter().all(|c| *c != Some(DocNetCode::DeviceRemoved)), "{codes:?}");
    assert_eq!(codes[2], Some(DocNetCode::Forbidden));
    let down = DocStream::new("http://127.0.0.1:9/drive/v1".into(), "token".into(), vec![0x10; 16], vec![0x20; 16]).unwrap();
    assert_eq!(down.describe().unwrap_err().code(), Some(DocNetCode::Offline));

    struct Removed;
    impl DocSigner for Removed {
        fn sign(&self, _batch: Vec<DocToSign>) -> Result<Vec<Vec<u8>>, DocNetError> {
            Err(DocNetError::failed(DocNetCode::DeviceRemoved, "the extension: this device was removed"))
        }
    }
    let (session, _, author) = session_with(&[(1, vec![0x51; 32])]);
    let (queue, path) = outbox();
    let place = session.place();
    let (volume, doc) = (place.volume.to_vec(), place.doc_id.to_vec());
    let edit = DocOutgoing { peer: 0xaa, n: 0, len: 1, changes: fake_changes(0xaa, 0, 1, &[], "a") };
    queue.queue_edits(session.clone(), vec![edit], author).unwrap();
    let nobody = serve(vec![]);
    let s = DocStream::new(nobody.base.clone(), "token".into(), volume.clone(), doc.clone()).unwrap();
    assert_eq!(s.flush(queue.clone(), Arc::new(Removed)).unwrap_err().code(), Some(DocNetCode::DeviceRemoved));
    assert_eq!(queue.pending(volume, doc).unwrap().len(), 1, "kept until the app wipes, not sent");
    assert!(nobody.seen.lock().unwrap().is_empty(), "nothing sent");
    drop(queue);
    doc_outbox_wipe(path.display().to_string()).unwrap();
}

/// The wipe of a removed device: every document's queue, marks, views, local copies and moved notes go; the outbox
/// refuses everything after it, a repeat does nothing, and the file opened again with its key holds none of it.
#[test]
fn a_removed_devices_wipe_leaves_nothing() {
    let (session, _, author) = session_with(&[(1, vec![0x51; 32])]);
    let (queue, path) = outbox();
    let edit = DocOutgoing { peer: 0xaa, n: 0, len: 1, changes: fake_changes(0xaa, 0, 1, &[], "тайный черновик") };
    queue.queue_edits(session.clone(), vec![edit], author).unwrap();
    assert_eq!(queue.documents_with_pending().unwrap().len(), 1);
    for (volume, doc) in [(vec![1; 16], vec![2; 16]), (vec![3; 16], vec![4; 16])] {
        queue.save_mark(volume.clone(), doc.clone(), session.mark().unwrap(), 3).unwrap();
        let view = [vec![1u8], doc.clone(), vec![9; 16], vec![0; 4]].concat();
        queue.save_personal_view(volume.clone(), doc.clone(), vec![9; 16], view).unwrap();
        let text = crate::model::DocText::create(5).unwrap();
        text.replace(0, 0, "Секретный черновик".into()).unwrap();
        queue.save_local_copy(volume.clone(), doc.clone(), DocLocalCopy { state: text.state().unwrap(), peer: 5 }).unwrap();
        queue.save_moved_note(&volume, &doc, 2).unwrap();
    }
    queue.wipe_all().unwrap();
    queue.wipe_all().unwrap();
    let (volume, doc) = (vec![1; 16], vec![2; 16]);
    assert!(queue.pending(volume.clone(), doc.clone()).is_err(), "refuses reading");
    assert!(queue.local_copy(volume.clone(), doc.clone()).is_err());
    assert!(queue.save_moved_note(&volume, &doc, 1).is_err(), "and writing");
    drop(queue);
    let raw = std::fs::read(&path).unwrap();
    assert!(!raw.windows("Секретный".len()).any(|w| w == "Секретный".as_bytes()));
    let again = DocOutbox::open(path.display().to_string(), vec![7; 32]).unwrap();
    assert!(again.documents_with_pending().unwrap().is_empty());
    for (volume, doc) in [(vec![1u8; 16], vec![2u8; 16]), (vec![3; 16], vec![4; 16])] {
        assert!(again.pending(volume.clone(), doc.clone()).unwrap().is_empty());
        assert_eq!(again.mark(volume.clone(), doc.clone()).unwrap(), None);
        assert_eq!(again.local_copy(volume.clone(), doc.clone()).unwrap(), None);
        assert_eq!(again.personal_view(volume.clone(), doc.clone(), vec![9; 16]).unwrap(), None);
        assert_eq!(again.moved_note(volume, doc).unwrap(), 0);
    }
    drop(again);
    doc_outbox_wipe(path.display().to_string()).unwrap();
}

/// `…/live` of a removed device ends for good with `deviceRemoved`: closed by the server with 4412, or refused 403
/// `device_removed` at the upgrade — no reconnecting.
#[test]
fn live_ends_for_a_removed_device() {
    use std::net::TcpListener;
    struct States(Mutex<Vec<DocLiveState>>);
    impl DocLiveListener for States {
        fn on_record(&self, _record: DocStreamRecord) {}
        fn on_presence(&self, _presence: DocPresenceIn) {}
        fn on_state(&self, state: DocLiveState) {
            self.0.lock().unwrap().push(state);
        }
        fn on_role(&self, _role: DocRole) {}
    }
    // (closed by the socket with this code, or refused 403 at the upgrade) → the end heard. 4403 is a lost access.
    for (close, expected) in [(Some(4412), DocNetCode::DeviceRemoved), (None, DocNetCode::DeviceRemoved), (Some(4403), DocNetCode::Forbidden)] {
        let closed_by_socket = close.is_some();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}/drive/v1", listener.local_addr().unwrap());
        let connections = Arc::new(Mutex::new(0));
        let count = connections.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { return };
                *count.lock().unwrap() += 1;
                let mut head = [0u8; 4096];
                let n = stream.peek(&mut head).unwrap_or(0);
                let request = String::from_utf8_lossy(&head[..n]).to_string();
                if request.contains("/records?") {
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut line = String::new();
                    while reader.read_line(&mut line).is_ok_and(|n| n > 0) && line != "\r\n" {
                        line.clear();
                    }
                    let body = r#"{"head":0,"records":[]}"#;
                    let _ = write!(stream, "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len());
                } else if closed_by_socket {
                    let mut socket = tungstenite::accept(stream).unwrap();
                    let frame = tungstenite::protocol::CloseFrame { code: tungstenite::protocol::frame::coding::CloseCode::Library(close.unwrap()), reason: "closed".into() };
                    let _ = socket.close(Some(frame));
                    let _ = socket.flush();
                    std::thread::sleep(std::time::Duration::from_millis(200));
                } else {
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut line = String::new();
                    while reader.read_line(&mut line).is_ok_and(|n| n > 0) && line != "\r\n" {
                        line.clear();
                    }
                    let body = r#"{"code":"device_removed"}"#;
                    let _ = write!(stream, "HTTP/1.1 403 Forbidden\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len());
                }
            }
        });
        let stream = DocStream::new(base, "token".into(), vec![0x10; 16], vec![0x20; 16]).unwrap();
        let states = Arc::new(States(Mutex::new(Vec::new())));
        let live = DocLive::start(stream, 0, states.clone());
        let began = std::time::Instant::now();
        while !states.0.lock().unwrap().iter().any(|s| matches!(s, DocLiveState::Closed { .. })) && began.elapsed().as_secs() < 5 {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let seen = states.0.lock().unwrap().clone();
        assert_eq!(seen.last(), Some(&DocLiveState::Closed { code: Some(expected) }), "{close:?}: {seen:?}");
        std::thread::sleep(std::time::Duration::from_millis(600));
        assert_eq!(*connections.lock().unwrap(), 2, "{close:?}: no reconnecting");
        live.stop();
    }
}
