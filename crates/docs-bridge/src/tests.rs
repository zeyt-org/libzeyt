// SPDX-License-Identifier: Apache-2.0
//! The bindings as an app uses them: Anna and Boris start a document, write and check edits, comments, presence and a
//! snapshot; forgeries come back as codes and the screen's notices.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use super::*;

/// A stand-in engine: `changes = peer u64 | start u64 | len u64 | dep count u8 | (peer u64 | counter u64)* | text`,
/// `state = count u8 | (peer u64 | next u64)*`.
#[derive(Default)]
pub(crate) struct Fake {
    ops: Mutex<BTreeSet<(u64, u64)>>,
}

fn u64_at(bytes: &[u8], at: usize) -> Result<u64, DocEngineError> {
    let refused = || DocEngineError::Refused { why: "short".into() };
    Ok(u64::from_be_bytes(bytes.get(at..at + 8).ok_or_else(refused)?.try_into().map_err(|_| refused())?))
}

pub(crate) fn fake_changes(peer: u64, start: u64, len: u64, deps: &[(u64, u64)], text: &str) -> Vec<u8> {
    let mut out = [peer.to_be_bytes(), start.to_be_bytes(), len.to_be_bytes()].concat();
    out.push(u8::try_from(deps.len()).unwrap());
    for (p, c) in deps {
        out.extend_from_slice(&p.to_be_bytes());
        out.extend_from_slice(&c.to_be_bytes());
    }
    out.extend_from_slice(text.as_bytes());
    out
}

impl DocEngineHost for Fake {
    fn engine(&self) -> u16 {
        1
    }

    fn describe(&self, changes: Vec<u8>) -> Result<Vec<DocChange>, DocEngineError> {
        let count = usize::from(*changes.get(24).ok_or(DocEngineError::Refused { why: "short".into() })?);
        let deps = (0..count)
            .map(|i| Ok(DocOp { peer: u64_at(&changes, 25 + 16 * i)?, counter: u64_at(&changes, 33 + 16 * i)? }))
            .collect::<Result<Vec<_>, DocEngineError>>()?;
        Ok(vec![DocChange { peer: u64_at(&changes, 0)?, start: u64_at(&changes, 8)?, len: u64_at(&changes, 16)?, deps }])
    }

    fn contains(&self, op: DocOp) -> bool {
        self.ops.lock().unwrap().contains(&(op.peer, op.counter))
    }

    fn apply(&self, changes: Vec<u8>) -> Result<(), DocEngineError> {
        let change = self.describe(changes)?.remove(0);
        let mut ops = self.ops.lock().unwrap();
        for counter in change.start..change.start + change.len {
            ops.insert((change.peer, counter));
        }
        Ok(())
    }

    fn same_state(&self, state: Vec<u8>, version: Vec<DocVersion>) -> Result<bool, DocEngineError> {
        // The stand-in's state is its version only; equal versions mean equal content.
        let theirs = self.state_version(state)?;
        Ok(theirs == version)
    }

    fn state_version(&self, state: Vec<u8>) -> Result<Vec<DocVersion>, DocEngineError> {
        let count = usize::from(*state.first().ok_or(DocEngineError::Refused { why: "empty".into() })?);
        (0..count).map(|i| Ok(DocVersion { peer: u64_at(&state, 1 + 16 * i)?, next: u64_at(&state, 9 + 16 * i)? })).collect()
    }
}

struct Person {
    seed: Vec<u8>,
    id: Vec<u8>,
    author: DocAuthor,
    device: DocDevice,
}

fn person(account: &str, seed: u8) -> Person {
    let account_key = zeyt_keys::AccountSecret::from_seed(&[seed; 32]).unwrap();
    let device_seed = vec![seed.wrapping_add(1); 32];
    let keys = DeviceKeys::from_seed(&device_seed).unwrap();
    let id = vec![seed; 16];
    let record = zeyt_drive::DeviceRecord::issue(&account_key, account, id.clone().try_into().unwrap(), keys.public()).unwrap();
    let device = DocDevice {
        record: record.to_bytes().to_vec(),
        account: account.into(),
        account_key: account_key.public().as_bytes().to_vec(),
        removed_at: None,
    };
    Person { seed: device_seed, author: DocAuthor { account: account.into(), device: id.clone() }, id, device }
}

fn refused(result: Out<impl std::fmt::Debug>) -> (DocRefusalCode, DocNotice) {
    match result {
        Err(DocError::Refused { code, notice, .. }) => (code, notice),
        other => panic!("not refused: {other:?}"),
    }
}

#[test]
fn a_document_through_the_bindings() {
    let anna = person("anna", 0x31);
    let boris = person("boris", 0x41);
    let volume = vec![0x10; 16];
    let doc_id = vec![0x20; 16];
    let node = vec![0x30; 16];
    let volume_key = vec![0x51; 32];
    let names_key = vec![0x52; 32];

    // Anna creates the document: the attribute, the binding b = 0, epoch 1.
    let attribute = doc_attribute_seal(volume_key.clone(), names_key.clone(), node.clone(), doc_id.clone()).unwrap();
    assert_eq!(attribute.name_hash, doc_attribute_name_hash(names_key.clone()).unwrap());
    let opened_id = doc_attribute_open(volume_key.clone(), names_key.clone(), node.clone(), attribute).unwrap();
    assert_eq!(opened_id, doc_id);
    let binding =
        doc_binding_make(anna.seed.clone(), anna.author.clone(), volume.clone(), doc_id.clone(), node.clone(), DocKind::Doc, 0, vec![]).unwrap();
    let epoch = doc_epoch_make(anna.seed.clone(), anna.author.clone(), volume_key.clone(), volume.clone(), doc_id.clone(), 1, 1).unwrap();
    assert_eq!(epoch.epoch_key.len(), 32);

    let open = |mark: Vec<u8>| {
        let session = DocSession::open(
            DocNode { volume: volume.clone(), node: node.clone(), kind: DocKind::Doc, doc_id: opened_id.clone() },
            vec![DocNumbered { seq: 1, bytes: binding.bytes.clone(), signature: binding.signature.clone() }],
            vec![anna.device.clone(), boris.device.clone()],
            mark,
            1,
        )
        .unwrap();
        session
            .add_epoch(DocNumbered { seq: 2, bytes: epoch.record.bytes.clone(), signature: epoch.record.signature.clone() }, volume_key.clone())
            .unwrap();
        session
    };
    let session = open(vec![]);
    assert_eq!(session.current_epoch().unwrap(), DocEpoch { number: 1, hash: epoch.record.hash.clone() });
    let engine: Arc<dyn DocEngineHost> = Arc::new(Fake::default());

    // Anna writes, everyone checks before applying.
    let a0 = session.write_update(anna.seed.clone(), anna.author.clone(), 0xaa, 0, 3, vec![], fake_changes(0xaa, 0, 3, &[], "Hel")).unwrap();
    let ok = session.accept_update(3, a0.header.clone(), a0.body.clone(), a0.signature.clone(), engine.clone()).unwrap();
    assert_eq!(ok, DocAccepted { author: Some("anna".into()), repeat: false });
    let again = session.accept_update(3, a0.header.clone(), a0.body.clone(), a0.signature.clone(), engine.clone()).unwrap();
    assert!(again.repeat);
    // What the platform's signer gets names the record's place: the extension of that volume signs it.
    let binding_to_sign = doc_binding_seal(anna.author.clone(), volume.clone(), doc_id.clone(), vec![0x30; 16], DocKind::Doc, 1, vec![1; 32]).unwrap().to_sign;
    let unsent = session.seal_comment(anna.author.clone(), 9, vec![], DocCommentEvent { thread: vec![1; 16], event: DocEvent::Create, target: vec![], text: "x".into(), mentions: vec![], from_file: None }).unwrap();
    for to_sign in [binding_to_sign, unsent.to_sign] {
        assert_eq!((to_sign.volume.as_slice(), to_sign.doc_id.as_slice()), (volume.as_slice(), doc_id.as_slice()), "{}", to_sign.label);
    }
    // «Изменён»: the last edit read, its author and the time noted for it.
    session.note_time(3, 1_764_700_000);
    let last = session.last_edit().unwrap();
    assert_eq!((last.account.as_str(), last.seq, last.at), ("anna", 3, Some(1_764_700_000)));
    // The peer's edits are Anna's on this device, for «Показать изменения».
    assert_eq!(session.author_of(0xaa), Some(anna.author.clone()));
    assert_eq!(session.author_of(0xbb), None);

    // Boris under Anna's peer; Boris with Anna's peer inside his own edit; a byte changed on the way.
    let forged = session
        .write_update(boris.seed.clone(), boris.author.clone(), 0xaa, 3, 1, a0.hash.clone(), fake_changes(0xaa, 3, 1, &[], "x"))
        .unwrap();
    assert_eq!(
        refused(session.accept_update(4, forged.header, forged.body, forged.signature, engine.clone())),
        (DocRefusalCode::PeerTaken, DocNotice::EditsFailedCheck)
    );
    let inside = session.write_update(boris.seed.clone(), boris.author.clone(), 0xbb, 0, 1, vec![], fake_changes(0xaa, 3, 1, &[], "x")).unwrap();
    assert_eq!(
        refused(session.accept_update(4, inside.header, inside.body, inside.signature, engine.clone())),
        (DocRefusalCode::ChangesMismatch, DocNotice::EditsFailedCheck)
    );
    let b0 = session
        .write_update(boris.seed.clone(), boris.author.clone(), 0xbb, 0, 1, vec![], fake_changes(0xbb, 0, 1, &[(0xaa, 2)], "!"))
        .unwrap();
    let mut changed = b0.body.clone();
    changed[20] ^= 1;
    assert_eq!(refused(session.accept_update(4, b0.header.clone(), changed, b0.signature.clone(), engine.clone())).0, DocRefusalCode::BadSignature);
    // A newer app's record: not damage, the screen asks to update.
    let mut newer = b0.header.clone();
    newer[0] = 2;
    assert_eq!(
        refused(session.accept_update(4, newer, b0.body.clone(), b0.signature.clone(), engine.clone())),
        (DocRefusalCode::NewerFormat, DocNotice::UpdateApp)
    );
    // A gap: Anna's edit 3.. is hidden, her next waits.
    let a1 = session.write_update(anna.seed.clone(), anna.author.clone(), 0xaa, 3, 1, a0.hash.clone(), fake_changes(0xaa, 3, 1, &[], "l")).unwrap();
    let a2 = session.write_update(anna.seed.clone(), anna.author.clone(), 0xaa, 4, 1, a1.hash.clone(), fake_changes(0xaa, 4, 1, &[], "o")).unwrap();
    assert_eq!(
        refused(session.accept_update(6, a2.header.clone(), a2.body.clone(), a2.signature.clone(), engine.clone())),
        (DocRefusalCode::Gap, DocNotice::Waiting)
    );
    // The screen may not save past it: whatever `after` it asks, the next opening reads number 6 again.
    let path = std::env::temp_dir().join(format!("zeyt-held-{}.db", std::process::id()));
    let _ = crate::net::doc_outbox_wipe(path.display().to_string());
    let queue = crate::net::DocOutbox::open(path.display().to_string(), vec![5; 32]).unwrap();
    queue.save_mark(volume.clone(), doc_id.clone(), session.mark().unwrap(), 9).unwrap();
    assert_eq!(queue.mark(volume.clone(), doc_id.clone()).unwrap().unwrap().after, 5, "not past the refused record");
    for (seq, edit) in [(4, &b0), (5, &a1), (6, &a2)] {
        session.accept_update(seq, edit.header.clone(), edit.body.clone(), edit.signature.clone(), engine.clone()).unwrap();
    }
    assert_eq!(session.heads().len(), 2);
    // Taken now: nothing held, the mark is saved as asked, and it still opens a session.
    queue.save_mark(volume.clone(), doc_id.clone(), session.mark().unwrap(), 9).unwrap();
    assert_eq!(queue.mark(volume.clone(), doc_id.clone()).unwrap().unwrap().after, 9);
    drop(queue);
    let _ = crate::net::doc_outbox_wipe(path.display().to_string());

    // Comments.
    let thread = vec![0x77; 16];
    let c0 = session
        .write_comment(anna.seed.clone(), anna.author.clone(), 0, vec![], DocCommentEvent {
            thread: thread.clone(),
            event: DocEvent::Create,
            target: vec![],
            text: "Проверьте".into(),
            mentions: vec!["boris".into()],
        from_file: None,
    })
        .unwrap();
    session.accept_comment_at(7, 1_764_800_000, c0.header, c0.body, c0.signature).unwrap();
    let entry = &session.threads()[0].entries[0];
    assert_eq!((entry.seq, entry.at), (7, Some(1_764_800_000)), "the server's time of the record");
    let c1 = session
        .write_comment(boris.seed.clone(), boris.author.clone(), 0, vec![], DocCommentEvent {
            thread: thread.clone(),
            event: DocEvent::Delete,
            target: c0.hash.clone(),
            text: String::new(),
            mentions: vec![],
        from_file: None,
    })
        .unwrap();
    assert_eq!(
        refused(session.accept_comment(8, c1.header, c1.body, c1.signature)),
        (DocRefusalCode::CommentEvent, DocNotice::CommentFailedCheck)
    );
    let threads = session.threads();
    assert_eq!((threads.len(), threads[0].entries[0].author.as_str()), (1, "anna"));
    // An event the format does not allow is refused before anything is written.
    let bad = session.write_comment(anna.seed.clone(), anna.author.clone(), 1, c0.hash.clone(), DocCommentEvent {
        thread: thread.clone(),
        event: DocEvent::Resolve,
        target: vec![],
        text: "текст".into(),
        mentions: vec![],
        from_file: None,
    });
    assert!(matches!(bad, Err(DocError::Invalid { .. })));
    // Presence.
    let p = session.write_presence(boris.seed.clone(), boris.author.clone(), 9, 1, vec![1, 2]).unwrap();
    let seen = session.check_presence(p.header.clone(), p.body.clone(), p.signature.clone()).unwrap();
    assert!(seen.same_heads);
    assert_eq!(seen.account, "boris");
    assert_eq!(refused(session.check_presence(p.header, p.body, p.signature)).1, DocNotice::Nothing);

    // A snapshot by Anna, checked by a client with the history; a state that is not its heads is refused.
    let heads = session.heads();
    let state = |version: &[(u64, u64)]| {
        let mut out = vec![u8::try_from(version.len()).unwrap()];
        for (peer, next) in version {
            out.extend_from_slice(&peer.to_be_bytes());
            out.extend_from_slice(&next.to_be_bytes());
        }
        out
    };
    let snap = session
        .write_snapshot(anna.seed.clone(), anna.author.clone(), vec![0x55; 16], vec![0x66; 16], vec![], state(&[(0xaa, 5), (0xbb, 1)]))
        .unwrap();
    let checked = session
        .check_snapshot(DocNumbered { seq: 9, bytes: snap.manifest.bytes.clone(), signature: snap.manifest.signature.clone() }, false)
        .unwrap();
    assert_eq!((checked.covered, checked.trusted_author.clone(), checked.snapshot_key.clone()), (8, None, snap.snapshot_key.clone()));
    let mut forged_state = snap.state_plain.clone();
    forged_state.truncate(4);
    forged_state.extend(state(&[(0xaa, 9), (0xbb, 1)]));
    assert_eq!(
        refused(session.check_snapshot_state(vec![0x55; 16], forged_state, engine.clone())),
        (DocRefusalCode::SnapshotState, DocNotice::SnapshotNotUsed)
    );
    session.check_snapshot_state(vec![0x55; 16], snap.state_plain.clone(), engine.clone()).unwrap();
    session.take_snapshot(vec![0x55; 16]).unwrap();
    // An older snapshot for the versions screen: checked, with its heads, blob and key.
    let known = session.known_snapshot(DocNumbered { seq: 9, bytes: snap.manifest.bytes.clone(), signature: snap.manifest.signature.clone() }).unwrap();
    assert_eq!((known.snapshot_id.clone(), known.blob.clone(), known.snapshot_key.clone(), known.covered), (vec![0x55; 16], vec![0x66; 16], snap.snapshot_key.clone(), 8));
    assert_eq!(known.manifest_hash, snap.manifest.hash);
    assert_eq!(refused(session.take_snapshot(vec![0x55; 16])).0, DocRefusalCode::UnknownSnapshot);
    assert_eq!(heads.len(), 2);

    // The mark survives the opening; a server with less is a rollback.
    let mark = session.mark().unwrap();
    let reopened = open(mark);
    assert_eq!(
        refused(reopened.check_server(5, 1, 1)),
        (DocRefusalCode::RollbackStream, DocNotice::ServerOldVersion)
    );
    reopened.check_server(9, 1, 1).unwrap();

    // A named version: the snapshot just taken, named by Anna's next comment record.
    let named = session
        .write_comment(anna.seed.clone(), anna.author.clone(), 1, c0.hash.clone(), DocCommentEvent {
            thread: vec![0x55; 16],
            event: DocEvent::NameVersion,
            target: snap.manifest.hash.clone(),
            text: "Перед отправкой".into(),
            mentions: vec![],
        from_file: None,
    })
        .unwrap();
    session.accept_comment(10, named.header, named.body, named.signature).unwrap();
    let versions = session.named_versions();
    assert_eq!((versions.len(), versions[0].name.as_str(), versions[0].covered), (1, "Перед отправкой", 8));
    assert_eq!((versions[0].snapshot_id.clone(), versions[0].manifest_hash.clone()), (vec![0x55; 16], snap.manifest.hash.clone()));
    // A name on two lines is refused before anything is written.
    let two_lines = session.write_comment(anna.seed.clone(), anna.author.clone(), 2, vec![1; 32], DocCommentEvent {
        thread: vec![0x55; 16],
        event: DocEvent::NameVersion,
        target: snap.manifest.hash.clone(),
        text: "две\nстроки".into(),
        mentions: vec![],
        from_file: None,
    });
    assert!(matches!(two_lines, Err(DocError::Invalid { .. })));

    // Another node with this doc_id: not the file.
    let other = DocSession::open(
        DocNode { volume: volume.clone(), node: vec![0x31; 16], kind: DocKind::Doc, doc_id: opened_id.clone() },
        vec![DocNumbered { seq: 1, bytes: binding.bytes.clone(), signature: binding.signature.clone() }],
        vec![anna.device.clone()],
        vec![],
        1,
    );
    assert_eq!(refused(other), (DocRefusalCode::BindingOtherNode, DocNotice::DocumentNotFile));
    // Anna's pair again with another key: refused at opening. (Another account with the same id is another author.)
    let mallory_key = zeyt_keys::AccountSecret::from_seed(&[0x61; 32]).unwrap();
    let issued = zeyt_drive::DeviceRecord::issue(&mallory_key, "anna", anna.id.clone().try_into().unwrap(), DeviceKeys::from_seed(&[0x62; 32]).unwrap().public()).unwrap();
    let mallory = DocDevice {
        record: issued.to_bytes().to_vec(),
        account: "anna".into(),
        account_key: mallory_key.public().as_bytes().to_vec(),
        removed_at: None,
    };
    let conflict = DocSession::open(
        DocNode { volume: volume.clone(), node: node.clone(), kind: DocKind::Doc, doc_id: opened_id.clone() },
        vec![DocNumbered { seq: 1, bytes: binding.bytes.clone(), signature: binding.signature.clone() }],
        vec![anna.device.clone(), mallory],
        vec![],
        1,
    );
    assert_eq!(refused(conflict).0, DocRefusalCode::DeviceConflict);
    // The comments are not read again yet: the chains end before what the device saw.
    assert_eq!(refused(reopened.check_comments()), (DocRefusalCode::RollbackComments, DocNotice::ServerOldVersion));
    // Wrong lengths are refused as arguments.
    assert!(matches!(doc_attribute_name_hash(vec![1; 31]), Err(DocError::Invalid { .. })));
    // A removed device's later records.
    session.remove_device(boris.author.clone(), 10).unwrap();
    let late = session
        .write_update(boris.seed.clone(), boris.author.clone(), 0xbb, 1, 1, b0.hash.clone(), fake_changes(0xbb, 1, 1, &[], "?"))
        .unwrap();
    assert_eq!(refused(session.accept_update(11, late.header, late.body, late.signature, engine)).0, DocRefusalCode::DeviceRemoved);
    // The same removal heard again is fine; another cut for it is a rollback.
    session.remove_device(boris.author.clone(), 10).unwrap();
    assert_eq!(refused(session.remove_device(boris.author.clone(), 12)), (DocRefusalCode::RollbackCut, DocNotice::ServerOldVersion));
    // A comment of an imported file: written by Anna, «Автор в файле» from the file; the file's part only there.
    let file = DocFromFile { author: "Петрова".into(), at: None };
    let of_file = |event: DocEvent, from_file: Option<DocFromFile>| DocCommentEvent { thread: vec![0x78; 16], event, target: vec![], text: "Из файла".into(), mentions: vec![], from_file };
    let (n, prev) = session.comment_chain(&anna.author).unwrap();
    for wrong in [of_file(DocEvent::FromFile, None), of_file(DocEvent::Create, Some(file.clone()))] {
        assert!(matches!(session.write_comment(anna.seed.clone(), anna.author.clone(), n, prev.clone(), wrong), Err(DocError::Invalid { .. })));
    }
    let c2 = session.write_comment(anna.seed.clone(), anna.author.clone(), n, prev, of_file(DocEvent::FromFile, Some(file.clone()))).unwrap();
    session.accept_comment(1000, c2.header, c2.body, c2.signature).unwrap();
    let t = session.threads().into_iter().find(|t| t.id == vec![0x78; 16]).unwrap();
    assert_eq!((t.entries[0].author.as_str(), t.entries[0].from_file.as_ref(), t.entries[0].carried_by.as_ref()), ("anna", Some(&file), None));
}

/// Model review, finding 13: the platforms never hand an engine in. No exported item takes `DocEngineHost`, and the
/// trait itself is not exported for Swift or Kotlin to implement; the checks with an engine are reached only from Rust
/// (the model's DocText).
#[test]
fn no_engine_comes_in_from_the_platforms() {
    let source = include_str!("lib.rs");
    assert!(!source.contains("uniffi::export(with_foreign)"), "a foreign trait is exported");
    // The platforms implement three interfaces of the network client, none of them an engine: the live connection's
    // listener, and the storage extension's epoch keys and signatures.
    for (file, net) in [("live", include_str!("net/live.rs")), ("epoch", include_str!("net/epoch.rs")), ("sign", include_str!("net/sign.rs"))] {
        for foreign in net.split("#[uniffi::export(with_foreign)]").skip(1) {
            let name = foreign.trim_start().lines().next().unwrap_or_default();
            assert!(
                ["pub trait DocLiveListener", "pub trait DocEpochKeys", "pub trait DocSigner", "pub trait DocNodes", "pub trait DocMoveHost", "pub trait DocDevicesSource"].iter().any(|t| name.starts_with(t)),
                "net/{file}.rs: {name}"
            );
        }
        assert!(!net.contains("DocEngineHost"), "net/{file}.rs names the engine");
    }
    for (file, net) in [("http", include_str!("net/http.rs")), ("outbox", include_str!("net/outbox.rs")), ("blob", include_str!("net/blob.rs"))] {
        assert!(!net.contains("with_foreign") && !net.contains("DocEngineHost"), "net/{file}.rs");
    }
    for exported in source.split("#[uniffi::export]").skip(1) {
        // The exported item runs to the first line that closes it at the left margin.
        let item = exported.split("\n}\n").next().unwrap_or(exported);
        assert!(!item.contains("DocEngineHost"), "an exported item takes an engine:\n{}", &item[..item.len().min(300)]);
        assert!(!item.contains("fn accept_update") && !item.contains("fn check_snapshot_state"));
    }
}
