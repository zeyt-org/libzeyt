// SPDX-License-Identifier: Apache-2.0
//! end to end on the client's checks: Boris forges Anna's `PeerID` and a snapshot; the server hides an
//! edit in the middle and rolls back. Every refusal is seen, and says what the screen says.

use super::fake::{FakeEngine, change, changes, state};
use crate::attribute;
use crate::binding::{Binding, DocKind};
use crate::check::{
    Accepted, BindingProblem, Directory, Document, Mark, Notice, Numbered, OpenedNode, Refusal, Rollback, ServerHead,
    Suggestion, Trust, check_bindings,
};
use crate::comment::{Comment, CommentContent, CommentHeader, Event};
use crate::epoch::{Epoch, EpochKey, EpochKeys};
use crate::presence::{Presence, PresenceContent, PresenceHeader};
use crate::snapshot::{Head, Manifest, SnapshotKey, SnapshotState, heads_digest};
use crate::update::{Update, UpdateContent, UpdateHeader};
use crate::{Author, DeviceKeys, EngineId, Hash, Id, Key, Place};
use zeyt_drive::DeviceRecord;

const VOLUME: Id = [0x10; 16];
const DOC: Id = [0x20; 16];
const NODE: Id = [0x30; 16];
const ANNA_DEVICE: Id = [0xa1; 16];
const BORIS_DEVICE: Id = [0xb1; 16];
const ANNA: u64 = 0xaaaa;
const BORIS: u64 = 0xbbbb;
const PLACE: Place = Place { volume: VOLUME, doc_id: DOC };

fn by(account: &str, device: Id) -> Author {
    Author { account: account.into(), device }
}

struct Member {
    author: Author,
    device: DeviceKeys,
    record: DeviceRecord,
}

fn member(account: &str, seed: u8, id: Id) -> Member {
    let account_key = zeyt_keys::AccountSecret::from_seed(&[seed; 32]).unwrap();
    let device = DeviceKeys::from_seed(&[seed.wrapping_add(1); 32]).unwrap();
    let issued = DeviceRecord::issue(&account_key, account, id, device.public()).unwrap();
    // What every client does with a device record: check it against the account key it already trusts.
    let record = DeviceRecord::verify(issued.to_bytes(), account, &account_key.public()).unwrap();
    Member { author: by(account, id), device, record }
}

struct Stream {
    anna: Member,
    boris: Member,
    volume_key: Key,
    names: Key,
    epoch: Numbered<Epoch>,
    h_epoch: Hash,
    keys: EpochKeys,
    binding: Numbered<Binding>,
}

fn stream() -> Stream {
    let anna = member("anna", 0x31, ANNA_DEVICE);
    let boris = member("boris", 0x41, BORIS_DEVICE);
    let volume_key = Key::from_bytes(&[0x51; 32]).unwrap();
    let names = Key::from_bytes(&[0x52; 32]).unwrap();
    let k_e = EpochKey::generate().unwrap();
    let record = Epoch::seal(&volume_key, PLACE, 1, 1, by("anna", ANNA_DEVICE), &k_e).unwrap();
    let signature = record.sign(&anna.device).unwrap();
    let h_epoch = record.hash().unwrap();
    let keys = k_e.derive(&PLACE, 1).unwrap();
    let binding = Binding { place: PLACE, node: NODE, kind: DocKind::Doc, author: by("anna", ANNA_DEVICE), b: 0, prev: [0; 32] };
    let binding = Numbered { seq: 1, signature: binding.sign(&anna.device).unwrap(), record: binding };
    Stream { anna, boris, volume_key, names, epoch: Numbered { seq: 2, record, signature }, h_epoch, keys, binding }
}

impl Stream {
    fn directory(&self) -> Directory {
        let mut directory = Directory::new();
        directory.add(&self.anna.record).unwrap();
        directory.add(&self.boris.record).unwrap();
        directory
    }

    fn node(&self) -> OpenedNode {
        let (hash, sealed) = attribute::seal(&self.volume_key, &self.names, &NODE, &DOC).unwrap();
        let doc_id = attribute::open(&self.volume_key, &self.names, &NODE, &hash, &sealed).unwrap();
        OpenedNode { volume: VOLUME, node: NODE, kind: DocKind::Doc, doc_id }
    }

    fn open(&self, mark: Mark) -> Document {
        let node = self.node();
        let last = check_bindings(&node, std::slice::from_ref(&self.binding), &self.directory(), mark.bindings).unwrap();
        let mut document = Document::open(&node, &last, EngineId::Loro, self.directory(), mark).unwrap();
        document.add_epoch(&self.epoch, &self.volume_key).unwrap();
        document
    }

    #[allow(clippy::too_many_arguments)]
    fn update(&self, who: &Member, seq: u64, peer: u64, n: u64, len: u32, prev: Hash, body: Vec<u8>) -> Numbered<Update> {
        let header = UpdateHeader { place: PLACE, epoch: self.h_epoch, author: who.author.clone(), peer, n, len, prev };
        let record = Update::seal(&who.device, &self.keys, header, &UpdateContent { engine: EngineId::Loro, changes: body }).unwrap();
        Numbered { seq, signature: record.signature, record }
    }

    fn manifest(&self, who: &Member, seq: u64, covered: u64, heads: Vec<Head>) -> (Numbered<Manifest>, SnapshotKey) {
        self.manifest_after(who, seq, [0; 32], covered, heads)
    }

    fn manifest_after(&self, who: &Member, seq: u64, prev: Hash, covered: u64, heads: Vec<Head>) -> (Numbered<Manifest>, SnapshotKey) {
        let key = SnapshotKey::generate().unwrap();
        let id = [seq as u8; 16];
        let record = Manifest {
            place: PLACE,
            epoch: self.h_epoch,
            author: who.author.clone(),
            snapshot: id,
            prev,
            covered,
            blob: [0x66; 16],
            heads,
            sealed_key: Manifest::seal_key(&self.keys, &PLACE, &self.h_epoch, &id, &key).unwrap(),
        };
        (Numbered { seq, signature: record.sign(&who.device).unwrap(), record }, key)
    }

    fn comment(&self, who: &Member, seq: u64, n: u64, prev: Hash, content: CommentContent) -> Numbered<Comment> {
        let header = CommentHeader { place: PLACE, epoch: self.h_epoch, author: who.author.clone(), n, prev };
        let record = Comment::seal(&who.device, &self.keys, header, &content).unwrap();
        Numbered { seq, signature: record.signature, record }
    }
}

fn applied(result: Result<Accepted, Refusal>, author: &str) {
    assert_eq!(result, Ok(Accepted::Applied { author: author.into() }));
}

#[test]
fn boris_forges_the_server_hides_and_rolls_back_and_every_refusal_shows() {
    let s = stream();
    let mut doc = s.open(Mark::default());
    let mut engine = FakeEngine::default();

    // Anna writes «Hello» (counters 0..3), then « world» after it; Boris writes after Anna.
    let a0 = s.update(&s.anna, 3, ANNA, 0, 3, [0; 32], changes(&[change(ANNA, 0, 3, &[])], "Hel"));
    applied(doc.accept_update(&a0, &mut engine), "anna");
    let a1 = s.update(&s.anna, 4, ANNA, 3, 2, a0.record.hash().unwrap(), changes(&[change(ANNA, 3, 2, &[(ANNA, 2)])], "lo"));
    applied(doc.accept_update(&a1, &mut engine), "anna");
    let b0 = s.update(&s.boris, 5, BORIS, 0, 1, [0; 32], changes(&[change(BORIS, 0, 1, &[(ANNA, 4)])], "!"));
    applied(doc.accept_update(&b0, &mut engine), "boris");
    assert_eq!(engine.text, "Hello!");
    // Each peer's edits are its signer's, for «Показать изменения».
    assert_eq!(doc.author_of(ANNA).map(|a| a.account.as_str()), Some("anna"));
    assert_eq!(doc.author_of(BORIS).map(|a| a.account.as_str()), Some("boris"));
    assert_eq!(doc.author_of(0xdead), None);
    // The same edit again changes nothing.
    assert_eq!(doc.accept_update(&a1, &mut engine), Ok(Accepted::Repeat));

    // 1. Boris writes under Anna's PeerID, with the right counter and prev: the peer is pinned to Anna's device.
    let forged = s.update(&s.boris, 6, ANNA, 5, 1, a1.record.hash().unwrap(), changes(&[change(ANNA, 5, 1, &[])], "Anna says"));
    let refusal = doc.accept_update(&forged, &mut engine).unwrap_err();
    assert_eq!(refusal, Refusal::PeerTaken(ANNA));
    assert_eq!(refusal.notice(), Notice::EditsFailedCheck);

    // 2. Boris signs his own header but the engine's changes inside are Anna's peer.
    let inside = s.update(&s.boris, 6, BORIS, 1, 1, b0.record.hash().unwrap(), changes(&[change(ANNA, 5, 1, &[])], "Anna says"));
    assert_eq!(doc.accept_update(&inside, &mut engine), Err(Refusal::ChangesMismatch(BORIS)));
    // …or more counters than the header names.
    let wide = s.update(&s.boris, 6, BORIS, 1, 1, b0.record.hash().unwrap(), changes(&[change(BORIS, 1, 2, &[])], "x"));
    assert_eq!(doc.accept_update(&wide, &mut engine), Err(Refusal::ChangesMismatch(BORIS)));
    // A signature by Boris over a header that names Anna's device is no signature of Anna's.
    let mut stolen = s.update(&s.boris, 6, ANNA, 5, 1, a1.record.hash().unwrap(), changes(&[change(ANNA, 5, 1, &[])], "x"));
    stolen.record.header.author = by("anna", ANNA_DEVICE);
    assert_eq!(doc.accept_update(&stolen, &mut engine), Err(Refusal::BadSignature));
    assert_eq!(engine.text, "Hello!", "nothing forged was applied");

    // 3. Anna writes on; the server hides her edit at 7 and sends 8: the client waits and asks, not skips.
    let a2 = s.update(&s.anna, 6, ANNA, 5, 1, a1.record.hash().unwrap(), changes(&[change(ANNA, 5, 1, &[])], " w"));
    applied(doc.accept_update(&a2, &mut engine), "anna");
    let hidden = s.update(&s.anna, 7, ANNA, 6, 1, a2.record.hash().unwrap(), changes(&[change(ANNA, 6, 1, &[])], "or"));
    let after = s.update(&s.anna, 8, ANNA, 7, 1, hidden.record.hash().unwrap(), changes(&[change(ANNA, 7, 1, &[])], "ld"));
    let refusal = doc.accept_update(&after, &mut engine).unwrap_err();
    assert_eq!(refusal, Refusal::Gap { peer: ANNA, expected: 6, got: 7 });
    assert_eq!(refusal.notice(), Notice::Waiting);
    // Boris's edit that depends on the hidden one waits too.
    let b1 = s.update(&s.boris, 9, BORIS, 1, 1, b0.record.hash().unwrap(), changes(&[change(BORIS, 1, 1, &[(ANNA, 6)])], "?"));
    let refusal = doc.accept_update(&b1, &mut engine).unwrap_err();
    assert!(matches!(refusal, Refusal::MissingDependencies(ref missing) if missing.len() == 1));
    assert_eq!(refusal.notice(), Notice::Waiting);
    // A wrong prev in the middle of the chain is refused.
    let bad_prev = s.update(&s.anna, 7, ANNA, 6, 1, [9; 32], changes(&[change(ANNA, 6, 1, &[])], "or"));
    assert_eq!(doc.accept_update(&bad_prev, &mut engine), Err(Refusal::BadPrev(ANNA)));
    // The hidden edit arrives: everything applies in order.
    applied(doc.accept_update(&hidden, &mut engine), "anna");
    applied(doc.accept_update(&after, &mut engine), "anna");
    applied(doc.accept_update(&b1, &mut engine), "boris");
    assert_eq!(engine.text, "Hello! world?");

    // 4. Boris's snapshot covers up to 9 but leaves out Anna's last edits (heads stop at her edit of 6).
    let honest = vec![
        Head { peer: ANNA, next: 8, hash: after.record.hash().unwrap() },
        Head { peer: BORIS, next: 2, hash: b1.record.hash().unwrap() },
    ];
    let hiding = vec![Head { peer: ANNA, next: 6, hash: a2.record.hash().unwrap() }, honest[1]];
    let (manifest, _) = s.manifest(&s.boris, 10, 9, hiding);
    let refusal = doc.check_manifest(&manifest).unwrap_err();
    assert_eq!(refusal, Refusal::SnapshotHeads);
    assert_eq!(refusal.notice(), Notice::SnapshotNotUsed);
    // …or names Anna's head with a hash of his own.
    let swapped = vec![Head { peer: ANNA, next: 8, hash: [7; 32] }, honest[1]];
    assert_eq!(doc.check_manifest(&s.manifest(&s.boris, 10, 9, swapped).0).unwrap_err(), Refusal::SnapshotHeads);
    // …or leaves Anna's peer out entirely.
    assert_eq!(doc.check_manifest(&s.manifest(&s.boris, 10, 9, vec![honest[1]]).0).unwrap_err(), Refusal::SnapshotHeads);
    // Honest heads, but the state inside is not their version (Boris put Anna's text at counters she never wrote).
    let (manifest, _) = s.manifest(&s.boris, 10, 9, honest.clone());
    let not_first = s.manifest_after(&s.boris, 10, [5; 32], 9, honest.clone()).0;
    assert_eq!(doc.check_manifest(&not_first).unwrap_err(), Refusal::SnapshotChain, "the first snapshot names zeros");
    let checked = doc.check_manifest(&manifest).unwrap();
    assert_eq!(checked.trust, Trust::Checked);
    let forged_state = SnapshotState { engine: EngineId::Loro, state: state(&[(ANNA, 9), (BORIS, 2)], "Anna agrees") };
    assert_eq!(doc.check_state(&checked, &forged_state, &engine), Err(Refusal::SnapshotState));
    // The same version, another text: the engine compares the content too.
    let same_version = SnapshotState { engine: EngineId::Loro, state: state(&engine.version(), "Hello! Anna agrees") };
    assert_eq!(doc.check_state(&checked, &same_version, &engine), Err(Refusal::SnapshotState));
    let good_state = SnapshotState { engine: EngineId::Loro, state: state(&engine.version(), &engine.text) };
    doc.check_state(&checked, &good_state, &engine).unwrap();
    doc.take_snapshot(&checked).unwrap();
    // A snapshot that claims more than the client has seen waits for the edits.
    let ahead = vec![Head { peer: ANNA, next: 9, hash: [1; 32] }, honest[1]];
    let taken = manifest.record.hash().unwrap();
    let refusal = doc.check_manifest(&s.manifest_after(&s.anna, 12, taken, 11, ahead.clone()).0).unwrap_err();
    assert_eq!(refusal, Refusal::SnapshotAhead);
    assert_eq!(refusal.notice(), Notice::Waiting);
    // The snapshot chain: the next snapshot names the one checked; zeros or another manifest are refused, and the
    // checked one itself can be checked again.
    for prev in [[0; 32], [9; 32]] {
        let refusal = doc.check_manifest(&s.manifest_after(&s.anna, 12, prev, 9, honest.clone()).0).unwrap_err();
        assert_eq!((refusal.clone(), refusal.notice()), (Refusal::SnapshotChain, Notice::SnapshotNotUsed));
    }
    doc.check_manifest(&manifest).unwrap();
    doc.check_manifest(&s.manifest_after(&s.anna, 12, taken, 9, honest.clone()).0).unwrap();

    // 5. Anna's device (stolen, or a broken copy) signs a second edit with an accepted (p, n): both are hidden from now on.
    let twin = s.update(&s.anna, 11, ANNA, 7, 1, hidden.record.hash().unwrap(), changes(&[change(ANNA, 7, 1, &[])], "LD"));
    let refusal = doc.accept_update(&twin, &mut engine).unwrap_err();
    assert_eq!(refusal, Refusal::Equivocation { peer: ANNA, n: 7 });
    assert_eq!(refusal.notice(), Notice::TwoEditsHidden);
    let next = s.update(&s.anna, 12, ANNA, 8, 1, after.record.hash().unwrap(), changes(&[change(ANNA, 8, 1, &[])], "."));
    assert_eq!(doc.accept_update(&next, &mut engine), Err(Refusal::Equivocation { peer: ANNA, n: 8 }));

    // 6. The server rolls back: the device remembers what it saw.
    let mark = doc.mark();
    assert_eq!((mark.applied, mark.bindings, mark.epoch, mark.snapshot_covered), (9, 1, 1, 9));
    let mark = Mark::from_bytes(&mark.to_bytes().unwrap()).unwrap();
    let reopened = s.open(mark.clone());
    for (head, rollback) in [
        (ServerHead { last: 8, bindings: 1, epoch: 1 }, Rollback::Stream),
        (ServerHead { last: 9, bindings: 0, epoch: 1 }, Rollback::Binding),
        (ServerHead { last: 9, bindings: 1, epoch: 0 }, Rollback::Epoch),
    ] {
        let refusal = reopened.check_server(head).unwrap_err();
        assert_eq!(refusal, Refusal::Rollback(rollback));
        assert_eq!(refusal.notice(), Notice::ServerOldVersion);
    }
    reopened.check_server(ServerHead { last: 9, bindings: 1, epoch: 1 }).unwrap();
    // An older snapshot than the one checked.
    let (old, _) = s.manifest(&s.anna, 7, 6, vec![Head { peer: ANNA, next: 6, hash: a2.record.hash().unwrap() }]);
    assert_eq!(reopened.check_manifest(&old).unwrap_err(), Refusal::Rollback(Rollback::Snapshot));
    // After reopening, Anna's peer stays frozen; Anna cannot take Boris's peer, and his chain goes on from the mark.
    let mut engine2 = FakeEngine::default();
    let mut reopened = reopened;
    let fine = s.update(&s.anna, 13, ANNA, 8, 1, after.record.hash().unwrap(), changes(&[change(ANNA, 8, 1, &[])], "."));
    assert_eq!(reopened.accept_update(&fine, &mut engine2), Err(Refusal::Equivocation { peer: ANNA, n: 8 }));
    let forged = s.update(&s.anna, 13, BORIS, 2, 1, b1.record.hash().unwrap(), changes(&[change(BORIS, 2, 1, &[])], "x"));
    assert_eq!(reopened.accept_update(&forged, &mut engine2), Err(Refusal::PeerTaken(BORIS)));
    let b2 = s.update(&s.boris, 13, BORIS, 2, 1, b1.record.hash().unwrap(), changes(&[change(BORIS, 2, 1, &[])], "."));
    applied(reopened.accept_update(&b2, &mut engine2), "boris");

    // 7. Boris's device is removed at 14: what the server numbers after it is refused, what came before stays.
    reopened.directory.remove(&by("boris", BORIS_DEVICE), 14);
    let late = s.update(&s.boris, 15, BORIS, 3, 1, b2.record.hash().unwrap(), changes(&[change(BORIS, 3, 1, &[])], "x"));
    assert_eq!(reopened.accept_update(&late, &mut engine2), Err(Refusal::DeviceRemoved));
}

#[test]
fn a_stream_that_is_not_the_files_is_not_shown() {
    let s = stream();
    let directory = s.directory();
    let node = s.node();
    let links = std::slice::from_ref(&s.binding);
    check_bindings(&node, links, &directory, 0).unwrap();

    let not_file = |node: &OpenedNode, links: &[Numbered<Binding>], seen| {
        let refusal = check_bindings(node, links, &directory, seen).unwrap_err();
        assert_eq!(refusal.notice(), if matches!(refusal, Refusal::Rollback(_)) { Notice::ServerOldVersion } else { Notice::DocumentNotFile });
        refusal
    };
    // Another node with the same doc_id in its attribute (a copy that kept the attribute): the last link is not it.
    let copy = OpenedNode { node: [0x31; 16], ..node };
    assert_eq!(not_file(&copy, links, 0), Refusal::NotThisFile(BindingProblem::OtherNode));
    // The node's attribute names another doc_id (the server hands another document's stream).
    let other = OpenedNode { doc_id: [0x21; 16], ..node };
    assert_eq!(not_file(&other, links, 0), Refusal::NotThisFile(BindingProblem::Attribute));
    // A sheet's node for a document's stream.
    let sheet = OpenedNode { kind: DocKind::Sheet, ..node };
    assert_eq!(not_file(&sheet, links, 0), Refusal::NotThisFile(BindingProblem::Kind));
    // No links.
    assert_eq!(not_file(&node, &[], 0), Refusal::NotThisFile(BindingProblem::None));

    // Restored from the trash: a new node and link 1. Then the server hides link 1, or hands a link 1 with a wrong prev.
    let new_node = OpenedNode { node: [0x32; 16], ..node };
    let link1 = Binding { node: new_node.node, author: by("boris", BORIS_DEVICE), b: 1, prev: s.binding.record.hash().unwrap(), ..s.binding.record.clone() };
    let link1 = Numbered { seq: 20, signature: link1.sign(&s.boris.device).unwrap(), record: link1 };
    let both = [s.binding.clone(), link1.clone()];
    check_bindings(&new_node, &both, &directory, 2).unwrap();
    assert_eq!(not_file(&node, &both, 2), Refusal::NotThisFile(BindingProblem::OtherNode), "the old node is not the file now");
    assert_eq!(not_file(&node, links, 2), Refusal::Rollback(Rollback::Binding), "the server hides the new link");
    let bad = Binding { prev: [1; 32], ..link1.record.clone() };
    let bad = Numbered { seq: 20, signature: bad.sign(&s.boris.device).unwrap(), record: bad };
    assert_eq!(not_file(&new_node, &[s.binding.clone(), bad], 0), Refusal::NotThisFile(BindingProblem::Chain));
    // A link signed by someone the client does not know.
    let stranger = DeviceKeys::from_seed(&[0x77; 32]).unwrap();
    let forged = Numbered { seq: 20, signature: link1.record.sign(&stranger).unwrap(), record: link1.record.clone() };
    assert_eq!(check_bindings(&new_node, &[s.binding.clone(), forged], &directory, 0), Err(Refusal::BadSignature));
}

#[test]
fn epochs_go_in_order_and_once() {
    let s = stream();
    let mut doc = s.open(Mark::default());
    // The same epoch again is fine; another record of epoch 1 is a conflict; epoch 3 before 2 is out of order.
    doc.add_epoch(&s.epoch, &s.volume_key).unwrap();
    let other = Epoch::seal(&s.volume_key, PLACE, 1, 1, by("anna", ANNA_DEVICE), &EpochKey::generate().unwrap()).unwrap();
    let other = Numbered { seq: 30, signature: other.sign(&s.anna.device).unwrap(), record: other };
    assert_eq!(doc.add_epoch(&other, &s.volume_key), Err(Refusal::EpochConflict(1)));
    let third = Epoch::seal(&s.volume_key, PLACE, 3, 2, by("anna", ANNA_DEVICE), &EpochKey::generate().unwrap()).unwrap();
    let third = Numbered { seq: 31, signature: third.sign(&s.anna.device).unwrap(), record: third };
    assert_eq!(doc.add_epoch(&third, &s.volume_key), Err(Refusal::EpochOrder { expected: 2, got: 3 }));
    // A new document made without a network: its epoch 1 the server refused is forgotten, another one takes its place —
    // but only while nothing of the stream was accepted.
    doc.forget_unsent_epochs().unwrap();
    doc.add_epoch(&other, &s.volume_key).unwrap();
    doc.forget_unsent_epochs().unwrap();
    doc.add_epoch(&s.epoch, &s.volume_key).unwrap();
    // An edit under an epoch the client has not checked.
    let mut engine = FakeEngine::default();
    let header = UpdateHeader { place: PLACE, epoch: [3; 32], author: by("anna", ANNA_DEVICE), peer: ANNA, n: 0, len: 1, prev: [0; 32] };
    let record = Update::seal(&s.anna.device, &s.keys, header.clone(), &UpdateContent { engine: EngineId::Loro, changes: vec![] }).unwrap();
    assert_eq!(doc.accept_update(&Numbered { seq: 32, signature: record.signature, record }, &mut engine), Err(Refusal::UnknownEpoch));
    // An edit of another engine.
    let header = UpdateHeader { epoch: s.h_epoch, ..header };
    let record = Update::seal(&s.anna.device, &s.keys, header, &UpdateContent { engine: EngineId::Yrs, changes: vec![] }).unwrap();
    assert_eq!(doc.accept_update(&Numbered { seq: 32, signature: record.signature, record }, &mut engine), Err(Refusal::WrongEngine));
}

#[test]
fn a_newcomer_trusts_the_snapshot_and_names_its_author() {
    let s = stream();
    let mut doc = s.open(Mark::default());
    let engine = FakeEngine::default();
    let heads = vec![Head { peer: ANNA, next: 5, hash: [4; 32] }];
    let (manifest, _) = s.manifest(&s.boris, 40, 39, heads);
    let checked = doc.trust_manifest(&manifest).unwrap();
    assert_eq!(checked.trust, Trust::BySnapshot { author: "boris".into() });
    let forged = SnapshotState { engine: EngineId::Loro, state: state(&[(ANNA, 6)], "x") };
    assert_eq!(doc.check_state(&checked, &forged, &engine), Err(Refusal::SnapshotState));
    doc.check_state(&checked, &SnapshotState { engine: EngineId::Loro, state: state(&[(ANNA, 5)], "x") }, &engine).unwrap();
    doc.take_snapshot(&checked).unwrap();
    assert_eq!(doc.mark().applied, 39);
    assert!(doc.forget_unsent_epochs().is_err(), "a stream was read: its epochs stay");
    assert_eq!(doc.heads(), vec![Head { peer: ANNA, next: 5, hash: [4; 32] }]);
}

#[test]
fn comment_threads_are_the_fold_of_signed_events() {
    let s = stream();
    let mut doc = s.open(Mark::default());
    let thread = [0x77; 16];
    let content = |event, target, text: &str| CommentContent { carried: None, thread, event, target, text: text.into(), mentions: vec![] };
    let c0 = s.comment(&s.anna, 50, 0, [0; 32], CommentContent { mentions: vec!["boris".into()], ..content(Event::Suggest, [0; 32], "Проверьте") });
    applied(doc.accept_comment(&c0), "anna");
    let anna_entry = c0.record.hash().unwrap();
    let b0 = s.comment(&s.boris, 51, 0, [0; 32], content(Event::Reply, [0; 32], "Да"));
    applied(doc.accept_comment(&b0), "boris");
    // Boris cannot edit or delete Anna's entry.
    let b1 = s.comment(&s.boris, 52, 1, b0.record.hash().unwrap(), content(Event::Edit, anna_entry, "Не надо"));
    let refusal = doc.accept_comment(&b1).unwrap_err();
    assert_eq!(refusal, Refusal::CommentEvent("another author's entry"));
    assert_eq!(refusal.notice(), Notice::CommentFailedCheck);
    // Anna edits hers, resolves; Boris's chain skipping a number waits; a second record at one number freezes.
    let c1 = s.comment(&s.anna, 53, 1, anna_entry, content(Event::Edit, anna_entry, "Проверьте, пожалуйста"));
    applied(doc.accept_comment(&c1), "anna");
    let c2 = s.comment(&s.anna, 54, 2, c1.record.hash().unwrap(), content(Event::Resolve, [0; 32], ""));
    applied(doc.accept_comment(&c2), "anna");
    let b3 = s.comment(&s.boris, 55, 3, [0; 32], content(Event::Reopen, [0; 32], ""));
    assert_eq!(doc.accept_comment(&b3).unwrap_err().notice(), Notice::Waiting);
    let twin = s.comment(&s.anna, 56, 2, c1.record.hash().unwrap(), content(Event::Reopen, [0; 32], ""));
    assert_eq!(doc.accept_comment(&twin).unwrap_err().notice(), Notice::TwoEditsHidden);
    let b2 = s.comment(&s.boris, 57, 2, b1.record.hash().unwrap(), content(Event::Accept, [0; 32], ""));
    applied(doc.accept_comment(&b2), "boris");

    // Accept and reject only a suggestion: a plain thread refuses them.
    let plain = [0x78; 16];
    let b3 = s.comment(&s.boris, 58, 3, b2.record.hash().unwrap(), CommentContent { thread: plain, ..content(Event::Create, [0; 32], "обычная") });
    applied(doc.accept_comment(&b3), "boris");
    let mut prev = b3.record.hash().unwrap();
    for (n, event) in [(4, Event::Accept), (5, Event::Reject)] {
        let record = s.comment(&s.boris, 55 + n, n, prev, CommentContent { thread: plain, ..content(event, [0; 32], "") });
        assert_eq!(doc.accept_comment(&record), Err(Refusal::CommentEvent("not a suggestion")));
        assert_eq!(doc.threads().get(&plain).unwrap().suggestion, None);
        prev = record.record.hash().unwrap();
    }

    let thread = doc.threads().get(&thread).unwrap();
    assert!(thread.resolved);
    assert_eq!(thread.suggestion, Some(Suggestion::Accepted));
    assert_eq!(thread.entries.len(), 2);
    assert_eq!((thread.entries[0].text.as_str(), thread.entries[0].edited), ("Проверьте, пожалуйста", true));
    assert_eq!(thread.entries[0].author, "anna");
    // Written by one record, changed later by its edit: the screen shows the edit's time.
    assert!(thread.entries[0].seq < thread.entries[0].changed, "{:?}", thread.entries[0]);
    assert!(thread.entries[1].seq <= thread.entries[1].changed);
    // A reply to a thread nobody opened.
    let stray = s.comment(&s.boris, 61, 6, prev, CommentContent { thread: [1; 16], ..content(Event::Reply, [0; 32], "?") });
    assert_eq!(doc.accept_comment(&stray), Err(Refusal::CommentEvent("no such thread")));
}

/// a version is a snapshot named by a signed comment event; the last event by server number wins;
/// a name counts only for the snapshot whose id and `H(manifest)` it names, once the client knows that manifest.
#[test]
fn versions_are_snapshots_named_by_signed_events() {
    let s = stream();
    let mut doc = s.open(Mark::default());
    let heads = vec![Head { peer: ANNA, next: 5, hash: [4; 32] }];
    let (old, old_key) = s.manifest(&s.anna, 40, 39, heads.clone());
    let (other, _) = s.manifest(&s.anna, 41, 39, heads.clone());
    let (id, hash) = (old.record.snapshot, old.record.hash().unwrap());
    let event = |event, target, text: &str| CommentContent { carried: None, thread: id, event, target, text: text.into(), mentions: vec![] };

    // Named before the client knows the snapshot: kept, not shown.
    let a0 = s.comment(&s.anna, 50, 0, [0; 32], event(Event::NameVersion, hash, "Черновик"));
    applied(doc.accept_comment(&a0), "anna");
    assert!(doc.versions().is_empty());
    // Known, with its key k_s opened under its epoch: what an older version is opened with.
    assert_eq!(doc.known_snapshot(&old).unwrap().as_bytes(), old_key.as_bytes());
    let named = doc.versions();
    assert_eq!((named.len(), named[0].name.as_str(), named[0].author.as_str()), (1, "Черновик", "anna"));
    assert_eq!((named[0].heads.clone(), named[0].covered, named[0].manifest), (heads, 39, hash));
    // A name with another manifest under the same id never shows: «не прошло проверку».
    let b0 = s.comment(&s.boris, 51, 0, [0; 32], event(Event::NameVersion, other.record.hash().unwrap(), "Подмена"));
    applied(doc.accept_comment(&b0), "boris");
    assert_eq!(doc.versions()[0].name, "Черновик");
    // Anyone with «Правка» renames it; the last by server number wins, not the order the client reads them in.
    let b1 = s.comment(&s.boris, 53, 1, b0.record.hash().unwrap(), event(Event::NameVersion, hash, "Итог"));
    applied(doc.accept_comment(&b1), "boris");
    let a1 = s.comment(&s.anna, 52, 1, a0.record.hash().unwrap(), event(Event::NameVersion, hash, "Раньше"));
    applied(doc.accept_comment(&a1), "anna");
    assert_eq!((doc.versions()[0].name.as_str(), doc.versions()[0].author.as_str()), ("Итог", "boris"));
    // Event 11 takes the name off; a name again brings it back.
    let a2 = s.comment(&s.anna, 54, 2, a1.record.hash().unwrap(), event(Event::UnnameVersion, hash, ""));
    applied(doc.accept_comment(&a2), "anna");
    assert!(doc.versions().is_empty());
    let a3 = s.comment(&s.anna, 55, 3, a2.record.hash().unwrap(), event(Event::NameVersion, hash, "Снова"));
    applied(doc.accept_comment(&a3), "anna");
    assert_eq!(doc.versions()[0].name, "Снова");
    // Version events are not threads, and thread events cannot name.
    assert!(doc.threads().all().is_empty());
    // A manifest of another document or with a forged signature is not known.
    let mut forged = other.clone();
    forged.signature = old.signature;
    assert!(doc.know_snapshot(&forged).is_err());
    // A snapshot the client takes (here a newcomer's) is known too.
    let mut fresh = s.open(Mark::default());
    let (taken, _) = s.manifest(&s.boris, 60, 59, vec![Head { peer: ANNA, next: 5, hash: [4; 32] }]);
    let checked = fresh.trust_manifest(&taken).unwrap();
    fresh.take_snapshot(&checked).unwrap();
    let name = s.comment(&s.anna, 61, 0, [0; 32], CommentContent {
        thread: taken.record.snapshot,
        ..event(Event::NameVersion, taken.record.hash().unwrap(), "Взятый")
    });
    applied(fresh.accept_comment(&name), "anna");
    assert_eq!(fresh.versions()[0].name, "Взятый");
}

/// A snapshot is due after 500 edits or 1 MiB of their changes past the last one.
#[test]
fn a_snapshot_is_due_after_500_edits_or_a_mebibyte() {
    let s = stream();
    let mut doc = s.open(Mark::default());
    let mut engine = FakeEngine::default();
    let mut prev = [0; 32];
    for n in 0..500u64 {
        assert!(!doc.snapshot_due(), "not before 500");
        let record = s.update(&s.anna, 10 + n, ANNA, n, 1, prev, changes(&[change(ANNA, n, 1, &[])], "x"));
        prev = record.record.hash().unwrap();
        applied(doc.accept_update(&record, &mut engine), "anna");
    }
    assert_eq!(doc.tail().0, 500);
    assert!(doc.snapshot_due(), "500 edits");

    // Five edits of 220 KB: a mebibyte of tail.
    let mut other = s.open(Mark::default());
    let mut engine = FakeEngine::default();
    let mut prev = [0; 32];
    for n in 0..5u64 {
        assert!(!other.snapshot_due());
        let record = s.update(&s.anna, 10 + n, ANNA, n, 1, prev, changes(&[change(ANNA, n, 1, &[])], &"я".repeat(110_000)));
        prev = record.record.hash().unwrap();
        applied(other.accept_update(&record, &mut engine), "anna");
    }
    assert!(other.tail().1 >= crate::check::SNAPSHOT_BYTES);
    assert!(other.snapshot_due(), "a mebibyte of tail");
}

/// A removed device's records up to its cut stay (the document opens whole); later ones and its presence are refused;
/// the cut is remembered, and another one shown later is a rollback.
#[test]
fn a_removed_device_keeps_its_records_up_to_its_cut() {
    let s = stream();
    let boris = by("boris", BORIS_DEVICE);
    let with_cut = |cut: Option<u64>| {
        let mut directory = s.directory();
        if let Some(cut) = cut {
            directory.remove(&boris, cut);
        }
        directory
    };
    let open = |cut: Option<u64>, mark: Mark| {
        let node = s.node();
        let last = check_bindings(&node, std::slice::from_ref(&s.binding), &s.directory(), mark.bindings).unwrap();
        Document::open(&node, &last, EngineId::Loro, with_cut(cut), mark)
    };
    // Boris wrote two edits (numbers 3 and 4) before he was removed; his cut is 4.
    let mut doc = open(Some(4), Mark::default()).unwrap();
    doc.add_epoch(&s.epoch, &s.volume_key).unwrap();
    let mut engine = FakeEngine::default();
    let b0 = s.update(&s.boris, 3, BORIS, 0, 1, [0; 32], changes(&[change(BORIS, 0, 1, &[])], "a"));
    let b1 = s.update(&s.boris, 4, BORIS, 1, 1, b0.record.hash().unwrap(), changes(&[change(BORIS, 1, 1, &[])], "b"));
    applied(doc.accept_update(&b0, &mut engine), "boris");
    applied(doc.accept_update(&b1, &mut engine), "boris");
    // Anything of his after the cut is refused: an edit, a comment.
    let b2 = s.update(&s.boris, 5, BORIS, 2, 1, b1.record.hash().unwrap(), changes(&[change(BORIS, 2, 1, &[])], "c"));
    assert_eq!(doc.accept_update(&b2, &mut engine), Err(Refusal::DeviceRemoved));
    let late = s.comment(&s.boris, 6, 0, [0; 32], CommentContent { carried: None, thread: [1; 16], event: Event::Create, target: [0; 32], text: "x".into(), mentions: vec![] });
    assert_eq!(doc.accept_comment(&late), Err(Refusal::DeviceRemoved));
    // The cut is remembered; the same one again is fine.
    let mark = doc.mark();
    assert_eq!(mark.cuts, vec![(boris.clone(), 4)]);
    assert_eq!(Mark::from_bytes(&mark.to_bytes().unwrap()).unwrap(), mark);
    open(Some(4), mark.clone()).unwrap();
    // The server later shows another cut, or none: a rollback.
    for other in [Some(9), Some(3), None] {
        let refusal = open(other, mark.clone()).unwrap_err();
        assert_eq!(refusal, Refusal::Rollback(Rollback::Cut), "{other:?}");
        assert_eq!(refusal.notice(), Notice::ServerOldVersion);
    }
    // A removal heard while the document is open: another cut than the one seen is a rollback too.
    let mut doc = open(Some(4), mark).unwrap();
    doc.remove_device(&boris, 4).unwrap();
    assert_eq!(doc.remove_device(&boris, 9), Err(Refusal::Rollback(Rollback::Cut)));
}

#[test]
fn presence_shows_heads_apart() {
    let s = stream();
    let mut doc = s.open(Mark::default());
    let mut engine = FakeEngine::default();
    let a0 = s.update(&s.anna, 3, ANNA, 0, 1, [0; 32], changes(&[change(ANNA, 0, 1, &[])], "a"));
    applied(doc.accept_update(&a0, &mut engine), "anna");
    let seen = |counter, heads| {
        let header = PresenceHeader { place: PLACE, epoch: s.h_epoch, author: by("boris", BORIS_DEVICE), session: 9, counter };
        Presence::seal(&s.boris.device, &s.keys, header, &PresenceContent { applied: 3, heads, selection: vec![1, 2] }).unwrap()
    };
    let same = doc.check_presence(&seen(1, heads_digest(&doc.heads()))).unwrap();
    assert!(same.same_heads);
    assert_eq!(same.account, "boris");
    assert!(!doc.check_presence(&seen(2, [0; 32])).unwrap().same_heads);
    let refusal = doc.check_presence(&seen(1, [0; 32])).unwrap_err();
    assert_eq!((refusal.clone(), refusal.notice()), (Refusal::PresenceReplayed, Notice::Nothing));
    doc.directory.remove(&by("boris", BORIS_DEVICE), 4);
    assert_eq!(doc.check_presence(&seen(3, [0; 32])), Err(Refusal::DeviceRemoved));
}

// --- The security review of 03.12 -------------------------------------------------------------

/// Finding 1: device ids are unique only within an account. Mallory issues, with her own account key, a record with
/// the id of Anna's device. It is another author (mallory, id): it cannot continue Anna's peer, cannot pass for Anna,
/// and Anna's edits stay hers, before and after reopening. Another key for Anna's own pair is refused.
#[test]
fn a_second_account_with_the_same_device_id_is_another_author() {
    let s = stream();
    let mallory_key = zeyt_keys::AccountSecret::from_seed(&[0x61; 32]).unwrap();
    let mallory_device = DeviceKeys::from_seed(&[0x62; 32]).unwrap();
    let issued = DeviceRecord::issue(&mallory_key, "mallory", ANNA_DEVICE, mallory_device.public()).unwrap();
    let mallory = DeviceRecord::verify(issued.to_bytes(), "mallory", &mallory_key.public()).unwrap();
    let mallory_author = by("mallory", ANNA_DEVICE);

    let mut directory = s.directory();
    directory.add(&mallory).unwrap();
    assert_eq!(directory.get(&by("anna", ANNA_DEVICE)).unwrap().public, s.anna.device.public(), "Anna's record stays");
    // Anna's own pair with another key is refused; the same record again is fine.
    let other_key = DeviceRecord::issue(
        &zeyt_keys::AccountSecret::from_seed(&[0x31; 32]).unwrap(),
        "anna",
        ANNA_DEVICE,
        mallory_device.public(),
    )
    .unwrap();
    let refusal = directory.add(&other_key).unwrap_err();
    assert_eq!((refusal.clone(), refusal.notice()), (Refusal::DeviceConflict, Notice::EditsFailedCheck));
    directory.add(&s.anna.record).unwrap();

    let mut doc = s.open(Mark::default());
    doc.directory.add(&mallory).unwrap();
    let mut engine = FakeEngine::default();
    let a0 = s.update(&s.anna, 3, ANNA, 0, 1, [0; 32], changes(&[change(ANNA, 0, 1, &[])], "a"));
    applied(doc.accept_update(&a0, &mut engine), "anna");
    // Mallory continues Anna's peer under her own pair: the peer is pinned to (anna, id).
    let seal = |author: Author, seq| {
        let header = UpdateHeader { place: PLACE, epoch: s.h_epoch, author, peer: ANNA, n: 1, len: 1, prev: a0.record.hash().unwrap() };
        let content = UpdateContent { engine: EngineId::Loro, changes: changes(&[change(ANNA, 1, 1, &[])], "m") };
        let record = Update::seal(&mallory_device, &s.keys, header, &content).unwrap();
        Numbered { seq, signature: record.signature, record }
    };
    assert_eq!(doc.accept_update(&seal(mallory_author.clone(), 4), &mut engine), Err(Refusal::PeerTaken(ANNA)));
    // …or names Anna as the author: Anna's certified key does not check Mallory's signature.
    assert_eq!(doc.accept_update(&seal(by("anna", ANNA_DEVICE), 4), &mut engine), Err(Refusal::BadSignature));
    // Mallory's own edits are hers.
    let m0 = {
        let header = UpdateHeader { place: PLACE, epoch: s.h_epoch, author: mallory_author.clone(), peer: 0x6d, n: 0, len: 1, prev: [0; 32] };
        let content = UpdateContent { engine: EngineId::Loro, changes: changes(&[change(0x6d, 0, 1, &[])], "m") };
        let record = Update::seal(&mallory_device, &s.keys, header, &content).unwrap();
        Numbered { seq: 5, signature: record.signature, record }
    };
    applied(doc.accept_update(&m0, &mut engine), "mallory");

    let mark = doc.mark();
    let owners: Vec<Option<Author>> = mark.peers.iter().map(|(_, owner)| owner.clone()).collect();
    assert_eq!(owners, vec![Some(mallory_author.clone()), Some(by("anna", ANNA_DEVICE))], "pinned to the pairs");
    let mut reopened = s.open(Mark::from_bytes(&mark.to_bytes().unwrap()).unwrap());
    reopened.directory.add(&mallory).unwrap();
    assert_eq!(reopened.accept_update(&seal(mallory_author, 6), &mut FakeEngine::default()), Err(Refusal::PeerTaken(ANNA)));
    let a1 = s.update(&s.anna, 6, ANNA, 1, 1, a0.record.hash().unwrap(), changes(&[change(ANNA, 1, 1, &[])], "b"));
    applied(reopened.accept_update(&a1, &mut FakeEngine::default()), "anna");
}

fn epoch_two(s: &Stream, seq: u64) -> (Numbered<Epoch>, Hash, EpochKeys) {
    let k_e = EpochKey::generate().unwrap();
    let record = Epoch::seal(&s.volume_key, PLACE, 2, 2, by("anna", ANNA_DEVICE), &k_e).unwrap();
    let hash = record.hash().unwrap();
    let keys = k_e.derive(&PLACE, 2).unwrap();
    (Numbered { seq, signature: record.sign(&s.anna.device).unwrap(), record }, hash, keys)
}

/// Finding 2: Boris is removed from the share and a new epoch is made; he still knows epoch 1's key. What the server
/// numbers after epoch 2 under epoch 1 — edits, comments, snapshots, presence — the client refuses without trusting
/// the server.
#[test]
fn records_under_a_replaced_epoch_are_refused() {
    let s = stream();
    let mut doc = s.open(Mark::default());
    let mut engine = FakeEngine::default();
    let before = s.update(&s.boris, 3, BORIS, 0, 1, [0; 32], changes(&[change(BORIS, 0, 1, &[])], "a"));
    applied(doc.accept_update(&before, &mut engine), "boris");
    let (two, _, _) = epoch_two(&s, 10);
    doc.add_epoch(&two, &s.volume_key).unwrap();
    // An edit under epoch 1 that the server numbered before epoch 2 is fine; after it, refused.
    let late = s.update(&s.boris, 11, BORIS, 1, 1, before.record.hash().unwrap(), changes(&[change(BORIS, 1, 1, &[])], "b"));
    let refusal = doc.accept_update(&late, &mut engine).unwrap_err();
    assert_eq!((refusal.clone(), refusal.notice()), (Refusal::StaleEpoch, Notice::EditsFailedCheck));
    let early = Numbered { seq: 9, ..late.clone() };
    applied(doc.accept_update(&early, &mut engine), "boris");
    let content = CommentContent { carried: None, thread: [1; 16], event: Event::Create, target: [0; 32], text: "x".into(), mentions: vec![] };
    let comment = s.comment(&s.boris, 12, 0, [0; 32], content);
    assert_eq!(doc.accept_comment(&comment), Err(Refusal::StaleEpoch));
    let (manifest, _) = s.manifest(&s.boris, 13, 9, vec![Head { peer: BORIS, next: 2, hash: early.record.hash().unwrap() }]);
    assert_eq!(doc.check_manifest(&manifest).unwrap_err(), Refusal::StaleEpoch);
    let header = PresenceHeader { place: PLACE, epoch: s.h_epoch, author: by("boris", BORIS_DEVICE), session: 1, counter: 0 };
    let presence = Presence::seal(&s.boris.device, &s.keys, header, &PresenceContent { applied: 0, heads: [0; 32], selection: vec![] }).unwrap();
    assert_eq!(doc.check_presence(&presence), Err(Refusal::StaleEpoch));
    // An epoch 2 numbered before epoch 1 is out of order.
    let mut fresh = s.open(Mark::default());
    let (two, _, _) = epoch_two(&s, 1);
    assert!(matches!(fresh.add_epoch(&two, &s.volume_key), Err(Refusal::EpochOrder { .. })));
}

/// Finding 3: the mark keeps frozen peers and the comment chains: after reopening, a device caught equivocating stays
/// frozen, and a server that leaves out the last comments is a rollback.
#[test]
fn the_mark_keeps_frozen_peers_and_comment_chains() {
    let s = stream();
    let mut doc = s.open(Mark::default());
    let mut engine = FakeEngine::default();
    let a0 = s.update(&s.anna, 3, ANNA, 0, 1, [0; 32], changes(&[change(ANNA, 0, 1, &[])], "a"));
    applied(doc.accept_update(&a0, &mut engine), "anna");
    let twin = s.update(&s.anna, 4, ANNA, 0, 1, [0; 32], changes(&[change(ANNA, 0, 1, &[])], "A"));
    assert!(matches!(doc.accept_update(&twin, &mut engine), Err(Refusal::Equivocation { .. })));
    let content = |event, text: &str| CommentContent { carried: None, thread: [1; 16], event, target: [0; 32], text: text.into(), mentions: vec![] };
    let c0 = s.comment(&s.boris, 5, 0, [0; 32], content(Event::Create, "один"));
    let c1 = s.comment(&s.boris, 6, 1, c0.record.hash().unwrap(), content(Event::Reply, "два"));
    applied(doc.accept_comment(&c0), "boris");
    applied(doc.accept_comment(&c1), "boris");
    let b_twin = s.comment(&s.anna, 7, 0, [0; 32], content(Event::Reply, "x"));
    let b_twin2 = s.comment(&s.anna, 8, 0, [0; 32], content(Event::Reply, "y"));
    applied(doc.accept_comment(&b_twin), "anna");
    assert_eq!(doc.accept_comment(&b_twin2), Err(Refusal::CommentEquivocation(0)));

    let mark = Mark::from_bytes(&doc.mark().to_bytes().unwrap()).unwrap();
    assert_eq!(mark.frozen, vec![ANNA]);
    assert_eq!(mark.comments_frozen.len(), 1);
    let mut reopened = s.open(mark.clone());
    let a1 = s.update(&s.anna, 9, ANNA, 1, 1, a0.record.hash().unwrap(), changes(&[change(ANNA, 1, 1, &[])], "b"));
    assert!(matches!(reopened.accept_update(&a1, &mut FakeEngine::default()), Err(Refusal::Equivocation { .. })));
    assert!(matches!(reopened.accept_comment(&b_twin), Err(Refusal::CommentEquivocation(_))));
    // The server hands Boris's first comment only: the chain ends before what the device saw.
    applied(reopened.accept_comment(&c0), "boris");
    let refusal = reopened.check_comments().unwrap_err();
    assert_eq!((refusal.clone(), refusal.notice()), (Refusal::Rollback(Rollback::Comments), Notice::ServerOldVersion));
    applied(reopened.accept_comment(&c1), "boris");
    reopened.check_comments().unwrap();
    // A different last comment at the remembered number is equivocation, not a new comment.
    let mut again = s.open(mark);
    applied(again.accept_comment(&c0), "boris");
    let other = s.comment(&s.boris, 6, 1, c0.record.hash().unwrap(), content(Event::Reply, "три"));
    assert_eq!(again.accept_comment(&other), Err(Refusal::CommentEquivocation(1)));
}

/// Finding 4: below the head after reopening, the last edit of a peer is compared with the head's hash.
#[test]
fn an_edit_at_the_head_after_reopening_is_compared() {
    let s = stream();
    let mut doc = s.open(Mark::default());
    let a0 = s.update(&s.anna, 3, ANNA, 0, 2, [0; 32], changes(&[change(ANNA, 0, 2, &[])], "ab"));
    applied(doc.accept_update(&a0, &mut FakeEngine::default()), "anna");
    let mut reopened = s.open(doc.mark());
    assert_eq!(reopened.accept_update(&a0, &mut FakeEngine::default()), Ok(Accepted::Repeat));
    let other = s.update(&s.anna, 3, ANNA, 0, 2, [0; 32], changes(&[change(ANNA, 0, 2, &[])], "AB"));
    let refusal = reopened.accept_update(&other, &mut FakeEngine::default()).unwrap_err();
    assert_eq!((refusal.clone(), refusal.notice()), (Refusal::Equivocation { peer: ANNA, n: 0 }, Notice::TwoEditsHidden));
}

/// Finding 6: a newcomer's peer from a snapshot is pinned to the first author that continues it, and only to it.
#[test]
fn a_newcomers_peer_is_pinned_by_its_first_continuer() {
    let s = stream();
    let mut doc = s.open(Mark::default());
    let a0 = s.update(&s.anna, 3, ANNA, 0, 1, [0; 32], changes(&[change(ANNA, 0, 1, &[])], "a"));
    let (manifest, _) = s.manifest(&s.anna, 4, 3, vec![Head { peer: ANNA, next: 1, hash: a0.record.hash().unwrap() }]);
    let checked = doc.trust_manifest(&manifest).unwrap();
    doc.take_snapshot(&checked).unwrap();
    assert_eq!(doc.mark().peers[0].1, None);
    let a1 = s.update(&s.anna, 5, ANNA, 1, 1, a0.record.hash().unwrap(), changes(&[change(ANNA, 1, 1, &[])], "b"));
    applied(doc.accept_update(&a1, &mut FakeEngine::default()), "anna");
    let b = s.update(&s.boris, 6, ANNA, 2, 1, a1.record.hash().unwrap(), changes(&[change(ANNA, 2, 1, &[])], "c"));
    assert_eq!(doc.accept_update(&b, &mut FakeEngine::default()), Err(Refusal::PeerTaken(ANNA)));
}

/// A comment of an imported file (event 14): written by the importer, the file's name and date of its
/// author as the importer's word; the first opens the thread, the next are its replies. The importer may edit and
/// delete them; another person may reply as usual. Nothing that does not fit is encoded.
#[test]
fn comments_of_an_imported_file_keep_the_files_author_and_date() {
    use crate::check::FromFile;
    use crate::comment::Carried;
    let s = stream();
    let mut doc = s.open(Mark::default());
    let thread = [0x51; 16];
    let file = |author: &str, at: u64| Carried { author: author.into(), at, resolved: false, edited: false, blob: [0; 16], key: [0; 32], superseded_at: 0 };
    let entry = |text: &str, c: Carried| CommentContent { thread, event: Event::FromFile, target: [0; 32], text: text.into(), mentions: vec![], carried: Some(c) };
    let c0 = s.comment(&s.anna, 40, 0, [0; 32], entry("Проверьте цифры", file("Иванов И. И.", 1_764_000_000)));
    applied(doc.accept_comment(&c0), "anna");
    let c1 = s.comment(&s.anna, 41, 1, c0.record.hash().unwrap(), entry("Проверил", file("Петров", 0)));
    applied(doc.accept_comment(&c1), "anna");
    let c2 = s.comment(&s.anna, 42, 2, c1.record.hash().unwrap(), entry("Ещё раз", file("", 1_764_000_100)));
    applied(doc.accept_comment(&c2), "anna");
    let reply = CommentContent { thread, event: Event::Reply, target: [0; 32], text: "Согласен".into(), mentions: vec![], carried: None };
    let c3 = s.comment(&s.boris, 43, 0, [0; 32], reply);
    applied(doc.accept_comment(&c3), "boris");
    let t = doc.threads().get(&thread).unwrap().clone();
    assert_eq!(
        t.entries.iter().map(|e| (e.author.as_str(), e.text.as_str(), e.from_file.clone())).collect::<Vec<_>>(),
        [
            ("anna", "Проверьте цифры", Some(FromFile { author: "Иванов И. И.".into(), at: Some(1_764_000_000) })),
            ("anna", "Проверил", Some(FromFile { author: "Петров".into(), at: None })),
            ("anna", "Ещё раз", Some(FromFile { author: String::new(), at: Some(1_764_000_100) })),
            ("boris", "Согласен", None),
        ]
    );
    assert!(t.entries.iter().all(|e| e.carried_by.is_none()), "not a move");
    // The importer edits its own entry.
    let edit = CommentContent { thread, event: Event::Edit, target: c0.record.hash().unwrap(), text: "Проверьте цифры в таблице".into(), mentions: vec![], carried: None };
    let c4 = s.comment(&s.anna, 44, 3, c2.record.hash().unwrap(), edit);
    applied(doc.accept_comment(&c4), "anna");
    assert_eq!(doc.threads().get(&thread).unwrap().entries[0].text, "Проверьте цифры в таблице");
    // What does not fit: no part, a blob, «edited», mentions, an empty text, U+0000 in the name.
    let ok = entry("x", file("Иванов", 1));
    let bad = [
        CommentContent { carried: None, ..ok.clone() },
        CommentContent { carried: Some(Carried { blob: [1; 16], ..file("Иванов", 1) }), ..ok.clone() },
        CommentContent { carried: Some(Carried { edited: true, ..file("Иванов", 1) }), ..ok.clone() },
        CommentContent { mentions: vec!["boris".into()], ..ok.clone() },
        CommentContent { text: String::new(), ..ok.clone() },
        CommentContent { carried: Some(file("Ива\0нов", 1)), ..ok.clone() },
    ];
    for content in bad {
        assert!(content.to_plain().is_err(), "{content:?}");
    }
    let round = CommentContent::from_plain(&ok.to_plain().unwrap()).unwrap();
    assert_eq!(round, ok);
}

/// A move's events: 12 brings a thread's entry with its original author and time as the mover's word,
/// 13 a snapshot with its new blob and key, named or not; neither takes the other's fields, and no other event carries.
#[test]
fn a_move_carries_threads_and_versions() {
    use crate::comment::Carried;
    let s = stream();
    let mut doc = s.open(Mark::default());
    let thread = [0x41; 16];
    let carried = |author: &str, resolved: bool| Carried {
        author: author.into(),
        at: 1_764_000_000,
        resolved,
        edited: !resolved,
        blob: [0; 16],
        key: [0; 32],
        superseded_at: 0,
    };
    let entry = |text: &str, c: Carried| CommentContent {
        thread,
        event: Event::Carried,
        target: [0; 32],
        text: text.into(),
        mentions: vec![],
        carried: Some(c),
    };
    let c0 = s.comment(&s.anna, 40, 0, [0; 32], entry("Сверить с банком", carried("vera", false)));
    applied(doc.accept_comment(&c0), "anna");
    let c1 = s.comment(&s.anna, 41, 1, c0.record.hash().unwrap(), entry("Сверила", carried("gleb", true)));
    applied(doc.accept_comment(&c1), "anna");
    let t = doc.threads().get(&thread).unwrap().clone();
    assert!(t.resolved);
    assert_eq!(t.entries.iter().map(|e| (e.author.as_str(), e.carried_by.as_deref(), e.carried_at)).collect::<Vec<_>>(), [
        ("vera", Some("anna"), Some(1_764_000_000)),
        ("gleb", Some("anna"), Some(1_764_000_000)),
    ]);
    assert!(t.entries[0].edited);
    // A carried snapshot, unnamed: kept with its original times.
    let version = CommentContent {
        thread: [0x42; 16],
        event: Event::CarriedVersion,
        target: [0; 32],
        text: String::new(),
        mentions: vec![],
        carried: Some(Carried { blob: [0x43; 16], key: [0x44; 32], superseded_at: 1_764_100_000, resolved: false, edited: false, ..carried("vera", false) }),
    };
    let c2 = s.comment(&s.anna, 42, 2, c1.record.hash().unwrap(), version.clone());
    applied(doc.accept_comment(&c2), "anna");
    let v = doc.carried_versions();
    assert_eq!(v.len(), 1);
    assert_eq!((v[0].blob, v[0].name.as_str(), v[0].author.as_str(), v[0].carried_by.as_str(), v[0].superseded_at), ([0x43; 16], "", "vera", "anna", 1_764_100_000));
    assert!(doc.versions().is_empty(), "not a named version of this place's snapshots");
    // The encoder refuses what does not fit: a carried part on another event, an event without it, a version
    // without its blob, a thread entry with a blob.
    let mut bad = vec![
        CommentContent { event: Event::Reply, ..entry("x", carried("vera", false)) },
        CommentContent { carried: None, ..entry("x", carried("vera", false)) },
        CommentContent { carried: Some(Carried { blob: [0; 16], ..version.carried.clone().unwrap() }), ..version.clone() },
        CommentContent { carried: Some(Carried { blob: [1; 16], ..carried("vera", false) }), ..entry("x", carried("vera", false)) },
    ];
    for content in bad.drain(..) {
        assert!(content.to_plain().is_err(), "{content:?}");
    }
}

#[test]
fn epoch_seq_inflation_and_generation_rollback_are_refused() {
    let s = stream();
    let mut doc = s.open(Mark::default());
    let k2 = Key::generate().unwrap();
    let e2_rec = Epoch::seal(&k2, PLACE, 2, 2, by("anna", ANNA_DEVICE), &EpochKey::generate().unwrap()).unwrap();
    let e2 = Numbered { seq: 10, signature: e2_rec.sign(&s.anna.device).unwrap(), record: e2_rec };
    doc.add_epoch(&e2, &k2).unwrap();

    // Reopening with an inflated seq for epoch 2 must be refused as a rollback.
    let mark = Mark::from_bytes(&doc.mark().to_bytes().unwrap()).unwrap();
    let mut reopened = Document::open(&s.node(), &s.binding.record, EngineId::Loro, s.directory(), mark).unwrap();
    reopened.add_epoch(&s.epoch, &s.volume_key).unwrap();
    let inflated = Numbered { seq: 999, record: e2.record.clone(), signature: e2.signature };
    assert_eq!(reopened.add_epoch(&inflated, &k2), Err(Refusal::Rollback(Rollback::Epoch)));
    reopened.add_epoch(&e2, &k2).unwrap();

    // Epoch 3 with a lower volume generation (1 < 2) must be refused.
    let e3_rec = Epoch::seal(&s.volume_key, PLACE, 3, 1, by("anna", ANNA_DEVICE), &EpochKey::generate().unwrap()).unwrap();
    let e3 = Numbered { seq: 20, signature: e3_rec.sign(&s.anna.device).unwrap(), record: e3_rec };
    assert!(matches!(reopened.add_epoch(&e3, &s.volume_key), Err(Refusal::EpochOrder { .. })));
}

#[test]
fn overlapping_update_and_carried_into_live_thread_are_refused() {
    let s = stream();
    let mut doc = s.open(Mark::default());
    let a0 = s.update(&s.anna, 3, ANNA, 0, 2, [0; 32], changes(&[change(ANNA, 0, 2, &[])], "ab"));
    applied(doc.accept_update(&a0, &mut FakeEngine::default()), "anna");
    // Reopen so seen cache is empty; an update starting at 1 with end 3 overlaps state.next == 2.
    let mut reopened = s.open(doc.mark());
    let overlap = s.update(&s.anna, 4, ANNA, 1, 2, [0; 32], changes(&[change(ANNA, 1, 2, &[])], "bc"));
    assert_eq!(
        reopened.accept_update(&overlap, &mut FakeEngine::default()),
        Err(Refusal::Equivocation { peer: ANNA, n: 1 })
    );

    // Carried event cannot append to or resolve an existing live thread.
    let thread = [0x99; 16];
    let create = CommentContent { thread, event: Event::Create, target: [0; 32], text: "hi".into(), mentions: vec![], carried: None };
    let c0 = s.comment(&s.anna, 10, 0, [0; 32], create);
    applied(doc.accept_comment(&c0), "anna");
    let secret_carried = crate::comment::Carried {
        author: "anna".into(),
        at: 1_764_000_000,
        resolved: true,
        edited: false,
        blob: [0; 16],
        key: [0x55; 32],
        superseded_at: 0,
    };
    // Debug must redact the snapshot key.
    assert!(!format!("{secret_carried:?}").contains("85, 85, 85"));
    let carried = crate::comment::Carried { key: [0; 32], ..secret_carried };
    let inject = CommentContent { thread, event: Event::Carried, target: [0; 32], text: "spoof".into(), mentions: vec![], carried: Some(carried.clone()) };
    let c1 = s.comment(&s.boris, 11, 0, [0; 32], inject);
    assert!(matches!(doc.accept_comment(&c1), Err(Refusal::CommentEvent(_))));

    // Carried thread: another author cannot append to it, and once resolved nobody can inject further Carried events.
    let carried_thread = [0x9a; 16];
    let c2 = s.comment(
        &s.anna,
        12,
        1,
        c0.record.hash().unwrap(),
        CommentContent { thread: carried_thread, event: Event::Carried, target: [0; 32], text: "orig".into(), mentions: vec![], carried: Some(crate::comment::Carried { resolved: false, ..carried.clone() }) },
    );
    applied(doc.accept_comment(&c2), "anna");
    let c3 = s.comment(
        &s.boris,
        13,
        1,
        c1.record.hash().unwrap(),
        CommentContent { thread: carried_thread, event: Event::Carried, target: [0; 32], text: "hijack".into(), mentions: vec![], carried: Some(carried.clone()) },
    );
    assert!(matches!(doc.accept_comment(&c3), Err(Refusal::CommentEvent(_))));
    let c4 = s.comment(
        &s.boris,
        14,
        2,
        c3.record.hash().unwrap(),
        CommentContent { thread: carried_thread, event: Event::Resolve, target: [0; 32], text: String::new(), mentions: vec![], carried: None },
    );
    applied(doc.accept_comment(&c4), "boris");
    let c5 = s.comment(
        &s.anna,
        15,
        2,
        c2.record.hash().unwrap(),
        CommentContent { thread: carried_thread, event: Event::Carried, target: [0; 32], text: "unresolve".into(), mentions: vec![], carried: Some(crate::comment::Carried { resolved: false, ..carried }) },
    );
    assert!(matches!(doc.accept_comment(&c5), Err(Refusal::CommentEvent(_))));
    assert!(doc.threads().get(&carried_thread).unwrap().resolved);
}

/// A record another device signs under a pinned peer, with the peer's own `(p, n)` and another body — which a server
/// that numbers it can bring to anyone — is that device's forgery: refused as a foreign peer, and the owner's peer is
/// not frozen for it. Two edits of the owner's own device still are.
#[test]
fn another_devices_record_under_a_pinned_peer_does_not_freeze_it() {
    let s = stream();
    let mut doc = s.open(Mark::default());
    let mut engine = FakeEngine::default();
    let a0 = s.update(&s.anna, 3, ANNA, 0, 1, [0; 32], changes(&[change(ANNA, 0, 1, &[])], "a"));
    applied(doc.accept_update(&a0, &mut engine), "anna");
    // Boris signs Anna's (p, n), seen in this opening, over a body of his own.
    let forged = s.update(&s.boris, 4, ANNA, 0, 1, [0; 32], changes(&[change(ANNA, 0, 1, &[])], "b"));
    let refusal = doc.accept_update(&forged, &mut engine).unwrap_err();
    assert_eq!((refusal.clone(), refusal.notice()), (Refusal::PeerTaken(ANNA), Notice::EditsFailedCheck));
    assert!(doc.mark().frozen.is_empty(), "Anna's peer is not frozen for what Boris signed");
    // Anna writes on, here and after reopening.
    let a1 = s.update(&s.anna, 5, ANNA, 1, 1, a0.record.hash().unwrap(), changes(&[change(ANNA, 1, 1, &[(ANNA, 0)])], "c"));
    applied(doc.accept_update(&a1, &mut engine), "anna");
    assert_eq!(engine.text, "ac");
    let mut reopened = s.open(Mark::from_bytes(&doc.mark().to_bytes().unwrap()).unwrap());
    let a2 = s.update(&s.anna, 6, ANNA, 2, 1, a1.record.hash().unwrap(), changes(&[change(ANNA, 2, 1, &[])], "d"));
    applied(reopened.accept_update(&a2, &mut FakeEngine::default()), "anna");
    // Her own device's second edit at a taken (p, n) freezes the peer as before; what Boris signs under it stays his.
    let twin = s.update(&s.anna, 7, ANNA, 2, 1, a1.record.hash().unwrap(), changes(&[change(ANNA, 2, 1, &[])], "D"));
    assert_eq!(reopened.accept_update(&twin, &mut FakeEngine::default()), Err(Refusal::Equivocation { peer: ANNA, n: 2 }));
    assert_eq!(reopened.mark().frozen, vec![ANNA]);
    assert_eq!(reopened.accept_update(&forged, &mut FakeEngine::default()), Err(Refusal::PeerTaken(ANNA)));
}

/// A removal can be heard before the device's record is (a member who joined while the document was open): the cut is
/// remembered, and set on the device once its record is there, so nothing of it numbered after the cut is believed.
#[test]
fn a_cut_heard_before_the_device_is_set_once_the_device_is_known() {
    let s = stream();
    let boris = by("boris", BORIS_DEVICE);
    let node = s.node();
    let mut only_anna = Directory::new();
    only_anna.add(&s.anna.record).unwrap();
    let last = check_bindings(&node, std::slice::from_ref(&s.binding), &only_anna, 0).unwrap();
    let mut doc = Document::open(&node, &last, EngineId::Loro, only_anna, Mark::default()).unwrap();
    doc.add_epoch(&s.epoch, &s.volume_key).unwrap();
    // Boris's cut is 3; his device record comes after it, and the cut with it once more.
    doc.remove_device(&boris, 3).unwrap();
    doc.directory.add(&s.boris.record).unwrap();
    doc.remove_device(&boris, 3).unwrap();
    assert_eq!(doc.directory.get(&boris).unwrap().removed_at, Some(3));
    let mut engine = FakeEngine::default();
    let b0 = s.update(&s.boris, 3, BORIS, 0, 1, [0; 32], changes(&[change(BORIS, 0, 1, &[])], "a"));
    applied(doc.accept_update(&b0, &mut engine), "boris");
    let b1 = s.update(&s.boris, 4, BORIS, 1, 1, b0.record.hash().unwrap(), changes(&[change(BORIS, 1, 1, &[])], "b"));
    assert_eq!(doc.accept_update(&b1, &mut engine), Err(Refusal::DeviceRemoved));
    // Another cut than the one heard is a rollback, and moves nothing.
    assert_eq!(doc.remove_device(&boris, 9), Err(Refusal::Rollback(Rollback::Cut)));
    assert_eq!(doc.directory.get(&boris).unwrap().removed_at, Some(3));
    assert_eq!(doc.mark().cuts, vec![(boris, 3)]);
}

/// Threads and versions find an entry, a thread's bringer and a carried snapshot without going over their lists for
/// every event, and accept exactly what going over them accepted. Twenty thousand events of each kind: quadratic work
/// here would be hundreds of millions of comparisons.
#[test]
fn threads_and_versions_find_without_going_over_their_lists() {
    use crate::check::{Threads, Versions};
    use crate::comment::Carried;
    const MANY: usize = 20_000;
    let hash = |kind: u8, n: usize| {
        let mut out = [kind; 32];
        out[..8].copy_from_slice(&(n as u64).to_be_bytes());
        out
    };
    let id = |kind: u8, n: usize| {
        let mut out = [kind; 16];
        out[..8].copy_from_slice(&(n as u64).to_be_bytes());
        out
    };
    let part = |blob: Id| Carried { author: "vera".into(), at: 1_764_000_000, resolved: false, edited: false, blob, key: [0; 32], superseded_at: 0 };
    let event = |thread: Id, event: Event, target: Hash, text: &str, carried: Option<Carried>| CommentContent {
        thread,
        event,
        target,
        text: text.into(),
        mentions: vec![],
        carried,
    };
    let refused = |result: Result<(), Refusal>, why: &'static str| assert_eq!(result, Err(Refusal::CommentEvent(why)));

    // Carried snapshots: one per id, the first event's, in the order they came.
    let mut versions = Versions::default();
    for round in [1u8, 2] {
        for n in 0..MANY {
            let content = event(id(0x10, n), Event::CarriedVersion, [0; 32], "", Some(part([round; 16])));
            versions.apply(n as u64, "anna", &content).unwrap();
        }
    }
    assert_eq!(versions.carried().len(), MANY);
    assert!(versions.carried().iter().enumerate().all(|(n, v)| v.id == id(0x10, n) && v.blob == [1; 16]));

    // A thread of an imported file: its importer alone adds to it, and no move does.
    let mut threads = Threads::default();
    let (file, moved) = ([0x21; 16], [0x22; 16]);
    for n in 0..MANY {
        threads.apply(hash(1, n), n as u64, "anna", &event(file, Event::FromFile, [0; 32], "x", Some(part([0; 16])))).unwrap();
    }
    refused(threads.apply(hash(9, 0), 0, "boris", &event(file, Event::FromFile, [0; 32], "x", Some(part([0; 16])))), "cannot import into a live thread");
    refused(threads.apply(hash(9, 1), 0, "anna", &event(file, Event::Carried, [0; 32], "x", Some(part([0; 16])))), "cannot carry into a live thread");
    // A thread a move brought: its mover alone adds to it, and no import does.
    for n in 0..MANY {
        threads.apply(hash(2, n), n as u64, "anna", &event(moved, Event::Carried, [0; 32], "x", Some(part([0; 16])))).unwrap();
    }
    refused(threads.apply(hash(9, 2), 0, "boris", &event(moved, Event::Carried, [0; 32], "x", Some(part([0; 16])))), "cannot carry into a live thread");
    refused(threads.apply(hash(9, 3), 0, "anna", &event(moved, Event::FromFile, [0; 32], "x", Some(part([0; 16])))), "cannot import into a live thread");
    assert_eq!((threads.get(&file).unwrap().entries.len(), threads.get(&moved).unwrap().entries.len()), (MANY, MANY));

    // An event that was refused leaves the thread as it was: the importer still adds to it.
    refused(threads.apply(hash(9, 4), 0, "boris", &event(file, Event::Edit, hash(1, 7), "y", None)), "another author's entry");
    refused(threads.apply(hash(9, 5), 0, "anna", &event(file, Event::Edit, hash(2, 7), "y", None)), "no such entry in the thread");
    threads.apply(hash(1, MANY), 0, "anna", &event(file, Event::FromFile, [0; 32], "x", Some(part([0; 16])))).unwrap();
    // Every entry is found by its hash: edited, the last one deleted, and none twice.
    for n in 0..=MANY {
        threads.apply(hash(3, n), (MANY + n) as u64, "anna", &event(file, Event::Edit, hash(1, n), "y", None)).unwrap();
    }
    threads.apply(hash(9, 6), 0, "anna", &event(file, Event::Delete, hash(1, MANY), "", None)).unwrap();
    refused(threads.apply(hash(9, 7), 0, "anna", &event(file, Event::Edit, hash(1, MANY), "z", None)), "entry deleted");
    let entries = &threads.get(&file).unwrap().entries;
    assert!(entries.iter().enumerate().all(|(n, e)| e.hash == hash(1, n) && e.edited));
    assert!(entries[..MANY].iter().enumerate().all(|(n, e)| e.text == "y" && !e.deleted && e.changed == (MANY + n) as u64));
    assert!(entries[MANY].deleted && entries[MANY].text.is_empty());
    // Edited, the thread is live: nothing more is imported into it.
    refused(threads.apply(hash(9, 8), 0, "anna", &event(file, Event::FromFile, [0; 32], "x", Some(part([0; 16])))), "cannot import into a live thread");

    // One hash in two threads, and twice in one: an edit finds the first entry with it in the thread that got it last.
    let (one, two) = ([0x31; 16], [0x32; 16]);
    let twice = hash(4, 0);
    threads.apply(hash(4, 1), 1, "anna", &event(one, Event::Create, [0; 32], "a", None)).unwrap();
    threads.apply(twice, 2, "anna", &event(one, Event::Reply, [0; 32], "b", None)).unwrap();
    threads.apply(hash(4, 2), 3, "anna", &event(two, Event::Create, [0; 32], "c", None)).unwrap();
    threads.apply(twice, 4, "anna", &event(two, Event::Reply, [0; 32], "d", None)).unwrap();
    threads.apply(twice, 5, "anna", &event(one, Event::Reply, [0; 32], "e", None)).unwrap();
    refused(threads.apply(hash(4, 3), 6, "anna", &event(two, Event::Edit, twice, "f", None)), "no such entry in the thread");
    threads.apply(hash(4, 4), 7, "anna", &event(one, Event::Edit, twice, "g", None)).unwrap();
    let texts = |thread: &Id| threads.get(thread).unwrap().entries.iter().map(|e| e.text.clone()).collect::<Vec<_>>();
    assert_eq!((texts(&one), texts(&two)), (vec!["a".to_owned(), "g".into(), "e".into()], vec!["c".to_owned(), "d".into()]));
}
