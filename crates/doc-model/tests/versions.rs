// SPDX-License-Identifier: Apache-2.0
//! Earlier versions: open read only, «Показать изменения», «Восстановить», «Сохранить копию».
#![allow(clippy::unwrap_used)]

use std::sync::Arc;
use zeyt_doc::engine::DocEngine;
use zeyt_doc_model::engine::{LoroEngine, MAX_CHANGES};
use zeyt_doc_model::{Block, BlockKind, DocModel, Redline};

#[test]
fn an_earlier_version_opens_as_it_was() {
    let a = DocModel::create(1).unwrap();
    a.replace(0, 0, "Первый вариант").unwrap();
    let v1 = a.version_now();
    a.replace(0, 6, "Второй").unwrap();
    let old = a.open_version(&v1).unwrap();
    assert_eq!(old.plain_text(), "Первый вариант\n");
    assert_eq!(a.plain_text(), "Второй вариант\n");
    assert!(a.open_version(&[(99, 5)]).is_err(), "not in the history");
}

#[test]
fn show_changes_marks_what_came_and_went_by_whom() {
    let a = DocModel::create(1).unwrap();
    a.replace(0, 0, "Отчёт за квартал").unwrap();
    let v1 = a.version_now();
    let b = DocModel::open(&a.state().unwrap(), 2).unwrap();
    b.replace(6, 9, "").unwrap();
    b.replace(6, 6, "по итогам ").unwrap();
    // B's version, as A learns it through records.
    let a2 = Arc::new(DocModel::open(&a.state().unwrap(), 1).unwrap());
    let mut e = LoroEngine::new(a2.clone());
    for r in b.take_outgoing(MAX_CHANGES).unwrap() {
        e.apply(&r.changes).unwrap();
    }
    let now = a2.open_version(&a2.version_now()).unwrap();
    let ch = now.changes(&v1).unwrap();
    assert!(ch.text.contains(&Redline::Inserted { text: "по итогам ".into(), peer: 2 }), "{:?}", ch.text);
    assert!(ch.text.contains(&Redline::Deleted { text: "за ".into(), peer: Some(2) }), "{:?}", ch.text);
    let joined: String = ch.text.iter().map(|r| match r { Redline::Kept(t) | Redline::Inserted { text: t, .. } => t.clone(), Redline::Deleted { .. } => String::new() }).collect();
    assert_eq!(joined, a2.plain_text());
}

#[test]
fn restoring_is_a_new_edit_that_others_receive() {
    let a = DocModel::create(1).unwrap();
    a.replace(0, 0, "Было").unwrap();
    a.set_block(0, 0, Block { kind: BlockKind::Heading(1), depth: 0 }).unwrap();
    let v1 = a.version_now();
    a.replace(0, 4, "Стало").unwrap();
    a.set_block(0, 0, Block::PARAGRAPH).unwrap();
    let b = Arc::new(DocModel::open(&a.state().unwrap(), 2).unwrap());
    a.take_outgoing(MAX_CHANGES).unwrap();
    a.restore_version(&v1).unwrap();
    assert_eq!(a.plain_text(), "Было\n");
    assert_eq!(a.block_at(0).unwrap().kind, BlockKind::Heading(1));
    // The version before the restore is still there.
    assert!(a.version_now() != v1);
    let mut e = LoroEngine::new(b.clone());
    for r in a.take_outgoing(MAX_CHANGES).unwrap() {
        e.apply(&r.changes).unwrap();
    }
    assert_eq!(b.plain_text(), "Было\n");
    // One undo step takes it back.
    assert!(a.undo().unwrap());
    assert_eq!(a.plain_text(), "Стало\n");
}

#[test]
fn a_copy_keeps_the_content_and_none_of_the_history() {
    let a = DocModel::create(1).unwrap();
    a.replace(0, 0, "секрет").unwrap();
    a.replace(0, 6, "текст").unwrap();
    a.insert_table(0, 2, 2).unwrap();
    let v = a.version_now();
    let copy = DocModel::open(&a.open_version(&v).unwrap().save_copy(9).unwrap(), 9).unwrap();
    assert_eq!(copy.plain_text().replace('\u{fffc}', ""), a.plain_text().replace('\u{fffc}', ""));
    assert_eq!(copy.version_now().iter().map(|(p, _)| *p).collect::<Vec<_>>(), [9], "only the copier's node");
    assert!(copy.runs().iter().any(|r| matches!(r.attrs.object, Some(zeyt_doc_model::Object::Table(_)))));
}

#[test]
fn every_deletion_shows_who_made_it() {
    let a = DocModel::create(1).unwrap();
    a.replace(0, 0, "раз два три четыре").unwrap();
    let v1 = a.version_now();
    let state = a.state().unwrap();
    let b = DocModel::open(&state, 2).unwrap();
    let c = DocModel::open(&state, 3).unwrap();
    b.replace(4, 8, "").unwrap(); // «два »
    c.replace(8, 12, "").unwrap(); // «три »
    a.replace(18, 18, "!").unwrap();
    let all = Arc::new(DocModel::open(&state, 4).unwrap());
    let mut e = LoroEngine::new(all.clone());
    for m in [&a, &b, &c] {
        for r in m.take_outgoing(MAX_CHANGES).unwrap() {
            let _ = e.apply(&r.changes);
        }
    }
    assert_eq!(all.plain_text(), "раз четыре!\n");
    let ch = all.open_version(&all.version_now()).unwrap().changes(&v1).unwrap();
    assert!(ch.text.contains(&Redline::Deleted { text: "два ".into(), peer: Some(2) }), "{:?}", ch.text);
    assert!(ch.text.contains(&Redline::Deleted { text: "три ".into(), peer: Some(3) }), "{:?}", ch.text);
    assert!(ch.text.contains(&Redline::Inserted { text: "!".into(), peer: 1 }), "{:?}", ch.text);
}

#[test]
fn a_version_is_a_snapshot_even_after_its_edits_are_gone() {
    let a = DocModel::create(1).unwrap();
    a.replace(0, 0, "Версия один").unwrap();
    a.set_block(0, 0, Block { kind: BlockKind::Heading(2), depth: 0 }).unwrap();
    let snapshot = a.state().unwrap();
    a.replace(0, 6, "Черновик").unwrap();
    // Opened from the snapshot, as it was.
    assert_eq!(a.open_snapshot_version(&snapshot).unwrap().plain_text(), "Версия один\n");
    // The history still holds it: restored by revert_to.
    let b = DocModel::open(&a.state().unwrap(), 2).unwrap();
    b.restore_snapshot_version(&snapshot).unwrap();
    assert_eq!(b.plain_text(), "Версия один\n");
    // The covered edits are gone (a shallow state from now on): the snapshot's content is written again.
    let doc = a.doc();
    let shallow = doc.export(loro::ExportMode::shallow_snapshot(&doc.oplog_frontiers())).unwrap();
    let c = DocModel::open(&shallow, 3).unwrap();
    assert!(c.open_version(&DocModel::open(&snapshot, 9).unwrap().version_now()).is_err(), "the history no longer holds it");
    c.restore_snapshot_version(&snapshot).unwrap();
    assert_eq!(c.plain_text(), "Версия один\n");
    assert_eq!(c.block_at(0).unwrap().kind, BlockKind::Heading(2));
    assert!(c.undo().unwrap());
    assert_eq!(c.plain_text(), "Черновик один\n", "one undo step");
}
