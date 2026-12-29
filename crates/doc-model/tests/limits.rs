// SPDX-License-Identifier: Apache-2.0
//! The model's limits against what does not come through its calls: a co-author's record (their app writes what it
//! likes) and a state from elsewhere. A table is drawn in memory for rows × columns, so two small records that made
//! one of 60 000 × 60 000 took gigabytes on every replica that opened the document.
#![allow(clippy::unwrap_used)]

use loro::{Container, LoroMovableList, ValueOrContainer};
use std::collections::HashMap;
use std::sync::Arc;
use zeyt_doc::engine::DocEngine;
use zeyt_doc_model::engine::{LoroEngine, MAX_CHANGES};
use zeyt_doc_model::markdown::{export_markdown, export_text};
use zeyt_doc_model::{DocModel, TableEdit, docx};

/// A table's list of rows or columns in Loro itself, past the model's calls.
fn list(model: &DocModel, table: &str, key: &str) -> LoroMovableList {
    let Some(ValueOrContainer::Container(Container::Map(t))) = model.doc().get_map("tables").get(table) else { panic!("a table") };
    let Some(ValueOrContainer::Container(Container::MovableList(l))) = t.get(key) else { panic!("its list") };
    l
}

/// Writes `n` more ids into a list and hands the edit out as the model's own records.
fn grow(model: &DocModel, table: &str, key: &str, n: usize) -> Vec<Vec<u8>> {
    let l = list(model, table, key);
    for i in 0..n {
        l.push(format!("extra-{}-{i}", l.len())).unwrap();
    }
    model.doc().commit();
    model.take_outgoing(MAX_CHANGES).unwrap().into_iter().map(|r| r.changes).collect()
}

#[test]
fn a_coauthors_record_cannot_grow_a_table_past_its_limits() {
    let a = DocModel::create(1).unwrap();
    let id = a.insert_table(0, 2, 2).unwrap();
    let state = a.state().unwrap();
    for (key, most) in [("rows", 1000usize), ("cols", 64)] {
        let b = Arc::new(DocModel::open(&state, 2).unwrap());
        let mut engine = LoroEngine::new(b.clone());
        let c = DocModel::open(&state, 3).unwrap();
        // Up to the limit a record applies.
        for record in grow(&c, &id, key, most - 2) {
            engine.apply(&record).unwrap();
        }
        let shape = |m: &DocModel| m.table(&id).map(|t| (t.rows as usize, t.cols as usize)).unwrap();
        assert_eq!(shape(&b), if key == "rows" { (most, 2) } else { (2, most) });
        // One more is refused, and nothing of the record stays.
        let records = grow(&c, &id, key, 1);
        assert_eq!(records.len(), 1);
        assert_eq!(engine.apply(&records[0]).unwrap_err().0, "limits", "{key}");
        assert_eq!(shape(&b), if key == "rows" { (most, 2) } else { (2, most) });
    }
}

#[test]
fn a_table_too_large_is_not_drawn() {
    // A state with a table of 1002 rows: no record made it here, the state came as it is.
    let hostile = DocModel::create(1).unwrap();
    let id = hostile.insert_table(0, 2, 2).unwrap();
    grow(&hostile, &id, "rows", 1000);
    let state = hostile.state().unwrap();
    let b = Arc::new(DocModel::open(&state, 2).unwrap());
    assert!(b.table(&id).is_none());
    // The exports leave it out, as a table that is gone.
    assert_eq!(export_text(&b), "\n\n");
    assert!(!export_markdown(&b).0.contains('|'));
    docx::export(&b, &HashMap::new(), &[]).unwrap();

    // A record that does not add to it is not refused for it (taking a row out), one that does is.
    let mut engine = LoroEngine::new(b.clone());
    let c = DocModel::open(&state, 3).unwrap();
    c.table_edit(&id, TableEdit::DeleteRow { at: 0 }).unwrap();
    for record in c.take_outgoing(MAX_CHANGES).unwrap() {
        engine.apply(&record.changes).unwrap();
    }
    let records = grow(&c, &id, "rows", 1);
    assert_eq!(engine.apply(&records[0]).unwrap_err().0, "limits");
}

/// A text without its last paragraph mark (no call takes it out; a co-author's record can): an edit is refused before
/// it writes anything. It used to insert its text, fail in the repair after, and leave the text for Loro's next
/// commit — an edit the caller was told had failed.
#[test]
fn a_refused_edit_writes_nothing() {
    let model = DocModel::create(1).unwrap();
    model.replace(0, 0, "abc").unwrap();
    model.doc().get_text("body").delete(3, 1).unwrap();
    model.doc().commit();
    assert_eq!(model.plain_text(), "abc");
    assert!(model.replace(0, 0, "x").is_err());
    model.doc().commit();
    assert_eq!(model.plain_text(), "abc");
}
