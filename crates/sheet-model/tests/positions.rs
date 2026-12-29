// SPDX-License-Identifier: Apache-2.0
//! A deletion is checked by its `start_id`, not trusted by its `pos` (8c70c242; review of the book
//! model, finding 1): Loro deletes by position, so a `pos` naming another element would take it out on every copy.
#![allow(clippy::unwrap_used)]
use loro::{LoroDoc, ValueOrContainer};
use serde_json::Value;
use std::sync::Arc;
use zeyt_doc::engine::DocEngine;
use zeyt_doc_model::DocModel;
use zeyt_doc_model::engine::{LoroEngine, MAX_CHANGES};
use zeyt_sheet_model::SheetBook;

fn wrap(v: &Value) -> Vec<u8> {
    let mut o = vec![1, 0, 1];
    o.extend(serde_json::to_vec(v).unwrap());
    o
}

fn rows(d: &LoroDoc, s: &str) -> loro::LoroMovableList {
    let Some(ValueOrContainer::Container(loro::Container::Map(m))) = d.get_map("sheet").get(s)
    else {
        unreachable!()
    };
    let Some(ValueOrContainer::Container(loro::Container::MovableList(l))) = m.get("rows") else {
        unreachable!()
    };
    l
}

/// A co-author's text record deleting `len` characters at `at`; `edit` may change it.
fn text_record(state: &[u8], at: usize, len: usize, edit: impl Fn(&mut Value)) -> Vec<u8> {
    let d = LoroDoc::from_snapshot(state).unwrap();
    d.set_peer_id(7).unwrap();
    let since = d.oplog_vv();
    d.get_text("body").delete(at, len).unwrap();
    d.commit();
    let mut v =
        serde_json::to_value(d.export_json_updates(&since, &d.oplog_vv()).unwrap()).unwrap();
    edit(&mut v);
    wrap(&v)
}

#[test]
fn a_text_deletion_with_a_foreign_position_is_refused() {
    let a = DocModel::create(1).unwrap();
    a.replace(0, 0, "abcdef").unwrap();
    let state = a.state().unwrap();
    let b = Arc::new(DocModel::open(&state, 2).unwrap());
    let mut engine = LoroEngine::new(b.clone());
    // start_id of 'b', pos of 'e'.
    let forged = text_record(&state, 1, 1, |v| {
        v["changes"][0]["ops"][0]["content"]["pos"] = Value::from(4)
    });
    assert!(engine.apply(&forged).is_err());
    assert_eq!(b.plain_text(), "abcdef\n", "nothing taken out");
    // The honest one applies.
    engine.apply(&text_record(&state, 1, 1, |_| {})).unwrap();
    assert_eq!(b.plain_text(), "acdef\n");
}

#[test]
fn honest_backspaces_and_concurrent_edits_still_apply() {
    let a = DocModel::create(1).unwrap();
    a.replace(0, 0, "привет мир").unwrap();
    let state = a.state().unwrap();
    let c = Arc::new(DocModel::open(&state, 3).unwrap());
    let mut ec = LoroEngine::new(c.clone());
    // Someone else typed in front meanwhile: positions in the record are of its own version.
    let other = DocModel::open(&state, 4).unwrap();
    other.replace(0, 0, "Ну, ").unwrap();
    for r in other.take_outgoing(MAX_CHANGES).unwrap() {
        ec.apply(&r.changes).unwrap();
    }
    // Backspaces one by one: Loro merges them into one deletion with a negative length.
    let b = DocModel::open(&state, 2).unwrap();
    b.take_outgoing(MAX_CHANGES).unwrap();
    for at in (7..10).rev() {
        b.replace(at, at + 1, "").unwrap();
    }
    for r in b.take_outgoing(MAX_CHANGES).unwrap() {
        ec.apply(&r.changes).unwrap();
    }
    assert_eq!(c.plain_text(), "Ну, привет \n");
}

#[test]
fn a_row_deletion_with_a_foreign_position_is_refused() {
    let a = SheetBook::create(1, "Лист 1", 6, 2).unwrap();
    a.take_outgoing(MAX_CHANGES).unwrap();
    let s = a.sheets()[0].id.clone();
    let state = a.state().unwrap();
    let b = Arc::new(SheetBook::open(&state, 2).unwrap());
    let mut engine = LoroEngine::new(b.clone());
    let before: Vec<String> = (0..6).map(|i| b.row_id(&s, i).unwrap()).collect();
    let d = LoroDoc::from_snapshot(&state).unwrap();
    d.set_peer_id(7).unwrap();
    let since = d.oplog_vv();
    rows(&d, &s).delete(1, 1).unwrap();
    d.commit();
    let mut v =
        serde_json::to_value(d.export_json_updates(&since, &d.oplog_vv()).unwrap()).unwrap();
    let honest = wrap(&v);
    v["changes"][0]["ops"][0]["content"]["pos"] = Value::from(4);
    assert!(engine.apply(&wrap(&v)).is_err());
    let now: Vec<String> = (0..b.sheets()[0].rows)
        .map(|i| b.row_id(&s, i).unwrap())
        .collect();
    assert_eq!(now, before, "no row taken out");
    engine.apply(&honest).unwrap();
    assert_eq!(b.sheets()[0].rows, 5);
    assert!(b.row_index(&s, &before[1]).is_none() && b.row_index(&s, &before[4]).is_some());
}

#[test]
fn deleting_rows_after_a_sort_still_applies() {
    let a = SheetBook::create(1, "Лист 1", 6, 1).unwrap();
    let s = a.sheets()[0].id.clone();
    for (i, v) in ["5", "3", "9", "1", "7", "2"].iter().enumerate() {
        a.set_input(&s, i as u32, 0, v).unwrap();
    }
    let b = Arc::new(SheetBook::join(2).unwrap());
    let mut engine = LoroEngine::new(b.clone());
    a.sort_rows(&s, 0, 6, 0, true).unwrap();
    a.delete_rows(&s, 1, 2).unwrap();
    a.insert_rows(&s, 0, 1).unwrap();
    a.delete_cols(&s, 0, 0).ok();
    for r in a.take_outgoing(MAX_CHANGES).unwrap() {
        engine.apply(&r.changes).unwrap();
    }
    assert_eq!(b.deep_value(), a.deep_value());
}

#[test]
fn a_backwards_deletion_with_a_foreign_position_is_refused() {
    let a = DocModel::create(1).unwrap();
    a.replace(0, 0, "abcdefgh").unwrap();
    let state = a.state().unwrap();
    let d = LoroDoc::from_snapshot(&state).unwrap();
    d.set_peer_id(7).unwrap();
    let since = d.oplog_vv();
    // Three backspaces at 'e', 'd', 'c': one deletion with a negative length.
    for at in [4usize, 3, 2] {
        d.get_text("body").delete(at, 1).unwrap();
    }
    d.commit();
    let mut v =
        serde_json::to_value(d.export_json_updates(&since, &d.oplog_vv()).unwrap()).unwrap();
    assert!(
        v["changes"][0]["ops"][0]["content"]["len"]
            .as_i64()
            .unwrap()
            < 0,
        "{v}"
    );
    let honest = wrap(&v);
    v["changes"][0]["ops"][0]["content"]["pos"] = Value::from(7);
    let b = Arc::new(DocModel::open(&state, 2).unwrap());
    let mut engine = LoroEngine::new(b.clone());
    assert!(engine.apply(&wrap(&v)).is_err());
    assert_eq!(b.plain_text(), "abcdefgh\n", "nothing taken out");
    engine.apply(&honest).unwrap();
    assert_eq!(b.plain_text(), "abfgh\n");
}

/// Real devices have random 64-bit nodes: the history's element ids are read as nodes, not as indices of a peer table.
#[test]
fn deletions_after_moves_by_devices_with_real_node_ids_apply() {
    let (p1, p2, p3, p4) = (
        0x7A3F_19C2_44D0_0001,
        0x1B2C_3D4E_5F60_7182,
        0x0FED_CBA9_8765_4321,
        0x5555_AAAA_5555_AAAA,
    );
    let a = SheetBook::create(p1, "Лист 1", 8, 1).unwrap();
    let s = a.sheets()[0].id.clone();
    for (i, v) in ["5", "3", "9", "1", "7", "2", "8", "4"].iter().enumerate() {
        a.set_input(&s, i as u32, 0, v).unwrap();
    }
    let base: Vec<Vec<u8>> = a
        .take_outgoing(MAX_CHANGES)
        .unwrap()
        .into_iter()
        .map(|r| r.changes)
        .collect();
    let b = SheetBook::open(&a.state().unwrap(), p2).unwrap();
    b.sort_rows(&s, 0, 8, 0, true).unwrap();
    let sorted: Vec<Vec<u8>> = b
        .take_outgoing(MAX_CHANGES)
        .unwrap()
        .into_iter()
        .map(|r| r.changes)
        .collect();
    let c = SheetBook::open(&b.state().unwrap(), p3).unwrap();
    c.delete_rows(&s, 2, 3).unwrap();
    let deleted: Vec<Vec<u8>> = c
        .take_outgoing(MAX_CHANGES)
        .unwrap()
        .into_iter()
        .map(|r| r.changes)
        .collect();
    let d = Arc::new(SheetBook::join(p4).unwrap());
    let mut engine = LoroEngine::new(d.clone());
    for r in base.iter().chain(&sorted).chain(&deleted) {
        engine.apply(r).unwrap();
    }
    assert_eq!(d.deep_value(), c.deep_value());
}

/// One record taking 4096 sorted rows out is checked in milliseconds, not in 4096² readings of the history.
#[test]
fn a_large_deletion_is_checked_quickly() {
    let a = SheetBook::create(1, "Лист 1", 5000, 1).unwrap();
    let s = a.sheets()[0].id.clone();
    let grid: Vec<Vec<String>> = (0..5000)
        .map(|i| vec![format!("{}", (i * 7919) % 5000)])
        .collect();
    a.paste(&s, 0, 0, &grid).unwrap();
    a.sort_rows(&s, 0, 5000, 0, true).unwrap();
    let before: Vec<Vec<u8>> = a
        .take_outgoing(MAX_CHANGES)
        .unwrap()
        .into_iter()
        .map(|r| r.changes)
        .collect();
    let b = Arc::new(SheetBook::join(2).unwrap());
    let mut engine = LoroEngine::new(b.clone());
    for r in &before {
        engine.apply(r).unwrap();
    }
    a.delete_rows(&s, 0, 4096).unwrap();
    let records: Vec<Vec<u8>> = a
        .take_outgoing(MAX_CHANGES)
        .unwrap()
        .into_iter()
        .map(|r| r.changes)
        .collect();
    let t = std::time::Instant::now();
    for r in &records {
        engine.apply(r).unwrap();
    }
    let took = t.elapsed();
    eprintln!(
        "{} record(s) deleting 4096 sorted rows: {took:?}",
        records.len()
    );
    assert_eq!(b.sheets()[0].rows, 904);
    assert!(
        took < std::time::Duration::from_millis(if cfg!(debug_assertions) { 2000 } else { 200 }),
        "{took:?}"
    );
}
