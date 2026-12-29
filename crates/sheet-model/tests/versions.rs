// SPDX-License-Identifier: Apache-2.0
//! Earlier versions of a book.
#![allow(clippy::unwrap_used)]

use std::sync::Arc;
use zeyt_doc::engine::DocEngine;
use zeyt_doc_model::engine::{LoroEngine, MAX_CHANGES};
use zeyt_sheet_model::SheetBook;

fn shown(w: &zeyt_sheet_model::Window, row: u32, col: u32) -> String {
    w.cells
        .iter()
        .find(|c| c.row == row && c.col == col)
        .map(|c| c.display.clone())
        .unwrap_or_default()
}

#[test]
fn versions_of_a_book() {
    let a = SheetBook::create(1, "Лист 1", 5, 2).unwrap();
    let s = a.sheets()[0].id.clone();
    a.set_input(&s, 0, 0, "10").unwrap();
    a.set_input(&s, 1, 0, "=A1*2").unwrap();
    let v1 = a.version_now();
    a.set_input(&s, 0, 0, "7").unwrap();
    a.insert_rows(&s, 0, 1).unwrap();
    a.delete_rows(&s, 3, 1).unwrap();
    // The earlier version, as it showed, with its formulas computed.
    let old = a.open_version(&v1).unwrap();
    let w = old.window(&s, 0, 5, 0, 2).unwrap();
    assert_eq!(
        (shown(&w, 0, 0), shown(&w, 1, 0)),
        ("10".into(), "20".into())
    );
    // What changed since.
    let ch = a
        .open_version(&a.version_now())
        .unwrap()
        .changes(&v1)
        .unwrap();
    assert_eq!(ch.cells.len(), 1);
    assert_eq!(
        (ch.cells[0].before.as_str(), ch.cells[0].after.as_str()),
        ("10", "7")
    );
    assert_eq!((ch.rows_added.len(), ch.rows_removed.len()), (1, 1));
    // Restored by a new edit that a co-author receives.
    let b = Arc::new(SheetBook::open(&a.state().unwrap(), 2).unwrap());
    a.take_outgoing(MAX_CHANGES).unwrap();
    a.restore_version(&v1).unwrap();
    let w = a.window(&s, 0, 5, 0, 2).unwrap();
    assert_eq!(
        (shown(&w, 0, 0), shown(&w, 1, 0)),
        ("10".into(), "20".into())
    );
    let mut e = LoroEngine::new(b.clone());
    for r in a.take_outgoing(MAX_CHANGES).unwrap() {
        e.apply(&r.changes).unwrap();
    }
    assert_eq!(b.deep_value(), a.deep_value());
    assert!(a.undo().unwrap());
    assert_eq!(
        shown(&a.window(&s, 0, 6, 0, 2).unwrap(), 1, 0),
        "7",
        "one undo step takes the restore back"
    );
    // A copy without history.
    let copy = SheetBook::open(&a.open_version(&v1).unwrap().save_copy(9).unwrap(), 9).unwrap();
    assert_eq!(
        copy.version_now()
            .iter()
            .map(|(p, _)| *p)
            .collect::<Vec<_>>(),
        [9]
    );
    assert_eq!(shown(&copy.window(&s, 0, 5, 0, 2).unwrap(), 1, 0), "20");
}

#[test]
fn a_book_restores_from_its_snapshot() {
    let a = SheetBook::create(1, "Лист 1", 5, 2).unwrap();
    let s = a.sheets()[0].id.clone();
    a.set_input(&s, 0, 0, "10").unwrap();
    a.set_input(&s, 1, 0, "=A1*2").unwrap();
    let snapshot = a.state().unwrap();
    a.set_input(&s, 0, 0, "7").unwrap();
    a.insert_rows(&s, 0, 2).unwrap();
    let doc = a.doc();
    let shallow = doc
        .export(loro::ExportMode::shallow_snapshot(&doc.oplog_frontiers()))
        .unwrap();
    let c = SheetBook::open(&shallow, 3).unwrap();
    c.restore_snapshot_version(&snapshot).unwrap();
    let w = c.window(&s, 0, 5, 0, 2).unwrap();
    assert_eq!(
        (shown(&w, 0, 0), shown(&w, 1, 0)),
        ("10".into(), "20".into())
    );
    assert_eq!(c.sheets()[0].rows, 5);
    assert_eq!(
        a.open_snapshot_version(&snapshot)
            .unwrap()
            .window(&s, 0, 2, 0, 1)
            .unwrap()
            .cells
            .len(),
        2
    );
}

/// A snapshot past the book's limits is refused before any of it is written: the book stays as it was, with nothing
/// new to send.
#[test]
fn a_snapshot_past_the_limits_restores_nothing() {
    let other = SheetBook::create(7, "Лист 1", 3, 3).unwrap();
    let doc = other.doc();
    let id = other.sheets()[0].id.clone();
    let Some(loro::ValueOrContainer::Container(loro::Container::Map(sheet))) =
        doc.get_map("sheet").get(&id)
    else {
        panic!("the sheet's map");
    };
    sheet.insert("name", "я".repeat(40).as_str()).unwrap();
    doc.commit();
    let too_long = doc.export(loro::ExportMode::Snapshot).unwrap();

    let a = SheetBook::create(1, "Лист 1", 5, 2).unwrap();
    let s = a.sheets()[0].id.clone();
    a.set_input(&s, 0, 0, "10").unwrap();
    let before = (a.version_now(), a.sheets());
    assert!(a.restore_snapshot_version(&too_long).is_err());
    assert_eq!((a.version_now(), a.sheets()), before);
    assert_eq!(shown(&a.window(&s, 0, 5, 0, 2).unwrap(), 0, 0), "10");
}
