// SPDX-License-Identifier: Apache-2.0
//! Formulas through `sheet-calc`'s IdBook (the design notes T8): stored by ids, shown in A1, recalculated, merged.
#![allow(clippy::unwrap_used)]

use std::sync::Arc;
use zeyt_doc::engine::DocEngine;
use zeyt_doc_model::engine::{LoroEngine, MAX_CHANGES};
use zeyt_sheet_model::{Area, CellError, Filter, SheetBook, SheetChange, SheetError, StylePatch, ValueKind};

fn first(book: &SheetBook) -> String {
    book.sheets()[0].id.clone()
}

fn shown(book: &SheetBook, sheet: &str, row: u32, col: u32) -> String {
    book.window(sheet, row, 1, col, 1)
        .unwrap()
        .cells
        .first()
        .map(|c| c.display.clone())
        .unwrap_or_default()
}

fn sync(a: &SheetBook, b: &SheetBook) {
    let to_b = a.updates_since(&b.version()).unwrap();
    let to_a = b.updates_since(&a.version()).unwrap();
    b.import_raw(&to_b).unwrap();
    a.import_raw(&to_a).unwrap();
}

fn stored(book: &SheetBook, sheet: &str, row: u32, col: u32) -> String {
    // The document's own text, by ids.
    let r = book.row_id(sheet, row).unwrap();
    let c = book.col_id(sheet, col).unwrap();
    let v = book.deep_value();
    let loro::LoroValue::Map(root) = v else {
        unreachable!()
    };
    let loro::LoroValue::Map(sheets) = root.get("sheet").unwrap().clone() else {
        unreachable!()
    };
    let loro::LoroValue::Map(s) = sheets.get(sheet).unwrap().clone() else {
        unreachable!()
    };
    let loro::LoroValue::Map(cells) = s.get("cells").unwrap().clone() else {
        unreachable!()
    };
    match cells.get(&format!("{r}|{c}")) {
        Some(loro::LoroValue::String(t)) => t.to_string(),
        _ => String::new(),
    }
}

#[test]
fn a_formula_is_kept_by_ids_and_shown_in_a1() {
    let a = SheetBook::create(1, "Лист 1", 10, 4).unwrap();
    let s = first(&a);
    a.set_input(&s, 0, 0, "2").unwrap();
    a.set_input(&s, 1, 0, "3").unwrap();
    a.set_input(&s, 2, 0, "=SUM(A1:A2)*2").unwrap();
    assert_eq!(shown(&a, &s, 2, 0), "10");
    assert_eq!(
        a.window(&s, 2, 1, 0, 1).unwrap().cells[0].kind,
        ValueKind::Number
    );
    assert!(
        stored(&a, &s, 2, 0).contains('{'),
        "by ids: {}",
        stored(&a, &s, 2, 0)
    );
    assert_eq!(a.input(&s, 2, 0).unwrap(), "=SUM(A1:A2)*2");
    a.insert_rows(&s, 0, 2).unwrap();
    assert_eq!(
        a.input(&s, 4, 0).unwrap(),
        "=SUM(A3:A4)*2",
        "the formula bar follows the rows"
    );
    assert_eq!(shown(&a, &s, 4, 0), "10");
}

#[test]
fn an_edit_and_an_insertion_above_keep_the_formula_right() {
    let a = SheetBook::create(1, "Лист 1", 10, 4).unwrap();
    let s = first(&a);
    a.set_input(&s, 0, 0, "1").unwrap();
    a.set_input(&s, 0, 1, "=A1+1").unwrap();
    let b = SheetBook::open(&a.state().unwrap(), 2).unwrap();
    a.set_input(&s, 0, 0, "41").unwrap();
    b.insert_rows(&s, 0, 3).unwrap();
    sync(&a, &b);
    for book in [&a, &b] {
        assert_eq!(shown(book, &s, 3, 1), "42");
        assert_eq!(book.input(&s, 3, 1).unwrap(), "=A4+1");
    }
}

#[test]
fn dependent_cells_come_as_values_events() {
    let a = SheetBook::create(1, "Лист 1", 5, 3).unwrap();
    let s = first(&a);
    a.set_input(&s, 0, 0, "1").unwrap();
    a.set_input(&s, 4, 2, "=A1*10").unwrap();
    a.take_changes();
    a.set_input(&s, 0, 0, "2").unwrap();
    let target = (a.row_id(&s, 4).unwrap(), a.col_id(&s, 2).unwrap());
    let changes = a.take_changes();
    assert!(
        changes
            .iter()
            .any(|c| matches!(c, SheetChange::Values { cells, .. } if cells.contains(&target))),
        "{changes:?}"
    );
    assert_eq!(shown(&a, &s, 4, 2), "20");
}

#[test]
fn deleted_rows_read_as_ref_and_shrink_ranges() {
    let a = SheetBook::create(1, "Лист 1", 10, 3).unwrap();
    let s = first(&a);
    for r in 0..5 {
        a.set_input(&s, r, 0, &format!("{}", r + 1)).unwrap();
    }
    a.set_input(&s, 0, 1, "=SUM(A1:A5)").unwrap();
    a.set_input(&s, 1, 1, "=A5").unwrap();
    let b = SheetBook::open(&a.state().unwrap(), 2).unwrap();
    b.delete_rows(&s, 4, 1).unwrap();
    sync(&a, &b);
    for book in [&a, &b] {
        assert_eq!(shown(book, &s, 0, 1), "10", "A1:A4 now");
        assert_eq!(shown(book, &s, 1, 1), "#REF!");
    }
    // The tombstones in the book keep it so after opening again.
    let c = SheetBook::open(&a.state().unwrap(), 3).unwrap();
    assert_eq!(shown(&c, &s, 0, 1), "10");
}

#[test]
fn fill_moves_relative_references_and_keeps_absolute_ones() {
    let a = SheetBook::create(1, "Лист 1", 6, 3).unwrap();
    let s = first(&a);
    for r in 0..5 {
        a.set_input(&s, r, 0, &format!("{}", r + 1)).unwrap();
    }
    a.set_input(&s, 0, 2, "100").unwrap();
    a.set_input(&s, 0, 1, "=A1*$C$1").unwrap();
    a.fill(
        &s,
        Area {
            row0: 0,
            col0: 1,
            row1: 0,
            col1: 1,
        },
        Area {
            row0: 1,
            col0: 1,
            row1: 4,
            col1: 1,
        },
    )
    .unwrap();
    assert_eq!(a.input(&s, 3, 1).unwrap(), "=A4*$C$1");
    assert_eq!(shown(&a, &s, 4, 1), "500");
    // Off the sheet: #REF!.
    a.set_input(&s, 5, 0, "=A1").unwrap();
    a.fill(
        &s,
        Area {
            row0: 5,
            col0: 0,
            row1: 5,
            col1: 0,
        },
        Area {
            row0: 0,
            col0: 0,
            row1: 0,
            col1: 0,
        },
    )
    .unwrap();
    assert!(
        a.input(&s, 0, 0).unwrap().contains("#REF!"),
        "{}",
        a.input(&s, 0, 0).unwrap()
    );
}

#[test]
fn sorting_goes_by_what_formulas_show() {
    let a = SheetBook::create(1, "Лист 1", 3, 2).unwrap();
    let s = first(&a);
    a.set_input(&s, 0, 1, "5").unwrap();
    a.set_input(&s, 0, 0, "=B1*10").unwrap();
    a.set_input(&s, 1, 0, "7").unwrap();
    a.set_input(&s, 2, 0, "=2+2").unwrap();
    a.sort_rows(&s, 0, 3, 0, true).unwrap();
    let col: Vec<String> = (0..3).map(|r| shown(&a, &s, r, 0)).collect();
    assert_eq!(col, ["4", "7", "50"]);
    assert_eq!(
        a.input(&s, 2, 0).unwrap(),
        "=B3*10",
        "the formula went with its row"
    );
}

#[test]
fn formulas_the_book_cannot_take_are_refused() {
    let a = Arc::new(SheetBook::create(1, "Лист 1", 5, 5).unwrap());
    let s = first(&a);
    assert!(matches!(
        a.set_input(&s, 0, 0, "=Нет!A1"),
        Err(SheetError::Formula(_))
    ));
    assert!(matches!(
        a.set_input(&s, 0, 0, "=WEBSERVICE(\"http://x\")"),
        Err(SheetError::Formula(_))
    ));
    assert!(
        a.set_input(&s, 0, 0, &format!("={}", "1+".repeat(5000) + "1"))
            .is_err()
    );
    // The same in a co-author's record: applied, then rolled back.
    let b = Arc::new(SheetBook::join(2).unwrap());
    let mut engine = LoroEngine::new(b.clone());
    for r in a.take_outgoing(MAX_CHANGES).unwrap() {
        engine.apply(&r.changes).unwrap();
    }
    let raw = loro::LoroDoc::from_snapshot(&a.state().unwrap()).unwrap();
    raw.set_peer_id(7).unwrap();
    let since = raw.oplog_vv();
    let Some(loro::ValueOrContainer::Container(loro::Container::Map(m))) =
        raw.get_map("sheet").get(&s)
    else {
        unreachable!()
    };
    let Some(loro::ValueOrContainer::Container(loro::Container::Map(cells))) = m.get("cells")
    else {
        unreachable!()
    };
    cells.insert("x|y", "=WEBSERVICE(\"http://evil\")").unwrap();
    raw.commit();
    let json = raw.export_json_updates(&since, &raw.oplog_vv()).unwrap();
    let mut bytes = vec![1, 0, 1];
    bytes.extend(serde_json::to_vec(&json).unwrap());
    assert!(engine.apply(&bytes).is_err());
}

#[test]
fn number_formats_and_filters_by_value() {
    let a = SheetBook::create(1, "Лист 1", 4, 2).unwrap();
    let s = first(&a);
    a.set_input(&s, 0, 0, "1234.5").unwrap();
    a.set_input(&s, 1, 0, "=A1*2").unwrap();
    a.set_input(&s, 2, 0, "1").unwrap();
    let fmt = StylePatch {
        number_format: Some(Some("#,##0.00".into())),
        ..StylePatch::default()
    };
    a.set_style(
        &s,
        Area {
            row0: 0,
            col0: 0,
            row1: 1,
            col1: 0,
        },
        &fmt,
    )
    .unwrap();
    assert_eq!(shown(&a, &s, 0, 0), "1,234.50");
    assert_eq!(shown(&a, &s, 1, 0), "2,469.00");
    a.set_filter(&s, 0, Some(Filter::Greater(2000.0))).unwrap();
    let hidden: Vec<bool> = a
        .window(&s, 0, 4, 0, 1)
        .unwrap()
        .rows
        .iter()
        .map(|r| r.hidden)
        .collect();
    assert_eq!(
        hidden,
        [true, false, true, true],
        "by the number, not the formatted text"
    );
}

#[test]
fn sheet_names_follow_excel_and_formulas_follow_renames() {
    let a = SheetBook::create(1, "Лист 1", 3, 3).unwrap();
    let s = first(&a);
    let s2 = a.add_sheet("Итоги", 3, 3).unwrap();
    assert!(a.rename_sheet(&s2, "a:b").is_err());
    assert!(a.rename_sheet(&s2, &"я".repeat(32)).is_err());
    assert!(a.rename_sheet(&s2, "'x").is_err());
    a.set_input(&s2, 0, 0, "7").unwrap();
    a.set_input(&s, 0, 0, "='Итоги'!A1*2").unwrap();
    assert_eq!(shown(&a, &s, 0, 0), "14");
    a.rename_sheet(&s2, "Сводка").unwrap();
    assert_eq!(a.input(&s, 0, 0).unwrap(), "=Сводка!A1*2");
    assert_eq!(shown(&a, &s, 0, 0), "14");
    a.delete_sheet(&s2).unwrap();
    assert_eq!(shown(&a, &s, 0, 0), "#REF!");
    assert!(a.undo().unwrap());
    assert_eq!(
        shown(&a, &s, 0, 0),
        "14",
        "undoing the deletion brings the values back"
    );
}

#[test]
fn plus_and_minus_start_formulas_and_long_ones_fit_by_ids() {
    let a = SheetBook::create(1, "Лист 1", 10, 4).unwrap();
    let s = first(&a);
    a.set_input(&s, 0, 0, "5").unwrap();
    a.set_input(&s, 1, 0, "+A1").unwrap();
    a.set_input(&s, 2, 0, "-5").unwrap();
    assert_eq!(
        a.input(&s, 1, 0).unwrap(),
        "=A1",
        "kept as a formula; IronCalc shows it without the +"
    );
    assert_eq!(shown(&a, &s, 1, 0), "5");
    assert_eq!(a.input(&s, 2, 0).unwrap(), "-5", "a number stays a number");
    a.insert_rows(&s, 0, 1).unwrap();
    assert_eq!(a.input(&s, 2, 0).unwrap(), "=A2");
    // 1000 ranges: about 6000 characters in A1, far past 32 767 written by ids — still one cell of the book.
    let long = format!("=SUM({})", vec!["A1:B2"; 1000].join(","));
    a.set_input(&s, 5, 3, &long).unwrap();
    assert!(a.within_limits());
    let b = SheetBook::open(&a.state().unwrap(), 2).unwrap();
    assert_eq!(shown(&b, &s, 5, 3), shown(&a, &s, 5, 3));
    assert!(!a.calc_stopped());
}

#[test]
fn the_book_as_a_whole_stays_within_the_engine() {
    let a = SheetBook::create(1, "Лист 1", 10, 1024).unwrap();
    for i in 2..=16 {
        a.add_sheet(&format!("Лист {i}"), 10, 1024).unwrap();
    }
    assert_eq!(
        a.add_sheet("Лист 17", 10, 1024),
        Err(SheetError::Limit("book size")),
        "16 384 columns a book"
    );
    let s = first(&a);
    assert!(a.insert_cols(&s, 0, 1).is_err());
}

#[test]
fn an_error_is_a_code_for_the_screen_to_name() {
    let a = SheetBook::create(1, "Лист 1", 10, 4).unwrap();
    let s = first(&a);
    a.set_input(&s, 0, 0, "4").unwrap();
    a.set_input(&s, 1, 0, "=A1/0").unwrap();
    a.set_input(&s, 2, 0, "=NOSUCHFUNCTION(A1)").unwrap();
    a.set_input(&s, 3, 0, "=A5").unwrap();
    a.set_input(&s, 4, 0, "=A4").unwrap();
    a.set_input(&s, 5, 0, "=A1*2").unwrap();
    a.set_input(&s, 6, 0, "#N/A — текст").unwrap();
    a.set_input(&s, 0, 1, "=A1+B1").unwrap();
    let errors = |a: &SheetBook| -> Vec<(u32, u32, ValueKind, Option<CellError>)> {
        let mut cells: Vec<_> = a.window(&s, 0, 10, 0, 4).unwrap().cells.into_iter().map(|c| (c.row, c.col, c.kind, c.error)).collect();
        cells.sort_by_key(|c| (c.0, c.1));
        cells
    };
    let got = errors(&a);
    let at = |row, col| got.iter().find(|c| c.0 == row && c.1 == col).copied().unwrap();
    assert_eq!(at(0, 0), (0, 0, ValueKind::Number, None));
    assert_eq!(at(1, 0), (1, 0, ValueKind::Error, Some(CellError::Div0)));
    assert_eq!(at(2, 0), (2, 0, ValueKind::Error, Some(CellError::Name)));
    assert_eq!(at(3, 0).3, Some(CellError::Circular));
    assert_eq!(at(4, 0).3, Some(CellError::Circular));
    assert_eq!(at(5, 0), (5, 0, ValueKind::Number, None));
    assert_eq!(at(6, 0), (6, 0, ValueKind::Text, None), "text that looks like an error is text");
    assert_eq!(at(0, 1).3, Some(CellError::Circular), "a cell that refers to itself");
    // The row a formula refers to is deleted: #REF!.
    let b = SheetBook::create(2, "Лист 1", 10, 4).unwrap();
    let t = first(&b);
    b.set_input(&t, 0, 0, "1").unwrap();
    b.set_input(&t, 0, 1, "=A2").unwrap();
    b.delete_rows(&t, 1, 1).unwrap();
    let r = b.window(&t, 0, 1, 1, 1).unwrap().cells;
    assert_eq!(r[0].error, Some(CellError::Ref), "{:?}", r[0]);
    // Every error, from the engine's own names.
    for (name, code) in [
        ("#REF!", CellError::Ref),
        ("#NAME?", CellError::Name),
        ("#VALUE!", CellError::Value),
        ("#DIV/0!", CellError::Div0),
        ("#N/A", CellError::Na),
        ("#NUM!", CellError::Num),
        ("#NULL!", CellError::Null),
        ("#SPILL!", CellError::Spill),
        ("#CALC!", CellError::Calc),
        ("#CIRC!", CellError::Circular),
        ("#N/IMPL", CellError::NotImplemented),
        ("#ERROR!", CellError::Other),
    ] {
        assert_eq!(CellError::of(name), code, "{name}");
    }
}

/// «Сохранить копию» of a book and an imported `.csv` become new books through `create_from`: everything is the
/// creator's first edits, and a co-author joining from them shows the same values.
#[test]
fn a_copy_is_a_new_book_written_by_its_creator() {
    let a = SheetBook::create(1, "Лист 1", 10, 4).unwrap();
    let s = first(&a);
    a.set_input(&s, 0, 0, "2").unwrap();
    a.set_input(&s, 1, 0, "3").unwrap();
    a.set_input(&s, 2, 0, "=SUM(A1:A2)*2").unwrap();
    let state = a.open_version(&a.version_now()).unwrap().save_copy(9).unwrap();
    let copy = Arc::new(SheetBook::create_from(&state, 9).unwrap());
    assert_eq!(shown(&copy, &s, 2, 0), "10");
    let first_edits = copy.take_outgoing(MAX_CHANGES).unwrap();
    assert!(!first_edits.is_empty() && first_edits[0].n == 0 && first_edits.iter().all(|r| r.peer == 9));
    let reader = Arc::new(SheetBook::join(10).unwrap());
    let mut engine = LoroEngine::new(reader.clone());
    for r in &first_edits {
        engine.apply(&r.changes).unwrap();
    }
    assert_eq!(shown(&reader, &s, 2, 0), "10");
    // A state of two writers is not a new book.
    let b = SheetBook::open(&a.state().unwrap(), 2).unwrap();
    b.set_input(&s, 3, 0, "x").unwrap();
    assert!(matches!(SheetBook::create_from(&b.state().unwrap(), 2), Err(SheetError::Invalid(_))));
    // An imported .csv.
    use zeyt_sheet_model::csv::{CsvDecimal, CsvEncoding, CsvOptions, CsvSeparator, csv_import};
    let options = CsvOptions { separator: CsvSeparator::Semicolon, encoding: CsvEncoding::Utf8, decimal: CsvDecimal::Comma };
    let imported = csv_import(b"1;2\n3;4\n".to_vec(), 5, options, "Лист 1".into()).unwrap();
    let book = SheetBook::create_from(&imported.state, 5).unwrap();
    assert!(!book.take_outgoing(MAX_CHANGES).unwrap().is_empty(), "an import goes out as the creator's edits");
}

/// Sheet names the engine takes for one («i» and «ı», «ß» and «SS»: it compares in upper case) are told apart for it,
/// and a formula the engine's guard refuses is its own cell's error: neither leaves the book without its formulas.
#[test]
fn alike_names_and_a_refused_formula_do_not_stop_the_book() {
    let a = SheetBook::create(1, "i", 3, 3).unwrap();
    let s = first(&a);
    let s2 = a.add_sheet("ı", 3, 3).unwrap();
    let s3 = a.add_sheet("ß", 3, 3).unwrap();
    let s4 = a.add_sheet("SS", 3, 3).unwrap();
    let names: Vec<String> = a.sheets().into_iter().map(|x| x.name).collect();
    assert_eq!(names, ["i", "ı (2)", "ß", "SS (2)"]);
    a.set_input(&s2, 0, 0, "20").unwrap();
    a.set_input(&s4, 0, 0, "1").unwrap();
    a.set_input(&s, 0, 0, "='ı (2)'!A1*2+'SS (2)'!A1").unwrap();
    assert_eq!(shown(&a, &s, 0, 0), "41");
    a.set_input(&s3, 0, 0, "=1+1").unwrap();
    assert_eq!(shown(&a, &s3, 0, 0), "2");
    // Opened again, the same.
    let b = SheetBook::open(&a.state().unwrap(), 2).unwrap();
    assert_eq!(shown(&b, &s, 0, 0), "41");

    // A formula of nine hundred references to another sheet is within the bounds while that sheet's name is short.
    // Renamed to the longest name a sheet may have, the formula written in A1 is longer than the guard lets a formula
    // be: its cell shows an error, here and wherever the book is opened, and every other formula is calculated.
    let long = format!("={}", vec!["'ß'!A1"; 900].join("+"));
    a.set_input(&s, 1, 0, &long).unwrap();
    assert_eq!(shown(&a, &s, 1, 0), "1800");
    a.rename_sheet(&s3, &"д".repeat(31)).unwrap();
    assert_eq!(shown(&a, &s, 1, 0), "#ERROR!");
    assert_eq!(shown(&a, &s, 0, 0), "41");
    let c = SheetBook::open(&a.state().unwrap(), 3).unwrap();
    assert_eq!(shown(&c, &s, 1, 0), "#ERROR!");
    assert_eq!((shown(&c, &s, 0, 0), shown(&c, &s3, 0, 0)), ("41".into(), "2".into()));
    assert!(c.input(&s, 1, 0).unwrap().starts_with("={"));
}
