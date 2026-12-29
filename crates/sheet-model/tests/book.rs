// SPDX-License-Identifier: Apache-2.0
//! The book: cells by id through concurrent structure edits, styles, merges, freezing, sorting, the personal view,
//! events, limits on imported records, and a fuzz of three replicas.
#![allow(clippy::unwrap_used)]

use std::sync::Arc;
use zeyt_doc::engine::DocEngine;
use zeyt_doc_model::engine::{LoroEngine, describe};
use zeyt_sheet_model::{Area, Filter, SheetBook, SheetChange, SheetError, StylePatch, ValueKind};

fn sync(a: &SheetBook, b: &SheetBook) {
    let to_b = a.updates_since(&b.version()).unwrap();
    let to_a = b.updates_since(&a.version()).unwrap();
    b.import_raw(&to_b).unwrap();
    a.import_raw(&to_a).unwrap();
}

fn replica(of: &SheetBook, peer: u64) -> SheetBook {
    SheetBook::open(&of.state().unwrap(), peer).unwrap()
}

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

fn same(books: &[&SheetBook]) {
    for b in &books[1..] {
        assert_eq!(b.deep_value(), books[0].deep_value());
        assert_eq!(b.sheets(), books[0].sheets());
    }
}

#[test]
fn a_new_book_and_its_window() {
    let a = SheetBook::create(1, "Лист 1", 100, 26).unwrap();
    let s = first(&a);
    assert!(!a.can_undo(), "the first sheet is not an undo step");
    let info = &a.sheets()[0];
    assert_eq!(
        (info.name.as_str(), info.rows, info.cols),
        ("Лист 1", 100, 26)
    );
    a.set_input(&s, 0, 0, "Имя").unwrap();
    a.set_input(&s, 1, 1, "42").unwrap();
    a.set_input(&s, 2, 1, "true").unwrap();
    let w = a.window(&s, 0, 10, 0, 5).unwrap();
    assert_eq!((w.rows.len(), w.cols.len(), w.cells.len()), (10, 5, 3));
    let kinds: Vec<_> = w.cells.iter().map(|c| c.kind).collect();
    assert_eq!(
        kinds,
        [ValueKind::Text, ValueKind::Number, ValueKind::Boolean]
    );
    a.set_input(&s, 0, 0, "").unwrap();
    assert_eq!(a.window(&s, 0, 1, 0, 1).unwrap().cells.len(), 0);
}

#[test]
fn an_edit_and_an_insertion_above_merge() {
    let a = SheetBook::create(1, "Лист 1", 10, 5).unwrap();
    let s = first(&a);
    let b = replica(&a, 2);
    a.set_input(&s, 5, 2, "моё").unwrap();
    b.insert_rows(&s, 2, 3).unwrap();
    sync(&a, &b);
    same(&[&a, &b]);
    assert_eq!(
        shown(&a, &s, 8, 2),
        "моё",
        "the cell moved down with its row"
    );
    assert_eq!(a.sheets()[0].rows, 13);
}

#[test]
fn deleting_a_row_leaves_its_neighbours_for_formulas() {
    let a = SheetBook::create(1, "Лист 1", 10, 5).unwrap();
    let s = first(&a);
    let (r3, r4, r5) = (
        a.row_id(&s, 3).unwrap(),
        a.row_id(&s, 4).unwrap(),
        a.row_id(&s, 5).unwrap(),
    );
    let b = replica(&a, 2);
    a.delete_rows(&s, 4, 1).unwrap();
    b.delete_rows(&s, 5, 1).unwrap();
    sync(&a, &b);
    same(&[&a, &b]);
    assert_eq!(a.sheets()[0].rows, 8);
    assert!(a.row_index(&s, &r4).is_none() && a.row_index(&s, &r5).is_none());
    assert_eq!(a.row_index(&s, &r3), Some(3));
    assert!(
        matches!(a.delete_rows(&s, 0, 8), Err(SheetError::Invalid(_))),
        "one row stays"
    );
}

#[test]
fn equal_styles_are_stored_once() {
    let a = SheetBook::create(1, "Лист 1", 10, 5).unwrap();
    let s = first(&a);
    let b = replica(&a, 2);
    let bold = StylePatch {
        bold: Some(true),
        ..StylePatch::default()
    };
    a.set_style(
        &s,
        Area {
            row0: 0,
            col0: 0,
            row1: 0,
            col1: 0,
        },
        &bold,
    )
    .unwrap();
    b.set_style(
        &s,
        Area {
            row0: 1,
            col0: 0,
            row1: 1,
            col1: 0,
        },
        &bold,
    )
    .unwrap();
    sync(&a, &b);
    same(&[&a, &b]);
    let w = a.window(&s, 0, 2, 0, 1).unwrap();
    assert_eq!(w.cells[0].style, w.cells[1].style, "one key for one style");
    assert!(a.style(&w.cells[0].style).bold);
    let bad = StylePatch {
        color: Some(Some("red".into())),
        ..StylePatch::default()
    };
    assert!(
        a.set_style(
            &s,
            Area {
                row0: 0,
                col0: 0,
                row1: 0,
                col1: 0
            },
            &bad
        )
        .is_err()
    );
    let plain = StylePatch {
        bold: Some(false),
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
        &plain,
    )
    .unwrap();
    assert!(
        a.window(&s, 0, 2, 0, 1).unwrap().cells.is_empty(),
        "the default style is no entry"
    );
}

#[test]
fn overlapping_merges_made_at_once_draw_one() {
    let a = SheetBook::create(1, "Лист 1", 10, 5).unwrap();
    let s = first(&a);
    let b = replica(&a, 2);
    a.merge(
        &s,
        Area {
            row0: 0,
            col0: 0,
            row1: 1,
            col1: 1,
        },
    )
    .unwrap();
    b.merge(
        &s,
        Area {
            row0: 1,
            col0: 1,
            row1: 2,
            col1: 2,
        },
    )
    .unwrap();
    sync(&a, &b);
    same(&[&a, &b]);
    let merges = a.window(&s, 0, 10, 0, 5).unwrap().merges;
    assert_eq!(merges.len(), 1);
    assert_eq!(
        merges[0].area,
        Area {
            row0: 0,
            col0: 0,
            row1: 1,
            col1: 1
        }
    );
    a.unmerge(&s, 0, 0).unwrap();
    assert_eq!(
        a.window(&s, 0, 10, 0, 5).unwrap().merges[0].area,
        Area {
            row0: 1,
            col0: 1,
            row1: 2,
            col1: 2
        }
    );
}

#[test]
fn freezing_follows_its_row() {
    let a = SheetBook::create(1, "Лист 1", 10, 5).unwrap();
    let s = first(&a);
    a.freeze(&s, 2, 1).unwrap();
    let b = replica(&a, 2);
    b.insert_rows(&s, 0, 1).unwrap();
    sync(&a, &b);
    assert_eq!(
        (a.sheets()[0].frozen_rows, a.sheets()[0].frozen_cols),
        (3, 1)
    );
}

#[test]
fn sheets_renamed_alike_at_once_are_told_apart() {
    let a = SheetBook::create(1, "Лист 1", 5, 5).unwrap();
    let s2 = a.add_sheet("Лист 2", 5, 5).unwrap();
    let b = replica(&a, 2);
    a.rename_sheet(&first(&a), "Итоги").unwrap();
    b.rename_sheet(&s2, "Итоги").unwrap();
    sync(&a, &b);
    let names: Vec<String> = a.sheets().into_iter().map(|x| x.name).collect();
    assert_eq!(names, ["Итоги", "Итоги (2)"]);
    assert!(a.delete_sheet(&s2).is_ok());
    assert!(a.delete_sheet(&first(&a)).is_err(), "the last sheet stays");
    assert!(a.rename_sheet(&first(&a), "").is_err());
}

#[test]
fn deleting_every_sheet_at_once_leaves_one() {
    let a = SheetBook::create(1, "Лист 1", 3, 3).unwrap();
    let s1 = first(&a);
    let s2 = a.add_sheet("Лист 2", 3, 3).unwrap();
    a.set_input(&s2, 0, 0, "осталось").unwrap();
    let b = replica(&a, 2);
    a.delete_sheet(&s1).unwrap();
    b.delete_sheet(&s2).unwrap();
    sync(&a, &b);
    same(&[&a, &b]);
    let left = a.sheets();
    assert_eq!(left.len(), 1);
    let kept = left[0].id.clone();
    assert_eq!(
        kept,
        s1.clone().max(s2.clone()),
        "the greatest id, on every replica"
    );
    assert!(a.delete_sheet(&kept).is_err(), "the last sheet stays");
    let s3 = a.add_sheet("Лист 3", 3, 3).unwrap();
    let ids: Vec<String> = a.sheets().into_iter().map(|x| x.id).collect();
    assert_eq!(ids, [kept, s3]);
}

#[test]
fn sorting_is_stable_and_follows_excel() {
    let a = SheetBook::create(1, "Лист 1", 8, 2).unwrap();
    let s = first(&a);
    for (i, (v, tag)) in [
        ("б", "1"),
        ("10", "2"),
        ("", "3"),
        ("А", "4"),
        ("2", "5"),
        ("TRUE", "6"),
        ("б", "7"),
        ("#N/A", "8"),
    ]
    .iter()
    .enumerate()
    {
        a.set_input(&s, i as u32, 0, v).unwrap();
        a.set_input(&s, i as u32, 1, tag).unwrap();
    }
    a.sort_rows(&s, 0, 8, 0, true).unwrap();
    let tags: Vec<String> = (0..8).map(|r| shown(&a, &s, r, 1)).collect();
    assert_eq!(
        tags,
        ["5", "2", "4", "1", "7", "6", "8", "3"],
        "numbers, text, booleans, errors, empty; stable"
    );
    a.sort_rows(&s, 0, 8, 0, false).unwrap();
    let tags: Vec<String> = (0..8).map(|r| shown(&a, &s, r, 1)).collect();
    assert_eq!(
        tags,
        ["6", "1", "7", "4", "2", "5", "8", "3"],
        "descending; errors and empty still last"
    );
    assert!(a.undo().unwrap());
    let tags: Vec<String> = (0..8).map(|r| shown(&a, &s, r, 1)).collect();
    assert_eq!(tags, ["5", "2", "4", "1", "7", "6", "8", "3"]);
}

#[test]
fn a_large_sort_is_one_edit_and_fast() {
    let a = SheetBook::create(1, "Лист 1", 20_000, 1).unwrap();
    let s = first(&a);
    let grid: Vec<Vec<String>> = (0..20_000)
        .map(|i| vec![format!("{}", (i * 7919) % 20_000)])
        .collect();
    a.paste(&s, 0, 0, &grid).unwrap();
    let t = std::time::Instant::now();
    a.sort_rows(&s, 0, 20_000, 0, true).unwrap();
    assert!(t.elapsed().as_secs_f64() < 20.0, "{:?}", t.elapsed());
    let values: Vec<String> = (0..5).map(|r| shown(&a, &s, r, 0)).collect();
    assert_eq!(values, ["0", "1", "2", "3", "4"]);
}

#[test]
fn the_personal_view_stays_on_the_device() {
    let a = SheetBook::create(1, "Лист 1", 5, 2).unwrap();
    let s = first(&a);
    for (i, v) in ["1", "5", "10", "", "x"].iter().enumerate() {
        a.set_input(&s, i as u32, 0, v).unwrap();
    }
    let before = a.state().unwrap();
    assert!(!a.take_outgoing(1 << 20).unwrap().is_empty());
    a.set_filter(&s, 0, Some(Filter::Greater(2.0))).unwrap();
    let hidden: Vec<bool> = a
        .window(&s, 0, 5, 0, 1)
        .unwrap()
        .rows
        .iter()
        .map(|r| r.hidden)
        .collect();
    assert_eq!(hidden, [true, false, false, true, true]);
    assert!(
        a.take_outgoing(1 << 20).unwrap().is_empty(),
        "a filter is no record"
    );
    assert_eq!(
        a.state().unwrap().len(),
        before.len(),
        "the book did not change"
    );
    let id = [7u8; 16];
    let view = [3u8; 16];
    let bytes = a.personal_view(id, view);
    let b = replica(&a, 2);
    assert!(
        b.window(&s, 0, 5, 0, 1)
            .unwrap()
            .rows
            .iter()
            .all(|r| !r.hidden),
        "others see everything"
    );
    assert!(
        b.set_personal_view(id, [4u8; 16], &bytes).is_err(),
        "bytes of another view"
    );
    b.set_personal_view(id, view, &bytes).unwrap();
    assert_eq!(
        b.window(&s, 0, 5, 0, 1)
            .unwrap()
            .rows
            .iter()
            .filter(|r| r.hidden)
            .count(),
        3
    );
    assert!(
        b.set_personal_view([8u8; 16], view, &bytes).is_err(),
        "bytes of another document"
    );
    let mut broken = bytes.clone();
    broken.push(0);
    assert!(
        b.set_personal_view(id, view, &broken).is_err(),
        "bytes left over"
    );
    assert!(zeyt_sheet_model::PersonalView::decode(&bytes[..bytes.len() - 1]).is_none());
}

#[test]
fn events_say_which_cells_and_when_to_reread() {
    let a = SheetBook::create(1, "Лист 1", 5, 5).unwrap();
    let s = first(&a);
    a.take_changes();
    a.set_input(&s, 1, 1, "x").unwrap();
    let (r, c) = (a.row_id(&s, 1).unwrap(), a.col_id(&s, 1).unwrap());
    assert!(a.take_changes().iter().any(|ch| matches!(ch, SheetChange::Values { sheet, cells, .. } if *sheet == s && cells.contains(&(r.clone(), c.clone())))));
    a.insert_rows(&s, 0, 1).unwrap();
    assert!(
        a.take_changes()
            .iter()
            .any(|ch| matches!(ch, SheetChange::Structure { .. }))
    );
    a.rename_sheet(&s, "Новое").unwrap();
    assert!(
        a.take_changes()
            .iter()
            .any(|ch| matches!(ch, SheetChange::Sheets { .. }))
    );
}

#[test]
fn records_go_through_the_same_engine_and_limits_hold() {
    let a = Arc::new(SheetBook::create(1, "Лист 1", 5, 5).unwrap());
    let s = first(&a);
    let b = Arc::new(SheetBook::join(2).unwrap());
    let mut engine = LoroEngine::new(b.clone());
    a.set_input(&s, 0, 0, "привет").unwrap();
    for r in a
        .take_outgoing(zeyt_doc_model::engine::MAX_CHANGES)
        .unwrap()
    {
        assert!(describe(&r.changes).is_ok());
        engine.apply(&r.changes).unwrap();
    }
    assert_eq!(shown(&b, &s, 0, 0), "привет");
    // A co-author's record that breaks a limit (an over-long input): applied, then rolled back.
    let raw = loro::LoroDoc::from_snapshot(&a.state().unwrap()).unwrap();
    raw.set_peer_id(7).unwrap();
    let cells = match raw.get_map("sheet").get(&s) {
        Some(loro::ValueOrContainer::Container(loro::Container::Map(m))) => match m.get("cells") {
            Some(loro::ValueOrContainer::Container(loro::Container::Map(c))) => c,
            _ => unreachable!(),
        },
        _ => unreachable!(),
    };
    cells.insert("x|y", "я".repeat(40_000)).unwrap();
    raw.commit();
    let mut vv = raw.oplog_vv();
    vv.insert(7, 0);
    let json = raw.export_json_updates(&vv, &raw.oplog_vv()).unwrap();
    let mut bytes = vec![1, 0, 1];
    bytes.extend(serde_json::to_vec(&json).unwrap());
    assert!(engine.apply(&bytes).is_err(), "over the limit");
    assert!(b.take_changes().contains(&SheetChange::Reset));
    assert!(b.within_limits());
    // Sorting moves rows; a co-author's sort goes through the same checks and applies.
    a.set_input(&s, 1, 0, "1").unwrap();
    a.set_input(&s, 2, 0, "2").unwrap();
    a.sort_rows(&s, 0, 5, 0, false).unwrap();
    for r in a
        .take_outgoing(zeyt_doc_model::engine::MAX_CHANGES)
        .unwrap()
    {
        engine.apply(&r.changes).unwrap();
    }
    assert_eq!(b.deep_value(), a.deep_value());
}

/// Random edits by three replicas, synced in random pairs: the same book everywhere, merges drawn once.
fn fuzz_round(seed: u64, steps: usize) {
    let mut x = seed.max(1);
    let mut rnd = |n: u64| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        if n == 0 { 0 } else { x % n }
    };
    let origin = SheetBook::create(1, "Лист 1", 6, 4).unwrap();
    let books: Vec<SheetBook> = (0..3).map(|i| replica(&origin, 1 + i)).collect();
    for _ in 0..steps {
        let i = rnd(3) as usize;
        let b = &books[i];
        let sheets = b.sheets();
        let info = &sheets[rnd(sheets.len() as u64) as usize];
        let (rows, cols) = (info.rows.max(1), info.cols.max(1));
        let r = rnd(rows as u64) as u32;
        let c = rnd(cols as u64) as u32;
        let s = info.id.clone();
        let result = match rnd(17) {
            0..=3 => b.set_input(&s, r, c, ["1", "2", "a", "", "TRUE", "з"][rnd(6) as usize]),
            4 => b.set_input(
                &s,
                r,
                c,
                [
                    "=A1+1",
                    "=SUM(A1:B3)",
                    "=A1*$B$1",
                    "=COUNT(A:A)",
                    "=IF(A1>1,B2,\"н\")",
                ][rnd(5) as usize],
            ),
            5 => b.insert_rows(&s, r, 1 + rnd(2) as u32),
            6 => b.delete_rows(&s, r, 1),
            7 => b.insert_cols(&s, c, 1),
            8 => b.delete_cols(&s, c, 1),
            9 => b.set_style(
                &s,
                Area {
                    row0: r,
                    col0: c,
                    row1: r,
                    col1: c,
                },
                &StylePatch {
                    bold: Some(rnd(2) == 0),
                    ..StylePatch::default()
                },
            ),
            10 => b.merge(
                &s,
                Area {
                    row0: r,
                    col0: c,
                    row1: (r + 1).min(rows - 1),
                    col1: (c + 1).min(cols - 1),
                },
            ),
            11 => b.freeze(&s, r, c),
            12 => b.sort_rows(&s, 0, rows, c, rnd(2) == 0),
            13 => match rnd(3) {
                0 => b.add_sheet("Лист", 3, 3).map(|_| ()),
                1 => b.rename_sheet(&s, ["А", "Б"][rnd(2) as usize]),
                _ => b.delete_sheet(&s),
            },
            14 => b.undo().map(|_| ()),
            15 => b.fill(
                &s,
                Area {
                    row0: r,
                    col0: c,
                    row1: r,
                    col1: c,
                },
                Area {
                    row0: (r + 1).min(rows - 1),
                    col0: c,
                    row1: (r + 2).min(rows - 1),
                    col1: c,
                },
            ),
            _ => {
                let j = (i + 1 + rnd(2) as usize) % 3;
                sync(&books[i], &books[j]);
                Ok(())
            }
        };
        if let Err(e) = result {
            assert!(
                matches!(
                    e,
                    SheetError::Invalid(_)
                        | SheetError::OutOfRange(_)
                        | SheetError::Limit(_)
                        | SheetError::NoSuchSheet(_)
                        | SheetError::Formula(_)
                ),
                "seed {seed}: {e:?}"
            );
        }
    }
    for _ in 0..2 {
        sync(&books[0], &books[1]);
        sync(&books[1], &books[2]);
        sync(&books[0], &books[2]);
    }
    same(&[&books[0], &books[1], &books[2]]);
    for info in books[0].sheets() {
        let w0 = books[0]
            .window(&info.id, 0, info.rows, 0, info.cols)
            .unwrap();
        for b in &books[1..] {
            assert_eq!(
                b.window(&info.id, 0, info.rows, 0, info.cols).unwrap(),
                w0,
                "seed {seed}"
            );
        }
        for (k, m) in w0.merges.iter().enumerate() {
            for n in &w0.merges[k + 1..] {
                let overlap = m.area.row0 <= n.area.row1
                    && n.area.row0 <= m.area.row1
                    && m.area.col0 <= n.area.col1
                    && n.area.col0 <= m.area.col1;
                assert!(!overlap, "seed {seed}: merges drawn once");
            }
        }
        assert!(books[0].within_limits());
        // What the replicas worked out step by step is what a book opened afresh works out.
        let fresh = SheetBook::open(&books[0].state().unwrap(), 99).unwrap();
        assert_eq!(
            fresh.window(&info.id, 0, info.rows, 0, info.cols).unwrap(),
            w0,
            "seed {seed}: fresh"
        );
    }
}

#[test]
fn fuzz_three_replicas() {
    let rounds: u64 = std::env::var("FUZZ_ROUNDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(100);
    let from: u64 = std::env::var("FUZZ_FROM")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);
    for seed in from..from + rounds {
        fuzz_round(seed, 120);
    }
}

#[test]
fn a_long_filter_value_is_cut_on_a_character() {
    let mut view = zeyt_sheet_model::PersonalView::default();
    view.set("s", "c", Some(Filter::Values(vec!["я".repeat(20_000)])))
        .unwrap();
    let back = zeyt_sheet_model::PersonalView::decode(&view.encode()).expect("reads back");
    let Some(Filter::Values(v)) = back.sheet("s").and_then(|f| f.get("c")).cloned() else {
        panic!()
    };
    assert!(v[0].chars().all(|c| c == 'я') && v[0].len() <= 32 * 1024);
}

#[test]
fn changed_cells_come_as_rectangles_at_the_indices_of_now() {
    use zeyt_sheet_model::rectangles;
    let a = |row0, col0, row1, col1| Area { row0, col0, row1, col1 };
    assert_eq!(rectangles(vec![]), vec![]);
    // A column of results, read once each even when repeated.
    assert_eq!(rectangles((0..10_000).map(|r| (r, 3)).chain([(5, 3)]).collect()), vec![a(0, 3, 9999, 3)]);
    // A block, then a run that is wider than the block's rows.
    let mut cells: Vec<(u32, u32)> = (2..5).flat_map(|r| (1..4).map(move |c| (r, c))).collect();
    cells.extend((0..6).map(|c| (5, c)));
    cells.push((9, 9));
    assert_eq!(rectangles(cells), vec![a(2, 1, 4, 3), a(5, 0, 5, 5), a(9, 9, 9, 9)]);
    // Equal runs with a gap between their rows stay apart.
    assert_eq!(rectangles(vec![(0, 0), (2, 0), (3, 0)]), vec![a(0, 0, 0, 0), a(2, 0, 3, 0)]);

    // From the book: inputs and the formulas over them change together — one area; after a co-author inserted rows
    // above, their edits come at the indices of now.
    let book = SheetBook::create(1, "Лист 1", 20, 5).unwrap();
    let s = first(&book);
    for r in 0..10 {
        book.set_input(&s, r, 0, &format!("{r}")).unwrap();
        book.set_input(&s, r, 1, &format!("=A{}*2", r + 1)).unwrap();
    }
    let other = SheetBook::open(&book.state().unwrap(), 2).unwrap();
    book.take_changes();
    other.take_changes();
    let areas = |b: &SheetBook| -> Vec<Area> {
        b.take_changes()
            .into_iter()
            .filter_map(|ch| match ch {
                SheetChange::Values { sheet, cells, .. } => Some(b.areas(&sheet, &cells)),
                _ => None,
            })
            .flatten()
            .collect()
    };
    for r in 0..10 {
        book.set_input(&s, r, 0, &format!("{}", r + 100)).unwrap();
    }
    // The inputs' event and the recalculation's: together, the inputs and the formulas over them.
    let got = areas(&book);
    assert!(got.contains(&a(0, 0, 9, 1)) && got.iter().all(|g| g.row0 == 0 && g.row1 == 9 && g.col1 <= 1), "{got:?}");
    book.insert_rows(&s, 0, 2).unwrap();
    sync(&book, &other);
    other.take_changes();
    for r in 2..12 {
        book.set_input(&s, r, 0, &format!("{}", r + 200)).unwrap();
    }
    sync(&book, &other);
    let got = areas(&other);
    assert!(got.contains(&a(2, 0, 11, 1)) && got.iter().all(|g| g.row0 == 2 && g.row1 == 11 && g.col1 <= 1), "{got:?}");
    // A cell whose row is gone is left out.
    let (r, c) = (book.row_id(&s, 2).unwrap(), book.col_id(&s, 0).unwrap());
    book.delete_rows(&s, 2, 1).unwrap();
    assert_eq!(book.areas(&s, &[(r, c)]), vec![]);
}

/// Many merges, some overlapping (two people merging at once): what is drawn is what comparing each with all the
/// kept ones gives — the earlier in reading order wins — found without comparing them all.
#[test]
fn overlapping_merges_among_many_are_drawn_as_before() {
    let a = SheetBook::create(1, "Лист 1", 400, 60).unwrap();
    let s = first(&a);
    let doc = a.doc();
    let Some(loro::ValueOrContainer::Container(loro::Container::Map(sheet))) =
        doc.get_map("sheet").get(&s)
    else {
        panic!("the sheet's map");
    };
    let Some(loro::ValueOrContainer::Container(loro::Container::Map(merges))) = sheet.get("merges")
    else {
        panic!("the sheet's merges");
    };
    let mut seed = 0x9E37_79B9_7F4A_7C15u64;
    let mut next = |below: u32| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed % u64::from(below)) as u32
    };
    let mut areas = Vec::new();
    for k in 0..3000 {
        let (row0, col0) = (next(396), next(57));
        let area = Area {
            row0,
            col0,
            row1: row0 + next(4),
            col1: col0 + next(3),
        };
        if area.row1 == area.row0 && area.col1 == area.col0 {
            continue;
        }
        let id = |row: u32, col: u32| (a.row_id(&s, row).unwrap(), a.col_id(&s, col).unwrap());
        let ((r0, c0), (r1, c1)) = (id(area.row0, area.col0), id(area.row1, area.col1));
        merges
            .insert(&format!("m{k}"), format!("{r0}|{c0}|{r1}|{c1}").as_str())
            .unwrap();
        areas.push(area);
    }
    doc.commit();
    areas.sort_by_key(|x| (x.row0, x.col0, x.row1, x.col1));
    let mut kept: Vec<Area> = Vec::new();
    for x in areas {
        let overlaps = kept.iter().any(|k| {
            x.row0 <= k.row1 && k.row0 <= x.row1 && x.col0 <= k.col1 && k.col0 <= x.col1
        });
        if !overlaps {
            kept.push(x);
        }
    }
    let drawn: Vec<Area> = a
        .window(&s, 0, 400, 0, 60)
        .unwrap()
        .merges
        .into_iter()
        .map(|m| m.area)
        .collect();
    assert!(kept.len() > 500 && kept.len() < 2900, "{}", kept.len());
    assert_eq!(drawn, kept);
}
