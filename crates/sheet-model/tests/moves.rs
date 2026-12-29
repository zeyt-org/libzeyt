// SPDX-License-Identifier: Apache-2.0
//! Sorting by `move` and `set` in a movable list, through the record and the core's checks: the
//! nine required tests, a test that positions are only a hint, and a record split for a large sort.
#![allow(clippy::unwrap_used)]

use loro::{LoroDoc, LoroMovableList, ValueOrContainer, VersionVector};
use serde_json::Value;
use std::sync::Arc;
use zeyt_doc::engine::DocEngine;
use zeyt_doc_model::engine::{LoroEngine, MAX_CHANGES, MAX_LIST_MOVES, describe};
use zeyt_sheet_model::{SheetBook, SheetChange};

type Engine = LoroEngine<SheetBook>;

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

/// A book of `rows` × `cols` and a copy of it on `peer`, each behind its own engine.
fn pair(rows: u32, cols: u32) -> (Arc<SheetBook>, Engine, Arc<SheetBook>, Engine) {
    let a = Arc::new(SheetBook::create(1, "Лист 1", rows, cols).unwrap());
    a.take_outgoing(MAX_CHANGES).unwrap();
    let b = Arc::new(SheetBook::open(&a.state().unwrap(), 2).unwrap());
    (a.clone(), LoroEngine::new(a), b.clone(), LoroEngine::new(b))
}

fn records(book: &SheetBook) -> Vec<Vec<u8>> {
    book.take_outgoing(MAX_CHANGES)
        .unwrap()
        .into_iter()
        .map(|r| r.changes)
        .collect()
}

fn deliver(records: &[Vec<u8>], to: &mut Engine) {
    for r in records {
        to.apply(r).unwrap();
    }
}

/// A raw Loro copy of the book on `peer`: for crafting what a hostile co-author could send.
fn raw(book: &SheetBook, peer: u64) -> LoroDoc {
    let d = LoroDoc::from_snapshot(&book.state().unwrap()).unwrap();
    d.set_peer_id(peer).unwrap();
    d
}

fn part(d: &LoroDoc, sheet: &str, key: &str) -> LoroMovableList {
    let Some(ValueOrContainer::Container(loro::Container::Map(m))) = d.get_map("sheet").get(sheet)
    else {
        unreachable!()
    };
    let Some(ValueOrContainer::Container(loro::Container::MovableList(l))) = m.get(key) else {
        unreachable!()
    };
    l
}

/// The Loro JSON of everything `d` has after `since`.
fn json_since(d: &LoroDoc, since: &VersionVector) -> Value {
    serde_json::to_value(d.export_json_updates(since, &d.oplog_vv()).unwrap()).unwrap()
}

fn wrap(v: &Value) -> Vec<u8> {
    let mut out = vec![1, 0, 1];
    out.extend(serde_json::to_vec(v).unwrap());
    out
}

fn ops(v: &mut Value) -> &mut Vec<Value> {
    v["changes"][0]["ops"].as_array_mut().unwrap()
}

/// A co-author's (peer 7) record with one move of the rows list from 0 to 2, and the elem_id it names.
fn one_move(book: &SheetBook, sheet: &str) -> (Value, String) {
    let d = raw(book, 7);
    let since = d.oplog_vv();
    part(&d, sheet, "rows").mov(0, 2).unwrap();
    d.commit();
    let v = json_since(&d, &since);
    let elem = v["changes"][0]["ops"][0]["content"]["elem_id"]
        .as_str()
        .unwrap()
        .to_string();
    (v, elem)
}

/// Applying `bytes` is refused, and the book is as it was.
fn refused(engine: &mut Engine, book: &SheetBook, bytes: &[u8]) {
    let before = book.deep_value();
    assert!(engine.apply(bytes).is_err());
    assert_eq!(
        book.deep_value(),
        before,
        "nothing of a refused record stays"
    );
}

/// 1. Two copies sort 1000 rows at once, by different columns, while editing cells: both converge.
#[test]
fn concurrent_sorts_of_1000_rows_converge() {
    let (a, mut ea, b, mut eb) = pair(1000, 3);
    let s = first(&a);
    let grid: Vec<Vec<String>> = (0..1000)
        .map(|i| {
            vec![
                format!("{}", (i * 7919) % 1000),
                format!("{}", (i * 31) % 97),
            ]
        })
        .collect();
    a.paste(&s, 0, 0, &grid).unwrap();
    deliver(&records(&a), &mut eb);
    a.sort_rows(&s, 0, 1000, 0, true).unwrap();
    a.set_input(&s, 10, 2, "от А").unwrap();
    b.sort_rows(&s, 0, 1000, 1, false).unwrap();
    b.set_input(&s, 500, 2, "от Б").unwrap();
    let (to_b, to_a) = (records(&a), records(&b));
    deliver(&to_b, &mut eb);
    deliver(&to_a, &mut ea);
    assert_eq!(a.deep_value(), b.deep_value());
    assert!(b.verify(&a.state().unwrap()).unwrap().same_state);
    let rows = a.window(&s, 0, 1000, 0, 3).unwrap().rows;
    let ids: std::collections::HashSet<_> = rows.iter().map(|r| r.id.clone()).collect();
    assert_eq!(ids.len(), 1000, "no row lost or doubled");
}

/// 2. A move and a set by one co-author on an element a third person inserted: applied.
#[test]
fn a_move_and_a_set_on_a_third_persons_element_apply() {
    let (a, _ea, b, mut eb) = pair(3, 1);
    let s = first(&a);
    // Peer 3 inserts a row; peer 7 moves it to the top and sets it.
    let c = Arc::new(SheetBook::open(&a.state().unwrap(), 3).unwrap());
    c.insert_rows(&s, 3, 1).unwrap();
    let inserted = records(&c);
    deliver(&inserted, &mut eb);
    let d = raw(&b, 7);
    let since = d.oplog_vv();
    let rows = part(&d, &s, "rows");
    rows.mov(3, 0).unwrap();
    rows.set(0, "r7.0.0").unwrap();
    d.commit();
    eb.apply(&wrap(&json_since(&d, &since))).unwrap();
    assert_eq!(b.row_id(&s, 0).as_deref(), Some("r7.0.0"));
    assert_eq!(b.sheets()[0].rows, 4);
}

/// 3. An elem_id whose lamport is not below the op's own: refused before the import.
#[test]
fn an_element_from_the_future_is_refused() {
    let (a, _ea, b, mut eb) = pair(3, 1);
    let s = first(&a);
    let (mut v, elem) = one_move(&b, &s);
    let lamport = v["changes"][0]["lamport"].as_u64().unwrap();
    let peer = elem.split('@').nth(1).unwrap();
    for future in [lamport, lamport + 5] {
        ops(&mut v)[0]["content"]["elem_id"] = Value::from(format!("L{future}@{peer}"));
        assert!(describe(&wrap(&v)).is_err(), "refused before the import");
        refused(&mut eb, &b, &wrap(&v));
    }
}

/// 4. An elem_id naming an insert into another list, or an op that is not an insert: Loro refuses, the import is
///    rolled back. Kept so that a Loro update that drops the check fails here.
#[test]
fn a_move_onto_another_container_is_refused_by_loro() {
    let (a, _ea, b, mut eb) = pair(3, 3);
    let s = first(&a);
    // An element of the columns list, named in a move of the rows list.
    let d = raw(&b, 7);
    let since = d.oplog_vv();
    part(&d, &s, "cols").mov(0, 2).unwrap();
    d.commit();
    let col_elem = json_since(&d, &since)["changes"][0]["ops"][0]["content"]["elem_id"]
        .as_str()
        .unwrap()
        .to_string();
    let (mut v, _) = one_move(&b, &s);
    ops(&mut v)[0]["content"]["elem_id"] = Value::from(col_elem);
    assert!(
        describe(&wrap(&v)).is_ok(),
        "the mirror cannot tell lists apart: Loro's check is the one that refuses"
    );
    b.take_changes();
    refused(&mut eb, &b, &wrap(&v));
    assert!(b.take_changes().contains(&SheetChange::Reset));
    // An elem_id naming a map write (a cell), not an insert.
    a.set_input(&s, 0, 0, "x").unwrap();
    let cell = records(&a);
    deliver(&cell, &mut eb);
    let cell_lamport =
        serde_json::from_slice::<Value>(&cell[0][3..]).unwrap()["changes"][0]["lamport"]
            .as_u64()
            .unwrap();
    let (mut v, elem) = one_move(&b, &s);
    let peer = elem.split('@').nth(1).unwrap();
    ops(&mut v)[0]["content"]["elem_id"] = Value::from(format!("L{cell_lamport}@{peer}"));
    refused(&mut eb, &b, &wrap(&v));
}

/// 5. A move of an element the receiver does not have yet: refused whole, nothing applied.
#[test]
fn a_move_of_an_element_not_yet_received_is_refused() {
    let (a, _ea, b, mut eb) = pair(3, 1);
    let s = first(&a);
    let c = Arc::new(SheetBook::open(&a.state().unwrap(), 3).unwrap());
    c.insert_rows(&s, 0, 1).unwrap();
    let inserted = records(&c);
    // Peer 4 has the new row and moves it; B never got the row.
    let e = Arc::new(SheetBook::open(&c.state().unwrap(), 4).unwrap());
    e.set_input(&s, 0, 0, "z").unwrap();
    e.set_input(&s, 1, 0, "a").unwrap();
    let cells = records(&e);
    e.sort_rows(&s, 0, 4, 0, true).unwrap();
    let moved = records(&e);
    refused(&mut eb, &b, &moved[0]);
    deliver(&inserted, &mut eb);
    refused(&mut eb, &b, &moved[0]);
    // With what it follows delivered first, through the checks, it applies.
    deliver(&cells, &mut eb);
    deliver(&moved, &mut eb);
    assert_eq!(b.deep_value(), e.deep_value());
}

/// 6. A lamport below or above the honest one: refused.
#[test]
fn a_dishonest_lamport_is_refused() {
    let (a, _ea, b, mut eb) = pair(3, 1);
    let s = first(&a);
    let (v, _) = one_move(&b, &s);
    let honest = v["changes"][0]["lamport"].as_u64().unwrap();
    for lamport in [honest - 1, honest + 1, honest + 1000] {
        let mut w = v.clone();
        w["changes"][0]["lamport"] = Value::from(lamport);
        refused(&mut eb, &b, &wrap(&w));
    }
    eb.apply(&wrap(&v)).unwrap();
}

/// 7. 4097 moves in one record: refused; a sort that large leaves as several records.
#[test]
fn more_than_4096_moves_in_a_record_are_refused() {
    let (a, _ea, b, mut eb) = pair(3, 1);
    let s = first(&a);
    let (mut v, _) = one_move(&b, &s);
    let op = ops(&mut v)[0].clone();
    let counter = op["counter"].as_u64().unwrap();
    let list = ops(&mut v);
    list.clear();
    for i in 0..=MAX_LIST_MOVES as u64 {
        let mut o = op.clone();
        o["counter"] = Value::from(counter + i);
        list.push(o);
    }
    refused(&mut eb, &b, &wrap(&v));
    // Own sorts are cut to fit.
    let big = Arc::new(SheetBook::create(5, "Лист 1", 10_000, 1).unwrap());
    let mut copy = LoroEngine::new(Arc::new(SheetBook::join(6).unwrap()));
    let grid: Vec<Vec<String>> = (0..10_000)
        .map(|i| vec![format!("{}", (i * 7919) % 10_000)])
        .collect();
    big.paste(&first(&big), 0, 0, &grid).unwrap();
    big.sort_rows(&first(&big), 0, 10_000, 0, true).unwrap();
    let all = records(&big);
    assert!(all.len() > 2, "{} records", all.len());
    deliver(&all, &mut copy);
}

/// 8. A set whose value is someone's existing container: refused.
#[test]
fn a_set_to_an_existing_container_is_refused() {
    let (a, _ea, b, mut eb) = pair(3, 1);
    let s = first(&a);
    let d = raw(&b, 7);
    let since = d.oplog_vv();
    part(&d, &s, "rows").set(0, "r7.0.0").unwrap();
    d.commit();
    let mut v = json_since(&d, &since);
    // The rows list's own container id, in the set's value.
    let cid = ops(&mut v)[0]["container"].as_str().unwrap().to_string();
    ops(&mut v)[0]["content"]["value"] = Value::from(format!("🦜:{cid}"));
    assert!(describe(&wrap(&v)).is_err());
    refused(&mut eb, &b, &wrap(&v));
}

/// Positions in a move are NOT a hint, as the design notes supposed: Loro takes the moved element out of its list
/// model at `from`, so a wrong `from` took another row out of the list on every copy. The engine checks, after the
/// import, that `from` names the element and `to` is inside the list, as for the author; otherwise it rolls back.
#[test]
fn a_move_with_a_wrong_position_is_refused() {
    let (a, _ea, b, mut eb) = pair(4, 1);
    let s = first(&a);
    let (v, _) = one_move(&b, &s);
    for (from, to) in [(3, 1), (1, 3), (3, 3), (0, 4), (0, 9)] {
        let mut w = v.clone();
        ops(&mut w)[0]["content"]["from"] = Value::from(from);
        ops(&mut w)[0]["content"]["to"] = Value::from(to);
        refused(&mut eb, &b, &wrap(&w));
        assert_eq!(b.sheets()[0].rows, 4, "no row taken out");
    }
    eb.apply(&wrap(&v)).unwrap();
    assert_eq!(b.sheets()[0].rows, 4);
    let _ = &a;
}

/// 9. Random moves and sets in the mirror: no panic, and two copies that receive the same bytes stay the same.
#[test]
fn fuzz_moves_and_sets_in_the_mirror() {
    let rounds: u64 = std::env::var("FUZZ_ROUNDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(200);
    let (a, _ea, b, mut eb) = pair(6, 2);
    let s = first(&a);
    let c = Arc::new(SheetBook::open(&b.state().unwrap(), 3).unwrap());
    let mut ec = LoroEngine::new(c.clone());
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut rnd = |n: u64| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x % n.max(1)
    };
    let mut accepted = 0;
    for round in 0..rounds {
        let d = raw(&b, 7 + round);
        let since = d.oplog_vv();
        let rows = part(&d, &s, "rows");
        let n = rows.len() as u64;
        for _ in 0..1 + rnd(4) {
            if rnd(2) == 0 {
                rows.mov(rnd(n) as usize, rnd(n) as usize).unwrap();
            } else {
                rows.set(rnd(n) as usize, format!("r{round}")).unwrap();
            }
        }
        d.commit();
        let mut v = json_since(&d, &since);
        if v["changes"].as_array().is_none_or(|c| c.is_empty()) {
            continue;
        }
        // Spoil something at random, or nothing.
        let list = ops(&mut v);
        let k = rnd(list.len() as u64) as usize;
        let content = &mut list[k]["content"];
        match rnd(7) {
            0 => content["from"] = Value::from(rnd(1 << 32)),
            1 => content["to"] = Value::from(rnd(100)),
            2 => content["elem_id"] = Value::from(format!("L{}@{}", rnd(60), rnd(3))),
            3 => content["elem_id"] = Value::from(format!("L{}@0", rnd(1 << 33))),
            4 => v["changes"][0]["lamport"] = Value::from(rnd(80)),
            5 => content["value"] = Value::from(format!("🦜:cid:{}@0:Map", rnd(40))),
            _ => {}
        }
        let bytes = wrap(&v);
        let rb =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| eb.apply(&bytes).is_ok()))
                .expect("no panic");
        let rc =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| ec.apply(&bytes).is_ok()))
                .expect("no panic");
        assert_eq!(rb, rc, "round {round}: the same verdict on both copies");
        accepted += usize::from(rb);
        assert_eq!(b.deep_value(), c.deep_value(), "round {round}");
        assert!(
            b.sheets()[0].rows <= 6,
            "round {round}: elements are never multiplied"
        );
    }
    assert!(
        accepted > rounds as usize / 10,
        "honest random records apply: {accepted} of {rounds}"
    );
    let _ = (shown(&b, &s, 0, 0), &a);
}

/// Delivers every record of `log` through `engine`'s checks; only a missing dependency may wait.
fn deliver_all(engine: &mut Engine, log: &[Vec<u8>], done: &mut Vec<bool>, seed: u64) {
    done.resize(log.len(), false);
    loop {
        let mut progress = false;
        for (k, rec) in log.iter().enumerate() {
            if done[k] {
                continue;
            }
            match engine.apply(rec) {
                Ok(()) => {
                    done[k] = true;
                    progress = true;
                }
                Err(e) if e.0 == "unknown dependency" || e.0 == "pending" => {}
                Err(e) => panic!("seed {seed}: an honest record refused: {e:?}"),
            }
        }
        if !progress {
            break;
        }
    }
}

/// Three books sort, insert and delete rows and columns, type and undo; their records travel only through the
/// engine's checks: every honest one passes and all converge.
#[test]
fn fuzz_book_records_through_the_checks() {
    let rounds: u64 = std::env::var("FUZZ_ROUNDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(40);
    let from: u64 = std::env::var("FUZZ_FROM")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);
    for seed in from..from + rounds {
        let mut x = seed.max(1);
        let mut rnd = |n: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            if n == 0 { 0 } else { x % n }
        };
        let origin = SheetBook::create(1, "Лист 1", 8, 3).unwrap();
        origin.take_outgoing(MAX_CHANGES).unwrap();
        let books: Vec<Arc<SheetBook>> = (0..3)
            .map(|i| Arc::new(SheetBook::open(&origin.state().unwrap(), 2 + i).unwrap()))
            .collect();
        let mut engines: Vec<Engine> = books.iter().map(|b| LoroEngine::new(b.clone())).collect();
        let mut log: Vec<Vec<u8>> = Vec::new();
        let mut done: Vec<Vec<bool>> = vec![Vec::new(); 3];
        let s = first(&origin);
        for _ in 0..120 {
            let i = rnd(3) as usize;
            let b = &books[i];
            let info = b.sheets()[0].clone();
            let (rows, cols) = (info.rows.max(1), info.cols.max(1));
            let (r, c) = (rnd(rows as u64) as u32, rnd(cols as u64) as u32);
            let _ = match rnd(9) {
                0 | 1 => b.set_input(&s, r, c, ["1", "5", "x", "", "3"][rnd(5) as usize]),
                2 => b.sort_rows(&s, 0, rows, c, rnd(2) == 0),
                3 => b.insert_rows(&s, r, 1 + rnd(2) as u32),
                4 => b.delete_rows(&s, r, (1 + rnd(2) as u32).min(rows - r)),
                5 => b.insert_cols(&s, c, 1),
                6 => b.delete_cols(&s, c, 1),
                7 => b.undo().map(|_| ()),
                _ => {
                    for bb in &books {
                        log.extend(
                            bb.take_outgoing(MAX_CHANGES)
                                .unwrap()
                                .into_iter()
                                .map(|r| r.changes),
                        );
                    }
                    let j = (i + 1 + rnd(2) as usize) % 3;
                    deliver_all(&mut engines[j], &log, &mut done[j], seed);
                    Ok(())
                }
            };
        }
        for bb in &books {
            log.extend(
                bb.take_outgoing(MAX_CHANGES)
                    .unwrap()
                    .into_iter()
                    .map(|r| r.changes),
            );
        }
        for j in 0..3 {
            deliver_all(&mut engines[j], &log, &mut done[j], seed);
        }
        assert!(
            done.iter().all(|d| d.iter().all(|x| *x)),
            "seed {seed}: every record delivered"
        );
        assert_eq!(books[0].deep_value(), books[1].deep_value(), "seed {seed}");
        assert_eq!(books[0].deep_value(), books[2].deep_value(), "seed {seed}");
    }
}
