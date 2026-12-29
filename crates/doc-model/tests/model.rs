// SPDX-License-Identifier: Apache-2.0
//! The model: merging, undo, UTF-16, normalisation, events, cursors, the engine wrapper, and a fuzz of three replicas
//! whose platforms follow only the change events.
#![allow(clippy::unwrap_used)]

use std::sync::Arc;
use zeyt_doc::engine::DocEngine;
use zeyt_doc_model::engine::{LoroEngine, MAX_CHANGES, describe};
use zeyt_doc_model::{Align, Block, BlockKind, Change, DeltaOp, DocModel, Font, ImageRef, Mark, ModelError, Object, Palette, TableEdit};

/// What a platform keeps: the text as UTF-16, updated only from the change events.
#[derive(Default)]
struct Mirror {
    units: Vec<u16>,
}

impl Mirror {
    fn of(model: &DocModel) -> Self {
        let m = Mirror { units: model.plain_text().encode_utf16().collect() };
        model.take_changes();
        m
    }

    fn apply(&mut self, model: &DocModel) {
        for change in model.take_changes() {
            let Change::Text { ops, .. } = change else { continue };
            let mut at = 0usize;
            for op in ops {
                match op {
                    DeltaOp::Retain { len, .. } => at += len as usize,
                    DeltaOp::Insert { text, .. } => {
                        let units: Vec<u16> = text.encode_utf16().collect();
                        let n = units.len();
                        self.units.splice(at..at, units);
                        at += n;
                    }
                    DeltaOp::Delete { len } => {
                        self.units.drain(at..at + len as usize);
                    }
                }
            }
        }
        assert_eq!(String::from_utf16(&self.units).unwrap(), model.plain_text(), "events must rebuild the text");
    }
}

fn sync(a: &DocModel, b: &DocModel) {
    let to_b = a.updates_since(&b.version()).unwrap();
    let to_a = b.updates_since(&a.version()).unwrap();
    b.import_raw(&to_b).unwrap();
    a.import_raw(&to_a).unwrap();
}

fn same(models: &[&DocModel]) {
    for m in &models[1..] {
        assert_eq!(m.deep_value(), models[0].deep_value());
        assert_eq!(m.runs(), models[0].runs());
    }
}

fn replica(of: &DocModel, peer: u64) -> DocModel {
    DocModel::open(&of.state().unwrap(), peer).unwrap()
}

#[test]
fn split_and_typing_at_once_keep_both() {
    let a = DocModel::create(1).unwrap();
    a.replace(0, 0, "первая вторая").unwrap();
    a.set_block(0, 0, Block { kind: BlockKind::Heading(1), depth: 0 }).unwrap();
    let b = replica(&a, 2);
    a.replace(6, 6, "\n").unwrap();
    b.replace(13, 13, " третья").unwrap();
    sync(&a, &b);
    same(&[&a, &b]);
    assert_eq!(a.plain_text(), "первая\n вторая третья\n");
    assert_eq!(a.block_at(0).unwrap().kind, BlockKind::Heading(1), "the split copies the kind");
    assert_eq!(a.block_at(8).unwrap().kind, BlockKind::Heading(1));
}

#[test]
fn marks_grow_and_links_do_not() {
    let a = DocModel::create(1).unwrap();
    a.replace(0, 0, "жирный ссылка").unwrap();
    a.set_mark(0, 6, &Mark::Bold, true).unwrap();
    a.set_mark(7, 13, &Mark::Link("https://zeyt.org".into()), true).unwrap();
    a.replace(6, 6, "й").unwrap();
    a.replace(14, 14, "!").unwrap();
    assert!(a.attrs_at(6).unwrap().bold);
    assert_eq!(a.attrs_at(14).unwrap().link, None);
    assert_eq!(a.attrs_at(8).unwrap().link.as_deref(), Some("https://zeyt.org"));
}

#[test]
fn undo_reverts_only_own_edits() {
    let a = DocModel::create(1).unwrap();
    let b = replica(&a, 2);
    a.replace(0, 0, "мой ").unwrap();
    sync(&a, &b);
    b.replace(4, 4, "чужой").unwrap();
    sync(&a, &b);
    assert!(a.undo().unwrap());
    sync(&a, &b);
    same(&[&a, &b]);
    assert_eq!(a.plain_text(), "чужой\n");
    assert!(a.redo().unwrap());
    sync(&a, &b);
    assert_eq!(b.plain_text(), "мой чужой\n");
}

#[test]
fn positions_inside_a_character_are_refused() {
    let a = DocModel::create(1).unwrap();
    a.replace(0, 0, "a😀b").unwrap();
    assert_eq!(a.set_mark(2, 3, &Mark::Bold, true), Err(ModelError::InsideCharacter(2)));
    assert!(matches!(a.add_anchor(2, 4, &[1; 16]), Err(ModelError::InsideCharacter(2))));
    assert!(matches!(a.replace(2, 2, "z"), Err(ModelError::InsideCharacter(2))));
    assert!(matches!(a.replace(1, 2, ""), Err(ModelError::InsideCharacter(2))));
    assert!(a.set_mark(1, 3, &Mark::Bold, true).is_ok());
    assert!(matches!(a.replace(99, 99, "z"), Err(ModelError::OutOfRange(_)) | Ok(())));
}

#[test]
fn the_last_paragraph_mark_stays() {
    let a = DocModel::create(1).unwrap();
    a.replace(0, 0, "abc").unwrap();
    a.replace(0, 4, "").unwrap();
    assert_eq!(a.plain_text(), "\n");
}

#[test]
fn anchors_follow_text() {
    let a = DocModel::create(1).unwrap();
    a.replace(0, 0, "вот это место").unwrap();
    let b = replica(&a, 2);
    let id = a.add_anchor(4, 8, &[2; 16]).unwrap();
    b.replace(0, 0, "Смотрите: ").unwrap();
    sync(&a, &b);
    let anchor = b.anchors().into_iter().find(|x| x.id == id).unwrap();
    assert_eq!(anchor.ranges, vec![(14, 18)]);
    a.remove_anchor(&id).unwrap();
    assert!(a.anchors().is_empty());
}

#[test]
fn tables_merge_cells_and_typing_into_a_new_cell() {
    let a = DocModel::create(1).unwrap();
    let t = a.insert_table(0, 3, 3).unwrap();
    let b = replica(&a, 2);
    a.cell_replace(&t, 0, 0, 0, 0, "A").unwrap();
    b.cell_replace(&t, 0, 0, 0, 0, "B").unwrap();
    sync(&a, &b);
    same(&[&a, &b]);
    let cell = &a.table(&t).unwrap().cells[0];
    assert_eq!(cell.runs.iter().map(|r| r.text.as_str()).collect::<String>().chars().count(), 2);

    a.cell_replace(&t, 0, 1, 0, 0, "right").unwrap();
    a.table_edit(&t, TableEdit::Merge { r0: 0, c0: 0, r1: 1, c1: 1 }).unwrap();
    b.table_edit(&t, TableEdit::InsertRow { at: 1 }).unwrap();
    b.table_edit(&t, TableEdit::InsertCol { at: 3 }).unwrap();
    sync(&a, &b);
    same(&[&a, &b]);
    let view = a.table(&t).unwrap();
    assert_eq!((view.rows, view.cols), (4, 4));
    assert_eq!((view.cells[0].row_span, view.cells[0].col_span), (3, 2));
    a.table_edit(&t, TableEdit::Split { row: 0, col: 0 }).unwrap();
    assert_eq!(a.table(&t).unwrap().cells.len(), 16);
}

#[test]
fn a_table_whose_last_columns_were_deleted_at_once_is_gone() {
    let a = DocModel::create(1).unwrap();
    a.replace(0, 0, "x\n").unwrap();
    let t = a.insert_table(2, 2, 2).unwrap();
    let b = replica(&a, 2);
    a.table_edit(&t, TableEdit::DeleteCol { at: 0 }).unwrap();
    b.table_edit(&t, TableEdit::DeleteCol { at: 1 }).unwrap();
    sync(&a, &b);
    same(&[&a, &b]);
    assert_eq!(a.table(&t).map(|v| (v.rows, v.cols)), Some((2, 0)));
    assert!(a.runs().iter().all(|r| r.attrs.object.is_none()), "not drawn");
    assert!(matches!(a.cell_replace(&t, 0, 0, 0, 0, "k"), Err(ModelError::NoSuchObject(_))));
    a.replace(2, 2, "z").unwrap();
    assert!(!a.plain_text().contains('\u{FFFC}'), "the next edit there removes it: {:?}", a.plain_text());
}

#[test]
fn concurrent_overlapping_merges_draw_every_cell_once() {
    let a = DocModel::create(1).unwrap();
    let t = a.insert_table(0, 3, 3).unwrap();
    let b = replica(&a, 2);
    a.table_edit(&t, TableEdit::Merge { r0: 0, c0: 0, r1: 1, c1: 1 }).unwrap();
    b.table_edit(&t, TableEdit::Merge { r0: 1, c0: 1, r1: 2, c1: 2 }).unwrap();
    sync(&a, &b);
    same(&[&a, &b]);
    let view = a.table(&t).unwrap();
    assert_eq!(view.cells.iter().map(|c| c.row_span * c.col_span).sum::<u32>(), 9);
}

#[test]
fn typing_next_to_a_table_goes_to_its_own_paragraph() {
    let a = DocModel::create(1).unwrap();
    a.replace(0, 0, "до\n").unwrap();
    let _t = a.insert_table(3, 2, 2).unwrap();
    // "до\n" + "\u{FFFC}\n" + "\n"
    a.replace(4, 4, "после").unwrap();
    assert_eq!(a.plain_text(), "до\n\u{FFFC}\nпосле\n\n");
    a.replace(3, 3, "перед").unwrap();
    assert_eq!(a.plain_text(), "до\nперед\n\u{FFFC}\nпосле\n\n");
}

/// Engine bytes around a JSON value: wrapper 1, schema 1.
fn wrap(json: &serde_json::Value) -> Vec<u8> {
    let mut out = vec![1, 0, 1];
    out.extend(serde_json::to_vec(json).unwrap());
    out
}

fn one_record(model: &DocModel) -> Vec<u8> {
    let mut out = model.take_outgoing(zeyt_doc_model::engine::MAX_CHANGES).unwrap();
    assert_eq!(out.len(), 1);
    out.remove(0).changes
}

#[test]
fn engine_bytes_are_read_strictly() {
    let a = DocModel::create(1).unwrap();
    a.take_outgoing(1 << 20).unwrap();
    a.replace(0, 0, "строгий разбор").unwrap();
    a.set_mark(0, 7, &Mark::Bold, true).unwrap();
    let good = one_record(&a);
    assert_eq!(&good[..3], &[1, 0, 1], "wrapper 1, schema 1");
    assert!(describe(&good).is_ok());
    // A newer wrapper or schema is a newer app's edit, told apart from damage.
    for at in [0, 2] {
        let mut newer = good.clone();
        newer[at] += 1;
        assert_eq!(describe(&newer).unwrap_err().0, zeyt_doc::engine::NEWER, "byte {at}");
    }
    let json: serde_json::Value = serde_json::from_slice(&good[3..]).unwrap();
    let bad = |edit: &dyn Fn(&mut serde_json::Value)| {
        let mut j = json.clone();
        edit(&mut j);
        describe(&wrap(&j))
    };
    assert!(bad(&|j| j["changes"][0]["timestamp"] = serde_json::json!(5)).is_err(), "timestamp");
    assert!(bad(&|j| j["changes"][0]["msg"] = serde_json::json!("hi")).is_err(), "message");
    assert!(bad(&|j| j["extra"] = serde_json::json!(1)).is_err(), "unknown field");
    assert!(bad(&|j| j["changes"][0]["ops"][0]["content"]["extra"] = serde_json::json!(1)).is_err(), "unknown op field");
    assert!(bad(&|j| { j.as_object_mut().unwrap().remove("peers"); }).is_err(), "missing field");
    assert!(bad(&|j| j["peers"].as_array_mut().unwrap().push(serde_json::json!("77"))).is_err(), "peer not referred to");
    assert!(bad(&|j| j["schema_version"] = serde_json::json!(2)).is_err(), "schema inside");
    assert!(bad(&|j| j["changes"][0]["ops"][0]["container"] = serde_json::json!("cid:root-x:Tree")).is_err(), "container kind");
    let mut wrong = good.clone();
    wrong[0] = 2;
    assert!(describe(&wrong).is_err(), "wrapper version");
    wrong[0] = 1;
    wrong[2] = 2;
    assert!(describe(&wrong).is_err(), "schema version");
    let text = String::from_utf8(good[3..].to_vec()).unwrap();
    let repeated = text.replacen("\"timestamp\":0", "\"timestamp\":0,\"timestamp\":0", 1);
    let mut rep = vec![1, 0, 1];
    rep.extend(repeated.as_bytes());
    assert!(describe(&rep).is_err(), "repeated key");
    let fraction = text.replacen("\"lamport\":", "\"lamport\":0.5,\"x\":", 1);
    let mut f = vec![1, 0, 1];
    f.extend(fraction.as_bytes());
    assert!(describe(&f).is_err(), "fraction");
}

#[test]
fn a_cell_of_someone_elses_table_names_their_node_and_applies() {
    let a = Arc::new(DocModel::create(1).unwrap());
    let t = a.insert_table(0, 2, 2).unwrap();
    let anna = a.take_outgoing(1 << 20).unwrap();
    let b = Arc::new(DocModel::join(2).unwrap());
    let mut engine_b = LoroEngine::new(b.clone());
    for r in &anna {
        engine_b.apply(&r.changes).unwrap();
    }
    b.cell_replace(&t, 0, 1, 0, 0, "ячейка").unwrap();
    b.table_edit(&t, TableEdit::InsertRow { at: 1 }).unwrap();
    let rec = one_record(&b);
    let info = describe(&rec).unwrap();
    assert!(info.iter().all(|c| c.peer == 2));
    let mut engine_a = LoroEngine::new(a.clone());
    engine_a.apply(&rec).unwrap();
    assert_eq!(a.table(&t), b.table(&t));
}

#[test]
fn apply_refuses_an_unknown_dependency_before_importing() {
    let a = Arc::new(DocModel::create(1).unwrap());
    let first = a.take_outgoing(1 << 20).unwrap();
    a.replace(0, 0, "второе").unwrap();
    let second = one_record(&a);
    let b = Arc::new(DocModel::join(2).unwrap());
    let mut engine = LoroEngine::new(b.clone());
    assert!(engine.apply(&second).is_err(), "its dependency has not come");
    assert_eq!(b.plain_text(), "", "nothing imported, nothing pending");
    for r in &first {
        engine.apply(&r.changes).unwrap();
    }
    engine.apply(&second).unwrap();
    assert_eq!(b.plain_text(), a.plain_text());
}

#[test]
fn a_large_edit_is_split_into_records_that_fit() {
    let a = Arc::new(DocModel::create(1).unwrap());
    let b = Arc::new(DocModel::join(2).unwrap());
    let mut engine = LoroEngine::new(b.clone());
    let chunk = "Большой текст абзаца. ".repeat(3000); // ~66 000 characters, ~120 KiB of UTF-8
    a.replace(0, 0, &chunk).unwrap();
    a.replace(0, 0, &chunk).unwrap();
    a.replace(0, 0, &chunk).unwrap();
    for r in a.take_outgoing(zeyt_doc_model::engine::MAX_CHANGES).unwrap() {
        assert!(r.changes.len() <= zeyt_doc_model::engine::MAX_CHANGES);
        engine.apply(&r.changes).unwrap();
    }
    // Deleting everything and undoing it puts ~200 000 characters back in one change.
    a.set_undo_grouping_ms(0);
    let len = a.len_utf16();
    a.replace(0, len - 1, "").unwrap();
    a.undo().unwrap();
    let out = a.take_outgoing(zeyt_doc_model::engine::MAX_CHANGES).unwrap();
    assert!(out.len() > 2, "{} records", out.len());
    let mut next = out[0].n;
    for r in &out {
        assert!(r.changes.len() <= zeyt_doc_model::engine::MAX_CHANGES, "{} bytes", r.changes.len());
        assert_eq!(r.n, next);
        next += u64::from(r.len);
        engine.apply(&r.changes).unwrap();
    }
    assert_eq!(b.plain_text(), a.plain_text());
}

#[test]
fn same_state_compares_content_at_a_version() {
    let a = DocModel::create(1).unwrap();
    a.replace(0, 0, "версия один").unwrap();
    let state = a.state().unwrap();
    let version = zeyt_doc_model::engine::state_version(&state).unwrap();
    a.replace(0, 0, "потом ").unwrap();
    assert!(a.same_state(&state, &version).unwrap(), "our state at that version is the snapshot's");
    let other = DocModel::open(&state, 9).unwrap();
    other.replace(0, 0, "x").unwrap();
    let other_state = other.state().unwrap();
    assert!(!a.same_state(&other_state, &version).unwrap(), "a state of another version");
    let later = zeyt_doc_model::engine::state_version(&other_state).unwrap();
    assert!(!a.same_state(&other_state, &later).unwrap(), "a version we do not have");
}

#[test]
fn fuzz_engine_bytes() {
    let a = DocModel::create(1).unwrap();
    a.take_outgoing(1 << 20).unwrap();
    a.replace(0, 0, "фаззинг 😀\nразбора").unwrap();
    a.set_block(0, 0, Block { kind: BlockKind::Heading(1), depth: 0 }).unwrap();
    let t = a.insert_table(0, 2, 2).unwrap();
    a.cell_replace(&t, 1, 1, 0, 0, "к").unwrap();
    a.add_anchor(3, 6, &[3; 16]).unwrap();
    let good = one_record(&a);
    let rounds: u64 = std::env::var("FUZZ_ROUNDS").ok().and_then(|s| s.parse().ok()).unwrap_or(2000);
    let mut x: u64 = 5;
    let mut rnd = |n: u64| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x % n.max(1)
    };
    let pieces: [&[u8]; 12] = [b"0", b"-1", b"9223372036854775807", b"\"", b"{", b"}", b"[", b"]", b",", b"null", b"\"cid:1@9:Map\"", b"1.5"];
    let (mut accepted, mut refused) = (0, 0);
    for _ in 0..rounds {
        let mut bytes = good.clone();
        for _ in 0..1 + rnd(3) {
            let at = 3 + rnd((bytes.len() - 3) as u64) as usize;
            match rnd(3) {
                0 => bytes[at] = rnd(256) as u8,
                1 => {
                    let cut = (rnd(8) as usize).min(bytes.len() - at);
                    bytes.drain(at..at + cut);
                }
                _ => {
                    let p = pieces[rnd(pieces.len() as u64) as usize];
                    bytes.splice(at..at, p.iter().copied());
                }
            }
        }
        match describe(&bytes) {
            Ok(_) => {
                // What describes must apply exactly as described, or be refused, never panic.
                let b = Arc::new(DocModel::open(&DocModel::create(1).unwrap().state().unwrap(), 3).unwrap());
                let _ = LoroEngine::new(b).apply(&bytes);
                accepted += 1;
            }
            Err(_) => refused += 1,
        }
    }
    println!("engine bytes: {accepted} described, {refused} refused");
}

/// A client that edits without the model's rules (an old or a foreign one): raw Loro on the same state.
fn raw_edit(model: &DocModel, edit: impl FnOnce(&loro::LoroDoc)) {
    let raw = loro::LoroDoc::from_snapshot(&model.state().unwrap()).unwrap();
    raw.set_peer_id(7).unwrap();
    edit(&raw);
    raw.commit();
    let since = loro::VersionVector::decode(&model.version()).unwrap();
    model.import_raw(&raw.export(loro::ExportMode::updates(&since)).unwrap()).unwrap();
}

#[test]
fn a_table_glued_to_text_is_fixed_by_the_next_edit_there() {
    let a = DocModel::create(1).unwrap();
    a.replace(0, 0, "x\n").unwrap();
    let t = a.insert_table(2, 2, 2).unwrap();
    a.replace(4, 4, "текст").unwrap();
    assert_eq!(a.plain_text(), "x\n\u{FFFC}\nтекст\n");
    raw_edit(&a, |raw| raw.get_text("body").delete(3, 1).unwrap());
    assert_eq!(a.plain_text(), "x\n\u{FFFC}текст\n");
    assert!(matches!(a.attrs_at(2).unwrap().object, Some(Object::Table(ref id)) if id == &t), "still drawn");
    a.replace(8, 8, "!").unwrap();
    assert_eq!(a.plain_text(), "x\n\u{FFFC}\nтекст!\n");
}

#[test]
fn an_object_whose_table_is_gone_is_not_drawn_and_goes_with_the_next_edit_there() {
    let a = DocModel::create(1).unwrap();
    a.replace(0, 0, "x\n").unwrap();
    let t = a.insert_table(2, 2, 2).unwrap();
    raw_edit(&a, |raw| raw.get_map("tables").delete(&t).unwrap());
    assert!(a.table(&t).is_none());
    assert!(a.runs().iter().all(|r| r.attrs.object.is_none()));
    assert!(a.plain_text().contains('\u{FFFC}'));
    a.replace(2, 2, "z").unwrap();
    assert_eq!(a.plain_text(), "x\nz\n\n");
}

#[test]
fn pictures_and_outline() {
    let a = DocModel::create(1).unwrap();
    a.replace(0, 0, "Заголовок\nтекст").unwrap();
    a.set_block(0, 0, Block { kind: BlockKind::Heading(2), depth: 0 }).unwrap();
    let id = a
        .insert_image(13, &ImageRef { blob: "file-1".into(), mime: "image/png".into(), width: 40, height: 30, alt: "схема".into() })
        .unwrap();
    assert_eq!(a.image(&id).unwrap().image.alt, "схема");
    // Its own paragraph, the text split around it: «тек», the picture, «ст».
    assert!(matches!(a.attrs_at(14).unwrap().object, Some(Object::Image(ref i)) if i == &id));
    assert_eq!(a.plain_text(), "Заголовок\nтек\n\u{fffc}\nст\n");
    let outline = a.outline();
    assert_eq!(outline.len(), 1);
    assert_eq!((outline[0].level, outline[0].text.as_str(), outline[0].at), (2, "Заголовок", 0));
}

#[test]
fn events_rebuild_the_text_through_local_remote_and_undo() {
    let a = DocModel::create(1).unwrap();
    let b = replica(&a, 2);
    let mut ma = Mirror::of(&a);
    let mut mb = Mirror::of(&b);
    a.replace(0, 0, "Привет 😀 мир").unwrap();
    ma.apply(&a);
    a.set_mark(0, 6, &Mark::Bold, true).unwrap();
    let restyled = a.take_changes();
    assert!(restyled.iter().any(|c| matches!(c, Change::Text { ops, .. } if ops.iter().any(|o| matches!(o, DeltaOp::Retain { restyled: true, .. })))));
    b.replace(0, 0, "🙂 ").unwrap();
    mb.apply(&b);
    sync(&a, &b);
    ma.apply(&a);
    mb.apply(&b);
    a.replace(3, 5, "").unwrap();
    ma.apply(&a);
    a.undo().unwrap();
    ma.apply(&a);
    sync(&a, &b);
    mb.apply(&b);
    same(&[&a, &b]);
}

#[test]
fn cursors_follow_others_edits() {
    let a = DocModel::create(1).unwrap();
    a.replace(0, 0, "abc def").unwrap();
    let b = replica(&a, 2);
    let cursor = b.cursor(4, false).unwrap();
    a.replace(0, 0, "😀 ").unwrap();
    sync(&a, &b);
    assert_eq!(b.resolve(&cursor), Some(7));
    assert_eq!(a.resolve(&cursor), Some(7));
    assert_eq!(a.resolve(b"garbage"), None);
}

#[test]
fn outgoing_records_describe_exactly_and_apply_on_another_replica() {
    let a = Arc::new(DocModel::create(1).unwrap());
    let state = a.state().unwrap();
    let start = a.take_outgoing(256 * 1024).unwrap();
    let b = Arc::new(DocModel::open(&state, 2).unwrap());
    let _ = start;
    a.replace(0, 0, "Привет").unwrap();
    a.set_mark(0, 3, &Mark::Bold, true).unwrap();
    a.replace(6, 6, ", мир").unwrap();
    let out = a.take_outgoing(256 * 1024).unwrap();
    assert_eq!(out.len(), 1);
    let rec = &out[0];
    let changes = describe(&rec.changes).unwrap();
    assert!(changes.iter().all(|c| c.peer == 1));
    let mut at = rec.n;
    let mut sorted = changes.clone();
    sorted.sort_by_key(|c| c.start);
    for c in &sorted {
        assert_eq!(c.start, at);
        at += c.len;
    }
    assert_eq!(at, rec.n + rec.len as u64);
    let mut engine = LoroEngine::new(b.clone());
    for c in &changes {
        for d in &c.deps {
            assert!(d.peer == 1 && d.counter >= rec.n || engine.contains(*d), "deps known or inside the record");
        }
    }
    engine.apply(&rec.changes).unwrap();
    assert_eq!(b.plain_text(), a.plain_text());
    // Nothing more to send; small limits split records at change boundaries.
    assert!(a.take_outgoing(256 * 1024).unwrap().is_empty());
    for i in 0..20 {
        a.replace(0, 0, &format!("{i}")).unwrap();
    }
    let small = a.take_outgoing(300).unwrap();
    assert!(small.len() > 1);
    let mut next = small[0].n;
    for r in &small {
        assert_eq!(r.n, next);
        next += r.len as u64;
        engine.apply(&r.changes).unwrap();
    }
    assert_eq!(b.plain_text(), a.plain_text());
    // The snapshot's version without loading it.
    let version = zeyt_doc_model::engine::state_version(&a.state().unwrap()).unwrap();
    assert!(version.contains(&(1, next)));
}

#[test]
fn a_record_with_a_gap_is_seen_before_applying() {
    let a = DocModel::create(1).unwrap();
    for w in ["один ", "два ", "три "] {
        a.replace(0, 0, w).unwrap();
        a.set_mark(0, 2, &Mark::Italic, true).unwrap();
    }
    let rec = a.take_outgoing(256 * 1024).unwrap().remove(0);
    let mut json: serde_json::Value = serde_json::from_slice(&rec.changes[3..]).unwrap();
    let changes = json["changes"].as_array_mut().unwrap();
    if changes.len() >= 2 {
        // A whole change left out: the others no longer follow each other.
        changes.remove(1);
        let gapped = wrap(&json);
        let info = describe(&gapped).unwrap();
        let mut sorted = info.clone();
        sorted.sort_by_key(|c| c.start);
        let contiguous = sorted.windows(2).all(|w| w[0].start + w[0].len == w[1].start);
        assert!(!contiguous, "the gap is visible: {info:?}");
    } else {
        // Loro joined the edits into one change: an op left out of its middle is refused.
        let ops = changes[0]["ops"].as_array_mut().unwrap();
        assert!(ops.len() >= 3, "several ops");
        ops.remove(1);
        assert!(describe(&wrap(&json)).is_err());
    }
    // Unknown JSON, a foreign schema, ops with holes: refused.
    assert!(describe(b"{}").is_err());
    let mut holed: serde_json::Value = serde_json::from_slice(&rec.changes[3..]).unwrap();
    if let Some(op) = holed["changes"][0]["ops"].get_mut(0) {
        op["counter"] = serde_json::json!(1000);
    }
    assert!(describe(&wrap(&holed)).is_err());
}

#[test]
fn snapshots_are_verified_by_changes_and_state() {
    let a = DocModel::create(1).unwrap();
    a.replace(0, 0, "текст для проверки").unwrap();
    let mine = replica(&a, 5);
    assert!(mine.verify(&a.state().unwrap()).unwrap().ok());
    let other = replica(&a, 9);
    other.replace(0, 0, "лишнее").unwrap();
    assert!(!mine.verify(&other.state().unwrap()).unwrap().same_version);
    let x = replica(&a, 42);
    let y = replica(&a, 42);
    x.replace(0, 0, "один").unwrap();
    y.replace(0, 0, "два!").unwrap();
    assert!(!x.verify(&y.state().unwrap()).unwrap().same_history);
}

/// Random edits by three replicas, synced in random pairs; each replica's platform follows only the events.
fn fuzz_round(seed: u64, steps: usize) {
    let mut x = seed.max(1);
    let mut rnd = |n: u64| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        if n == 0 { 0 } else { x % n }
    };
    let first = DocModel::create(1).unwrap();
    let models: Vec<DocModel> = (0..3).map(|i| if i == 0 { replica(&first, 1) } else { replica(&first, 1 + i) }).collect();
    let mut mirrors: Vec<Mirror> = models.iter().map(Mirror::of).collect();
    for _ in 0..steps {
        let i = rnd(3) as usize;
        let m = &models[i];
        let len = m.len_utf16();
        let pos = rnd(len as u64) as u32;
        let r = match rnd(14) {
            0..=3 => m.replace(pos, pos, ["a", "бв", "\n", "x y", "😀"][rnd(5) as usize]),
            4 => m.replace(pos, (pos + 1 + rnd(4) as u32).min(len), ""),
            5 => {
                let marks = [
                    Mark::Bold,
                    Mark::Italic,
                    Mark::Link("https://u".into()),
                    Mark::Underline,
                    Mark::Strike,
                    Mark::Font([Font::System, Font::Serif, Font::Mono][rnd(3) as usize]),
                    Mark::Color(Palette::ALL[rnd(9) as usize]),
                    Mark::Highlight(Palette::ALL[rnd(9) as usize]),
                ];
                m.set_mark(pos, (pos + 1 + rnd(5) as u32).min(len), &marks[rnd(8) as usize], rnd(4) > 0)
            }
            6 => match rnd(5) {
                0 => m.set_align(pos, pos, [Align::Left, Align::Center, Align::Right, Align::Justify][rnd(4) as usize]),
                1 => m.restart_list(pos).or(Ok(())),
                2 => m.continue_list(pos).or(Ok(())),
                _ => m.set_block(pos, pos, Block { kind: [BlockKind::Heading(1), BlockKind::Bullet, BlockKind::Paragraph, BlockKind::Quote, BlockKind::Code][rnd(5) as usize], depth: rnd(3) as u8 }),
            },
            7 => {
                let start = m.runs().iter().scan(0u32, |at, r| {
                    let here = *at;
                    *at += r.text.encode_utf16().count() as u32;
                    Some((here, r.attrs.block.is_some()))
                }).filter(|(_, nl)| *nl).map(|(at, _)| at + 1).find(|&at| at <= pos).unwrap_or(0);
                m.insert_table(start, 1 + rnd(3) as u32, 1 + rnd(3) as u32).map(|_| ())
            }
            8 => {
                let tables: Vec<String> = m.runs().iter().filter_map(|r| match &r.attrs.object { Some(Object::Table(id)) => Some(id.clone()), _ => None }).collect();
                match tables.first().and_then(|id| m.table(id)) {
                    Some(t) => match rnd(4) {
                        0 => {
                            let (r, c) = (rnd(t.rows as u64) as u32, rnd(t.cols as u64) as u32);
                            let out = m.cell_replace(&t.id, r, c, 0, 0, "k");
                            if out.is_err() && std::env::var("FUZZ_LOG").is_ok() {
                                eprintln!("cell ({r},{c}) of {}x{} now {:?}: {out:?}", t.rows, t.cols, m.table(&t.id).map(|x| (x.rows, x.cols)));
                            }
                            out
                        }
                        1 => m.table_edit(&t.id, TableEdit::InsertRow { at: rnd(t.rows as u64 + 1) as u32 }),
                        2 => m.table_edit(&t.id, TableEdit::DeleteCol { at: rnd(t.cols as u64) as u32 }),
                        _ => {
                            let (r0, c0) = (rnd(t.rows as u64) as u32, rnd(t.cols as u64) as u32);
                            m.table_edit(&t.id, TableEdit::Merge { r0, c0, r1: r0 + rnd((t.rows - r0) as u64) as u32, c1: c0 + rnd((t.cols - c0) as u64) as u32 })
                        }
                    },
                    None => Ok(()),
                }
            }
            9 => m.add_anchor(pos, (pos + 1 + rnd(5) as u32).min(len), &(rnd(u64::MAX) as u128 * 0x9E37_79B9_7F4A_7C15).to_le_bytes()).map(|_| ()),
            10 => m.undo().map(|_| ()),
            11 => m.redo().map(|_| ()),
            _ => {
                let j = (i + 1 + rnd(2) as usize) % 3;
                sync(&models[i], &models[j]);
                mirrors[j].apply(&models[j]);
                Ok(())
            }
        };
        if let Err(e) = r {
            assert!(
                matches!(e, ModelError::InsideCharacter(_) | ModelError::Invalid(_) | ModelError::OutOfRange(_) | ModelError::NoSuchObject(_)),
                "seed {seed}: {e:?}"
            );
        }
        mirrors[i].apply(m);
    }
    for _ in 0..2 {
        sync(&models[0], &models[1]);
        sync(&models[1], &models[2]);
        sync(&models[0], &models[2]);
    }
    for (m, mirror) in models.iter().zip(mirrors.iter_mut()) {
        mirror.apply(m);
        assert!(m.plain_text().ends_with('\n'), "seed {seed}");
        for run in m.runs() {
            if let Some(Object::Table(id)) = &run.attrs.object {
                let t = m.table(id).unwrap();
                assert_eq!(t.cells.iter().map(|c| c.row_span * c.col_span).sum::<u32>(), t.rows * t.cols, "seed {seed}");
            }
        }
    }
    same(&[&models[0], &models[1], &models[2]]);
}

#[test]
fn fuzz_three_replicas() {
    let rounds: u64 = std::env::var("FUZZ_ROUNDS").ok().and_then(|s| s.parse().ok()).unwrap_or(100);
    let from: u64 = std::env::var("FUZZ_FROM").ok().and_then(|s| s.parse().ok()).unwrap_or(1);
    for seed in from..from + rounds {
        fuzz_round(seed, 150);
    }
}

/// Delivers every record `log` has to `engine`, as the checks would: whatever order, a record whose dependency has
/// not come waits; any other refusal of an honest record is a failure.
fn deliver_all(engine: &mut LoroEngine, log: &[Vec<u8>], done: &mut Vec<bool>, seed: u64) {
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
                Err(e) if e.0 == "unknown dependency" => {}
                Err(e) if e.0 == "pending" => {}
                Err(e) => panic!("seed {seed}: an honest record refused: {e:?}"),
            }
        }
        if !progress {
            break;
        }
    }
}

/// Three replicas edit at random and exchange their records through the engine's checks only:
/// every honest deletion, backspace, undo and move passes, and all converge.
fn fuzz_records_round(seed: u64, steps: usize) {
    let mut x = seed.max(1);
    let mut rnd = |n: u64| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        if n == 0 { 0 } else { x % n }
    };
    let first = DocModel::create(1).unwrap();
    let base = first.take_outgoing(MAX_CHANGES).unwrap().into_iter().map(|r| r.changes).collect::<Vec<_>>();
    let models: Vec<Arc<DocModel>> = (0..3).map(|i| Arc::new(DocModel::open(&first.state().unwrap(), 2 + i).unwrap())).collect();
    let mut engines: Vec<LoroEngine> = models.iter().map(|m| LoroEngine::new(m.clone())).collect();
    let mut log: Vec<Vec<u8>> = base;
    let mut done: Vec<Vec<bool>> = vec![vec![true; log.len()]; 3];
    let mut versions: Vec<Vec<zeyt_doc_model::Version>> = vec![Vec::new(); 3];
    for _ in 0..steps {
        let i = rnd(3) as usize;
        let m = &models[i];
        if rnd(5) == 0 {
            versions[i].push(m.version_now());
        }
        let len = m.len_utf16();
        let pos = rnd(len as u64) as u32;
        let _ = match rnd(10) {
            0..=2 => m.replace(pos, pos, ["a", "бв", "\n", "😀"][rnd(4) as usize]),
            3 | 4 => {
                // Backspaces one after another: Loro joins them into one deletion going back.
                let n = 1 + rnd(3) as u32;
                let mut r = Ok(());
                for k in 0..n {
                    let at = pos.saturating_sub(k);
                    if at + 1 < m.len_utf16() {
                        r = m.replace(at, at + 1, "");
                    }
                }
                r
            }
            5 => m.replace(pos, (pos + 2 + rnd(4) as u32).min(len), ""),
            6 => m.set_mark(pos, (pos + 1 + rnd(5) as u32).min(len), &[Mark::Bold, Mark::Underline, Mark::Color(Palette::Red)][rnd(3) as usize], rnd(3) > 0),
            7 => match rnd(5) {
                0 => m.insert_divider(pos),
                1 => m.set_block(pos, pos, Block { kind: [BlockKind::Numbered, BlockKind::Bullet][rnd(2) as usize], depth: rnd(2) as u8 }),
                2 => m.restart_list(pos).or(Ok(())),
                _ => m.set_align(pos, pos, [Align::Center, Align::Left][rnd(2) as usize]),
            },
            8 => match rnd(4) {
                0 => {
                    // «Восстановить эту версию»: one this replica saw before.
                    let v = versions[i].get(rnd(versions[i].len() as u64) as usize).cloned();
                    v.map_or(Ok(()), |v| m.restore_version(&v))
                }
                _ => m.undo().map(|_| ()),
            },
            _ => {
                let j = (i + 1 + rnd(2) as usize) % 3;
                for (k, mm) in models.iter().enumerate() {
                    log.extend(mm.take_outgoing(MAX_CHANGES).unwrap().into_iter().map(|r| r.changes));
                    let _ = k;
                }
                deliver_all(&mut engines[j], &log, &mut done[j], seed);
                Ok(())
            }
        };
    }
    for mm in &models {
        log.extend(mm.take_outgoing(MAX_CHANGES).unwrap().into_iter().map(|r| r.changes));
    }
    for j in 0..3 {
        deliver_all(&mut engines[j], &log, &mut done[j], seed);
    }
    assert!(done.iter().all(|d| d.iter().all(|x| *x)), "seed {seed}: every record delivered");
    same(&[&models[0], &models[1], &models[2]]);
}

#[test]
fn fuzz_records_through_the_checks() {
    let rounds: u64 = std::env::var("FUZZ_ROUNDS").ok().and_then(|s| s.parse().ok()).unwrap_or(60);
    let from: u64 = std::env::var("FUZZ_FROM").ok().and_then(|s| s.parse().ok()).unwrap_or(1);
    for seed in from..from + rounds {
        fuzz_records_round(seed, 150);
    }
}

#[test]
fn a_title_comes_from_the_first_line_of_text() {
    let a = DocModel::create(1).unwrap();
    assert_eq!(a.title_candidate(), None, "an empty document");
    a.replace(0, 0, "\n   \n").unwrap();
    assert_eq!(a.title_candidate(), None, "only empty lines");
    // A table first: its object is not text; the line after it is the title.
    a.insert_table(0, 2, 2).unwrap();
    let end = a.plain_text().encode_utf16().count() as u32;
    a.replace(end, end, "  План\tна декабрь  \nвторая строка").unwrap();
    assert_eq!(a.title_candidate().as_deref(), Some("План на декабрь"), "a tab is a space");
    // Cut at 80 graphemes, never inside one: a flag is two code points, an «й» may be two.
    let b = DocModel::create(2).unwrap();
    let long = format!("{}🇰🇿й\u{0306}", "а".repeat(79));
    b.replace(0, 0, &long).unwrap();
    let title = b.title_candidate().unwrap();
    assert!(title.ends_with("🇰🇿"), "{title}");
    assert_eq!(title.chars().count(), 81, "79 letters and the flag's two code points");
}

/// «Сохранить копию» and an import become a new document through `create_from`: all of the state is the creator's
/// first edits, and a co-author who joins from those records alone reads the same document.
#[test]
fn a_copy_is_a_new_document_written_by_its_creator() {
    let a = DocModel::create(1).unwrap();
    a.replace(0, 0, "Отчёт за ноябрь\nтекст").unwrap();
    a.insert_table(0, 2, 2).unwrap();
    let b = replica(&a, 2);
    b.replace(0, 0, "Черновик: ").unwrap();
    b.set_mark(0, 8, &Mark::Bold, true).unwrap();
    sync(&a, &b);
    let view = a.open_version(&a.version_now()).unwrap();
    let copy = DocModel::create_from(&view.save_copy(9).unwrap(), 9).unwrap();
    assert_eq!(copy.plain_text(), a.plain_text());
    let first = copy.take_outgoing(MAX_CHANGES).unwrap();
    assert!(!first.is_empty() && first[0].n == 0 && first.iter().all(|r| r.peer == 9), "the creator's, from 0");
    assert!(copy.take_outgoing(MAX_CHANGES).unwrap().is_empty());
    let reader = Arc::new(DocModel::join(10).unwrap());
    let mut engine = LoroEngine::new(reader.clone());
    for r in &first {
        engine.apply(&r.changes).unwrap();
    }
    assert_eq!(reader.plain_text(), a.plain_text());
    assert_eq!(reader.runs(), a.runs(), "the formatting too, written by the copy's creator alone");
    assert!(reader.version_now().iter().all(|(peer, _)| *peer == 9), "no history or authors of the original");
    // Opened as an existing document, nothing would go out; a state of two writers is not a new document.
    assert!(DocModel::open(&view.save_copy(9).unwrap(), 9).unwrap().take_outgoing(MAX_CHANGES).unwrap().is_empty());
    assert!(matches!(DocModel::create_from(&a.state().unwrap(), 1), Err(ModelError::Invalid(_))));
}

/// «Найти и заменить» and «Статистика» in UTF-16 positions: case, whole words, objects never inside a match, one undo
/// step for «Заменить все».
#[test]
fn find_replace_and_count() {
    use zeyt_doc_model::{FindOptions, Found};
    let text = |f: &Found| match f {
        Found::Text { from, to } => (*from, *to),
        other => panic!("{other:?}"),
    };
    let a = DocModel::create(1).unwrap();
    a.replace(0, 0, "План 🙂 плана, Планы и план.\nВторой план, ёлка и елка").unwrap();
    let any = FindOptions::default();
    let found = a.find("план", any);
    assert_eq!(found.len(), 5, "{found:?}");
    let utf16: Vec<u16> = a.plain_text().encode_utf16().collect();
    for f in &found {
        let (from, to) = text(f);
        assert_eq!(String::from_utf16(&utf16[from as usize..to as usize]).unwrap().to_lowercase(), "план");
    }
    assert_eq!(text(&found[1]).0, 8, "after the emoji's two UTF-16 units");
    assert_eq!(a.find("план", FindOptions { case_sensitive: true, ..any }).len(), 3);
    assert_eq!(a.find("план", FindOptions { whole_word: true, ..any }).len(), 3, "not «плана», «Планы»");
    assert_eq!(a.find("елка", any).len(), 2, "«е» and «ё» are one letter");
    assert_eq!(a.find("Ёлка", any).len(), 2);
    assert!(a.find("", any).is_empty());
    assert!(a.find("план.\nВторой", any).is_empty(), "never across a paragraph");
    // A table's cells and a picture's caption, where they stand, with their address.
    let t = a.insert_table(0, 2, 2).unwrap();
    a.cell_replace(&t, 1, 0, 0, 0, "план на декабрь").unwrap();
    let image = ImageRef { blob: "local:1".into(), mime: "image/png".into(), width: 1, height: 1, alt: "схема плана".into() };
    let end = a.plain_text().encode_utf16().count() as u32 - 1;
    a.replace(end, end, "\n").unwrap();
    let pic = a.insert_image(end + 1, &image).unwrap();
    let all = a.find("план", any);
    assert_eq!(all.len(), 7, "{all:?}");
    assert_eq!(all[0], Found::Cell { table: t.clone(), row: 1, col: 0, from: 0, to: 4 }, "the table comes first");
    assert_eq!(all.last().unwrap(), &Found::Caption { image: pic.clone(), from: 6, to: 10 });
    let count = a.word_count();
    assert_eq!(count.paragraphs, 2, "{count:?}");
    assert!(a.editable());
    // Replace all: text, cells and captions, one step back undoes them all.
    let before = (a.plain_text(), a.table(&t).unwrap(), a.image(&pic).unwrap());
    assert_eq!(a.replace_all("план", "проект", FindOptions { whole_word: true, ..any }).unwrap(), 4, "three in the text, one in a cell");
    assert!(a.plain_text().contains("проект 🙂 плана, Планы и проект."), "{}", a.plain_text());
    assert_eq!(a.image(&pic).unwrap().image.alt, "схема плана", "«плана» is not the whole word");
    assert_eq!(a.find("проект", any).iter().filter(|f| matches!(f, Found::Cell { .. })).count(), 1);
    assert!(a.undo().unwrap());
    assert_eq!((a.plain_text(), a.table(&t).unwrap(), a.image(&pic).unwrap()), before);
}
