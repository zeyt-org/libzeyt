// SPDX-License-Identifier: Apache-2.0
//! Lists by id: numbering through pictures and tables, levels, what breaks a list, restart and
//! continue, pasting, concurrent restarts, .docx.
#![allow(clippy::unwrap_used)]

use std::collections::HashMap;
use zeyt_doc_model::docx;
use zeyt_doc_model::{Block, BlockKind, DocModel, ImageRef};

fn numbered(depth: u8) -> Block {
    Block { kind: BlockKind::Numbered, depth }
}

/// A document of paragraphs `lines`, each made numbered at its level, or plain with `None`.
fn doc(lines: &[(&str, Option<u8>)]) -> DocModel {
    let m = DocModel::create(1).unwrap();
    let text: Vec<&str> = lines.iter().map(|l| l.0).collect();
    m.replace(0, 0, &text.join("\n")).unwrap();
    let mut at = 0u32;
    for (line, level) in lines {
        if let Some(d) = level {
            m.set_block(at, at, numbered(*d)).unwrap();
        }
        at += line.encode_utf16().count() as u32 + 1;
    }
    m
}

fn numbers(m: &DocModel) -> Vec<u32> {
    m.list_numbers().into_iter().map(|(_, n)| n).collect()
}

fn lists(m: &DocModel) -> Vec<Option<String>> {
    m.runs().into_iter().filter(|r| r.attrs.block.is_some()).map(|r| r.attrs.list).collect()
}

fn picture() -> ImageRef {
    ImageRef { blob: "b".into(), mime: "image/png".into(), width: 10, height: 10, alt: String::new() }
}

#[test]
fn a_picture_or_a_table_inside_a_list_keeps_the_count() {
    let m = doc(&[("раз", Some(0)), ("два", Some(0)), ("", Some(0)), ("три", Some(0))]);
    // The empty item takes a picture: an attachment of the list, no number of its own.
    m.insert_image(8, &picture()).unwrap();
    let marks = lists(&m);
    assert!(marks[0].is_some() && marks[..4].iter().all(|l| *l == marks[0]));
    assert_eq!(numbers(&m), [1, 2, 3], "1, 2, picture, 3");
    // A table after an item is an attachment too.
    m.insert_table(4, 2, 2).unwrap();
    assert_eq!(numbers(&m), [1, 2, 3]);
}

#[test]
fn a_level_starts_again_under_every_item_of_a_lower_level() {
    let m = doc(&[("Раз", Some(0)), ("а", Some(1)), ("б", Some(1)), ("Два", Some(0)), ("а", Some(1))]);
    assert_eq!(numbers(&m), [1, 1, 2, 2, 1], "1. а б 2. а — not в");
}

#[test]
fn a_plain_paragraph_or_a_divider_breaks_a_list() {
    let m = doc(&[("раз", Some(0)), ("два", Some(0)), ("текст", None), ("снова", Some(0))]);
    assert_eq!(numbers(&m), [1, 2, 1]);
    let marks = lists(&m);
    assert_ne!(marks[0], marks[3]);
    let d = doc(&[("раз", Some(0)), ("после", None)]);
    d.insert_divider(4).unwrap();
    d.set_block(6, 6, numbered(0)).unwrap();
    assert_eq!(numbers(&d), [1, 1], "a divider breaks it too");
}

#[test]
fn restart_and_continue() {
    let m = doc(&[("раз", Some(0)), ("два", Some(0)), ("три", Some(0)), ("четыре", Some(0))]);
    m.restart_list(8).unwrap();
    assert_eq!(numbers(&m), [1, 2, 1, 2], "«Начать заново с 1» on the third");
    m.continue_list(8).unwrap();
    assert_eq!(numbers(&m), [1, 2, 3, 4], "«Продолжить нумерацию»");
    assert!(m.restart_list(0).is_ok());
    let plain = doc(&[("текст", None)]);
    assert!(plain.restart_list(0).is_err());
}

#[test]
fn pasting_inside_a_list_continues_it_and_outside_starts_a_new_one() {
    let m = doc(&[("раз", Some(0)), ("два", Some(0))]);
    // Inside an item: the pasted paragraphs are items of the same list.
    m.replace(3, 3, "\nвставка\nещё").unwrap();
    assert_eq!(numbers(&m), [1, 2, 3, 4]);
    // Right after the list, outside it: setBlock, then restartList on the first pasted item.
    let end = m.len_utf16() - 1;
    m.replace(end, end, "\nчужой\nсписок").unwrap();
    let first = end + 1;
    m.set_block(first, m.len_utf16() - 1, Block::PARAGRAPH).unwrap();
    m.set_block(first, m.len_utf16() - 1, numbered(0)).unwrap();
    m.restart_list(first).unwrap();
    assert_eq!(numbers(&m), [1, 2, 3, 4, 1, 2], "the pasted list does not stick to the one above");
    let marks = lists(&m);
    assert_eq!(marks[4], marks[5]);
    assert_ne!(marks[3], marks[4]);
}

#[test]
fn two_restarts_at_once_end_the_same_everywhere() {
    let a = doc(&[("раз", Some(0)), ("два", Some(0)), ("три", Some(0)), ("четыре", Some(0))]);
    let b = DocModel::open(&a.state().unwrap(), 2).unwrap();
    let c = DocModel::open(&a.state().unwrap(), 3).unwrap();
    a.restart_list(8).unwrap();
    b.restart_list(8).unwrap();
    for (x, y) in [(&a, &b), (&b, &c), (&a, &c)] {
        let to_y = x.updates_since(&y.version()).unwrap();
        let to_x = y.updates_since(&x.version()).unwrap();
        y.import_raw(&to_y).unwrap();
        x.import_raw(&to_x).unwrap();
    }
    assert_eq!(lists(&a), lists(&b));
    assert_eq!(lists(&a), lists(&c));
    let marks = lists(&a);
    assert_eq!(marks[2], marks[3], "one id over the whole restarted series");
    assert_eq!(numbers(&a), [1, 2, 1, 2]);
}

#[test]
fn lists_go_through_docx_as_num_ids() {
    let m = doc(&[("раз", Some(0)), ("два", Some(0)), ("", Some(0)), ("три", Some(0)), ("текст", None), ("новый", Some(0))]);
    m.insert_image(8, &picture()).unwrap();
    let png: Vec<u8> = vec![
        0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 0x0D, b'I', b'H', b'D', b'R', 0, 0, 0, 1, 0, 0, 0, 1, 8, 6,
        0, 0, 0, 0x1F, 0x15, 0xC4, 0x89, 0, 0, 0, 0x0A, b'I', b'D', b'A', b'T', 0x78, 0x9C, 0x63, 0, 1, 0, 0, 5, 0, 1, 0x0D,
        0x0A, 0x2D, 0xB4, 0, 0, 0, 0, b'I', b'E', b'N', b'D', 0xAE, 0x42, 0x60, 0x82,
    ];
    let images: HashMap<String, Vec<u8>> = [("b".to_string(), png)].into();
    let (bytes, _) = docx::export(&m, &images, &[]).unwrap();
    let back = docx::import(bytes, 2).unwrap();
    let b = DocModel::open(&back.state, 2).unwrap();
    assert_eq!(numbers(&b), [1, 2, 3, 1], "one numId over the picture, a new one after the text");
}
