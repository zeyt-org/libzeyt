// SPDX-License-Identifier: Apache-2.0
//! The formatting of the first version: underline, strikethrough, three typefaces, the palette's colours
//! for text and highlight, quotes, alignment; through `.docx` both ways; anchors named by their thread.
#![allow(clippy::unwrap_used)]

use std::collections::HashMap;
use zeyt_doc_model::docx::{self, Simplified};
use zeyt_doc_model::{Align, Attrs, Block, BlockKind, DocModel, Font, Mark, Palette, anchor_id};

fn attrs_at(m: &DocModel, pos: u32) -> Attrs {
    m.runs_in(pos, pos + 1).unwrap().remove(0).attrs
}

#[test]
fn marks_grow_like_bold_and_clear() {
    let m = DocModel::create(1).unwrap();
    m.replace(0, 0, "abcdef").unwrap();
    for mark in [Mark::Underline, Mark::Strike, Mark::Font(Font::Serif), Mark::Color(Palette::Blue), Mark::Highlight(Palette::Yellow)] {
        m.set_mark(0, 3, &mark, true).unwrap();
    }
    let a = attrs_at(&m, 1);
    assert!(a.underline && a.strike);
    assert_eq!((a.font, a.color, a.highlight), (Font::Serif, Some(Palette::Blue), Some(Palette::Yellow)));
    assert_eq!(attrs_at(&m, 4), Attrs { block: None, ..Attrs::default() });
    // Typed right after, the text takes them, as after bold.
    m.replace(3, 3, "X").unwrap();
    let x = attrs_at(&m, 3);
    assert!(x.underline && x.strike && x.font == Font::Serif && x.color == Some(Palette::Blue));
    // Cleared: off, and a system typeface.
    m.set_mark(0, 4, &Mark::Font(Font::System), true).unwrap();
    m.set_mark(0, 4, &Mark::Color(Palette::Red), false).unwrap();
    m.set_mark(0, 4, &Mark::Underline, false).unwrap();
    let a = attrs_at(&m, 1);
    assert_eq!((a.font, a.color, a.underline, a.strike), (Font::System, None, false, true));
}

#[test]
fn quotes_and_alignment_live_on_the_paragraph_mark() {
    let m = DocModel::create(1).unwrap();
    m.replace(0, 0, "один\nдва").unwrap();
    m.set_block(0, 0, Block { kind: BlockKind::Quote, depth: 0 }).unwrap();
    m.set_align(0, 8, Align::Center).unwrap();
    m.set_align(5, 5, Align::Justify).unwrap();
    let marks: Vec<(Option<Block>, Option<Align>)> =
        m.runs().into_iter().filter(|r| r.attrs.block.is_some()).map(|r| (r.attrs.block, r.attrs.align)).collect();
    assert_eq!(marks[0], (Some(Block { kind: BlockKind::Quote, depth: 0 }), Some(Align::Center)));
    assert_eq!(marks[1].1, Some(Align::Justify));
    // The kind changes, the alignment stays.
    m.set_block(0, 0, Block::PARAGRAPH).unwrap();
    assert_eq!(m.runs().into_iter().find(|r| r.attrs.block.is_some()).unwrap().attrs.align, Some(Align::Center));
}

#[test]
fn an_anchor_is_named_by_its_thread() {
    let m = DocModel::create(1).unwrap();
    m.replace(0, 0, "комментарий").unwrap();
    let thread = [0xAB; 16];
    let id = m.add_anchor(0, 5, &thread).unwrap();
    assert_eq!(id, "ab".repeat(16));
    assert_eq!(id, anchor_id(&thread));
    assert_eq!(m.anchors()[0].id, id);
}

#[test]
fn formatting_goes_through_docx_exactly() {
    let m = DocModel::create(1).unwrap();
    m.replace(0, 0, "Цитата\nТекст по центру и цвет").unwrap();
    m.set_block(0, 0, Block { kind: BlockKind::Quote, depth: 0 }).unwrap();
    m.set_align(8, 8, Align::Center).unwrap();
    m.set_mark(7, 12, &Mark::Underline, true).unwrap();
    m.set_mark(13, 16, &Mark::Strike, true).unwrap();
    m.set_mark(17, 20, &Mark::Font(Font::Mono), true).unwrap();
    m.set_mark(21, 25, &Mark::Color(Palette::Green), true).unwrap();
    m.set_mark(21, 25, &Mark::Highlight(Palette::Pink), true).unwrap();
    m.set_mark(0, 6, &Mark::Font(Font::Serif), true).unwrap();
    let (bytes, lost) = docx::export(&m, &HashMap::new(), &[]).unwrap();
    assert!(lost.is_empty(), "{lost:?}");
    let back = docx::import(bytes, 2).unwrap();
    assert!(back.simplified.is_empty(), "{:?}", back.simplified);
    let b = DocModel::open(&back.state, 2).unwrap();
    assert_eq!(b.plain_text(), m.plain_text());
    let strip = |runs: Vec<zeyt_doc_model::Run>| -> Vec<(String, Attrs)> { runs.into_iter().map(|r| (r.text, r.attrs)).collect() };
    assert_eq!(strip(b.runs()), strip(m.runs()));
}

#[test]
fn foreign_formatting_maps_to_the_nearest_and_says_so() {
    use docx_rs::{AlignmentType, Docx, Paragraph, Run, RunFonts};
    let file = Docx::new()
        .add_paragraph(Paragraph::new().style("IntenseQuote").align(AlignmentType::Both).add_run(Run::new().add_text("q")))
        .add_paragraph(
            Paragraph::new()
                .add_run(Run::new().add_text("red").color("FF0000"))
                .add_run(Run::new().add_text("marker").highlight("yellow"))
                .add_run(Run::new().add_text("georgia").fonts(RunFonts::new().ascii("Georgia")))
                .add_run(Run::new().add_text("double").underline("double"))
                .add_run(Run::new().add_text("plain").fonts(RunFonts::new().ascii("Calibri"))),
        );
    let mut out = std::io::Cursor::new(Vec::new());
    file.build().pack(&mut out).unwrap();
    let back = docx::import(out.into_inner(), 3).unwrap();
    assert!(back.simplified.contains(&Simplified::TextFormatting));
    let b = DocModel::open(&back.state, 3).unwrap();
    let find = |t: &str| b.runs().into_iter().find(|r| r.text.contains(t)).unwrap().attrs;
    assert_eq!(find("red").color, Some(Palette::Red));
    assert_eq!(find("marker").highlight, Some(Palette::Yellow));
    assert_eq!(find("georgia").font, Font::Serif);
    assert!(find("double").underline);
    assert_eq!(find("plain").font, Font::System);
    let first = b.runs().into_iter().find(|r| r.attrs.block.is_some()).unwrap().attrs;
    assert_eq!((first.block.unwrap().kind, first.align), (BlockKind::Quote, Some(Align::Justify)));
}

#[test]
fn code_and_dividers_go_through_docx() {
    let m = DocModel::create(1).unwrap();
    m.replace(0, 0, "до\nfn main() {}\nпосле").unwrap();
    m.set_block(3, 3, Block { kind: BlockKind::Code, depth: 0 }).unwrap();
    m.insert_divider(17).unwrap();
    let kinds = |m: &DocModel| -> Vec<String> {
        m.runs().into_iter().map(|r| match (&r.attrs.object, r.attrs.block) {
            (Some(zeyt_doc_model::Object::Divider), _) => "—".to_string(),
            (_, Some(b)) => format!("{:?}", b.kind),
            _ => r.text,
        }).collect()
    };
    assert_eq!(kinds(&m), ["до", "Paragraph", "fn main() {}", "Code", "—", "Paragraph", "после", "Paragraph"]);
    let (bytes, lost) = docx::export(&m, &HashMap::new(), &[]).unwrap();
    assert!(lost.is_empty(), "{lost:?}");
    let back = docx::import(bytes, 2).unwrap();
    assert!(back.simplified.is_empty(), "{:?}", back.simplified);
    let b = DocModel::open(&back.state, 2).unwrap();
    assert_eq!(kinds(&b), kinds(&m));
}

/// The file colours keep what the design notes says: text at least 4.5:1 on white and on its own colour's highlight.
#[test]
fn the_palette_keeps_its_contrast() {
    let lum = |hex: &str| {
        let c = |i: usize| {
            let v = f64::from(u8::from_str_radix(&hex[i..i + 2], 16).unwrap()) / 255.0;
            if v <= 0.03928 { v / 12.92 } else { ((v + 0.055) / 1.055).powf(2.4) }
        };
        0.2126 * c(0) + 0.7152 * c(2) + 0.0722 * c(4)
    };
    let contrast = |a: &str, b: &str| {
        let (x, y) = (lum(a), lum(b));
        (x.max(y) + 0.05) / (x.min(y) + 0.05)
    };
    for p in Palette::ALL {
        assert!(contrast(p.text_rgb(), "FFFFFF") >= 4.5, "{p:?} on white");
        assert!(contrast(p.text_rgb(), p.highlight_rgb()) >= 4.5, "{p:?} on its highlight");
    }
}

/// a picture goes across the text's width — a paragraph of its own wherever it is inserted.
#[test]
fn a_picture_is_always_a_paragraph_of_its_own() {
    use zeyt_doc_model::{ImageRef, Object};
    let pic = || ImageRef { blob: "b".into(), mime: "image/png".into(), width: 1, height: 1, alt: String::new() };
    let paragraphs = |m: &DocModel| -> Vec<String> {
        let mut out = Vec::new();
        let mut cur = String::new();
        for r in m.runs() {
            match (&r.attrs.object, r.attrs.block) {
                (Some(Object::Image(_)), _) => cur.push_str("[pic]"),
                (_, Some(b)) => out.push(format!("{}:{:?}", std::mem::take(&mut cur), b.kind)),
                _ => cur.push_str(&r.text),
            }
        }
        out
    };
    for (at, expected) in [
        (0u32, vec!["[pic]:Paragraph", "абв:Heading(1)", ":Paragraph"]),
        (1, vec!["а:Heading(1)", "[pic]:Paragraph", "бв:Heading(1)", ":Paragraph"]),
        (3, vec!["абв:Heading(1)", "[pic]:Paragraph", ":Paragraph"]),
        (4, vec!["абв:Heading(1)", "[pic]:Paragraph"]),
    ] {
        let m = DocModel::create(1).unwrap();
        m.replace(0, 0, "абв\n").unwrap();
        m.set_block(0, 0, Block { kind: BlockKind::Heading(1), depth: 0 }).unwrap();
        m.insert_image(at, &pic()).unwrap();
        assert_eq!(paragraphs(&m), expected, "at {at}");
    }
    // Inside a list: an attachment, the count goes on.
    let m = DocModel::create(1).unwrap();
    m.replace(0, 0, "раз\nдва").unwrap();
    m.set_block(0, 4, Block { kind: BlockKind::Numbered, depth: 0 }).unwrap();
    m.insert_image(2, &pic()).unwrap();
    let numbers: Vec<u32> = m.list_numbers().into_iter().map(|(_, n)| n).collect();
    assert_eq!(numbers, [1, 2, 3], "«ра», picture, «з», «два»: the split item counts twice");
    let lists: Vec<Option<String>> = m.runs().into_iter().filter(|r| r.attrs.block.is_some()).map(|r| r.attrs.list).collect();
    assert!(lists[..4].iter().all(|l| l.is_some() && *l == lists[0]));
}
