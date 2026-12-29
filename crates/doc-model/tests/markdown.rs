// SPDX-License-Identifier: Apache-2.0
//! `.md` and `.txt` in and out.
#![allow(clippy::unwrap_used)]

use zeyt_doc_model::docx::{DocxError, Simplified};
use zeyt_doc_model::markdown::{export_markdown, export_text, import_markdown, import_text};
use zeyt_doc_model::{Block, BlockKind, DocModel, Font, Mark, Object};

fn open(bytes: &[u8]) -> (DocModel, Vec<Simplified>) {
    let imported = import_markdown(bytes.to_vec(), 7).unwrap();
    (DocModel::open(&imported.state, 7).unwrap(), imported.simplified)
}

/// Paragraphs as (kind, depth, text).
fn shape(m: &DocModel) -> Vec<(BlockKind, u8, String)> {
    let mut out = Vec::new();
    let mut text = String::new();
    for r in m.runs() {
        match (r.attrs.block, &r.attrs.object) {
            (Some(b), _) => out.push((b.kind, b.depth, std::mem::take(&mut text))),
            (None, Some(Object::Divider)) => text.push_str("<hr>"),
            (None, Some(Object::Table(_))) => text.push_str("<table>"),
            _ => text.push_str(&r.text),
        }
    }
    out
}

const SAMPLE: &str = "# Заголовок\n\nТекст с **жирным**, *курсивом*, ~~зачёркнутым~~ и `кодом`, [ссылка](https://zeyt.org).\n\n## Список\n\n1. Раз\n2. Два\n   - вложенный\n3. Три\n\n- [ ] задача\n- [x] сделано\n\n> Цитата\n\n```\nfn main() {}\nlet x = 1;\n```\n\n---\n\n| A | B |\n| --- | --- |\n| 1 | **2** |\n";

#[test]
fn markdown_comes_in_as_the_model_keeps_it() {
    let (m, lost) = open(SAMPLE.as_bytes());
    assert!(lost.is_empty(), "{lost:?}");
    let s = shape(&m);
    let kinds: Vec<BlockKind> = s.iter().map(|x| x.0).collect();
    assert_eq!(kinds[0], BlockKind::Heading(1));
    assert!(s.iter().any(|x| x.0 == BlockKind::Numbered && x.2 == "Два"));
    assert!(s.iter().any(|x| x.0 == BlockKind::Bullet && x.1 == 1 && x.2 == "вложенный"));
    assert!(s.iter().any(|x| x.0 == BlockKind::Task { done: true } && x.2 == "сделано"));
    assert!(s.iter().any(|x| x.0 == BlockKind::Quote && x.2 == "Цитата"));
    assert_eq!(s.iter().filter(|x| x.0 == BlockKind::Code).count(), 2);
    assert!(s.iter().any(|x| x.2 == "<hr>"));
    assert!(s.iter().any(|x| x.2.contains("<table>")));
    let numbers: Vec<u32> = m.list_numbers().into_iter().map(|(_, n)| n).collect();
    assert_eq!(numbers, [1, 2, 3], "the nested bullet does not break the count");
    let runs = m.runs();
    let find = |t: &str| runs.iter().find(|r| r.text.contains(t)).unwrap().attrs.clone();
    assert!(find("жирным").bold && find("курсивом").italic && find("зачёркнутым").strike);
    assert_eq!(find("кодом").font, Font::Mono);
    assert_eq!(find("ссылка").link.as_deref(), Some("https://zeyt.org"));
}

#[test]
fn what_markdown_has_and_the_model_does_not_is_reported() {
    let (_, lost) = open(b"![pic](https://x/y.png)\n\n<div>html</div>\n\n[bad](javascript:alert(1))\n\n#### four\n\ntext[^1]\n\n[^1]: note\n");
    for s in [Simplified::MissingPictures, Simplified::Fields, Simplified::UnsafeLinks, Simplified::ParagraphFormatting, Simplified::Footnotes] {
        assert!(lost.contains(&s), "{s:?} in {lost:?}");
    }
}

#[test]
fn the_model_goes_out_and_comes_back() {
    let (m, _) = open(SAMPLE.as_bytes());
    let (md, lost) = export_markdown(&m);
    assert!(lost.is_empty(), "{lost:?}\n{md}");
    let (b, lost) = open(md.as_bytes());
    assert!(lost.is_empty(), "{lost:?}\n{md}");
    assert_eq!(shape(&b), shape(&m), "{md}");
    // What Markdown cannot say is reported on the way out.
    let c = DocModel::create(1).unwrap();
    c.replace(0, 0, "подчёркнутый").unwrap();
    c.set_mark(0, 5, &Mark::Underline, true).unwrap();
    c.set_align(0, 0, zeyt_doc_model::Align::Center).unwrap();
    let (_, lost) = export_markdown(&c);
    assert!(lost.contains(&Simplified::TextFormatting) && lost.contains(&Simplified::ParagraphFormatting));
}

#[test]
fn special_characters_stay_text() {
    let m = DocModel::create(1).unwrap();
    m.replace(0, 0, "1. не список *и не курсив* # и не заголовок [ни ссылка](x)\n- тоже").unwrap();
    let (md, _) = export_markdown(&m);
    let (b, _) = open(md.as_bytes());
    assert_eq!(b.plain_text(), m.plain_text(), "{md}");
    assert!(shape(&b).iter().all(|x| x.0 == BlockKind::Paragraph));
}

#[test]
fn text_files_in_any_usual_encoding() {
    let utf8 = "Привет\r\nмир\rи\tтаб\u{1}".as_bytes().to_vec();
    let m = DocModel::open(&import_text(utf8, 1).unwrap().state, 1).unwrap();
    assert_eq!(m.plain_text(), "Привет\nмир\nи\tтаб\n");
    let mut bom = vec![0xEF, 0xBB, 0xBF];
    bom.extend("строка".as_bytes());
    assert_eq!(DocModel::open(&import_text(bom, 1).unwrap().state, 1).unwrap().plain_text(), "строка\n");
    let cp1251 = vec![0xCF, 0xF0, 0xE8, 0xE2, 0xE5, 0xF2]; // «Привет» in Windows-1251
    assert_eq!(DocModel::open(&import_text(cp1251, 1).unwrap().state, 1).unwrap().plain_text(), "Привет\n");
    let big = "строка\n".repeat(200_000).into_bytes();
    let m = DocModel::open(&import_text(big, 1).unwrap().state, 1).unwrap();
    assert_eq!(shape(&m).len(), 200_000);
    m.insert_table(0, 2, 2).unwrap();
    m.cell_replace(&m.runs().iter().find_map(|r| match &r.attrs.object { Some(Object::Table(id)) => Some(id.clone()), _ => None }).unwrap(), 0, 1, 0, 0, "b").unwrap();
    assert!(export_text(&m).starts_with("\tb\n\t\n"));
}

#[test]
fn files_past_the_limits_are_refused() {
    assert_eq!(import_markdown(vec![b'a'; zeyt_doc_model::markdown::MAX_TEXT_FILE + 1], 1).unwrap_err(), DocxError::TooLarge);
    assert_eq!(import_text(vec![b'a'; zeyt_doc_model::markdown::MAX_TEXT_FILE + 1], 1).unwrap_err(), DocxError::TooLarge);
    let deep = format!("{}x\n", ">".repeat(500));
    assert_eq!(import_markdown(deep.into_bytes(), 1).unwrap_err(), DocxError::Damaged);
    let brackets = format!("{}x{}\n", "[".repeat(200), "]".repeat(200));
    assert_eq!(import_markdown(brackets.into_bytes(), 1).unwrap_err(), DocxError::Damaged);
    let lists: String = (0..60).map(|i| format!("{}- x\n", "  ".repeat(i))).collect();
    assert!(import_markdown(lists.into_bytes(), 1).is_ok(), "deep but within the limit");
}

#[test]
fn fuzz_markdown() {
    let rounds: u64 = std::env::var("FUZZ_ROUNDS").ok().and_then(|s| s.parse().ok()).unwrap_or(150);
    let pieces = [
        "# ", "## ", "- ", "1. ", "> ", "```\n", "---\n", "**", "*", "~~", "`", "[a](https://x)", "[b](javascript:x)", "| a | b |\n|---|---|\n",
        "| 1 |\n", "![i](x)", "<b>", "\n", "\n\n", "  ", "текст", "😀", "\\", "[^1]", "[^1]: n\n", "- [ ] ", "- [x] ", "\t", "    code\n",
    ];
    let mut x: u64 = 0x1234_5678_9ABC_DEF1;
    for round in 0..rounds {
        let mut text = String::new();
        for _ in 0..(x % 60) {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            text.push_str(pieces[(x % pieces.len() as u64) as usize]);
        }
        let Ok(imported) = import_markdown(text.clone().into_bytes(), 3) else { continue };
        let m = DocModel::open(&imported.state, 3).unwrap();
        // What goes out comes back as the same paragraphs.
        let (md, _) = export_markdown(&m);
        let back = DocModel::open(&import_markdown(md.clone().into_bytes(), 4).unwrap().state, 4).unwrap();
        let kinds = |m: &DocModel| shape(m).into_iter().map(|s| (s.0, s.2.replace(['\u{fffc}'], ""))).filter(|s| !s.1.trim().is_empty()).count();
        assert_eq!(kinds(&back), kinds(&m), "round {round}: {text:?}\n→ {md:?}");
        let _ = Block::PARAGRAPH;
    }
}

/// Emphasis nests without a sign of it on any line; the tree is as deep as the nesting, and the import walks it by
/// functions that call themselves. Past [`zeyt_doc_model::markdown::MAX_MD_TREE_DEPTH`] the file is refused.
#[test]
fn deep_emphasis_is_refused() {
    let nested = |pairs: usize| format!("{}x{}\n", "*a **a ".repeat(pairs), " a** a*".repeat(pairs));
    // Two levels a pair: 20 pairs are well within the limit, and read as they are.
    let (m, _) = open(nested(20).as_bytes());
    assert!(m.plain_text().starts_with("a a a a "));
    assert_eq!(import_markdown(nested(200).into_bytes(), 1).unwrap_err(), DocxError::Damaged);
}
