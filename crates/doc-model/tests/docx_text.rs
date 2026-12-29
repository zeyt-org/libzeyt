// SPDX-License-Identifier: Apache-2.0
//! The import never drops text silently: tracked changes accepted, content controls and tables of contents
//! as text, a table in a cell as lines of that cell, a text box's text in its paragraph. A `.docx` for each case (the
//! sample's archive with another `word/document.xml`), and a fuzz of generated documents: every `w:t` of the source
//! that Word shows (not in `w:moveFrom`) is in the result.
#![allow(clippy::unwrap_used)]

use std::collections::HashMap;
use std::io::{Read, Write};
use zeyt_doc_model::docx::{self, Simplified};
use zeyt_doc_model::{DocModel, Object};

fn sample() -> Vec<u8> {
    std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/sample.docx")).unwrap()
}

/// The sample's archive with `document` as its `word/document.xml`.
fn docx_of(document: &str) -> Vec<u8> {
    let original = sample();
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(&original[..])).unwrap();
    let mut out = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for i in 0..archive.len() {
        let mut file = archive.by_index(i).unwrap();
        let name = file.name().to_string();
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).unwrap();
        out.start_file(name.as_str(), zip::write::SimpleFileOptions::default()).unwrap();
        out.write_all(if name == "word/document.xml" { document.as_bytes() } else { &bytes }).unwrap();
    }
    out.finish().unwrap().into_inner()
}

fn document(body: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:wps="http://schemas.microsoft.com/office/word/2010/wordprocessingShape" xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006" xmlns:v="urn:schemas-microsoft-com:vml" xmlns:o="urn:schemas-microsoft-com:office:office"><w:body>{body}<w:sectPr/></w:body></w:document>"#
    )
}

/// The document's text: the body's paragraphs as lines; a table as `[`cells`]`, a cell's lines joined by `|`.
fn text(model: &DocModel) -> String {
    let mut out = String::new();
    for run in model.runs() {
        match &run.attrs.object {
            Some(Object::Table(id)) => {
                let t = model.table(id).unwrap();
                let cells: Vec<String> =
                    t.cells.iter().map(|c| c.runs.iter().map(|r| r.text.as_str()).collect::<String>().replace('\n', "|")).collect();
                out.push_str(&format!("[{}]", cells.join("; ")));
            }
            Some(_) => {}
            None => out.push_str(&run.text),
        }
    }
    out
}

fn import(body: &str) -> (String, Vec<Simplified>) {
    let imported = docx::import(docx_of(&document(body)), 1).unwrap();
    (text(&DocModel::open(&imported.state, 1).unwrap()), imported.simplified)
}

fn r(text: &str) -> String {
    format!(r#"<w:r><w:t xml:space="preserve">{text}</w:t></w:r>"#)
}

fn p(inner: &str) -> String {
    format!("<w:p>{inner}</w:p>")
}

fn table(rows: &[&[&str]]) -> String {
    let rows: String = rows.iter().map(|cells| format!("<w:tr>{}</w:tr>", cells.iter().map(|c| format!("<w:tc>{c}</w:tc>")).collect::<String>())).collect();
    format!("<w:tbl>{rows}</w:tbl>")
}

#[test]
fn tracked_changes_are_accepted() {
    let body = p(&format!(
        r#"{}<w:ins w:id="1" w:author="Анна" w:date="2026-12-01T10:00:00Z">{}</w:ins><w:del w:id="2" w:author="Анна"><w:r><w:delText>удалено </w:delText></w:r></w:del><w:moveFrom w:id="3" w:author="Анна">{}</w:moveFrom><w:moveTo w:id="4" w:author="Анна">{}</w:moveTo>"#,
        r("Было "),
        r("вставлено "),
        r("ушло"),
        r("пришло")
    ));
    let cell = p(&format!(r#"{}<w:ins w:id="5" w:author="Анна">{}</w:ins>"#, r("в ячейке "), r("вставка")));
    let (text, simplified) = import(&(body + &table(&[&[&cell]])));
    assert!(text.contains("Было вставлено пришло"), "{text}");
    assert!(text.contains("[в ячейке вставка]"), "{text}");
    assert!(!text.contains("удалено") && !text.contains("ушло"), "{text}");
    assert!(simplified.contains(&Simplified::TrackedChanges));
}

#[test]
fn form_fields_and_a_table_of_contents_become_text() {
    let toc = format!(
        r#"<w:sdt><w:sdtPr><w:docPartObj><w:docPartGallery w:val="Table of Contents"/></w:docPartObj></w:sdtPr><w:sdtContent>{}{}{}</w:sdtContent></w:sdt>"#,
        p(&r("Оглавление")),
        p(&format!(r#"<w:hyperlink w:anchor="_Toc1">{}</w:hyperlink>"#, r("Введение\u{9}1").replace('\u{9}', "</w:t><w:tab/><w:t>"))),
        p(&r("Итоги 7"))
    );
    let form = format!(r#"<w:sdt><w:sdtPr><w:alias w:val="ФИО"/></w:sdtPr><w:sdtContent>{}</w:sdtContent></w:sdt>"#, p(&r("Иванов Иван")));
    let in_cell = format!(r#"<w:sdt><w:sdtPr/><w:sdtContent>{}</w:sdtContent></w:sdt>"#, p(&r("Дата: 05.12")));
    let inline = p(&format!(r#"{}<w:sdt><w:sdtPr/><w:sdtContent>{}</w:sdtContent></w:sdt>"#, r("Отдел: "), r("продаж")));
    let (text, simplified) = import(&format!("{toc}{form}{}{inline}", table(&[&[&in_cell]])));
    for want in ["Оглавление", "Введение\t1", "Итоги 7", "Иванов Иван", "[Дата: 05.12]", "Отдел: продаж"] {
        assert!(text.contains(want), "{want:?} in {text:?}");
    }
    assert!(simplified.contains(&Simplified::FormFields), "{simplified:?}");
}

#[test]
fn a_nested_table_becomes_lines_of_its_cell() {
    let inner = table(&[&[&p(&r("a")), &p(&r("b"))], &[&p(&r("c")), &p(&r("d"))]]);
    let outer = table(&[&[&format!("{}{inner}{}", p(&r("до")), p(&r("после"))), &p(&r("справа"))]]);
    let (text, simplified) = import(&outer);
    assert!(text.contains("[до|a\tb|c\td|после; справа]"), "{text}");
    assert!(simplified.contains(&Simplified::NestedTables), "{simplified:?}");
}

#[test]
fn a_text_box_keeps_its_text() {
    let drawing = format!(
        r#"<w:r><w:drawing><wp:anchor distT="0" distB="0" distL="0" distR="0" simplePos="0" relativeHeight="1" behindDoc="0" locked="0" layoutInCell="1" allowOverlap="1"><wp:simplePos x="0" y="0"/><wp:extent cx="914400" cy="914400"/><wp:docPr id="1" name="Надпись 1"/><a:graphic><a:graphicData uri="http://schemas.microsoft.com/office/word/2010/wordprocessingShape"><wps:wsp><wps:txbx><w:txbxContent>{}</w:txbxContent></wps:txbx></wps:wsp></a:graphicData></a:graphic></wp:anchor></w:drawing></w:r>"#,
        p(&r("в рамке"))
    );
    let (text, simplified) = import(&p(&format!("{}{drawing}{}", r("До"), r("после"))));
    assert!(text.contains("в рамке"), "{text}");
    assert!(text.contains("До") && text.contains("после"), "{text}");
    assert!(simplified.contains(&Simplified::Shapes), "{simplified:?}");
}

/// A text box as Word 2007 writes it (VML: `w:pict`, a shape type, `v:shape` with `v:textbox`), a `v:rect` with text
/// and a group of two; the text after the box in the same paragraph and the next paragraph stay where they are.
fn vml(inner: &str) -> String {
    format!(
        r##"<w:r><w:pict><v:shapetype id="_x0000_t202" coordsize="21600,21600" o:spt="202" path="m,l,21600r21600,l21600,xe"><v:stroke joinstyle="miter"/><v:path gradientshapeok="t" o:connecttype="rect"/></v:shapetype><v:shape id="Text Box 2" o:spid="_x0000_s1026" type="#_x0000_t202" style="position:absolute;margin-left:0;margin-top:0;width:150pt;height:40pt"><v:textbox><w:txbxContent>{inner}</w:txbxContent></v:textbox></v:shape></w:pict></w:r>"##
    )
}

#[test]
fn a_vml_text_box_of_word_2007_keeps_its_text() {
    let rect = format!(r#"<w:r><w:pict><v:rect style="width:100pt;height:20pt"><v:fill color="yellow"/><v:textbox><w:txbxContent>{}</w:txbxContent></v:textbox></v:rect></w:pict></w:r>"#, p(&r("в прямоугольнике")));
    let group = format!(
        r#"<w:r><w:pict><v:group style="width:200pt;height:50pt" coordsize="200,50"><v:shape style="width:100;height:50"><v:textbox><w:txbxContent>{}</w:txbxContent></v:textbox></v:shape><v:shape style="left:100;width:100;height:50"><v:textbox><w:txbxContent>{}</w:txbxContent></v:textbox></v:shape></v:group></w:pict></w:r>"#,
        p(&r("первая")),
        p(&r("вторая"))
    );
    let body = format!(
        "{}{}{}",
        p(&format!("{}{}{}", r("До "), vml(&format!("{}{}", p(&r("в рамке 2007")), table(&[&[&p(&r("ячейка"))]]))), r(" после"))),
        p(&format!("{rect}{group}")),
        p(&r("Следующий абзац"))
    );
    let (text, simplified) = import(&body);
    for want in ["До ", "в рамке 2007", "ячейка", " после", "в прямоугольнике", "первая", "вторая", "Следующий абзац"] {
        assert!(text.contains(want), "{want:?} in {text:?}");
    }
    assert!(text.find("До").unwrap() < text.find("в рамке 2007").unwrap() && text.find("в рамке 2007").unwrap() < text.find("после").unwrap(), "{text}");
    assert!(simplified.contains(&Simplified::Shapes));
}

/// Word 2010 and later write a text box twice: DrawingML in `mc:Choice`, VML in `mc:Fallback`. The text comes once.
#[test]
fn a_text_box_with_a_vml_fallback_comes_once() {
    let wps = format!(
        r#"<w:drawing><wp:anchor simplePos="0" relativeHeight="1" behindDoc="0" locked="0" layoutInCell="1" allowOverlap="1"><wp:simplePos x="0" y="0"/><wp:extent cx="9144" cy="9144"/><wp:docPr id="1" name="b"/><a:graphic><a:graphicData uri="http://schemas.microsoft.com/office/word/2010/wordprocessingShape"><wps:wsp><wps:txbx><w:txbxContent>{}</w:txbxContent></wps:txbx></wps:wsp></a:graphicData></a:graphic></wp:anchor></w:drawing>"#,
        p(&r("однажды"))
    );
    let fallback = vml(&p(&r("однажды"))).replace("<w:r>", "").replace("</w:r>", "");
    let body = p(&format!(r#"{}<w:r><mc:AlternateContent><mc:Choice Requires="wps">{wps}</mc:Choice><mc:Fallback>{fallback}</mc:Fallback></mc:AlternateContent></w:r>{}"#, r("А "), r(" Б")));
    let (text, _) = import(&body);
    assert_eq!(text.matches("однажды").count(), 1, "{text}");
    assert!(text.contains("А ") && text.contains(" Б"), "{text}");
}

#[test]
fn a_table_too_large_becomes_paragraphs() {
    // One past the model's 64 columns.
    let cols = 65;
    let row: Vec<String> = (0..cols).map(|i| p(&r(&format!("к{i}")))).collect();
    let row: Vec<&str> = row.iter().map(String::as_str).collect();
    let (text, simplified) = import(&table(&[&row]));
    assert!(text.contains("к0\tк1\tк2") && text.contains(&format!("к{}", cols - 1)), "{text}");
    assert!(simplified.contains(&Simplified::TableContent));
}

/// The text of a `w:t` Word shows, counted.
fn take(stack: &[Vec<u8>], text: &str, counts: &mut HashMap<char, usize>) {
    let hidden = stack.iter().any(|n| matches!(n.as_slice(), b"w:moveFrom" | b"w:del" | b"mc:Fallback"));
    if stack.last().is_some_and(|n| n == b"w:t") && !hidden {
        for c in text.chars().filter(|c| !c.is_whitespace()) {
            *counts.entry(c).or_insert(0) += 1;
        }
    }
}

/// Every `w:t` Word shows (not inside `w:moveFrom`, `w:del`, `mc:Fallback`), as non-blank characters with counts.
fn shown(xml: &str) -> HashMap<char, usize> {
    let mut reader = quick_xml::Reader::from_str(xml);
    let mut stack: Vec<Vec<u8>> = Vec::new();
    let mut counts = HashMap::new();
    loop {
        match reader.read_event().unwrap() {
            quick_xml::events::Event::Start(e) => stack.push(e.name().as_ref().to_vec()),
            quick_xml::events::Event::End(_) => {
                stack.pop();
            }
            quick_xml::events::Event::Text(t) => take(&stack, &t.decode().unwrap(), &mut counts),
            // `&amp;` and the like come as events of their own.
            quick_xml::events::Event::GeneralRef(e) => {
                let c = match e.resolve_char_ref().unwrap() {
                    Some(c) => c,
                    None => match e.decode().unwrap().as_ref() {
                        "amp" => '&',
                        "lt" => '<',
                        "gt" => '>',
                        "quot" => '"',
                        _ => '\'',
                    },
                };
                take(&stack, &c.to_string(), &mut counts);
            }
            quick_xml::events::Event::Eof => break,
            _ => {}
        }
    }
    counts
}

fn counts(text: &str) -> HashMap<char, usize> {
    let mut counts = HashMap::new();
    for c in text.chars().filter(|c| !c.is_whitespace()) {
        *counts.entry(c).or_insert(0) += 1;
    }
    counts
}

/// What of the source is missing from the result.
fn missing(source: &HashMap<char, usize>, result: &HashMap<char, usize>) -> Vec<(char, usize)> {
    let mut lost: Vec<(char, usize)> = source.iter().filter(|(c, n)| result.get(c).copied().unwrap_or(0) < **n).map(|(c, n)| (*c, n - result.get(c).copied().unwrap_or(0))).collect();
    lost.sort();
    lost
}

#[test]
fn the_sample_keeps_its_text() {
    let mut xml = String::new();
    zip::ZipArchive::new(std::io::Cursor::new(sample())).unwrap().by_name("word/document.xml").unwrap().read_to_string(&mut xml).unwrap();
    let imported = docx::import(sample(), 1).unwrap();
    let text = text(&DocModel::open(&imported.state, 1).unwrap());
    assert_eq!(missing(&shown(&xml), &counts(&text)), vec![]);
}

/// Generated documents of every construct above, nested at random: no text of the source is missing from the result,
/// and no deleted word is in it. `FUZZ_ROUNDS` (150), `FUZZ_FROM` (the first seed).
#[test]
fn fuzz_no_text_is_lost() {
    struct Gen {
        x: u64,
        n: u32,
    }
    impl Gen {
        fn rnd(&mut self, n: u64) -> u64 {
            self.x ^= self.x << 13;
            self.x ^= self.x >> 7;
            self.x ^= self.x << 17;
            self.x % n.max(1)
        }
        fn word(&mut self) -> String {
            const LETTERS: &[char] = &['а', 'б', 'в', 'ё', 'ж', 'щ', 'ю', 'я', 'a', 'q', 'z', 'K', '7', '«', '»', '—', '&', '<'];
            self.n += 1;
            let mut w: String = (0..1 + self.rnd(6)).map(|_| LETTERS[self.rnd(LETTERS.len() as u64) as usize]).collect();
            w.push_str(&self.n.to_string());
            w.replace('&', "&amp;").replace('<', "&lt;")
        }
        fn run(&mut self) -> String {
            let w = self.word();
            match self.rnd(6) {
                0 => format!(r#"<w:r><w:rPr><w:b/></w:rPr><w:t xml:space="preserve">{w} </w:t></w:r>"#),
                1 => format!(r#"<w:r><w:t>{w}</w:t><w:tab/><w:t>{}</w:t></w:r>"#, self.word()),
                2 => format!(r#"<w:r><w:t>{w}</w:t><w:br/></w:r>"#),
                _ => r(&format!("{w} ")),
            }
        }
        fn inline(&mut self, depth: u32) -> String {
            match self.rnd(if depth > 2 { 1 } else { 11 }) {
                0..=2 => self.run(),
                3 => {
                    let (a, b) = (self.run(), self.run());
                    format!(r#"<w:ins w:id="{}" w:author="A">{a}{b}</w:ins>"#, self.n)
                }
                4 => {
                    let w = self.word();
                    format!(r#"<w:del w:id="{}" w:author="A"><w:r><w:delText>DEL{w} </w:delText></w:r></w:del>"#, self.n)
                }
                5 => {
                    let (w, to) = (self.word(), self.run());
                    format!(r#"<w:moveFrom w:id="{0}" w:author="A"><w:r><w:t>MOVED{w}</w:t></w:r></w:moveFrom><w:moveTo w:id="{0}" w:author="A">{to}</w:moveTo>"#, self.n)
                }
                6 => format!(r#"<w:sdt><w:sdtPr/><w:sdtContent>{}</w:sdtContent></w:sdt>"#, self.inline(depth + 1)),
                7 => format!(r#"<w:hyperlink r:id="nope">{}</w:hyperlink>"#, self.inline(depth + 1)),
                // VML: a text box of Word 2007, a rectangle, a group; text after it in the same run's paragraph.
                9 => {
                    let inner = self.paragraph(depth + 1);
                    vml(&inner)
                }
                10 => {
                    let (a, b) = (self.paragraph(depth + 1), self.paragraph(depth + 1));
                    format!(
                        r#"<w:r><w:pict><v:group coordsize="2,1"><v:rect><v:textbox><w:txbxContent>{a}</w:txbxContent></v:textbox></v:rect><v:oval><v:textbox><w:txbxContent>{b}</w:txbxContent></v:textbox></v:oval></v:group></w:pict></w:r>"#
                    )
                }
                _ => {
                    let inner = self.paragraph(depth + 1);
                    format!(
                        r#"<w:r><w:drawing><wp:anchor simplePos="0" relativeHeight="1" behindDoc="0" locked="0" layoutInCell="1" allowOverlap="1"><wp:simplePos x="0" y="0"/><wp:extent cx="9144" cy="9144"/><wp:docPr id="1" name="b"/><a:graphic><a:graphicData uri="http://schemas.microsoft.com/office/word/2010/wordprocessingShape"><wps:wsp><wps:txbx><w:txbxContent>{inner}</w:txbxContent></wps:txbx></wps:wsp></a:graphicData></a:graphic></wp:anchor></w:drawing></w:r>"#
                    )
                }
            }
        }
        fn paragraph(&mut self, depth: u32) -> String {
            let parts: String = (0..1 + self.rnd(4)).map(|_| self.inline(depth)).collect();
            p(&parts)
        }
        fn table(&mut self, depth: u32) -> String {
            let (rows, cols) = (1 + self.rnd(3), 1 + self.rnd(3));
            let mut out = String::from("<w:tbl>");
            for _ in 0..rows {
                out.push_str("<w:tr>");
                for _ in 0..cols {
                    let blocks: String = (0..1 + self.rnd(3)).map(|_| self.block(depth + 1)).collect();
                    // A cell ends with a paragraph, as Word writes it.
                    out.push_str(&format!("<w:tc>{blocks}{}</w:tc>", p("")));
                }
                out.push_str("</w:tr>");
            }
            out + "</w:tbl>"
        }
        fn block(&mut self, depth: u32) -> String {
            match self.rnd(if depth > 2 { 1 } else { 5 }) {
                0 | 1 => self.paragraph(depth),
                2 => self.table(depth),
                3 => {
                    let inner: String = (0..1 + self.rnd(3)).map(|_| self.block(depth + 1)).collect();
                    format!(r#"<w:sdt><w:sdtPr/><w:sdtContent>{inner}</w:sdtContent></w:sdt>"#)
                }
                _ => format!(r#"<w:sdt><w:sdtPr><w:docPartObj><w:docPartGallery w:val="Table of Contents"/></w:docPartObj></w:sdtPr><w:sdtContent>{}{}</w:sdtContent></w:sdt>"#, self.paragraph(depth), self.paragraph(depth)),
            }
        }
    }
    let rounds: u64 = std::env::var("FUZZ_ROUNDS").ok().and_then(|s| s.parse().ok()).unwrap_or(150);
    let from: u64 = std::env::var("FUZZ_FROM").ok().and_then(|s| s.parse().ok()).unwrap_or(1);
    for seed in from..from + rounds {
        let mut g = Gen { x: seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1, n: 0 };
        let body: String = (0..1 + g.rnd(6)).map(|_| g.block(0)).collect();
        let xml = document(&body);
        let imported = docx::import(docx_of(&xml), 1).unwrap_or_else(|e| panic!("seed {seed}: {e:?}\n{xml}"));
        let text = text(&DocModel::open(&imported.state, 1).unwrap());
        let lost = missing(&shown(&xml), &counts(&text));
        assert!(lost.is_empty(), "seed {seed}: lost {lost:?}\n{xml}\n→ {text}");
        assert!(!text.contains("DEL") && !text.contains("MOVED"), "seed {seed}: deleted text stayed\n{text}");
    }
}
