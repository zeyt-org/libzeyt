// SPDX-License-Identifier: Apache-2.0
//! `.docx`: the test file written with Word's markup (`fixtures/make_fixture.py`), import → export → import, and a
//! fuzz of the reader with broken XML inside a valid archive.
#![allow(clippy::unwrap_used)]

use std::collections::HashMap;
use std::io::{Read, Write};
use zeyt_doc_model::docx::{self, ExportComment, Simplified};
use zeyt_doc_model::{BlockKind, DocModel, Object, Run};

fn sample() -> Vec<u8> {
    std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/sample.docx")).unwrap()
}

/// What a reader sees, without ids.
fn shape(model: &DocModel) -> Vec<String> {
    let mut out = Vec::new();
    let mut line = String::new();
    let fmt = |r: &Run| {
        let mut s = r.text.clone();
        if r.attrs.bold {
            s = format!("**{s}**");
        }
        if r.attrs.italic {
            s = format!("_{s}_");
        }
        if let Some(url) = &r.attrs.link {
            s = format!("[{s}]({url})");
        }
        if !r.attrs.comments.is_empty() {
            s = format!("{{{s}}}");
        }
        s
    };
    for run in model.runs() {
        match (&run.attrs.block, &run.attrs.object) {
            (Some(b), _) => out.push(format!("{:?}/{} {}", b.kind, b.depth, std::mem::take(&mut line))),
            (_, Some(Object::Table(id))) => {
                let t = model.table(id).unwrap();
                let cells: Vec<String> = t
                    .cells
                    .iter()
                    .map(|c| format!("{},{} {}x{} {}", c.row, c.col, c.row_span, c.col_span, c.runs.iter().map(fmt).collect::<String>()))
                    .collect();
                line.push_str(&format!("TABLE {}x{} [{}]", t.rows, t.cols, cells.join("; ")));
            }
            (_, Some(Object::Image(id))) => {
                let i = model.image(id).unwrap();
                line.push_str(&format!("IMAGE {} {}x{}", i.image.mime, i.image.width, i.image.height));
            }
            _ => line.push_str(&fmt(&run)),
        }
    }
    out
}

#[test]
fn sample_imports_exports_and_imports_again() {
    let imported = docx::import(sample(), 1).unwrap();
    let model = DocModel::open(&imported.state, 1).unwrap();
    let first = shape(&model);
    for line in &first {
        println!("{line}");
    }
    println!("simplified: {:?}", imported.simplified);
    assert!(!model.can_undo(), "an imported document starts without undo steps");
    assert_eq!(first[0], "Heading(1)/0 Отчёт о проекте");
    assert!(first[1].contains("**жирным**") && first[1].contains("_курсивом_") && first[1].contains("[ссылкой](https://zeyt.org/)"));
    assert!(first.iter().any(|l| l.starts_with("Bullet/1 Вложенный пункт")));
    assert!(first.iter().any(|l| l.starts_with("Numbered/0 Шаг два")));
    assert!(first.iter().any(|l| l.contains("TABLE 4x3") && l.contains("1,0 2x1 Математика") && l.contains("3,0 1x2 Итог: две пары")));
    assert!(first.iter().any(|l| l.contains("{комментарием}")));
    assert!(first.iter().any(|l| l.contains("IMAGE image/png 120x80")));
    assert_eq!(imported.comments.len(), 1);
    assert_eq!((imported.comments[0].file_author.as_str(), imported.comments[0].text.as_str()), ("Анна", "Уточнить формулировку"));
    assert_eq!(imported.comments[0].file_date, Some(1_796_119_200), "the comment's date stays");
    assert_eq!(imported.images.len(), 1);
    // The test file has a table style: that is all that changes.
    assert_eq!(imported.simplified, vec![Simplified::TableFormatting]);

    let images: HashMap<String, Vec<u8>> = imported.images.iter().map(|i| (i.key.clone(), i.bytes.clone())).collect();
    let comments: Vec<ExportComment> = imported
        .comments
        .iter()
        .map(|c| ExportComment { anchor: c.anchor.clone(), author: c.file_author.clone(), text: c.text.clone() })
        .collect();
    let (bytes, lost) = docx::export(&model, &images, &comments).unwrap();
    assert!(lost.is_empty(), "{lost:?}");
    std::fs::create_dir_all(concat!(env!("CARGO_MANIFEST_DIR"), "/target-test")).ok();
    let again = docx::import(bytes, 2).unwrap();
    let second = shape(&DocModel::open(&again.state, 2).unwrap());
    assert_eq!(first, second, "export → import keeps the model");
    assert_eq!(again.comments[0].text, "Уточнить формулировку");
    assert!(!again.simplified.contains(&Simplified::MissingPictures));
}

#[test]
fn task_lists_export_with_glyphs() {
    let model = DocModel::create(1).unwrap();
    model.replace(0, 0, "купить\nсделано").unwrap();
    model.set_block(0, 0, zeyt_doc_model::Block { kind: BlockKind::Task { done: false }, depth: 0 }).unwrap();
    model.set_block(8, 8, zeyt_doc_model::Block { kind: BlockKind::Task { done: true }, depth: 0 }).unwrap();
    let (bytes, lost) = docx::export(&model, &HashMap::new(), &[]).unwrap();
    assert_eq!(lost, vec![Simplified::TaskLists]);
    let back = DocModel::open(&docx::import(bytes, 2).unwrap().state, 2).unwrap();
    assert_eq!(back.plain_text(), "☐ купить\n☑ сделано\n");
}

/// A picture of `w`×`h` in `format`, made here.
fn picture(format: image::ImageFormat, w: u32, h: u32) -> Vec<u8> {
    let img = image::RgbImage::from_fn(w, h, |x, y| image::Rgb([(x * 40) as u8, (y * 60) as u8, 128]));
    let mut out = std::io::Cursor::new(Vec::new());
    image::DynamicImage::ImageRgb8(img).write_to(&mut out, format).unwrap();
    out.into_inner()
}

/// A photo is a JPEG: it goes into the .docx as it is, beside a PNG (each its own part, named and typed for what it
/// holds) and a GIF; a BMP goes as PNG; bytes no format reads are an error, not a picture left out silently. The file
/// comes back with every picture and the JPEG's bytes unchanged. (Opened in LibreOffice by hand, 07.12.)
#[test]
fn photos_go_into_word_as_they_are() {
    let (jpeg, png, gif, bmp) = (
        picture(image::ImageFormat::Jpeg, 6, 4),
        picture(image::ImageFormat::Png, 3, 3),
        picture(image::ImageFormat::Gif, 2, 2),
        picture(image::ImageFormat::Bmp, 5, 5),
    );
    let model = DocModel::create(1).unwrap();
    model.replace(0, 0, "Фото со склада\n").unwrap();
    let images = HashMap::from([("jpeg".to_string(), jpeg.clone()), ("png".into(), png.clone()), ("gif".into(), gif.clone()), ("bmp".into(), bmp)]);
    for (i, (key, mime, w, h)) in [("jpeg", "image/jpeg", 6, 4), ("png", "image/png", 3, 3), ("gif", "image/gif", 2, 2), ("bmp", "image/bmp", 5, 5)].into_iter().enumerate() {
        let at = model.len_utf16() - 1;
        model.insert_image(at, &zeyt_doc_model::ImageRef { blob: key.into(), mime: mime.into(), width: w, height: h, alt: format!("{i}") }).unwrap();
    }
    let (bytes, lost) = docx::export(&model, &images, &[]).unwrap();
    assert!(!lost.contains(&Simplified::MissingPictures), "{lost:?}");
    // `DOCX_DUMP=<file>`: the file, to open in Word or LibreOffice.
    if let Ok(path) = std::env::var("DOCX_DUMP") {
        std::fs::write(path, &bytes).unwrap();
    }

    // The parts: named and typed for what they hold.
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(&bytes[..])).unwrap();
    let names: Vec<String> = archive.file_names().filter(|n| n.starts_with("word/media/") && !n.ends_with('/')).map(str::to_owned).collect();
    let ext = |e: &str| names.iter().filter(|n| n.ends_with(e)).count();
    assert_eq!((ext(".jpeg"), ext(".png"), ext(".gif"), names.len()), (1, 2, 1, 4), "{names:?}");
    let jpeg_part = names.iter().find(|n| n.ends_with(".jpeg")).unwrap().clone();
    let mut stored = Vec::new();
    archive.by_name(&jpeg_part).unwrap().read_to_end(&mut stored).unwrap();
    assert_eq!(stored, jpeg, "the photo's own bytes, not re-encoded");
    let mut rels = String::new();
    archive.by_name("word/_rels/document.xml.rels").unwrap().read_to_string(&mut rels).unwrap();
    assert!(rels.contains(&jpeg_part.trim_start_matches("word/").to_string()), "{rels}");
    let mut types = String::new();
    archive.by_name("[Content_Types].xml").unwrap().read_to_string(&mut types).unwrap();
    assert!(types.contains(r#"ContentType="image/jpeg" Extension="jpeg""#) && types.contains(r#"ContentType="image/gif" Extension="gif""#), "{types}");

    // Read back: four pictures, the JPEG as it was.
    let back = docx::import(bytes, 2).unwrap();
    let mut mimes: Vec<&str> = back.images.iter().map(|i| i.mime.as_str()).collect();
    mimes.sort();
    assert_eq!(mimes, ["image/gif", "image/jpeg", "image/png", "image/png"]);
    assert!(back.images.iter().any(|i| i.bytes == jpeg));

    // Bytes no format reads: the export says so.
    let broken = HashMap::from([("jpeg".to_string(), b"not a picture at all".to_vec())]);
    let one = DocModel::create(3).unwrap();
    one.insert_image(0, &zeyt_doc_model::ImageRef { blob: "jpeg".into(), mime: "image/jpeg".into(), width: 1, height: 1, alt: String::new() }).unwrap();
    assert_eq!(docx::export(&one, &broken, &[]).unwrap_err(), docx::DocxError::UnreadablePicture);
    // No bytes for it (not downloaded): said on the sheet, as before.
    assert_eq!(docx::export(&one, &HashMap::new(), &[]).unwrap().1, vec![Simplified::MissingPictures]);
}

#[test]
fn not_a_docx_is_refused() {
    assert_eq!(docx::import(b"hello".to_vec(), 1).unwrap_err(), docx::DocxError::NotDocx);
    assert!(docx::import(b"PK\x03\x04garbage".to_vec(), 1).is_err());
}

fn rezip(original: &[u8], document: &[u8]) -> Vec<u8> {
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(original)).unwrap();
    let mut out = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for i in 0..archive.len() {
        let mut file = archive.by_index(i).unwrap();
        let name = file.name().to_string();
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).unwrap();
        out.start_file(name.as_str(), zip::write::SimpleFileOptions::default()).unwrap();
        if name == "word/document.xml" {
            out.write_all(document).unwrap();
        } else {
            out.write_all(&bytes).unwrap();
        }
    }
    out.finish().unwrap().into_inner()
}

/// Broken XML in a valid archive: the import returns a document or an error, never takes the process down.
#[test]
fn fuzz_reader_with_broken_xml() {
    let original = sample();
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(&original[..])).unwrap();
    let mut xml = String::new();
    archive.by_name("word/document.xml").unwrap().read_to_string(&mut xml).unwrap();
    let rounds: u64 = std::env::var("FUZZ_ROUNDS").ok().and_then(|s| s.parse().ok()).unwrap_or(150);
    let nasty = ["99999", "-1", "4294967295", "\"", "<", ">", "&", "<w:p>", "</w:tc>", "restart", "continue", "", "<w:tbl>"];
    let mut x: u64 = 77;
    let mut rnd = |n: u64| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x % n.max(1)
    };
    let (mut ok, mut refused, mut timed_out) = (0, 0, 0);
    for _ in 0..rounds {
        let mut bytes = xml.clone().into_bytes();
        for _ in 0..1 + rnd(4) {
            let at = rnd(bytes.len() as u64) as usize;
            let cut = (rnd(12) as usize).min(bytes.len() - at);
            let with = nasty[rnd(nasty.len() as u64) as usize].as_bytes();
            bytes.splice(at..at + cut, with.iter().copied());
        }
        // The case under test, so a hang can be found and replayed.
        if let Ok(dir) = std::env::var("FUZZ_DUMP") {
            std::fs::write(format!("{dir}/case.xml"), &bytes).unwrap();
        }
        match docx::import(rezip(&original, &bytes), 1) {
            Ok(imported) => {
                DocModel::open(&imported.state, 1).unwrap();
                ok += 1;
            }
            Err(docx::DocxError::TimedOut) => timed_out += 1,
            Err(_) => refused += 1,
        }
    }
    println!("broken XML: {ok} imported, {refused} refused, {timed_out} timed out");
    assert_eq!(timed_out, 0, "an import that hangs (a dumped case: FUZZ_DUMP=<dir>)");
}

/// Replays a dumped case: `REPLAY=<document.xml> cargo test --test docx replay -- --ignored --nocapture`.
#[test]
#[ignore]
fn replay() {
    let path = std::env::var("REPLAY").unwrap();
    let xml = std::fs::read(path).unwrap();
    let bytes = rezip(&sample(), &xml);
    let t = std::time::Instant::now();
    let read = std::thread::spawn(move || docx_rs::read_docx(&bytes).map(|_| ()).map_err(|e| e.to_string()));
    while !read.is_finished() && t.elapsed().as_secs() < 10 {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    println!("docx-rs read_docx alone: finished={} after {:?}", read.is_finished(), t.elapsed());
}

/// Well-formed XML with whole elements removed, doubled or moved and attributes set to edge values: what passes the
/// XML check must still import or be refused in time.
#[test]
fn fuzz_reader_with_reshaped_xml() {
    use quick_xml::events::{BytesStart, Event};
    let original = sample();
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(&original[..])).unwrap();
    let mut xml = Vec::new();
    archive.by_name("word/document.xml").unwrap().read_to_end(&mut xml).unwrap();
    // Events of the document, owned.
    let mut reader = quick_xml::Reader::from_reader(&xml[..]);
    let mut events: Vec<Event<'static>> = Vec::new();
    let mut buf = Vec::new();
    loop {
        match reader.read_event_into(&mut buf).unwrap() {
            Event::Eof => break,
            e => events.push(e.into_owned()),
        }
        buf.clear();
    }
    // The [start, end] of each element.
    let mut spans = Vec::new();
    let mut stack = Vec::new();
    for (i, e) in events.iter().enumerate() {
        match e {
            Event::Start(_) => stack.push(i),
            Event::End(_) => spans.push((stack.pop().unwrap(), i)),
            Event::Empty(_) => spans.push((i, i)),
            _ => {}
        }
    }
    let rounds: u64 = std::env::var("FUZZ_ROUNDS").ok().and_then(|s| s.parse().ok()).unwrap_or(150);
    let values = ["0", "-1", "99999", "4294967296", "", "restart", "continue", "x", "1e309"];
    let mut x: u64 = 91;
    let mut rnd = |n: u64| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x % n.max(1)
    };
    let (mut ok, mut refused, mut timed_out) = (0, 0, 0);
    for _ in 0..rounds {
        let mut ev = events.clone();
        for _ in 0..1 + rnd(3) {
            // Spans of the original stay valid only for the first edit; later ones use the root element's children.
            let (s, e) = spans[rnd(spans.len() as u64) as usize];
            if e >= ev.len() || s == 0 {
                continue;
            }
            match rnd(4) {
                0 => {
                    ev.drain(s..=e);
                }
                1 => {
                    let copy: Vec<Event<'static>> = ev[s..=e].to_vec();
                    ev.splice(e + 1..e + 1, copy);
                }
                2 => {
                    let piece: Vec<Event<'static>> = ev.drain(s..=e).collect();
                    // Into another element's start, keeping the tree well formed.
                    let starts: Vec<usize> = ev.iter().enumerate().filter(|(_, x)| matches!(x, Event::Start(_))).map(|(i, _)| i + 1).collect();
                    let at = if starts.is_empty() { ev.len() } else { starts[rnd(starts.len() as u64) as usize].min(ev.len()) };
                    ev.splice(at..at, piece);
                }
                _ => {
                    if let Event::Start(start) | Event::Empty(start) = &ev[s] {
                        let name = String::from_utf8_lossy(start.name().as_ref()).to_string();
                        let attrs: Vec<(String, String)> = start
                            .attributes()
                            .flatten()
                            .map(|a| (String::from_utf8_lossy(a.key.as_ref()).to_string(), values[rnd(values.len() as u64) as usize].to_string()))
                            .collect();
                        let mut new = BytesStart::new(name);
                        for (k, v) in &attrs {
                            new.push_attribute((k.as_str(), v.as_str()));
                        }
                        ev[s] = if matches!(ev[s], Event::Empty(_)) { Event::Empty(new) } else { Event::Start(new) };
                    }
                }
            }
        }
        let mut writer = quick_xml::Writer::new(Vec::new());
        for e in &ev {
            writer.write_event(e.clone()).unwrap();
        }
        let bytes = writer.into_inner();
        if let Ok(dir) = std::env::var("FUZZ_DUMP") {
            std::fs::write(format!("{dir}/case.xml"), &bytes).unwrap();
        }
        match docx::import(rezip(&original, &bytes), 1) {
            Ok(imported) => {
                DocModel::open(&imported.state, 1).unwrap();
                ok += 1;
            }
            Err(docx::DocxError::TimedOut) => timed_out += 1,
            Err(_) => refused += 1,
        }
    }
    println!("reshaped XML: {ok} imported, {refused} refused, {timed_out} timed out");
    assert_eq!(timed_out, 0, "an import that hangs (a dumped case: FUZZ_DUMP=<dir>)");
}
