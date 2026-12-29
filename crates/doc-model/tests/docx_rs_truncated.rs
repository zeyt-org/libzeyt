//! The vendored docx-rs (libzeyt/vendor/docx-rs): `read_docx` returns, with an error, when
//! word/document.xml ends inside an open element. docx-rs 0.4.22 from crates.io loops for ever here.
#![allow(clippy::unwrap_used)]
use docx_rs::*;
use std::io::Write;
use std::time::{Duration, Instant};

fn docx(document: &str) -> Vec<u8> {
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let files = [
        ("[Content_Types].xml", r#"<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>"#),
        ("_rels/.rels", r#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>"#),
        ("word/_rels/document.xml.rels", r#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"></Relationships>"#),
        ("word/document.xml", document),
    ];
    for (name, body) in files {
        zip.start_file(name, zip::write::SimpleFileOptions::default()).unwrap();
        zip.write_all(body.as_bytes()).unwrap();
    }
    zip.finish().unwrap().into_inner()
}

const HEAD: &str = r#"<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>"#;

#[test]
fn truncated_documents_do_not_hang() {
    for tail in [
        "<w:p>",
        "<w:p><w:r>",
        "<w:p><w:r><w:t>x",
        "<w:tbl>",
        "<w:tbl><w:tr><w:tc>",
        "<w:p><w:r><w:drawing>",
        // Elements the readers skip to their end tag (`ignore_element`): a tracked change of formatting.
        "<w:p><w:r><w:rPr><w:rPrChange>",
        "<w:tbl><w:tblPrChange>",
        // A VML shape, read whole since the text box change: cut inside it, inside its text box, inside its paragraph.
        r#"<w:p><w:r><w:pict><v:shape xmlns:v="urn:schemas-microsoft-com:vml">"#,
        r#"<w:p><w:r><w:pict><v:group xmlns:v="urn:schemas-microsoft-com:vml"><v:rect><v:textbox><w:txbxContent>"#,
        r#"<w:p><w:r><w:pict><v:shape xmlns:v="urn:schemas-microsoft-com:vml"><v:textbox><w:txbxContent><w:p><w:r><w:t>x"#,
    ] {
        let bytes = docx(&format!("{HEAD}{tail}"));
        let start = Instant::now();
        let worker = std::thread::spawn(move || read_docx(&bytes).is_ok());
        while !worker.is_finished() && start.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(worker.is_finished(), "read_docx still running on `{tail}`");
        assert!(!worker.join().unwrap(), "a truncated document is an error: `{tail}`");
    }
}

/// A text box of Word 2007 (VML) keeps its paragraphs in the shape; the run and its paragraph go on after it.
#[test]
fn a_vml_text_box_is_read_whole() {
    let bytes = docx(&format!(
        r#"{HEAD}<w:p><w:r><w:t>до</w:t><w:pict><v:shape xmlns:v="urn:schemas-microsoft-com:vml"><v:textbox><w:txbxContent><w:p><w:r><w:t>в рамке</w:t></w:r></w:p></w:txbxContent></v:textbox></v:shape></w:pict><w:t>после</w:t></w:r></w:p><w:p><w:r><w:t>дальше</w:t></w:r></w:p></w:body></w:document>"#
    ));
    let docx = read_docx(&bytes).unwrap();
    assert_eq!(docx.document.children.len(), 2, "the paragraph does not end at the text box's");
    let DocumentChild::Paragraph(p) = &docx.document.children[0] else { panic!("a paragraph") };
    let ParagraphChild::Run(run) = &p.children[0] else { panic!("a run") };
    let shape = run.children.iter().find_map(|c| if let RunChild::Shape(s) = c { Some(s) } else { None }).unwrap();
    assert_eq!(shape.text_box.len(), 1);
    assert!(run.children.iter().any(|c| matches!(c, RunChild::Text(t) if t.text == "после")), "the run goes on after the shape");
}

#[test]
fn a_whole_document_still_reads() {
    let bytes = docx(&format!("{HEAD}<w:p><w:r><w:t>Привет</w:t></w:r></w:p></w:body></w:document>"));
    let docx = read_docx(&bytes).unwrap();
    assert_eq!(docx.document.children.len(), 1);
}

// --- The reader's own limits and the writer's escaping (changes 4–9) -------------------------------

const TYPES: &str = r#"<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/></Types>"#;
const ROOT_RELS: &str = r#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>"#;
const REL: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
const TAIL: &str = "</w:body></w:document>";

/// An archive of these parts beside the content types: (name, bytes). Stored, not deflated: the tests' large parts
/// are not worth the time.
fn archive(parts: &[(&str, &[u8])]) -> Vec<u8> {
    let stored = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for (name, body) in [("[Content_Types].xml", TYPES.as_bytes())].iter().chain(parts) {
        zip.start_file(*name, stored).unwrap();
        zip.write_all(body).unwrap();
    }
    zip.finish().unwrap().into_inner()
}

/// An archive of a document alone, as [`docx`] makes, stored.
fn stored(document: &str) -> Vec<u8> {
    archive(&[
        ("_rels/.rels", ROOT_RELS.as_bytes()),
        ("word/_rels/document.xml.rels", document_rels(&[]).as_bytes()),
        ("word/document.xml", document.as_bytes()),
    ])
}

/// `read_docx` with the stack the import gives it: the readers of nested tables take a lot of it in a test build.
fn read_on_a_large_stack(bytes: Vec<u8>) -> bool {
    std::thread::Builder::new().stack_size(16 * 1024 * 1024).spawn(move || read_docx(&bytes).is_ok()).unwrap().join().unwrap()
}

/// The relationships of word/document.xml: (id, type's last word, target).
fn document_rels(rels: &[(&str, &str, &str)]) -> String {
    let all: String = rels.iter().map(|(id, kind, target)| format!(r#"<Relationship Id="{id}" Type="{REL}/{kind}" Target="{target}"/>"#)).collect();
    format!(r#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">{all}</Relationships>"#)
}

/// `read_docx` on a thread: whether it read the file, or `None` if it has not returned in ten seconds.
fn read_in_time(bytes: Vec<u8>) -> Option<bool> {
    let start = Instant::now();
    let worker = std::thread::spawn(move || read_docx(&bytes).is_ok());
    while !worker.is_finished() && start.elapsed() < Duration::from_secs(10) {
        std::thread::sleep(Duration::from_millis(20));
    }
    worker.is_finished().then(|| worker.join().unwrap())
}

/// The parts read by loops of their own, cut inside an element: the custom properties and the numbering. Neither
/// loop left on the end of the part.
#[test]
fn truncated_parts_do_not_hang() {
    let whole = format!("{HEAD}<w:p><w:r><w:t>x</w:t></w:r></w:p>{TAIL}");
    // The custom properties are optional to docx-rs: an unreadable part is left out, the document is read.
    let root = format!(r#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="{REL}/officeDocument" Target="word/document.xml"/><Relationship Id="rId2" Type="{REL}/custom-properties" Target="docProps/custom.xml"/></Relationships>"#);
    let custom = r#"<Properties xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes"><property fmtid="{D5CDD505-2E9C-101B-9397-08002B2CF9AE}" pid="2" name="a"><vt:lpwstr>"#;
    let bytes = archive(&[
        ("_rels/.rels", root.as_bytes()),
        ("docProps/custom.xml", custom.as_bytes()),
        ("word/_rels/document.xml.rels", document_rels(&[]).as_bytes()),
        ("word/document.xml", whole.as_bytes()),
    ]);
    assert_eq!(read_in_time(bytes), Some(true), "custom properties cut inside a property");

    for numbering in [
        r#"<w:numbering xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:abstractNum w:abstractNumId="0">"#,
        r#"<w:numbering xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:num w:numId="1">"#,
    ] {
        let bytes = archive(&[
            ("_rels/.rels", ROOT_RELS.as_bytes()),
            ("word/_rels/document.xml.rels", document_rels(&[("rId1", "numbering", "numbering.xml")]).as_bytes()),
            ("word/numbering.xml", numbering.as_bytes()),
            ("word/document.xml", whole.as_bytes()),
        ]);
        assert_eq!(read_in_time(bytes), Some(false), "numbering cut inside `{numbering}`");
    }
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 == 1 { (crc >> 1) ^ 0xEDB8_8320 } else { crc >> 1 };
        }
    }
    !crc
}

/// A zip of one deflated entry whose directory declares `declared` unpacked bytes (in a zip64 field), whatever the
/// entry really holds; its own header tells the truth.
fn zip_declaring(name: &str, data: &[u8], declared: u64) -> Vec<u8> {
    // One stored block of deflate: no compressor needed.
    let len = data.len() as u16;
    let mut packed = vec![0x01];
    packed.extend_from_slice(&len.to_le_bytes());
    packed.extend_from_slice(&(!len).to_le_bytes());
    packed.extend_from_slice(data);
    let crc = crc32(data);
    let mut out = Vec::new();
    // The entry's own header.
    out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
    out.extend_from_slice(&[20, 0, 0, 0, 8, 0, 0, 0, 0x21, 0]);
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&(packed.len() as u32).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(&packed);
    // The directory: the unpacked size is in the zip64 field.
    let directory = out.len() as u32;
    out.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
    out.extend_from_slice(&[45, 0, 45, 0, 0, 0, 8, 0, 0, 0, 0x21, 0]);
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&(packed.len() as u32).to_le_bytes());
    out.extend_from_slice(&u32::MAX.to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&[12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(&[1, 0, 8, 0]);
    out.extend_from_slice(&declared.to_le_bytes());
    let directory_len = out.len() as u32 - directory;
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&[0, 0, 0, 0, 1, 0, 1, 0]);
    out.extend_from_slice(&directory_len.to_le_bytes());
    out.extend_from_slice(&directory.to_le_bytes());
    out.extend_from_slice(&[0, 0]);
    out
}

/// A part is read into a buffer that grows with what unpacks. docx-rs 0.4.22 reserved the size the archive declares:
/// with 2^62 there this file of under 300 bytes ended the process (`memory allocation of … bytes failed`), which is
/// what this test does without the change.
#[test]
fn a_declared_size_is_not_reserved() {
    let bytes = zip_declaring("[Content_Types].xml", TYPES.as_bytes(), 1 << 62);
    assert!(bytes.len() < 1024);
    // The zip reads as the lie says, so the lie is what the reader sees.
    let mut zip = zip::ZipArchive::new(std::io::Cursor::new(&bytes[..])).unwrap();
    assert_eq!(zip.by_index(0).unwrap().size(), 1 << 62);
    // No relationships in the archive: an error, after the content types were read.
    assert!(read_docx(&bytes).is_err());
}

/// Nesting deeper than [`MAX_XML_DEPTH`] and a DOCTYPE are refused by the reader of every part, not only by a check
/// before it.
#[test]
fn deep_nesting_and_doctype_are_refused_by_the_reader() {
    let nest = |levels: usize| format!("{HEAD}{}{}{TAIL}", "<w:tbl><w:tr><w:tc>".repeat(levels), "</w:tc></w:tr></w:tbl>".repeat(levels));
    // 2 + 3 × 20 levels: within the limit.
    assert!(read_on_a_large_stack(docx(&nest(20))));
    // 2 + 3 × 30: past it. (Without the limit this reads: the stack overflows only at tens of thousands.)
    assert!(!read_on_a_large_stack(docx(&nest(30))));
    const { assert!(2 + 3 * 20 <= MAX_XML_DEPTH && 2 + 3 * 30 > MAX_XML_DEPTH) };
    let doctype = format!(r#"<?xml version="1.0"?><!DOCTYPE w:document [<!ENTITY a "b">]>{}<w:p/>{TAIL}"#, &HEAD[HEAD.find("<w:document").unwrap()..]);
    assert!(read_docx(&docx(&doctype)).is_err());
}

/// The elements of all the parts of a document are counted together, by number and by weight. The elements here are
/// ones the readers skip, so nothing is built from them, with the limits or without.
#[test]
fn the_elements_of_a_document_are_bounded() {
    // `<w:style/>` weighs 6 wherever it stands; in the text and in the comments it is skipped.
    let styles = |n: usize| "<w:style/>".repeat(n);
    let under = MAX_XML_CONTENT_WEIGHT / 6 / 2 + 1000;
    let document = |n: usize| format!("{HEAD}{}<w:p><w:r><w:t>x</w:t></w:r></w:p>{TAIL}", styles(n));
    let comments = |n: usize| format!(r#"<w:comments xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">{}</w:comments>"#, styles(n));
    let file = |in_document: usize, in_comments: usize| {
        archive(&[
            ("_rels/.rels", ROOT_RELS.as_bytes()),
            ("word/_rels/document.xml.rels", document_rels(&[("rId1", "comments", "comments.xml")]).as_bytes()),
            ("word/comments.xml", comments(in_comments).as_bytes()),
            ("word/document.xml", document(in_document).as_bytes()),
        ])
    };
    // Either part alone is within the limit; the two together are not.
    assert!(read_docx(&file(under, 0)).is_ok());
    assert!(read_docx(&file(0, under)).is_ok());
    assert!(read_docx(&file(under, under)).is_err());
    // By number: elements of no weight.
    let plain = |n: usize| stored(&format!("{HEAD}{}{TAIL}", "<w:x/>".repeat(n)));
    assert!(read_docx(&plain(1000)).is_ok());
    assert!(read_docx(&plain(MAX_XML_ELEMENTS)).is_err());
    // The count is the document's: the next document starts from nothing.
    assert!(read_docx(&file(under, 0)).is_ok());
}

/// A PNG's signature and nothing of a picture: bytes for a picture part.
fn fake_png(len: usize) -> Vec<u8> {
    let mut bytes = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    bytes.resize(len, 0);
    bytes
}

/// Every relationship to a picture keeps a copy of it; all the copies together are within `max_image_bytes`.
#[test]
fn pictures_are_kept_within_a_budget() {
    let rels = document_rels(&[("rId1", "image", "media/a.png"), ("rId2", "image", "media/a.png"), ("rId3", "image", "media/a.png")]);
    let picture = fake_png(1000);
    let bytes = archive(&[
        ("_rels/.rels", ROOT_RELS.as_bytes()),
        ("word/_rels/document.xml.rels", rels.as_bytes()),
        ("word/media/a.png", picture.as_slice()),
        ("word/document.xml", format!("{HEAD}<w:p/>{TAIL}").as_bytes()),
    ]);
    let read = |most: u64| read_docx_with_options(&bytes, ReadDocxOptions::default().with_image_previews(false).with_max_image_bytes(most)).unwrap().images.len();
    assert_eq!(read(3000), 3);
    assert_eq!(read(2500), 2);
    assert_eq!(read(999), 0);
    assert_eq!(read_docx(&bytes).unwrap().images.len(), 3, "the default budget is far above");
}

/// A comment is copied into every start of its range only when asked (the default, as upstream).
#[test]
fn comments_are_copied_into_ranges_only_when_asked() {
    let document = format!(r#"{HEAD}<w:p><w:commentRangeStart w:id="0"/><w:commentRangeStart w:id="0"/><w:r><w:t>x</w:t></w:r><w:commentRangeEnd w:id="0"/></w:p>{TAIL}"#);
    let comments = r#"<w:comments xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:comment w:id="0" w:author="A"><w:p><w:r><w:t>note</w:t></w:r></w:p></w:comment></w:comments>"#;
    let bytes = archive(&[
        ("_rels/.rels", ROOT_RELS.as_bytes()),
        ("word/_rels/document.xml.rels", document_rels(&[("rId1", "comments", "comments.xml")]).as_bytes()),
        ("word/comments.xml", comments.as_bytes()),
        ("word/document.xml", document.as_bytes()),
    ]);
    let copies = |docx: &Docx| {
        let DocumentChild::Paragraph(p) = &docx.document.children[0] else { panic!("a paragraph") };
        p.children.iter().filter(|c| matches!(c, ParagraphChild::CommentStart(s) if !s.comment.children.is_empty())).count()
    };
    let with = read_docx(&bytes).unwrap();
    assert_eq!((copies(&with), with.comments.inner().len()), (2, 1));
    let without = read_docx_with_options(&bytes, ReadDocxOptions::default().with_comments_in_ranges(false)).unwrap();
    assert_eq!((copies(&without), without.comments.inner().len()), (0, 1));
}

/// A comment's author is escaped as the other elements' authors are: the writer copies it into the attribute as it
/// is, and a name with `&` made a file that does not open, one with a quote — attributes of its own.
#[test]
fn a_comments_author_is_escaped() {
    let comment = Comment::new(0).author(r#"R&D "x"<y>"#).add_paragraph(Paragraph::new().add_run(Run::new().add_text("note")));
    let docx = Docx::new().add_paragraph(Paragraph::new().add_comment_start(comment).add_run(Run::new().add_text("x")).add_comment_end(0));
    let mut out = std::io::Cursor::new(Vec::new());
    docx.build().pack(&mut out).unwrap();
    let bytes = out.into_inner();
    let mut xml = String::new();
    let mut zip = zip::ZipArchive::new(std::io::Cursor::new(&bytes[..])).unwrap();
    std::io::Read::read_to_string(&mut zip.by_name("word/comments.xml").unwrap(), &mut xml).unwrap();
    assert!(xml.contains(r#"w:author="R&amp;D &quot;x&quot;&lt;y&gt;""#), "{xml}");
    // Read back: one comment, its author as docx-rs keeps an author, escaped once.
    let read = read_docx(&bytes).unwrap();
    assert_eq!(read.comments.inner().len(), 1);
    assert_eq!(read.comments.inner()[0].author, "R&amp;D &quot;x&quot;&lt;y&gt;");
}

/// Characters XML 1.0 cannot hold, escaped or not, are left out of the text that goes into a file.
#[test]
fn characters_xml_cannot_hold_are_not_written() {
    let run = Run::new().add_text("a\u{B}b\u{C}c\u{1}d\u{FFFE}e\tf\u{FFFF}");
    let RunChild::Text(text) = &run.children[0] else { panic!("a text") };
    assert_eq!(text.text, "abcde\tf");
}
