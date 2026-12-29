// SPDX-License-Identifier: Apache-2.0
//! Files made to hurt, through the import as the apps call it: each is small, and each ends in an error or in a
//! document, never in the end of the process or in memory and time out of proportion to the file.
#![allow(clippy::unwrap_used)]

use std::collections::HashMap;
use std::io::{Read, Write};
use zeyt_doc_model::docx::{self, DocxError, ExportComment, Simplified};
use zeyt_doc_model::{DocModel, Object};

const TYPES: &str = r#"<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/></Types>"#;
const REL: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
const W: &str = r#"xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main""#;

/// An archive of these parts beside the content types: (name, bytes).
fn archive(parts: &[(&str, &[u8])]) -> Vec<u8> {
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for (name, body) in [("[Content_Types].xml", TYPES.as_bytes())].iter().chain(parts) {
        zip.start_file(*name, zip::write::SimpleFileOptions::default()).unwrap();
        zip.write_all(body).unwrap();
    }
    zip.finish().unwrap().into_inner()
}

/// A relationships part: each relationship as its attributes.
fn rels(relationships: &[String]) -> String {
    let all: String = relationships.iter().map(|r| format!("<Relationship {r}/>")).collect();
    format!(r#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">{all}</Relationships>"#)
}

fn rel(id: &str, kind: &str, target: &str) -> String {
    format!(r#"Id="{id}" Type="{REL}/{kind}" Target="{target}""#)
}

/// The usual root relationships: the text is word/document.xml.
fn root() -> String {
    rels(&[rel("rId1", "officeDocument", "word/document.xml")])
}

fn document(body: &str) -> String {
    format!(r#"<?xml version="1.0" encoding="UTF-8"?><w:document {W} xmlns:r="{REL}"><w:body>{body}</w:body></w:document>"#)
}

fn paragraph(text: &str) -> String {
    format!("<w:p><w:r><w:t>{text}</w:t></w:r></w:p>")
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

/// A file of under 300 bytes whose only entry declares 2^62 unpacked bytes (docx_rs_truncated.rs has the reader's
/// side): the check before the reader refuses it.
#[test]
fn a_declared_size_that_lies_is_refused() {
    let (name, data) = ("[Content_Types].xml", TYPES.as_bytes());
    let len = data.len() as u16;
    let mut packed = vec![0x01];
    packed.extend_from_slice(&len.to_le_bytes());
    packed.extend_from_slice(&(!len).to_le_bytes());
    packed.extend_from_slice(data);
    let crc = crc32(data);
    let mut file = Vec::new();
    file.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
    file.extend_from_slice(&[20, 0, 0, 0, 8, 0, 0, 0, 0x21, 0]);
    file.extend_from_slice(&crc.to_le_bytes());
    file.extend_from_slice(&(packed.len() as u32).to_le_bytes());
    file.extend_from_slice(&(data.len() as u32).to_le_bytes());
    file.extend_from_slice(&(name.len() as u16).to_le_bytes());
    file.extend_from_slice(&[0, 0]);
    file.extend_from_slice(name.as_bytes());
    file.extend_from_slice(&packed);
    let directory = file.len() as u32;
    file.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
    file.extend_from_slice(&[45, 0, 45, 0, 0, 0, 8, 0, 0, 0, 0x21, 0]);
    file.extend_from_slice(&crc.to_le_bytes());
    file.extend_from_slice(&(packed.len() as u32).to_le_bytes());
    file.extend_from_slice(&u32::MAX.to_le_bytes());
    file.extend_from_slice(&(name.len() as u16).to_le_bytes());
    file.extend_from_slice(&[12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    file.extend_from_slice(name.as_bytes());
    // The zip64 field: the unpacked size.
    file.extend_from_slice(&[1, 0, 8, 0]);
    file.extend_from_slice(&(1u64 << 62).to_le_bytes());
    let directory_len = file.len() as u32 - directory;
    file.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    file.extend_from_slice(&[0, 0, 0, 0, 1, 0, 1, 0]);
    file.extend_from_slice(&directory_len.to_le_bytes());
    file.extend_from_slice(&directory.to_le_bytes());
    file.extend_from_slice(&[0, 0]);
    assert!(file.len() < 1024);
    assert_eq!(zip::ZipArchive::new(std::io::Cursor::new(&file[..])).unwrap().by_index(0).unwrap().size(), 1 << 62);

    assert_eq!(docx::precheck_within(&file, docx::MAX_UNPACKED), Err(DocxError::TooLarge));
    assert_eq!(docx::import(file, 1).unwrap_err(), DocxError::TooLarge);
}

/// A size that lies within the budget is refused too: what unpacks is not what the archive declares.
#[test]
fn a_declared_size_must_be_the_real_one() {
    let honest = archive(&[("_rels/.rels", root().as_bytes()), ("word/document.xml", document(&paragraph("x")).as_bytes())]);
    assert_eq!(docx::precheck_within(&honest, docx::MAX_UNPACKED), Ok(()));
    // The first entry's unpacked size as the directory declares it: one more than it is.
    let size = TYPES.len() as u32;
    let mut lying = honest.clone();
    let mut changed = 0;
    for at in 0..lying.len() - 4 {
        let directory = lying[at..].starts_with(&0x0201_4b50u32.to_le_bytes());
        if directory && lying[at + 24..at + 28] == size.to_le_bytes() {
            lying[at + 24..at + 28].copy_from_slice(&(size + 1).to_le_bytes());
            changed += 1;
        }
    }
    assert_eq!(changed, 1, "the directory entry of the content types");
    assert_eq!(docx::precheck_within(&lying, docx::MAX_UNPACKED), Err(DocxError::Damaged));
}

/// Tables in tables, `levels` deep (three elements a level): at 30, more than the 64 levels the readers take.
fn tables(levels: usize) -> String {
    format!("{}{}", "<w:tbl><w:tr><w:tc>".repeat(levels), "</w:tc></w:tr></w:tbl>".repeat(levels))
}

/// A file with a part the XML check does not see and docx-rs reads — the check reads the relationships its own way,
/// and the two disagreed in four. The part holds tables nested `levels` deep.
fn unseen(way: &str, levels: usize) -> Vec<u8> {
    let office = format!("{REL}/officeDocument");
    // The text is word/doc.bin, by the root relationships.
    let by_root = |root: String| {
        archive(&[
            ("_rels/.rels", root.as_bytes()),
            ("word/_rels/doc.xml.rels", rels(&[]).as_bytes()),
            ("word/doc.bin", document(&tables(levels)).as_bytes()),
        ])
    };
    match way {
        // (a) `TargetMode="External"`: the check skips the relationship, docx-rs does not look at the mode.
        "external" => by_root(rels(&[format!(r#"Id="rId1" Type="{office}" Target="word/doc.bin" TargetMode="External""#)])),
        // (b) An element of another name among the root relationships: docx-rs takes any.
        "another element" => by_root(rels(&[]).replace("</Relationships>", &format!(r#"<Other Id="rId1" Type="{office}" Target="word/doc.bin"/></Relationships>"#))),
        // (c) The attribute twice: the check takes the first, docx-rs the last.
        "an attribute twice" => by_root(rels(&[format!(r#"Id="rId1" Type="{office}" Target="word/document.xml" x:Target="word/doc.bin""#)])),
        // (d) A target that starts with `\`: from the root to the check, from the part's folder to docx-rs. The part
        // is the comments here: their error is the file's (a header's would only leave the header out).
        _ => {
            let comments = format!(r#"<?xml version="1.0" encoding="UTF-8"?><w:comments {W}><w:comment w:id="0">{}</w:comment></w:comments>"#, tables(levels));
            archive(&[
                ("_rels/.rels", root().as_bytes()),
                ("word/_rels/document.xml.rels", rels(&[rel("rId1", "comments", "\\c.bin")]).as_bytes()),
                ("word//c.bin", comments.as_bytes()),
                ("word/document.xml", document(&paragraph("x")).as_bytes()),
            ])
        }
    }
}

/// A part that reached docx-rs without the XML check having seen it is bounded by the reader itself: nested past the
/// limit, it is refused. The same part shallow imports — so it is the nesting that is refused, and the part is read.
#[test]
fn a_part_the_check_did_not_see_is_still_bounded() {
    for way in ["external", "another element", "an attribute twice", "a backslash"] {
        assert_eq!(docx::import(unseen(way, 30), 1).unwrap_err(), DocxError::NotDocx, "{way}: nested past the limit");
        assert!(docx::import(unseen(way, 3), 1).is_ok(), "{way}: the same part, shallow");
    }
}

/// A picture part of `len` bytes that passes for a 1 × 1 PNG by its header (no picture in it: the import does not
/// decode).
fn png_header(len: usize) -> Vec<u8> {
    let mut bytes = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 13, b'I', b'H', b'D', b'R', 0, 0, 0, 1, 0, 0, 0, 1];
    bytes.resize(len.max(24), 7);
    bytes
}

/// A drawing of the picture with relationship `id`.
fn drawing(id: &str) -> String {
    format!(
        r#"<w:p><w:r><w:drawing><wp:inline xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing"><pic:pic xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><pic:blipFill><a:blip r:embed="{id}"/></pic:blipFill><pic:spPr><a:xfrm><a:ext cx="952500" cy="952500"/></a:xfrm></pic:spPr></pic:pic></wp:inline></w:drawing></w:r></w:p>"#
    )
}

/// A picture drawn three times is one file to upload, and three pictures of the document that name it.
#[test]
fn a_picture_drawn_again_is_kept_once() {
    let picture = png_header(4096);
    let file = archive(&[
        ("_rels/.rels", root().as_bytes()),
        ("word/_rels/document.xml.rels", rels(&[rel("rId5", "image", "media/a.png")]).as_bytes()),
        ("word/media/a.png", picture.as_slice()),
        ("word/document.xml", document(&drawing("rId5").repeat(3)).as_bytes()),
    ]);
    let imported = docx::import(file, 1).unwrap();
    assert_eq!(imported.images.len(), 1);
    assert_eq!((imported.images[0].key.as_str(), &imported.images[0].bytes), ("docx-image-1", &picture));
    let model = DocModel::open(&imported.state, 1).unwrap();
    let pictures: Vec<String> = model.images().into_iter().map(|i| i.image.blob).collect();
    assert_eq!(pictures, ["docx-image-1", "docx-image-1", "docx-image-1"]);
    assert_eq!(model.runs().iter().filter(|r| matches!(r.attrs.object, Some(Object::Image(_)))).count(), 3);
}

/// The reader keeps a picture as the file has it, without decoding it (that was minutes of a processor for a file
/// made for it, and the decoded copy was never used). A JPEG the reader could not decode was left out by it; now it
/// is a picture like any other, checked by its header as every picture is.
#[test]
fn pictures_are_not_decoded() {
    // A JPEG by its header (a frame of 2 × 2) and nothing after it.
    let jpeg: Vec<u8> = [&[0xFF, 0xD8, 0xFF, 0xC0, 0, 11, 8, 0, 2, 0, 2, 1, 1, 0x11, 0][..], &[0u8; 64][..]].concat();
    assert!(image::load_from_memory(&jpeg).is_err(), "not a picture that decodes");
    let file = archive(&[
        ("_rels/.rels", root().as_bytes()),
        ("word/_rels/document.xml.rels", rels(&[rel("rId5", "image", "media/a.jpeg")]).as_bytes()),
        ("word/media/a.jpeg", jpeg.as_slice()),
        ("word/document.xml", document(&drawing("rId5")).as_bytes()),
    ]);
    let imported = docx::import(file, 1).unwrap();
    assert_eq!(imported.images.len(), 1);
    assert_eq!((imported.images[0].mime.as_str(), &imported.images[0].bytes), ("image/jpeg", &jpeg));
    assert!(!imported.simplified.contains(&Simplified::MissingPictures));
}

/// A header's picture and the text's under one relationship id (each part has its own ids): the text shows its own.
#[test]
fn the_text_shows_its_own_picture_not_a_headers() {
    let (in_header, in_text) = (png_header(100), png_header(200));
    let body = format!(r#"{}<w:sectPr><w:headerReference w:type="default" r:id="rId9"/></w:sectPr>"#, drawing("rId1"));
    let header = format!(r#"<?xml version="1.0" encoding="UTF-8"?><w:hdr {W} xmlns:r="{REL}">{}</w:hdr>"#, drawing("rId1"));
    let file = archive(&[
        ("_rels/.rels", root().as_bytes()),
        ("word/_rels/document.xml.rels", rels(&[rel("rId1", "image", "media/text.png"), rel("rId9", "header", "header1.xml")]).as_bytes()),
        ("word/_rels/header1.xml.rels", rels(&[rel("rId1", "image", "media/header.png")]).as_bytes()),
        ("word/media/text.png", in_text.as_slice()),
        ("word/media/header.png", in_header.as_slice()),
        ("word/header1.xml", header.as_bytes()),
        ("word/document.xml", document(&body).as_bytes()),
    ]);
    let read = docx_rs::read_docx(&file).unwrap();
    assert_eq!(read.images.len(), 2, "the reader has both, the header's first");
    let imported = docx::import(file, 1).unwrap();
    assert_eq!(imported.images.len(), 1);
    assert_eq!(imported.images[0].bytes, in_text);
}

/// More text than the model takes at once is a file too large, not a damaged one.
#[test]
fn text_past_the_models_limits_is_too_large() {
    let long = "a".repeat(zeyt_doc_model::MAX_INSERT + 1);
    let file = archive(&[("_rels/.rels", root().as_bytes()), ("word/_rels/document.xml.rels", rels(&[]).as_bytes()), ("word/document.xml", document(&paragraph(&long)).as_bytes())]);
    assert_eq!(docx::import(file, 1).unwrap_err(), DocxError::TooLarge);
}

fn part(file: &[u8], name: &str) -> String {
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(file)).unwrap();
    let mut text = String::new();
    archive.by_name(name).unwrap().read_to_string(&mut text).unwrap();
    text
}

/// The value of the first attribute `name` in an XML part, read by a parser (the part is well formed, or this fails).
fn attribute(xml: &str, element: &[u8], name: &[u8]) -> Option<String> {
    use quick_xml::events::Event;
    let mut reader = quick_xml::Reader::from_str(xml);
    let mut found = None;
    loop {
        match reader.read_event().unwrap() {
            Event::Start(e) | Event::Empty(e) if e.name().as_ref() == element && found.is_none() => {
                let value = e.attributes().map(Result::unwrap).find(|a| a.key.as_ref() == name).unwrap();
                found = Some(value.decoded_and_normalized_value(quick_xml::XmlVersion::Implicit1_0, reader.decoder()).unwrap().into_owned());
            }
            Event::Eof => return found,
            _ => {}
        }
    }
}

/// A comment's author goes into the file as text, whatever it is: `R&D` made a file that does not open, and a name
/// with a quote and a bracket in it wrote attributes and elements of its own.
#[test]
fn a_comments_author_is_text_in_the_file() {
    let author = r#"R&D "x"<y> w:initials="z"/><w:comment w:id="9""#;
    let model = DocModel::create(1).unwrap();
    model.replace(0, 0, "текст").unwrap();
    let thread = [7u8; 16];
    let anchor = model.add_anchor(0, 5, &thread).unwrap();
    let comments = [ExportComment { anchor, author: author.into(), text: "заметка".into() }];
    let (file, _) = docx::export(&model, &HashMap::new(), &comments).unwrap();
    let xml = part(&file, "word/comments.xml");
    assert_eq!(attribute(&xml, b"w:comment", b"w:author").as_deref(), Some(author));
    assert_eq!(xml.matches("<w:comment ").count(), 1, "one comment, as given");
    // And back: the name as it was.
    let imported = docx::import(file, 1).unwrap();
    assert_eq!(imported.comments.len(), 1);
    assert_eq!(imported.comments[0].file_author, author);
}

/// Characters XML cannot hold (a vertical tab pasted from a terminal) are left out of the file; with them the file
/// did not open anywhere.
#[test]
fn characters_xml_cannot_hold_are_left_out() {
    let model = DocModel::create(1).unwrap();
    model.replace(0, 0, "a\u{B}b\u{C}c\u{1}d\u{FFFE}e\tf").unwrap();
    let (file, _) = docx::export(&model, &HashMap::new(), &[]).unwrap();
    let xml = part(&file, "word/document.xml");
    assert!(!xml.chars().any(|c| matches!(c, '\u{0}'..='\u{8}' | '\u{B}' | '\u{C}' | '\u{E}'..='\u{1F}' | '\u{FFFE}' | '\u{FFFF}')));
    let imported = docx::import(file, 1).unwrap();
    assert_eq!(DocModel::open(&imported.state, 1).unwrap().plain_text(), "abcde\tf\n");
}
