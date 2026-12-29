// SPDX-License-Identifier: Apache-2.0
//! One test per finding of the model's security review.
#![allow(clippy::unwrap_used)]

use std::io::Write;
use std::sync::Arc;
use zeyt_doc::engine::DocEngine;
use zeyt_doc_model::docx::{self, DocxError, Simplified};
use zeyt_doc_model::engine::{LoroEngine, describe};
use zeyt_doc_model::{DocModel, ImageRef, Mark, ModelError};

fn zip(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut z = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for (name, body) in files {
        z.start_file(*name, zip::write::SimpleFileOptions::default()).unwrap();
        z.write_all(body).unwrap();
    }
    z.finish().unwrap().into_inner()
}

const TYPES: &[u8] = br#"<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Default Extension="png" ContentType="image/png"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>"#;
const ROOT_RELS: &[u8] = br#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>"#;

fn docx_with(body: &str, rels: &str, media: &[(&str, &[u8])]) -> Vec<u8> {
    let document = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture"><w:body>{body}</w:body></w:document>"#
    );
    let doc_rels = format!(r#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">{rels}</Relationships>"#);
    let mut files: Vec<(&str, &[u8])> =
        vec![("[Content_Types].xml", TYPES), ("_rels/.rels", ROOT_RELS), ("word/_rels/document.xml.rels", doc_rels.as_bytes()), ("word/document.xml", document.as_bytes())];
    files.extend_from_slice(media);
    zip(&files)
}

/// Finding 5: a picture that unpacks to more than the budget is refused by its actual bytes.
#[test]
fn zip_bomb_in_a_picture_is_refused_by_actual_bytes() {
    let zeros = vec![0u8; 3 * 1024 * 1024];
    let file = docx_with("<w:p/>", "", &[("word/media/image1.png", &zeros)]);
    assert!(file.len() < 64 * 1024, "the bomb is small packed: {}", file.len());
    assert_eq!(docx::precheck_within(&file, 1024 * 1024), Err(DocxError::TooLarge));
    assert_eq!(docx::precheck_within(&file, 8 * 1024 * 1024), Ok(()));
}

/// Finding 6: deep nesting and DOCTYPE are refused before docx-rs recurses.
#[test]
fn deep_xml_and_doctype_are_refused() {
    let deep = format!("{}{}", "<w:tbl><w:tr><w:tc>".repeat(40), "</w:tc></w:tr></w:tbl>".repeat(40));
    assert_eq!(docx::import(docx_with(&deep, "", &[]), 1).unwrap_err(), DocxError::Damaged);
    let fine = format!("{}<w:p/>{}", "<w:tbl><w:tr><w:tc>".repeat(3), "</w:tc></w:tr></w:tbl>".repeat(3));
    assert!(docx::import(docx_with(&fine, "", &[]), 1).is_ok());
    let mut doctype = docx_with("<w:p/>", "", &[]);
    doctype = {
        let mut a = zip::ZipArchive::new(std::io::Cursor::new(&doctype[..])).unwrap();
        let mut files = Vec::new();
        for i in 0..a.len() {
            let mut f = a.by_index(i).unwrap();
            let mut b = Vec::new();
            std::io::Read::read_to_end(&mut f, &mut b).unwrap();
            if f.name() == "word/document.xml" {
                let s = String::from_utf8(b).unwrap().replacen("?>", r#"?><!DOCTYPE w:document [<!ENTITY x "y">]>"#, 1);
                b = s.into_bytes();
            }
            files.push((f.name().to_string(), b));
        }
        let refs: Vec<(&str, &[u8])> = files.iter().map(|(n, b)| (n.as_str(), b.as_slice())).collect();
        zip(&refs)
    };
    assert_eq!(docx::import(doctype, 1).unwrap_err(), DocxError::Damaged);
}

/// Finding 7: only http, https and mailto links, at most 2048 bytes — own, imported, from a co-author, drawn.
#[test]
fn links_are_only_http_https_mailto() {
    let a = DocModel::create(1).unwrap();
    a.replace(0, 0, "ссылка").unwrap();
    assert!(a.set_mark(0, 6, &Mark::Link("javascript:alert(1)".into()), true).is_err());
    assert!(a.set_mark(0, 6, &Mark::Link(format!("https://zeyt.org/{}", "x".repeat(3000))), true).is_err());
    assert!(a.set_mark(0, 6, &Mark::Link("mailto:a@zeyt.org".into()), true).is_ok());
    assert!(a.set_mark(0, 6, &Mark::Link("HTTPS://zeyt.org".into()), true).is_ok());

    // From a file.
    let body = r#"<w:p><w:hyperlink r:id="rIdX"><w:r><w:t>жми</w:t></w:r></w:hyperlink></w:p>"#;
    let rels = r#"<Relationship Id="rIdX" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" Target="javascript:alert(1)" TargetMode="External"/>"#;
    let imported = docx::import(docx_with(body, rels, &[]), 1).unwrap();
    assert!(imported.simplified.contains(&Simplified::UnsafeLinks));
    let model = DocModel::open(&imported.state, 1).unwrap();
    assert!(model.runs().iter().all(|r| r.attrs.link.is_none()));

    // From a co-author's record.
    let b = DocModel::create(2).unwrap();
    b.take_outgoing(1 << 20).unwrap();
    b.replace(0, 0, "x").unwrap();
    b.set_mark(0, 1, &Mark::Link("https://zeyt.org".into()), true).unwrap();
    let rec = b.take_outgoing(1 << 20).unwrap().remove(0).changes;
    let forged = String::from_utf8(rec[3..].to_vec()).unwrap().replace("https://zeyt.org", "file:///etc/passwd");
    let mut bytes = rec[..3].to_vec();
    bytes.extend(forged.as_bytes());
    assert!(describe(&bytes).is_err(), "a co-author's unsafe link is refused");

    // Drawn: a raw unsafe link (old client) is shown as text.
    let c = DocModel::create(3).unwrap();
    c.replace(0, 0, "x").unwrap();
    let raw = loro::LoroDoc::from_snapshot(&c.state().unwrap()).unwrap();
    raw.set_peer_id(9).unwrap();
    raw.get_text("body").mark(0..1, "link", "javascript:x").unwrap();
    raw.commit();
    c.import_raw(&raw.export(loro::ExportMode::all_updates()).unwrap()).unwrap();
    assert_eq!(c.attrs_at(0).unwrap().link, None);
}

fn png_header(w: u32, h: u32) -> Vec<u8> {
    let mut b = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 13];
    b.extend_from_slice(b"IHDR");
    b.extend_from_slice(&w.to_be_bytes());
    b.extend_from_slice(&h.to_be_bytes());
    b.extend_from_slice(&[8, 2, 0, 0, 0, 0, 0, 0, 0]);
    b
}

/// Finding 8: pictures are limited by count, bytes and pixels from the header; sizes in the model are bounded.
#[test]
fn pictures_are_limited_by_their_header() {
    assert_eq!(docx::picture_size(&png_header(640, 480)), Some((640, 480)));
    assert_eq!(docx::picture_size(b"GIF89a\x10\x00\x20\x00rest"), Some((16, 32)));
    let jpeg = [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x04, 0x00, 0x00, 0xFF, 0xC0, 0x00, 0x11, 0x08, 0x01, 0x00, 0x02, 0x00];
    assert_eq!(docx::picture_size(&jpeg), Some((512, 256)));
    assert_eq!(docx::picture_size(b"not a picture"), None);

    let pic = |rid: &str| {
        format!(
            r#"<w:p><w:r><w:drawing><wp:inline><wp:extent cx="952500" cy="952500"/><wp:docPr id="1" name="p"/><a:graphic><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture"><pic:pic><pic:nvPicPr><pic:cNvPr id="1" name="p.png"/><pic:cNvPicPr/></pic:nvPicPr><pic:blipFill><a:blip r:embed="{rid}"/></pic:blipFill><pic:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="952500" cy="952500"/></a:xfrm></pic:spPr></pic:pic></a:graphicData></a:graphic></wp:inline></w:drawing></w:r></w:p>"#
        )
    };
    let rels = r#"<Relationship Id="rIdA" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="media/a.png"/><Relationship Id="rIdB" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="media/b.png"/>"#;
    let small = png_header(100, 100);
    let huge = png_header(60_000, 60_000);
    let file = docx_with(&format!("{}{}", pic("rIdA"), pic("rIdB")), rels, &[("word/media/a.png", &small), ("word/media/b.png", &huge)]);
    let imported = docx::import(file, 1).unwrap();
    assert_eq!(imported.images.len(), 1, "the 3.6-gigapixel picture is left out");
    assert!(imported.simplified.contains(&Simplified::MissingPictures));

    let a = DocModel::create(1).unwrap();
    let id = a.insert_image(0, &ImageRef { blob: "b".into(), mime: "image/png".into(), width: 1_000_000, height: 5, alt: String::new() }).unwrap();
    assert_eq!(a.image(&id).unwrap().image.width, 16_384);
    assert!(a.insert_image(0, &ImageRef { blob: "b".repeat(2000), mime: "image/png".into(), width: 1, height: 1, alt: String::new() }).is_err());
}

/// Finding 10: the author a file names is a separate field, not a Zeyt account.
#[test]
fn a_comment_author_from_a_file_is_only_text() {
    let body = r#"<w:p><w:commentRangeStart w:id="0"/><w:r><w:t>текст</w:t></w:r><w:commentRangeEnd w:id="0"/></w:p>"#;
    let comments = r#"<?xml version="1.0" encoding="UTF-8"?><w:comments xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:comment w:id="0" w:author="admin@zeyt.org"><w:p><w:r><w:t>да</w:t></w:r></w:p></w:comment></w:comments>"#;
    let rels = r#"<Relationship Id="rC" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/comments" Target="comments.xml"/>"#;
    let imported = docx::import(docx_with(body, rels, &[("word/comments.xml", comments.as_bytes())]), 1).unwrap();
    assert_eq!(imported.comments[0].file_author, "admin@zeyt.org");
}

/// Finding 11: a snapshot whose LZ4 frames unpack past the budget is refused before Loro loads it.
#[test]
fn a_snapshot_bomb_is_refused_by_unpacked_size() {
    let a = DocModel::create(1).unwrap();
    a.replace(0, 0, &"текст ".repeat(2000)).unwrap();
    let state = a.state().unwrap();
    assert!(zeyt_doc_model::check_state_within(&state, 64 * 1024 * 1024).is_ok());
    let mut bomb = state.clone();
    let mut frame = lz4_flex::frame::FrameEncoder::new(Vec::new());
    frame.write_all(&vec![0u8; 4 * 1024 * 1024]).unwrap();
    bomb.extend(frame.finish().unwrap());
    assert_eq!(zeyt_doc_model::check_state_within(&bomb, 1024 * 1024), Err(ModelError::TooLarge));
}

/// Finding 12: an empty mark (what a position inside a character becomes) from a co-author is refused.
#[test]
fn an_empty_mark_from_a_co_author_is_refused() {
    let b = DocModel::create(2).unwrap();
    b.take_outgoing(1 << 20).unwrap();
    b.replace(0, 0, "a😀b").unwrap();
    b.set_mark(0, 1, &Mark::Bold, true).unwrap();
    let rec = b.take_outgoing(1 << 20).unwrap().remove(0).changes;
    let text = String::from_utf8(rec[3..].to_vec()).unwrap();
    assert!(text.contains(r#""start":0,"end":1"#));
    let empty = text.replace(r#""start":0,"end":1"#, r#""start":1,"end":1"#);
    let mut bytes = rec[..3].to_vec();
    bytes.extend(empty.as_bytes());
    assert!(describe(&bytes).is_err());
}

/// Finding 4: an edit that comes before its dependency is refused and never applied later.
#[test]
fn a_refused_edit_does_not_apply_when_its_dependency_arrives() {
    let a = DocModel::create(1).unwrap();
    let first = a.take_outgoing(1 << 20).unwrap();
    a.replace(0, 0, "раз ").unwrap();
    let second = a.take_outgoing(1 << 20).unwrap();
    a.replace(0, 0, "два ").unwrap();
    let third = a.take_outgoing(1 << 20).unwrap();
    let b = Arc::new(DocModel::join(2).unwrap());
    let mut engine = LoroEngine::new(b.clone());
    for r in &first {
        engine.apply(&r.changes).unwrap();
    }
    assert!(engine.apply(&third[0].changes).is_err(), "its dependency has not come");
    engine.apply(&second[0].changes).unwrap();
    assert_eq!(b.plain_text(), "раз \n", "the refused edit did not slip in with its dependency");
    engine.apply(&third[0].changes).unwrap();
    assert_eq!(b.plain_text(), a.plain_text());
}

// ---: references and the peer table ----------------------------------------------------------

fn record_json(model: &DocModel) -> (Vec<u8>, serde_json::Value) {
    let rec = model.take_outgoing(1 << 20).unwrap().remove(0).changes;
    let json = serde_json::from_slice(&rec[3..]).unwrap();
    (rec, json)
}

fn rewrap(json: &serde_json::Value) -> Vec<u8> {
    let mut out = vec![1, 0, 1];
    out.extend(serde_json::to_vec(json).unwrap());
    out
}

/// A cell of a table this replica has never received: the container is a dependency, refused before importing.
#[test]
fn a_reference_to_a_container_the_document_lacks_is_a_missing_dependency() {
    let a = Arc::new(DocModel::create(1).unwrap());
    let t = a.insert_table(0, 1, 1).unwrap();
    let annas = a.take_outgoing(1 << 20).unwrap();
    let b = Arc::new(DocModel::join(2).unwrap());
    let mut eb = LoroEngine::new(b.clone());
    for r in &annas {
        eb.apply(&r.changes).unwrap();
    }
    b.table_edit(&t, zeyt_doc_model::TableEdit::InsertRow { at: 0 }).unwrap();
    let boris = b.take_outgoing(1 << 20).unwrap().remove(0).changes;
    // A third replica that has Anna's first paragraph mark but not her table.
    let c = Arc::new(DocModel::join(3).unwrap());
    let info = describe(&boris).unwrap();
    assert!(info.iter().flat_map(|ch| ch.deps.iter()).any(|d| d.peer == 1), "Anna's table is a dependency: {info:?}");
    assert!(LoroEngine::new(c.clone()).apply(&boris).is_err());
    assert_eq!(c.plain_text(), "");
}

/// A reference to a counter of its own node that comes later than the op itself.
#[test]
fn a_reference_to_the_nodes_future_is_refused() {
    let a = DocModel::create(1).unwrap();
    a.take_outgoing(1 << 20).unwrap();
    a.replace(0, 0, "abc").unwrap();
    a.replace(1, 2, "").unwrap();
    let (_, mut json) = record_json(&a);
    let ops = json["changes"][0]["ops"].as_array_mut().unwrap();
    let delete = ops.iter_mut().find(|o| o["content"]["type"] == "delete").unwrap();
    let counter = delete["counter"].as_u64().unwrap();
    delete["content"]["start_id"] = serde_json::json!(format!("{}@0", counter + 10));
    assert!(describe(&rewrap(&json)).is_err());
}

/// A node in the peer table that the record never refers to.
#[test]
fn an_unused_node_in_the_peer_table_is_refused() {
    let a = DocModel::create(1).unwrap();
    a.take_outgoing(1 << 20).unwrap();
    a.replace(0, 0, "x").unwrap();
    let (rec, mut json) = record_json(&a);
    assert!(describe(&rec).is_ok());
    json["peers"].as_array_mut().unwrap().push(serde_json::json!("12345"));
    assert!(describe(&rewrap(&json)).is_err());
    // Repeated node.
    let (_, mut again) = {
        a.replace(0, 0, "y").unwrap();
        record_json(&a)
    };
    let first = again["peers"][0].clone();
    again["peers"].as_array_mut().unwrap().push(first);
    assert!(describe(&rewrap(&again)).is_err());
}

/// An index past the end of the peer table.
#[test]
fn an_index_outside_the_peer_table_is_refused() {
    let a = DocModel::create(1).unwrap();
    a.take_outgoing(1 << 20).unwrap();
    a.replace(0, 0, "x").unwrap();
    let (_, mut json) = record_json(&a);
    let deps = json["changes"][0]["deps"].as_array_mut().unwrap();
    deps.push(serde_json::json!("0@7"));
    assert!(describe(&rewrap(&json)).is_err());
}

/// A value may only create the op's own container.
#[test]
fn a_value_naming_someone_elses_container_is_refused() {
    let a = DocModel::create(1).unwrap();
    a.take_outgoing(1 << 20).unwrap();
    a.insert_table(0, 1, 1).unwrap();
    let (rec, json) = record_json(&a);
    assert!(describe(&rec).is_ok());
    let text = serde_json::to_string(&json).unwrap();
    let start = text.find("🦜:cid:").unwrap();
    let at = text[start..].find('@').unwrap() + start;
    let forged = format!("{}9{}", &text[..at - 1], &text[at..]);
    let mut bytes = vec![1, 0, 1];
    bytes.extend(forged.as_bytes());
    assert!(describe(&bytes).is_err(), "{}", &forged[start..start + 30]);
}
