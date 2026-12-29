// SPDX-License-Identifier: Apache-2.0
//! Comments of Word on import: a thread with two replies (`commentsExtended.xml`) is one thread, its replies after it
//! in the file's order, each with the file's author and `w:date`; without `commentsExtended.xml` every comment is a
//! thread of its own, as before.
#![allow(clippy::unwrap_used)]

use std::io::{Read, Write};
use zeyt_doc_model::docx::{self, Simplified};

/// The sample's archive with these parts put in (or replaced).
fn docx_with(parts: &[(&str, &str)]) -> Vec<u8> {
    let original = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/sample.docx")).unwrap();
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(&original[..])).unwrap();
    let mut out = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for i in 0..archive.len() {
        let mut file = archive.by_index(i).unwrap();
        let name = file.name().to_string();
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).unwrap();
        out.start_file(name.as_str(), zip::write::SimpleFileOptions::default()).unwrap();
        match parts.iter().find(|(n, _)| *n == name) {
            Some((_, part)) => out.write_all(part.as_bytes()).unwrap(),
            None => out.write_all(&bytes).unwrap(),
        }
    }
    for (name, part) in parts {
        if archive.by_name(name).is_err() {
            out.start_file(*name, zip::write::SimpleFileOptions::default()).unwrap();
            out.write_all(part.as_bytes()).unwrap();
        }
    }
    out.finish().unwrap().into_inner()
}

const W: &str = r#"xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:w14="http://schemas.microsoft.com/office/word/2010/wordml" xmlns:w15="http://schemas.microsoft.com/office/word/2012/wordml""#;

fn document() -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document {W}><w:body><w:p><w:r><w:t xml:space="preserve">Выручка </w:t></w:r><w:commentRangeStart w:id="0"/><w:commentRangeStart w:id="1"/><w:commentRangeStart w:id="2"/><w:r><w:t>выросла на 12%</w:t></w:r><w:commentRangeEnd w:id="0"/><w:commentRangeEnd w:id="1"/><w:commentRangeEnd w:id="2"/><w:r><w:t xml:space="preserve">, а </w:t></w:r><w:commentRangeStart w:id="3"/><w:r><w:t>расходы</w:t></w:r><w:commentRangeEnd w:id="3"/></w:p><w:sectPr/></w:body></w:document>"#
    )
}

fn comments() -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:comments {W}><w:comment w:id="0" w:author="Иванов И. И." w:date="2026-12-01T10:00:00Z" w:initials="И"><w:p w14:paraId="0000000A"><w:r><w:t>Откуда 12%?</w:t></w:r></w:p></w:comment><w:comment w:id="1" w:author="Петрова" w:date="2026-12-01T13:30:00+03:00"><w:p w14:paraId="0000000B"><w:r><w:t>Из отчёта за ноябрь</w:t></w:r></w:p></w:comment><w:comment w:id="2" w:author="Иванов И. И."><w:p w14:paraId="0000000C"><w:r><w:t>Спасибо</w:t></w:r></w:p></w:comment><w:comment w:id="3" w:author="" w:date="2026-12-02T09:00:00.123Z"><w:p w14:paraId="0000000D"><w:r><w:t>Уточнить</w:t></w:r></w:p></w:comment></w:comments>"#
    )
}

const EXTENDED: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w15:commentsEx xmlns:w15="http://schemas.microsoft.com/office/word/2012/wordml"><w15:commentEx w15:paraId="0000000A" w15:done="0"/><w15:commentEx w15:paraId="0000000B" w15:paraIdParent="0000000A" w15:done="0"/><w15:commentEx w15:paraId="0000000C" w15:paraIdParent="0000000A" w15:done="0"/><w15:commentEx w15:paraId="0000000D" w15:done="0"/></w15:commentsEx>"#;

fn rels(extended: bool) -> String {
    let more = if extended {
        r#"<Relationship Id="rId9" Type="http://schemas.microsoft.com/office/2011/relationships/commentsExtended" Target="commentsExtended.xml"/>"#
    } else {
        ""
    };
    format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/numbering" Target="numbering.xml"/><Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/comments" Target="comments.xml"/>{more}</Relationships>"#
    )
}

#[test]
fn a_thread_with_two_replies_stays_one_thread_with_its_dates() {
    let (document, comments, rels) = (document(), comments(), rels(true));
    let imported = docx::import(
        docx_with(&[("word/document.xml", &document), ("word/comments.xml", &comments), ("word/commentsExtended.xml", EXTENDED), ("word/_rels/document.xml.rels", &rels)]),
        1,
    )
    .unwrap();
    let c = &imported.comments;
    assert_eq!(
        c.iter().map(|c| (c.file_author.as_str(), c.text.as_str(), c.file_date)).collect::<Vec<_>>(),
        [
            ("Иванов И. И.", "Откуда 12%?", Some(1_796_119_200)),
            ("Петрова", "Из отчёта за ноябрь", Some(1_796_121_000)),
            ("Иванов И. И.", "Спасибо", None),
            ("", "Уточнить", Some(1_796_202_000)),
        ]
    );
    assert!(c[0].thread == c[1].thread && c[1].thread == c[2].thread && c[0].anchor == c[2].anchor, "one thread");
    assert_ne!(c[3].thread, c[0].thread);
    assert!(!imported.simplified.contains(&Simplified::CommentDetails), "{:?}", imported.simplified);
    // The model has an anchor per thread: two.
    let model = zeyt_doc_model::DocModel::open(&imported.state, 1).unwrap();
    let anchors: std::collections::BTreeSet<String> = model.runs().into_iter().flat_map(|r| r.attrs.comments).collect();
    assert_eq!(anchors.len(), 2, "{anchors:?}");
}

#[test]
fn without_comments_extended_each_comment_is_a_thread() {
    let (document, comments, rels) = (document(), comments(), rels(false));
    let imported = docx::import(docx_with(&[("word/document.xml", &document), ("word/comments.xml", &comments), ("word/_rels/document.xml.rels", &rels)]), 1).unwrap();
    let threads: std::collections::BTreeSet<[u8; 16]> = imported.comments.iter().map(|c| c.thread).collect();
    assert_eq!((imported.comments.len(), threads.len()), (4, 4));
    assert_eq!(imported.comments[1].file_date, Some(1_796_121_000), "the date stays");
}
