// SPDX-License-Identifier: Apache-2.0
//! The check of an Office Open XML archive (.docx, .xlsx) before any third-party reader sees it — one for both
//! (review of the model, findings 5 and 6). docx-rs and IronCalc read nested XML
//! recursively and unpack what the archive says; a stack overflow aborts the process past `catch_unwind`.

/// Why an archive was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum OoxmlError {
    #[error("not a zip archive")]
    NotArchive,
    #[error("unpacks to too much")]
    TooLarge,
    #[error("damaged")]
    Damaged,
}

/// The most the archive may unpack to, all parts together (zip bombs).
pub const MAX_UNPACKED: u64 = 256 * 1024 * 1024;

/// The deepest XML element nesting the import reads: docx-rs reads nested elements recursively, and a stack overflow
/// aborts the process past `catch_unwind`. Word's own documents stay far below (a table in a table in a table…).
pub const MAX_XML_DEPTH: u64 = 64;

/// The most elements one XML part may have. The readers build a tree of a whole part before any limit of the document
/// or the book is checked on it: about a hundred bytes for an element, however short it is in the file (`<a/>`), so a
/// part of 256 MiB of them was gigabytes. A sheet as large as a book may be (`CELLS_MOST` of zeyt-sheet-calc, two
/// million cells, each a `<c>` with a formula and a value or with an inline string, and its rows) stays under it, and
/// so do the strings of that many cells; a text document's parts are far below.
pub const MAX_XML_ELEMENTS: u64 = 8_000_000;

/// Before docx-rs: the archive opens; every entry, pictures included, unpacks to its **actual** bytes counted
/// against [`MAX_UNPACKED`], and to exactly the size the archive declares for it (a reader may trust the declared
/// one); every XML part is well formed, every element closed, nesting at most [`MAX_XML_DEPTH`], at most
/// [`MAX_XML_ELEMENTS`] elements, and no DOCTYPE.
pub fn precheck(bytes: &[u8]) -> Result<(), OoxmlError> {
    precheck_within(bytes, MAX_UNPACKED)
}

/// Normalizes an OOXML archive part path (separators, `.` and `..`, leading `/`, lowercase).
pub fn normalize_part_path(path: &str) -> String {
    let mut parts: Vec<String> = Vec::new();
    for segment in path.replace('\\', "/").split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            seg => parts.push(seg.to_lowercase()),
        }
    }
    parts.join("/")
}

/// Checks that an XML part is well formed, has no DOCTYPE, and stays within [`MAX_XML_DEPTH`] and
/// [`MAX_XML_ELEMENTS`].
pub fn check_xml(bytes: &[u8]) -> Result<(), OoxmlError> {
    check_xml_within(bytes, MAX_XML_ELEMENTS)
}

/// [`check_xml`] with a given number of elements at most (tests use a small one).
fn check_xml_within(bytes: &[u8], most_elements: u64) -> Result<(), OoxmlError> {
    use quick_xml::events::Event;
    let mut reader = quick_xml::Reader::from_reader(bytes);
    let mut buf = Vec::new();
    let mut depth: u64 = 0;
    let mut elements: u64 = 0;
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(_)) => {
                depth += 1;
                elements += 1;
                if depth > MAX_XML_DEPTH {
                    return Err(OoxmlError::Damaged);
                }
                if elements > most_elements {
                    return Err(OoxmlError::TooLarge);
                }
            }
            Ok(Event::Empty(_)) => {
                elements += 1;
                if elements > most_elements {
                    return Err(OoxmlError::TooLarge);
                }
            }
            Ok(Event::End(_)) => depth = depth.checked_sub(1).ok_or(OoxmlError::Damaged)?,
            Ok(Event::DocType(_)) => return Err(OoxmlError::Damaged),
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(_) => return Err(OoxmlError::Damaged),
        }
        buf.clear();
    }
    if depth != 0 {
        return Err(OoxmlError::Damaged);
    }
    Ok(())
}

/// Relationship types whose targets are parsed as XML by OOXML readers (docx-rs / IronCalc), even if a crafted
/// archive omits a `.xml` suffix.
fn is_xml_rel_type(rel_type: &str) -> bool {
    const XML_TYPES: &[&str] = &[
        "/officedocument",
        "/worksheet",
        "/styles",
        "/numbering",
        "/settings",
        "/websettings",
        "/comments",
        "/commentsextended",
        "/header",
        "/footer",
        "/theme",
        "/fonttable",
        "/footnotes",
        "/endnotes",
        "/sharedstrings",
        "/calcchain",
        "/table",
        "/drawing",
        "/chart",
        "/vmldrawing",
        "/threadedcomment",
        "/core-properties",
        "/extended-properties",
        "/custom-properties",
    ];
    let lower = rel_type.to_lowercase();
    XML_TYPES.iter().any(|suffix| lower.ends_with(suffix))
}

/// Resolves every internal XML relationship target inside a `.rels` part (normalized).
fn xml_rel_targets(rels_path: &str, bytes: &[u8]) -> Vec<String> {
    use quick_xml::events::Event;
    // `_rels/.rels` -> base `""`, `word/_rels/document.xml.rels` -> base `"word/"`.
    let base = match rels_path.rfind("/_rels/") {
        Some(pos) => &rels_path[..=pos],
        None => "",
    };
    let mut reader = quick_xml::Reader::from_reader(bytes);
    let mut buf = Vec::new();
    let mut out = Vec::new();
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e) | Event::Empty(e)) if e.local_name().as_ref() == b"Relationship" => {
                let attr = |k: &[u8]| {
                    e.attributes()
                        .flatten()
                        .find(|a| a.key.local_name().as_ref() == k)
                        .and_then(|a| {
                            a.decoded_and_normalized_value(quick_xml::XmlVersion::Implicit1_0, reader.decoder())
                                .ok()
                                .map(|v| v.to_string())
                        })
                };
                if attr(b"TargetMode").is_some_and(|m| m.eq_ignore_ascii_case("external")) {
                    continue;
                }
                if let (Some(rel_type), Some(target)) = (attr(b"Type"), attr(b"Target"))
                    && is_xml_rel_type(&rel_type)
                {
                    let raw = if target.starts_with(['/', '\\']) {
                        target
                    } else {
                        format!("{base}{target}")
                    };
                    out.push(normalize_part_path(&raw));
                }
            }
            Ok(Event::Eof) | Err(_) => break,
            Ok(_) => {}
        }
        buf.clear();
    }
    out
}

/// [`precheck`] with a given budget for the unpacked bytes (tests use a small one).
#[doc(hidden)]
pub fn precheck_within(bytes: &[u8], budget: u64) -> Result<(), OoxmlError> {
    use std::io::Read;
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(bytes)).map_err(|_| OoxmlError::NotArchive)?;
    if archive.len() > 10_000 {
        return Err(OoxmlError::Damaged);
    }
    let mut total: u64 = 0;
    let mut chunk = vec![0u8; 64 * 1024];
    let mut names = std::collections::HashSet::new();
    let mut extra_xml_targets = std::collections::HashSet::new();
    let mut unchecked_indices: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for i in 0..archive.len() {
        let mut file = archive.by_index(i).map_err(|_| OoxmlError::Damaged)?;
        let normalized = normalize_part_path(file.name());
        // Two parts of one name: two readers (ours, docx-rs's or IronCalc's zip) could each take another one.
        if !names.insert(normalized.clone()) {
            return Err(OoxmlError::Damaged);
        }
        let is_rels = normalized.ends_with(".rels");
        let xml = normalized.ends_with(".xml") || is_rels;
        // The size the archive declares for the entry is whatever its author wrote (with zip64, any u64), and the
        // zip reader does not hold a deflated entry to it. A reader that reserves it must not see a lie.
        let declared = file.size();
        if declared > budget {
            return Err(OoxmlError::TooLarge);
        }
        let mut kept = Vec::new();
        let mut unpacked: u64 = 0;
        // Read in pieces, counting what really comes out.
        loop {
            let n = file.read(&mut chunk).map_err(|_| OoxmlError::Damaged)?;
            if n == 0 {
                break;
            }
            total += n as u64;
            unpacked += n as u64;
            if total > budget {
                return Err(OoxmlError::TooLarge);
            }
            if xml {
                kept.extend_from_slice(&chunk[..n]);
            }
        }
        if unpacked != declared {
            return Err(OoxmlError::Damaged);
        }
        if !xml {
            unchecked_indices.insert(normalized, i);
            continue;
        }
        check_xml(&kept)?;
        if is_rels {
            for target in xml_rel_targets(&normalized, &kept) {
                if !target.ends_with(".xml") && !target.ends_with(".rels") {
                    extra_xml_targets.insert(target);
                }
            }
        }
    }
    for target in extra_xml_targets {
        if let Some(&index) = unchecked_indices.get(&target) {
            let mut file = archive.by_index(index).map_err(|_| OoxmlError::Damaged)?;
            let mut kept = Vec::new();
            file.by_ref().take(budget.saturating_add(1)).read_to_end(&mut kept).map_err(|_| OoxmlError::Damaged)?;
            if kept.len() as u64 > budget {
                return Err(OoxmlError::TooLarge);
            }
            check_xml(&kept)?;
        }
    }
    Ok(())
}


/// The parts of an archive that passed [`precheck`]: every name, and the bytes of the XML parts `wanted` picks.
/// Every part name, and the (name, bytes) of the parts picked.
pub type Parts = (Vec<String>, Vec<(String, Vec<u8>)>);

pub fn parts(bytes: &[u8], wanted: impl Fn(&str) -> bool) -> Result<Parts, OoxmlError> {
    use std::io::Read;
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(bytes)).map_err(|_| OoxmlError::NotArchive)?;
    let mut names = Vec::with_capacity(archive.len());
    let mut picked = Vec::new();
    for i in 0..archive.len() {
        let mut file = archive.by_index(i).map_err(|_| OoxmlError::Damaged)?;
        let name = file.name().to_string();
        if wanted(&name) {
            let mut kept = Vec::new();
            file.by_ref().take(MAX_UNPACKED).read_to_end(&mut kept).map_err(|_| OoxmlError::Damaged)?;
            picked.push((name.clone(), kept));
        }
        names.push(name);
    }
    Ok((names, picked))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    fn zip_of(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut cursor = std::io::Cursor::new(Vec::new());
        {
            let mut w = zip::ZipWriter::new(&mut cursor);
            let opts = zip::write::SimpleFileOptions::default();
            for (name, data) in entries {
                w.start_file(*name, opts).expect("start_file");
                w.write_all(data).expect("write_all");
            }
            w.finish().expect("finish");
        }
        cursor.into_inner()
    }

    #[test]
    fn the_elements_of_a_part_are_counted() {
        // Ten elements: one that nests and nine empty ones.
        let part = format!("<a>{}</a>", "<b/>".repeat(9));
        assert_eq!(check_xml_within(part.as_bytes(), 10), Ok(()));
        assert_eq!(check_xml_within(part.as_bytes(), 9), Err(OoxmlError::TooLarge));
        let nested = "<a><b><c><d/></c></b></a>";
        assert_eq!(check_xml_within(nested.as_bytes(), 4), Ok(()));
        assert_eq!(check_xml_within(nested.as_bytes(), 3), Err(OoxmlError::TooLarge));
    }

    #[test]
    fn uppercase_xml_and_doctype_are_still_checked() {
        let deep = format!("{}x{}", "<a>".repeat(MAX_XML_DEPTH as usize + 5), "</a>".repeat(MAX_XML_DEPTH as usize + 5));
        assert_eq!(precheck(&zip_of(&[("word/document.XML", deep.as_bytes())])), Err(OoxmlError::Damaged));
        let doctype = b"<!DOCTYPE x [<!ENTITY a \"b\">]><x/>";
        assert_eq!(precheck(&zip_of(&[("xl/worksheets/sheet1.XML", doctype)])), Err(OoxmlError::Damaged));
        // Duplicate paths differing only by `./` or leading `/` must be rejected.
        assert_eq!(
            precheck(&zip_of(&[("xl/workbook.xml", b"<workbook/>"), ("xl/./workbook.xml", b"<workbook/>")])),
            Err(OoxmlError::Damaged)
        );
        // Non-.xml worksheet referenced from .rels must still be depth/DOCTYPE checked.
        let rels = br#"<Relationships><Relationship Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="./worksheets/sheet1.bin"/></Relationships>"#;
        assert_eq!(
            precheck(&zip_of(&[("xl/_rels/workbook.xml.rels", rels), ("xl/worksheets/sheet1.bin", deep.as_bytes())])),
            Err(OoxmlError::Damaged)
        );
    }
}
