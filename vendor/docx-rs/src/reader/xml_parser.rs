use std::cell::Cell;
use std::collections::VecDeque;
use std::io::{BufReader, Read};

use quick_xml::encoding::Decoder;
use quick_xml::escape::unescape;
use quick_xml::events::{BytesEnd, BytesRef, BytesStart, BytesText, Event};
use quick_xml::Reader;
use quick_xml::XmlVersion;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnedName {
    pub local_name: String,
    pub namespace: Option<String>,
    pub prefix: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnedAttribute {
    pub name: OwnedName,
    pub value: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Namespace {
    mappings: Vec<(String, String)>,
}

impl Namespace {
    pub fn empty() -> Self {
        Self {
            mappings: Vec::new(),
        }
    }
}

impl IntoIterator for Namespace {
    type Item = (String, String);
    type IntoIter = std::vec::IntoIter<(String, String)>;

    fn into_iter(self) -> Self::IntoIter {
        self.mappings.into_iter()
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum XmlEvent {
    StartElement {
        name: OwnedName,
        attributes: Vec<OwnedAttribute>,
        namespace: Namespace,
    },
    EndElement {
        name: OwnedName,
    },
    Characters(String),
    Whitespace(String),
    EndDocument,
}

/// Zeyt: the deepest element nesting one part may have. The element readers call each other for nested elements (a
/// table in a cell of a table…), so the nesting of the file is the depth of the stack, and a stack overflow ends
/// the process. Word's own files stay far below.
pub const MAX_XML_DEPTH: usize = 64;

/// Zeyt: the most elements the parts of one document may have, all that `read_docx` parses together. An element
/// may take a place in its parent's list (88 bytes in a paragraph's, twice that while the list grows) however
/// short it is in the file, so it is the number of elements that bounds the memory of reading, not the size of the
/// archive: 400 MB at the limit. Word's files of hundreds of pages have tens to hundreds of thousands; a text with
/// a run for every word and half a dozen properties on each, about a million for 300 pages.
pub const MAX_XML_ELEMENTS: usize = 2_000_000;

/// Zeyt: the most the content elements of one document may weigh together ([`weight`]): about 800 bytes of the
/// values the readers build for each unit — 400 MB at the limit, where 256 MiB of `<w:p/>` was 100 GB. A text of
/// two million characters with a run for every word (330 000 of them) in 50 000 paragraphs weighs 480 000; a table
/// of 1000 × 64 with text in every cell, about 385 000.
pub const MAX_XML_CONTENT_WEIGHT: usize = 500_000;

/// Zeyt: what the value a reader builds for an element takes, in units of about 800 bytes; 0 for the elements that
/// are a field of their parent's value or a place in its list. By the local name alone: an element of that name the
/// readers skip is counted too, which only makes the count larger.
fn weight(name: &[u8]) -> usize {
    let local = match name.iter().position(|byte| *byte == b':') {
        Some(colon) => &name[colon + 1..],
        None => name,
    };
    match local {
        // `Style`: 4312 bytes.
        b"style" => 6,
        // `Level`: 3192 bytes, and a `LevelOverride` holds one; a `StructuredDataTag` is 840, but one that is a
        // table of contents becomes a `TableOfContents`: 2800.
        b"lvl" | b"lvlOverride" | b"sdt" => 4,
        // `Paragraph`: 2408 bytes; a `ParagraphPropertyChange` holds the properties of another (2352).
        b"p" | b"pPrChange" => 3,
        // `TableCell`: 576 bytes in its row's list, which grows by doubling.
        b"tc" => 2,
        // `Run`: 736 bytes, `Table`: 616, `TableRow`: 224; and the small elements kept in a box of their own
        // besides their place in a list: `InstrText` (272), `Drawing` with its `Pic` (224), `CommentRangeStart`
        // with its `Comment` (about 250).
        b"r" | b"tbl" | b"tr" | b"instrText" | b"drawing" | b"commentRangeStart" => 1,
        _ => 0,
    }
}

thread_local! {
    /// Zeyt: the elements and the weight of the parts of the document `read_docx` is reading on this thread, all
    /// of them together; `None` outside it, where a reader counts for itself. For the document and not for each
    /// part: any number of parts may be read (a header for every relationship that names one).
    static DOCUMENT: Cell<Option<(usize, usize)>> = const { Cell::new(None) };
}

/// Zeyt: until it is dropped, the parts read on this thread are counted together, as one document.
pub(crate) struct DocumentCount(());

impl DocumentCount {
    pub(crate) fn start() -> Self {
        DOCUMENT.with(|document| document.set(Some((0, 0))));
        DocumentCount(())
    }
}

impl Drop for DocumentCount {
    fn drop(&mut self) {
        DOCUMENT.with(|document| document.set(None));
    }
}

/// Zeyt: what a part has had so far, against the limits above. Kept by the event reader itself, so every part
/// docx-rs parses is bounded, whichever way its name got to the reader.
#[derive(Default)]
struct Limits {
    depth: usize,
    elements: usize,
    content: usize,
    /// A limit was passed, or the part has a DOCTYPE: nothing more is read from it.
    refused: bool,
}

impl Limits {
    /// An element starts; `nests` — it has an end tag of its own (not `<a/>`).
    fn open(&mut self, name: &[u8], nests: bool) -> Result<(), quick_xml::Error> {
        if nests {
            self.depth += 1;
        }
        let weight = weight(name);
        let (elements, content) = DOCUMENT.with(|document| match document.get() {
            Some((elements, content)) => {
                let now = (elements + 1, content + weight);
                document.set(Some(now));
                now
            }
            None => {
                self.elements += 1;
                self.content += weight;
                (self.elements, self.content)
            }
        });
        if self.depth > MAX_XML_DEPTH
            || elements > MAX_XML_ELEMENTS
            || content > MAX_XML_CONTENT_WEIGHT
        {
            return Err(self.refuse());
        }
        Ok(())
    }

    fn close(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn refuse(&mut self) -> quick_xml::Error {
        self.refused = true;
        refusal()
    }
}

/// Zeyt: the error of a part over a limit or with a DOCTYPE.
fn refusal() -> quick_xml::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, "the part is over a limit").into()
}

pub struct EventReader<R: Read> {
    reader: Reader<BufReader<R>>,
    buf: Vec<u8>,
    pending: VecDeque<XmlEvent>,
    finished: bool,
    limits: Limits,
}

impl<R: Read> EventReader<R> {
    pub fn new(reader: R) -> Self {
        let mut reader = Reader::from_reader(BufReader::new(reader));
        {
            let config = reader.config_mut();
            config.trim_text(false);
            config.check_end_names = true;
            config.expand_empty_elements = false;
        }
        Self {
            reader,
            buf: Vec::new(),
            pending: VecDeque::new(),
            finished: false,
            limits: Limits::default(),
        }
    }

    pub fn next_event(&mut self) -> Result<XmlEvent, quick_xml::Error> {
        self.read_next()
    }

    /// Zeyt: for a reader that cannot return an error itself: every later read fails.
    pub(crate) fn fail(&mut self) {
        self.limits.refused = true;
    }

    fn read_next(&mut self) -> Result<XmlEvent, quick_xml::Error> {
        // Zeyt: a refused part stays refused. Some readers go on after an error of a nested one.
        if self.limits.refused {
            return Err(refusal());
        }
        if let Some(event) = self.pending.pop_front() {
            return Ok(event);
        }
        // Zeyt: the end of the document is reported once. A reader that asks again is still inside an element that
        // never closed (a truncated or broken file); returning `EndDocument` again made its loop spin for ever.
        if self.finished {
            return Err(quick_xml::errors::IllFormedError::MissingEndTag(String::new()).into());
        }

        loop {
            self.buf.clear();
            match self.reader.read_event_into(&mut self.buf)? {
                Event::Start(element) => {
                    self.limits.open(element.name().as_ref(), true)?;
                    let decoder = self.reader.decoder();
                    let event = Self::build_start_event(element, decoder)?;
                    return Ok(event);
                }
                Event::Empty(element) => {
                    self.limits.open(element.name().as_ref(), false)?;
                    let decoder = self.reader.decoder();
                    let event = Self::build_start_event(element, decoder)?;
                    if let XmlEvent::StartElement { name, .. } = &event {
                        self.pending
                            .push_back(XmlEvent::EndElement { name: name.clone() });
                    }
                    return Ok(event);
                }
                Event::End(element) => {
                    self.limits.close();
                    let name = build_name_from_end(&element)?;
                    return Ok(XmlEvent::EndElement { name });
                }
                Event::Text(text) => {
                    let text = decode_text(text)?;
                    return self.read_text_event(text);
                }
                Event::GeneralRef(reference) => {
                    let text = decode_reference(reference)?;
                    return self.read_text_event(text);
                }
                Event::CData(text) => {
                    let decoded = self.reader.decoder().decode(text.as_ref())?.into_owned();
                    return Ok(XmlEvent::Characters(decoded));
                }
                Event::Eof => {
                    self.finished = true;
                    return Ok(XmlEvent::EndDocument);
                }
                // Zeyt: no part of a .docx has a DOCTYPE; one is there for its entities.
                Event::DocType(_) => return Err(self.limits.refuse()),
                Event::Decl(_) | Event::PI(_) | Event::Comment(_) => {
                    // Skip non-structural events
                }
            }
        }
    }

    fn read_text_event(&mut self, mut text: String) -> Result<XmlEvent, quick_xml::Error> {
        loop {
            self.buf.clear();
            match self.reader.read_event_into(&mut self.buf)? {
                Event::Text(next_text) => {
                    text.push_str(&decode_text(next_text)?);
                }
                Event::GeneralRef(reference) => {
                    text.push_str(&decode_reference(reference)?);
                }
                Event::Start(element) => {
                    self.limits.open(element.name().as_ref(), true)?;
                    let decoder = self.reader.decoder();
                    let event = Self::build_start_event(element, decoder)?;
                    self.pending.push_back(event);
                    break;
                }
                Event::Empty(element) => {
                    self.limits.open(element.name().as_ref(), false)?;
                    let decoder = self.reader.decoder();
                    let event = Self::build_start_event(element, decoder)?;
                    let end_event = if let XmlEvent::StartElement { name, .. } = &event {
                        Some(XmlEvent::EndElement { name: name.clone() })
                    } else {
                        None
                    };
                    self.pending.push_back(event);
                    if let Some(end_event) = end_event {
                        self.pending.push_back(end_event);
                    }
                    break;
                }
                Event::End(element) => {
                    self.limits.close();
                    let name = build_name_from_end(&element)?;
                    self.pending.push_back(XmlEvent::EndElement { name });
                    break;
                }
                Event::CData(text) => {
                    let decoded = self.reader.decoder().decode(text.as_ref())?.into_owned();
                    self.pending.push_back(XmlEvent::Characters(decoded));
                    break;
                }
                Event::Eof => {
                    self.pending.push_back(XmlEvent::EndDocument);
                    break;
                }
                Event::DocType(_) => return Err(self.limits.refuse()),
                Event::Decl(_) | Event::PI(_) | Event::Comment(_) => {
                    break;
                }
            }
        }

        if text
            .as_bytes()
            .iter()
            .all(|byte| matches!(byte, b' ' | b'\t' | b'\n' | b'\r'))
        {
            Ok(XmlEvent::Whitespace(text))
        } else {
            Ok(XmlEvent::Characters(text))
        }
    }

    fn build_start_event(
        element: BytesStart<'_>,
        decoder: Decoder,
    ) -> Result<XmlEvent, quick_xml::Error> {
        let name = build_name_from_start(&element)?;
        let attributes = build_attributes(&element, decoder)?;
        Ok(XmlEvent::StartElement {
            name,
            attributes,
            namespace: Namespace::empty(),
        })
    }
}

impl<R: Read> Iterator for EventReader<R> {
    type Item = Result<XmlEvent, quick_xml::Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.finished {
            return None;
        }
        match self.read_next() {
            Ok(XmlEvent::EndDocument) => {
                self.finished = true;
                Some(Ok(XmlEvent::EndDocument))
            }
            Ok(event) => Some(Ok(event)),
            Err(e) => {
                self.finished = true;
                Some(Err(e))
            }
        }
    }
}

fn build_name_from_start(element: &BytesStart<'_>) -> Result<OwnedName, quick_xml::Error> {
    let name = element.name();
    Ok(split_qname(name.as_ref()))
}

fn build_name_from_end(element: &BytesEnd<'_>) -> Result<OwnedName, quick_xml::Error> {
    let name = element.name();
    Ok(split_qname(name.as_ref()))
}

fn decode_text(text: BytesText<'_>) -> Result<String, quick_xml::Error> {
    Ok(text.xml_content(XmlVersion::Implicit1_0)?.into_owned())
}

fn decode_reference(reference: BytesRef<'_>) -> Result<String, quick_xml::Error> {
    if let Some(ch) = reference.resolve_char_ref()? {
        return Ok(ch.to_string());
    }
    let reference = reference.xml_content(XmlVersion::Implicit1_0)?;
    match reference.as_ref() {
        "lt" => return Ok("<".to_owned()),
        "gt" => return Ok(">".to_owned()),
        "amp" => return Ok("&".to_owned()),
        "apos" => return Ok("'".to_owned()),
        "quot" => return Ok("\"".to_owned()),
        _ => {}
    }
    let escaped = format!("&{reference};");
    Ok(unescape(&escaped)?.into_owned())
}

fn split_qname(raw: &[u8]) -> OwnedName {
    if let Some(idx) = raw.iter().position(|byte| *byte == b':') {
        let prefix = String::from_utf8_lossy(&raw[..idx]).into_owned();
        let local = String::from_utf8_lossy(&raw[idx + 1..]).into_owned();
        OwnedName {
            local_name: local,
            namespace: None,
            prefix: Some(prefix),
        }
    } else {
        OwnedName {
            local_name: String::from_utf8_lossy(raw).into_owned(),
            namespace: None,
            prefix: None,
        }
    }
}

fn build_attributes(
    element: &BytesStart<'_>,
    decoder: Decoder,
) -> Result<Vec<OwnedAttribute>, quick_xml::Error> {
    let mut raw_attributes = element.attributes();
    let iter = raw_attributes.with_checks(false);
    let mut attributes = Vec::with_capacity(iter.size_hint().0);
    for attr_result in iter {
        let attr = attr_result.map_err(quick_xml::Error::from)?;
        let value = attr
            .decoded_and_normalized_value(XmlVersion::Implicit1_0, decoder)?
            .into_owned();
        let name = split_qname(attr.key.as_ref());
        attributes.push(OwnedAttribute { name, value });
    }
    Ok(attributes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_xml_entities_in_text_and_attributes() {
        let xml = r#"<w:t w:val="A &amp; B">A &amp; B</w:t>"#;
        let mut reader = EventReader::new(xml.as_bytes());

        let start = reader.next_event().unwrap();
        match start {
            XmlEvent::StartElement {
                name, attributes, ..
            } => {
                assert_eq!(name.prefix.as_deref(), Some("w"));
                assert_eq!(name.local_name, "t");
                assert_eq!(attributes[0].name.prefix.as_deref(), Some("w"));
                assert_eq!(attributes[0].name.local_name, "val");
                assert_eq!(attributes[0].value, "A & B");
            }
            event => panic!("expected start element, got {event:?}"),
        }

        assert_eq!(
            reader.next_event().unwrap(),
            XmlEvent::Characters("A & B".to_string())
        );
        assert!(matches!(
            reader.next_event().unwrap(),
            XmlEvent::EndElement { name } if name.local_name == "t"
        ));
        assert_eq!(reader.next_event().unwrap(), XmlEvent::EndDocument);
    }
}
