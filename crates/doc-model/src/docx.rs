// SPDX-License-Identifier: Apache-2.0
//! `.docx` import and export through docx-rs 0.4.22 (MIT), the design notes
//!
//! What the model keeps: headings 1–3 (and Title), quotes, bullet and numbered lists with levels, alignment, bold,
//! italic, underline, strikethrough, three typefaces and the palette's colours for text and highlight,
//! external links, tables with horizontal and vertical merges (text and its marks in cells), inline pictures,
//! comments with author and text. Everything else is counted in [`Simplified`] so the sheet «Часть оформления изменится» can say what
//! changes; nothing simplified — no sheet.
//!
//! The import never drops text silently: tracked changes are accepted (insertions stay, deletions go),
//! content controls and tables of contents become plain text, a table inside a cell becomes lines of that cell, a table
//! too large for the model becomes paragraphs, a text box's text stays in its paragraph — each named in [`Simplified`].
//!
//! Foreign files are parsed by [`import`] on a thread of its own under `catch_unwind`: docx-rs panics on some broken
//! input (`expect` in its reader and in `Pic::new`), and a panic must not take the app down.

use crate::model::DocModel;
use crate::view::{Object, Run};
use crate::{Align, Block, BlockKind, Font, ImageRef, Mark, ModelError, Palette, TableEdit};
use docx_rs::{
    AbstractNumbering, AlignmentType, BorderType, CommentChild, ParagraphBorder, ParagraphBorderPosition, ParagraphBorders,
    RunFonts, Shading, DocumentChild, Docx, DrawingData, Hyperlink, HyperlinkData, HyperlinkType, InsertChild, MoveToChild,
    DeleteChild, MoveFromChild, CommentRangeStart, CommentRangeEnd, StructuredDataTag, StructuredDataTagChild,
    TableOfContents, TocContent, TextBoxContentChild,
    IndentLevel, Level, LevelJc, LevelText, NumberFormat, Numbering, NumberingId, Paragraph, ParagraphChild, Pic,
    Run as DocxRun, RunChild, SpecialIndentType, Start, Style, StyleType, Table, TableCell, TableCellContent,
    TableChild, TableRow, TableRowChild, VMergeType,
};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::panic::{AssertUnwindSafe, catch_unwind};

/// The largest `.docx` the import reads.
pub const MAX_DOCX: usize = 64 * 1024 * 1024;

pub use crate::ooxml::{MAX_UNPACKED, MAX_XML_DEPTH};

/// How long the caller waits for an import. docx-rs can loop for ever on some broken XML (its readers wait for an end
/// tag past the end of the document); the XML check below closes the cases found by the fuzz, this bounds the rest.
/// While [`IMPORTS_LEFT_RUNNING_MOST`] timed-out threads still run, new imports return [`DocxError::TimedOut`] at once.
/// The import's own work — writing the document from what the reader or the parser returned — stops at the same
/// moment ([`Deadline`]); only a reader or parser that has not returned runs on.
pub const IMPORT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Imports past their time that may still run before new ones are refused.
pub const IMPORTS_LEFT_RUNNING_MOST: usize = 2;

static LEFT_RUNNING: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// The moment an import's caller stops waiting. The import asks it between its steps, so its thread ends then too
/// instead of working on, with the file and the document it builds, for a caller that has gone.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Deadline(std::time::Instant);

impl Deadline {
    pub(crate) fn check(self) -> Result<(), DocxError> {
        if std::time::Instant::now() >= self.0 {
            return Err(DocxError::TimedOut);
        }
        Ok(())
    }
}

/// Runs an untrusted import on a dedicated thread with `stack_size`, catching panics and bounding timed-out threads.
pub(crate) fn run_import_thread(
    name: &str,
    stack_size: usize,
    work: impl FnOnce(Deadline) -> Result<Imported, DocxError> + Send + 'static,
) -> Result<Imported, DocxError> {
    use std::sync::atomic::Ordering::SeqCst;
    const RUNNING: u8 = 0;
    const TIMED_OUT: u8 = 1;
    const DONE: u8 = 2;

    if LEFT_RUNNING.load(SeqCst) >= IMPORTS_LEFT_RUNNING_MOST {
        return Err(DocxError::TimedOut);
    }
    let (tx, rx) = std::sync::mpsc::channel();
    let state = std::sync::Arc::new(std::sync::atomic::AtomicU8::new(RUNNING));
    let mine = state.clone();
    let deadline = Deadline(std::time::Instant::now() + IMPORT_TIMEOUT);
    std::thread::Builder::new()
        .name(name.into())
        .stack_size(stack_size)
        .spawn(move || {
            let result = catch_unwind(AssertUnwindSafe(|| work(deadline))).unwrap_or(Err(DocxError::Damaged));
            if mine.swap(DONE, SeqCst) == TIMED_OUT {
                LEFT_RUNNING.fetch_sub(1, SeqCst);
            }
            let _ = tx.send(result);
        })
        .map_err(|_| DocxError::Damaged)?;
    match rx.recv_timeout(IMPORT_TIMEOUT) {
        Ok(result) => result,
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            LEFT_RUNNING.fetch_add(1, SeqCst);
            if state.compare_exchange(RUNNING, TIMED_OUT, SeqCst, SeqCst).is_err() {
                LEFT_RUNNING.fetch_sub(1, SeqCst);
            }
            Err(DocxError::TimedOut)
        }
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => Err(DocxError::Damaged),
    }
}

/// What changed on the way in or out: codes for the screens' string catalogues.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Simplified {
    /// Fonts, sizes, colours, underline, highlight, strikethrough, super/subscript.
    TextFormatting,
    /// Alignment, indents, spacing, other paragraph styles.
    ParagraphFormatting,
    /// Page size, margins, sections, columns.
    PageSetup,
    HeadersFooters,
    /// Footnotes and endnotes.
    Footnotes,
    /// Tracked changes were accepted: insertions and moved-in text stay as text, deletions and moved-out text go.
    TrackedChanges,
    /// Field codes and page numbers: the text a field shows stays, the field itself does not.
    Fields,
    /// Text boxes and drawn shapes: a text box's text stays, in its paragraph; the box and the shapes go.
    Shapes,
    /// A floating picture became inline.
    FloatingPictures,
    /// Bookmarks and links to them.
    Bookmarks,
    /// Table styles, cell shading, column widths.
    TableFormatting,
    /// Headings, lists, links or pictures inside table cells became plain text; a table too large for the model became
    /// paragraphs, its cells divided by tabs.
    TableContent,
    /// List glyphs and numbering formats other than bullets and 1, 2, 3.
    ListFormatting,
    /// A line break inside a paragraph became a space.
    LineBreaks,
    /// A picture whose bytes are missing or unreadable.
    MissingPictures,
    /// A comment that could not be kept: no range in the text (or one inside a table cell) and no thread to join, an
    /// empty one, one cut at 16 KiB, or one with more than paragraphs.
    CommentDetails,
    /// Task lists became bullet lists with ☐/☑ (export).
    TaskLists,
    /// A link whose address is not http, https or mailto, or longer than 2048, became plain text.
    UnsafeLinks,
    /// Content controls (form fields) and tables of contents became plain text: «поля форм стали текстом».
    FormFields,
    /// A table inside a table cell became text: its rows as lines of the cell, its cells divided by tabs.
    NestedTables,
}

/// Why a `.docx` could not be read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DocxError {
    #[error("the file is too large")]
    TooLarge,
    #[error("the file is not a .docx")]
    NotDocx,
    /// The reader panicked or failed inside: a broken file.
    #[error("the file is damaged")]
    Damaged,
    /// The import did not finish in [`IMPORT_TIMEOUT`].
    #[error("the file takes too long to read")]
    TimedOut,
    #[error("model: {0}")]
    Model(String),
    /// Export: a picture's bytes are of no format that can be written into the file (not JPEG, PNG or GIF, and not
    /// readable to be turned into PNG). The screen says so; nothing is left out silently.
    #[error("a picture cannot be written into the file")]
    UnreadablePicture,
}

impl From<crate::ooxml::OoxmlError> for DocxError {
    fn from(e: crate::ooxml::OoxmlError) -> Self {
        match e {
            crate::ooxml::OoxmlError::NotArchive => DocxError::NotDocx,
            crate::ooxml::OoxmlError::TooLarge => DocxError::TooLarge,
            crate::ooxml::OoxmlError::Damaged => DocxError::Damaged,
        }
    }
}

/// [`crate::ooxml::precheck_within`] for tests, in this module's errors.
#[doc(hidden)]
pub fn precheck_within(bytes: &[u8], budget: u64) -> Result<(), DocxError> {
    crate::ooxml::precheck_within(bytes, budget).map_err(DocxError::from)
}

impl From<ModelError> for DocxError {
    fn from(e: ModelError) -> Self {
        match e {
            // More text than the model takes (a run over `MAX_INSERT`, a text past `EDITABLE_MOST`): the file is
            // too large, not damaged.
            ModelError::TooLarge => DocxError::TooLarge,
            e => DocxError::Model(e.to_string()),
        }
    }
}

/// A comment of the imported file, to write into the comment stream once the document exists (event 14). Its author is the person who imports; `file_author` and `file_date` are only what the file says, shown as
/// text («Автор в файле: …, дата»), never as a Zeyt account. A reply of Word
/// (`w15:paraIdParent` in `commentsExtended.xml`) has its thread's `thread` and `anchor` and comes after it, in the
/// file's order; without `commentsExtended.xml` (an older Word) every comment is a thread of its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedComment {
    /// The anchor's id in the text: `thread` in hex ([`crate::anchor_id`]).
    pub anchor: String,
    /// The thread's id for `DocSession.writeComment`: 16 random bytes; the same for a thread's replies.
    pub thread: [u8; 16],
    /// The name the file gives, at most 255 bytes.
    pub file_author: String,
    /// `w:date`, seconds since 1970; none if the file gives none (or one that does not read).
    pub file_date: Option<u64>,
    /// Not empty, at most 16 KiB.
    pub text: String,
}

/// A picture of the imported file, to upload as a file of the storage under `key` (the `ImageRef::blob` until then).
/// One file for a picture the text draws more than once: several pictures of the document then have its key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedImage {
    pub key: String,
    pub mime: String,
    pub bytes: Vec<u8>,
}

#[derive(Debug)]
pub struct Imported {
    /// The new document's state (open it with [`DocModel::open`]: history starts here, undo is empty).
    pub state: Vec<u8>,
    pub images: Vec<ImportedImage>,
    pub comments: Vec<ImportedComment>,
    /// Sorted; empty — nothing changed.
    pub simplified: Vec<Simplified>,
}

/// Imports a `.docx` on a thread of its own (larger stack, panics caught). Call it off the main thread.
pub fn import(bytes: Vec<u8>, peer: u64) -> Result<Imported, DocxError> {
    if bytes.len() > MAX_DOCX {
        return Err(DocxError::TooLarge);
    }
    if !bytes.starts_with(b"PK") {
        return Err(DocxError::NotDocx);
    }
    crate::ooxml::precheck(&bytes).map_err(DocxError::from)?;
    run_import_thread("zeyt-docx-import", 16 * 1024 * 1024, move |deadline| {
        import_here(&bytes, peer, deadline, MAX_PICTURES_BYTES)
    })
}

/// The most pictures one import keeps; the rest are reported as missing.
pub const MAX_PICTURES: usize = 500;

/// The largest picture file one import keeps.
pub const MAX_PICTURE_BYTES: usize = 20 * 1024 * 1024;

/// The most bytes of picture files one import keeps, all of them together; the rest are reported as missing. What
/// the whole archive may unpack to ([`MAX_UNPACKED`]): the pictures of a file that passed the check are within it,
/// unless one part is named by many relationships — each of those is a copy in memory.
pub const MAX_PICTURES_BYTES: usize = MAX_UNPACKED as usize;

/// The most pixels a picture may have by its header (width × height), so showing it cannot exhaust memory.
pub const MAX_PICTURE_PIXELS: u64 = 50_000_000;

/// Width and height in pixels from a PNG, GIF or JPEG header; `None` for anything else or a broken header.
pub fn picture_size(bytes: &[u8]) -> Option<(u32, u32)> {
    let be32 = |b: &[u8]| u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
    if bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        // IHDR comes first.
        if bytes.len() >= 24 && &bytes[12..16] == b"IHDR" {
            return Some((be32(&bytes[16..20]), be32(&bytes[20..24])));
        }
        return None;
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        if bytes.len() >= 10 {
            return Some((u16::from_le_bytes([bytes[6], bytes[7]]) as u32, u16::from_le_bytes([bytes[8], bytes[9]]) as u32));
        }
        return None;
    }
    if bytes.starts_with(&[0xFF, 0xD8]) {
        // Walk the segments to the first start-of-frame.
        let mut at = 2;
        while at + 4 <= bytes.len() {
            if bytes[at] != 0xFF {
                return None;
            }
            let marker = bytes[at + 1];
            if marker == 0xFF {
                at += 1;
                continue;
            }
            if marker == 0xD8 || marker == 0x01 || (0xD0..=0xD7).contains(&marker) {
                at += 2;
                continue;
            }
            let len = u16::from_be_bytes([bytes[at + 2], bytes[at + 3]]) as usize;
            if len < 2 {
                return None;
            }
            let sof = matches!(marker, 0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF);
            if sof {
                if at + 9 > bytes.len() {
                    return None;
                }
                let h = u16::from_be_bytes([bytes[at + 5], bytes[at + 6]]) as u32;
                let w = u16::from_be_bytes([bytes[at + 7], bytes[at + 8]]) as u32;
                return Some((w, h));
            }
            at += 2 + len;
        }
        return None;
    }
    None
}

fn json<T: serde::Serialize>(v: &T) -> Value {
    serde_json::to_value(v).unwrap_or(Value::Null)
}

struct Importer<'a> {
    model: DocModel,
    docx: &'a Docx,
    images: Vec<ImportedImage>,
    comments: Vec<ImportedComment>,
    simplified: BTreeMap<Simplified, usize>,
    /// A comment's id → where its range starts.
    open: HashMap<usize, u32>,
    /// Comments with a range in the text, in the order their ranges end: (id, start, end).
    ranges: Vec<(usize, u32, u32)>,
    /// The next paragraph goes into the empty one at the end of the body.
    reuse: bool,
    /// A list of the file (`w:numId`) → the list id the model gives it: one numId, one list, whatever lies between.
    lists: HashMap<usize, String>,
    /// A picture of the file (its relationship id) → the key of its file in `images`: drawn again, it is the same
    /// file, not another copy of its bytes.
    picture_keys: HashMap<String, String>,
    /// The pictures put into the document, against [`MAX_PICTURES`].
    pictures: usize,
    /// What is left of the bytes `images` may hold.
    picture_bytes_left: usize,
    /// The UTF-16 length of the text of the cell being filled.
    cell_end: u32,
    deadline: Deadline,
}

type R<T> = Result<T, DocxError>;

/// The marks of a run of the file, as the model keeps them.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
struct RunMarks {
    bold: bool,
    italic: bool,
    underline: bool,
    strike: bool,
    font: Font,
    color: Option<Palette>,
    highlight: Option<Palette>,
}

impl RunMarks {
    /// Every mark set explicitly: text typed after a bold run grows bold.
    fn all(self) -> [(Mark, bool); 7] {
        [
            (Mark::Bold, self.bold),
            (Mark::Italic, self.italic),
            (Mark::Underline, self.underline),
            (Mark::Strike, self.strike),
            (Mark::Font(self.font), true),
            (Mark::Color(self.color.unwrap_or(Palette::Gray)), self.color.is_some()),
            (Mark::Highlight(self.highlight.unwrap_or(Palette::Gray)), self.highlight.is_some()),
        ]
    }
}

/// `RRGGBB` → (r, g, b).
fn rgb(hex: &str) -> Option<(i32, i32, i32)> {
    let h = hex.trim_start_matches('#');
    if h.len() != 6 {
        return None;
    }
    let n = i32::from_str_radix(h, 16).ok()?;
    Some((n >> 16 & 0xFF, n >> 8 & 0xFF, n & 0xFF))
}

/// sRGB → CIELAB (D65): distances there follow what the eye sees, not the channels' numbers.
fn lab((r, g, b): (i32, i32, i32)) -> (f64, f64, f64) {
    let lin = |c: i32| {
        let c = f64::from(c) / 255.0;
        if c <= 0.04045 { c / 12.92 } else { ((c + 0.055) / 1.055).powf(2.4) }
    };
    let (r, g, b) = (lin(r), lin(g), lin(b));
    let x = (0.4124 * r + 0.3576 * g + 0.1805 * b) / 0.95047;
    let y = 0.2126 * r + 0.7152 * g + 0.0722 * b;
    let z = (0.0193 * r + 0.1192 * g + 0.9505 * b) / 1.08883;
    let f = |t: f64| if t > 0.008856 { t.cbrt() } else { 7.787 * t + 16.0 / 116.0 };
    let (fx, fy, fz) = (f(x), f(y), f(z));
    (116.0 * fy - 16.0, 500.0 * (fx - fy), 200.0 * (fy - fz))
}

/// The palette's nearest colour to `hex` among `of` (text or highlight values), in CIELAB; `exact` if it is one of
/// them.
fn nearest(hex: &str, of: fn(Palette) -> &'static str) -> Option<(Palette, bool)> {
    let c = rgb(hex)?;
    let (l, a, b) = lab(c);
    Palette::ALL
        .into_iter()
        .map(|p| {
            let pc = rgb(of(p)).unwrap_or_default();
            let (pl, pa, pb) = lab(pc);
            (p, (l - pl).powi(2) + (a - pa).powi(2) + (b - pb).powi(2), pc == c)
        })
        .min_by(|x, y| x.1.total_cmp(&y.1))
        .map(|(p, _, exact)| (p, exact))
}

/// Word's named highlight colours.
fn highlight_hex(name: &str) -> Option<&'static str> {
    Some(match name {
        "yellow" => "FFFF00",
        "green" => "00FF00",
        "cyan" => "00FFFF",
        "magenta" => "FF00FF",
        "blue" => "0000FF",
        "red" => "FF0000",
        "darkBlue" => "000080",
        "darkCyan" => "008080",
        "darkGreen" => "008000",
        "darkMagenta" => "800080",
        "darkRed" => "800000",
        "darkYellow" => "808000",
        "darkGray" => "808080",
        "lightGray" => "C0C0C0",
        "black" => "000000",
        "white" => "FFFFFF",
        _ => return None,
    })
}

/// The typeface the export writes.
const SERIF: &str = "Times New Roman";
const MONO: &str = "Courier New";

/// A font of the file → one of three typefaces, and whether that is exact (the export's own names, or a document
/// font a reader would take as system).
fn typeface(name: &str) -> (Font, bool) {
    let n = name.to_lowercase();
    let mono = ["mono", "courier", "consolas", "menlo", "monaco", "code", "lucida console", "fixed"];
    let serif = [
        "times", "georgia", "cambria", "garamond", "palatino", "book antiqua", "baskerville", "constantia", "century",
        "minion", "new york", "charter", "merriweather",
    ];
    let system = ["calibri", "aptos", "arial", "helvetica", "segoe ui", "roboto", "sf pro", "inter", "liberation sans"];
    if mono.iter().any(|m| n.contains(m)) {
        (Font::Mono, name == MONO)
    } else if serif.iter().any(|m| n.contains(m)) || (n.contains("serif") && !n.contains("sans")) {
        (Font::Serif, name == SERIF)
    } else {
        (Font::System, system.iter().any(|m| n.starts_with(m)))
    }
}

impl Importer<'_> {
    fn lose(&mut self, what: Simplified) {
        *self.simplified.entry(what).or_default() += 1;
    }

    fn end(&self) -> u32 {
        self.model.len_utf16() - 1
    }

    /// Appends text before the body's last paragraph mark, with exactly these marks.
    fn append(&mut self, text: &str, marks: RunMarks, link: Option<&str>) -> R<()> {
        if text.is_empty() {
            return Ok(());
        }
        self.deadline.check()?;
        let start = self.end();
        self.model.insert_plain(start, text)?;
        let end = start + text.encode_utf16().count() as u32;
        // Text typed after a bold run grows bold: set every mark explicitly.
        for (mark, on) in marks.all() {
            self.model.set_mark(start, end, &mark, on)?;
        }
        match link {
            Some(url) => self.model.set_mark(start, end, &Mark::Link(url.into()), true)?,
            None => self.model.set_mark(start, end, &Mark::Link(String::new()), false)?,
        }
        Ok(())
    }

    fn start_paragraph(&mut self) -> R<u32> {
        self.deadline.check()?;
        let end = self.end();
        if self.reuse {
            self.reuse = false;
            return Ok(end);
        }
        self.model.replace(end, end, "\n")?;
        // The new paragraph mark takes no text marks from the run before it (they grow, as after bold).
        for (mark, on) in RunMarks::default().all() {
            self.model.set_mark(end, end + 1, &mark, on)?;
        }
        Ok(end + 1)
    }

    fn block(&mut self, p: &Paragraph) -> Block {
        if let Some(num) = &p.property.numbering_property {
            let level = num.level.as_ref().map(|l| l.val).unwrap_or(0);
            let id = num.id.as_ref().map(|i| i.id).unwrap_or(0);
            let format = self
                .docx
                .numberings
                .numberings
                .iter()
                .find(|n| n.id == id)
                .and_then(|n| self.docx.numberings.abstract_nums.iter().find(|a| a.id == n.abstract_num_id))
                .and_then(|a| a.levels.iter().find(|l| l.level == level))
                .map(|l| l.format.val.clone())
                .unwrap_or_default();
            if format != "bullet" && format != "decimal" {
                self.lose(Simplified::ListFormatting);
            }
            let kind = if format == "bullet" { BlockKind::Bullet } else { BlockKind::Numbered };
            return Block { kind, depth: level.min(8) as u8 };
        }
        let kind = match p.property.style.as_ref().map(|s| s.val.as_str()) {
            Some("Quote") | Some("IntenseQuote") => BlockKind::Quote,
            Some("Code") | Some("HTMLPreformatted") | Some("SourceCode") => BlockKind::Code,
            Some("Heading1") | Some("Title") => BlockKind::Heading(1),
            Some("Heading2") => BlockKind::Heading(2),
            Some("Heading3") => BlockKind::Heading(3),
            Some("Normal") | None => BlockKind::Paragraph,
            Some(_) => {
                self.lose(Simplified::ParagraphFormatting);
                BlockKind::Paragraph
            }
        };
        Block { kind, depth: 0 }
    }

    fn paragraph_props(&mut self, p: &Paragraph) {
        if let Value::Object(m) = json(&p.property) {
            let plain_run = json(&docx_rs::RunProperty::new());
            for (k, v) in m {
                let empty = v.is_null() || v == Value::Array(vec![]) || v == Value::Bool(false);
                let divider = k == "borders" && is_divider(p);
                let handled = k == "style" || k == "numberingProperty" || k == "alignment" || divider;
                if empty || handled || (k == "runProperty" && v == plain_run) {
                    continue;
                }
                self.lose(Simplified::ParagraphFormatting);
            }
        }
    }

    fn paragraph(&mut self, p: &Paragraph) -> R<()> {
        let at = self.start_paragraph()?;
        if is_divider(p) {
            // An empty paragraph with a border: Word's «---».
            self.model.replace(at, at, &crate::OBJECT.to_string())?;
            self.model.mark_divider(at)?;
            // A plain paragraph of its own, whatever the paragraph before handed on.
            self.model.set_block(at, at, Block::PARAGRAPH)?;
            self.model.set_align(at, at, Align::Left)?;
            for (mark, on) in RunMarks::default().all() {
                self.model.set_mark(at, at + 1, &mark, on)?;
            }
            return Ok(());
        }
        let block = self.block(p);
        self.paragraph_props(p);
        self.model.set_block(at, at, block)?;
        // An item of the file's list numId belongs to that list, even past pictures and tables between its items;
        // without a numId it joins by neighbourhood, as setBlock does.
        if let Some(num) = p.property.numbering_property.as_ref().and_then(|n| n.id.as_ref()).map(|i| i.id) {
            let list = match self.lists.get(&num) {
                Some(l) => l.clone(),
                None => {
                    let mut bytes = [0u8; 16];
                    getrandom::fill(&mut bytes).map_err(|_| DocxError::Damaged)?;
                    let l = crate::anchor_id(&bytes);
                    self.lists.insert(num, l.clone());
                    l
                }
            };
            let nl = self.model.paragraph_end(at)?;
            self.model.set_list_mark(nl, Some(&list))?;
        }
        let align = match json(&p.property).get("alignment").and_then(Value::as_str) {
            None | Some("left") | Some("start") => Align::Left,
            Some("center") => Align::Center,
            Some("right") | Some("end") => Align::Right,
            Some("both") | Some("distribute") | Some("justified") => Align::Justify,
            Some(_) => {
                self.lose(Simplified::ParagraphFormatting);
                Align::Left
            }
        };
        if align != Align::Left {
            self.model.set_align(at, at, align)?;
        }
        for child in &p.children {
            self.child(child, None)?;
        }
        Ok(())
    }

    fn child(&mut self, child: &ParagraphChild, link: Option<&str>) -> R<()> {
        self.deadline.check()?;
        match child {
            ParagraphChild::Run(run) => self.run(run, link)?,
            ParagraphChild::Hyperlink(h) => {
                let url = match &h.link {
                    HyperlinkData::External { rid, path } => self
                        .docx
                        .hyperlinks
                        .iter()
                        .find(|(id, _, _)| id == rid)
                        .map(|(_, target, _)| target.clone())
                        .unwrap_or_else(|| path.clone()),
                    HyperlinkData::Anchor { .. } => {
                        self.lose(Simplified::Bookmarks);
                        String::new()
                    }
                };
                let url = match url {
                    u if u.is_empty() => None,
                    u if crate::view::safe_link(&u) => Some(u),
                    _ => {
                        self.lose(Simplified::UnsafeLinks);
                        None
                    }
                };
                for c in &h.children {
                    self.child(c, url.as_deref())?;
                }
            }
            ParagraphChild::CommentStart(c) => self.comment_start(c),
            ParagraphChild::CommentEnd(c) => self.comment_end(c)?,
            ParagraphChild::BookmarkStart(_) | ParagraphChild::BookmarkEnd(_) => {}
            // Tracked changes, accepted: what was inserted or moved in stays, what was deleted or moved out goes; the
            // comments in either keep their ranges.
            ParagraphChild::Insert(i) => {
                self.lose(Simplified::TrackedChanges);
                for c in &i.children {
                    match c {
                        InsertChild::Run(r) => self.run(r, link)?,
                        InsertChild::Delete(d) => self.deleted(&d.children)?,
                        InsertChild::CommentStart(c) => self.comment_start(c),
                        InsertChild::CommentEnd(c) => self.comment_end(c)?,
                    }
                }
            }
            ParagraphChild::MoveTo(m) => {
                self.lose(Simplified::TrackedChanges);
                for c in &m.children {
                    match c {
                        MoveToChild::Run(r) => self.run(r, link)?,
                        MoveToChild::Delete(d) => self.deleted(&d.children)?,
                        MoveToChild::CommentStart(c) => self.comment_start(c),
                        MoveToChild::CommentEnd(c) => self.comment_end(c)?,
                    }
                }
            }
            ParagraphChild::Delete(d) => {
                self.lose(Simplified::TrackedChanges);
                self.deleted(&d.children)?;
            }
            ParagraphChild::MoveFrom(m) => {
                self.lose(Simplified::TrackedChanges);
                for c in &m.children {
                    match c {
                        MoveFromChild::Run(_) => {}
                        MoveFromChild::CommentStart(c) => self.comment_start(c),
                        MoveFromChild::CommentEnd(c) => self.comment_end(c)?,
                    }
                }
            }
            ParagraphChild::StructuredDataTag(t) => {
                self.lose(Simplified::FormFields);
                self.sdt_inline(t, link)?;
            }
            ParagraphChild::PageNum(_) | ParagraphChild::NumPages(_) => self.lose(Simplified::Fields),
        }
        Ok(())
    }

    /// The comments of deleted text keep their ranges; its runs go.
    fn deleted(&mut self, children: &[DeleteChild]) -> R<()> {
        for c in children {
            match c {
                DeleteChild::Run(_) => {}
                DeleteChild::CommentStart(c) => self.comment_start(c),
                DeleteChild::CommentEnd(c) => self.comment_end(c)?,
            }
        }
        Ok(())
    }

    fn comment_start(&mut self, c: &CommentRangeStart) {
        let start = self.end();
        self.open.insert(c.id, start);
    }

    fn comment_end(&mut self, c: &CommentRangeEnd) -> R<()> {
        let id = json(c).get("id").and_then(Value::as_u64).unwrap_or(u64::MAX) as usize;
        if let Some(start) = self.open.remove(&id) {
            let end = self.end();
            if end > start {
                self.ranges.push((id, start, end));
            } else {
                self.lose(Simplified::CommentDetails);
            }
        }
        Ok(())
    }

    /// The file's comments as threads: each comment with a range and no parent opens one (an anchor on its range);
    /// replies join their first ancestor's thread, after it, in the file's order. A reply whose thread has no range
    /// opens a thread of its own on its range, if it has one.
    fn comments(&mut self) -> R<()> {
        let all = self.docx.comments.inner();
        let by_id: HashMap<usize, &docx_rs::Comment> = all.iter().map(|c| (c.id, c)).collect();
        let ranges: HashMap<usize, (u32, u32)> = self.ranges.iter().map(|&(id, s, e)| (id, (s, e))).collect();
        // The first ancestor of a comment (itself if it has no parent); a loop in the file stops before it closes.
        // Remembered for every comment passed on the way up: a long chain of replies is walked once, not once for
        // each of its comments.
        let mut roots: HashMap<usize, usize> = HashMap::new();
        let mut root = |id: usize| {
            let mut walk = HashSet::new();
            let mut at = id;
            let top = loop {
                if let Some(&known) = roots.get(&at) {
                    break known;
                }
                walk.insert(at);
                match by_id.get(&at).and_then(|c| c.parent_comment_id).filter(|p| by_id.contains_key(p)) {
                    Some(p) if !walk.contains(&p) => at = p,
                    _ => break at,
                }
            };
            for passed in walk {
                roots.insert(passed, top);
            }
            top
        };
        // Threads in the order their ranges end; then each comment of the file in its thread.
        let mut threads: Vec<(usize, String, [u8; 16], Vec<ImportedComment>)> = Vec::new();
        let mut thread_of: HashMap<usize, usize> = HashMap::new();
        for &(id, start, end) in &self.ranges {
            let r = root(id);
            let opens = r == id || !ranges.contains_key(&r);
            if opens && !thread_of.contains_key(&id) {
                let mut thread = [0u8; 16];
                getrandom::fill(&mut thread).map_err(|_| DocxError::Damaged)?;
                let anchor = self.model.add_anchor(start, end, &thread)?;
                thread_of.insert(id, threads.len());
                threads.push((id, anchor, thread, Vec::new()));
            }
        }
        let mut lost = 0;
        // A comment without a thread of its own → the thread it joins, remembered as the roots are.
        let mut joined: HashMap<usize, Option<usize>> = HashMap::new();
        for c in all {
            self.deadline.check()?;
            // Its own thread, or the nearest ancestor's.
            let mut walk = HashSet::new();
            let mut id = c.id;
            let at = loop {
                if let Some(&t) = thread_of.get(&id) {
                    break Some(t);
                }
                if let Some(&t) = joined.get(&id) {
                    break t;
                }
                // A loop of replies, none of them with a thread.
                if !walk.insert(id) {
                    break None;
                }
                match by_id.get(&id).and_then(|x| x.parent_comment_id) {
                    Some(p) => id = p,
                    None => break None,
                }
            };
            for passed in walk {
                joined.insert(passed, at);
            }
            let Some(at) = at else {
                // Neither a range of its own nor a thread to join.
                lost += 1;
                continue;
            };
            let mut text = String::new();
            for cc in &c.children {
                if let CommentChild::Paragraph(p) = cc {
                    if !text.is_empty() {
                        text.push('\n');
                    }
                    text.push_str(&plain(p.as_ref()));
                } else {
                    lost += 1;
                }
            }
            if text.trim().is_empty() {
                lost += 1;
                continue;
            }
            // docx-rs keeps the name as it goes into a file, escaped (`R&amp;D`): the name itself.
            let author = quick_xml::escape::unescape(&c.author).map(|a| a.into_owned()).unwrap_or_else(|_| c.author.clone());
            let (opening, anchor, thread, entries) = &mut threads[at];
            // A thread's opening comment first, whatever the file lists before it; the rest in the file's order.
            let place = if *opening == c.id { 0 } else { entries.len() };
            entries.insert(place, ImportedComment {
                anchor: anchor.clone(),
                thread: *thread,
                file_author: cut(&author, AUTHOR_MOST).to_owned(),
                file_date: file_date(&c.date),
                text: cut(&text, TEXT_MOST).to_owned(),
            });
            if text.len() > TEXT_MOST {
                lost += 1;
            }
        }
        for _ in 0..lost {
            self.lose(Simplified::CommentDetails);
        }
        for (_, _, _, entries) in threads {
            self.comments.extend(entries);
        }
        Ok(())
    }

    /// A content control inside a paragraph: its content as the paragraph's text.
    fn sdt_inline(&mut self, t: &StructuredDataTag, link: Option<&str>) -> R<()> {
        for c in &t.children {
            match c {
                StructuredDataTagChild::Run(r) => self.run(r, link)?,
                StructuredDataTagChild::Paragraph(p) => {
                    self.append(" ", RunMarks::default(), link)?;
                    for child in &p.children {
                        self.child(child, link)?;
                    }
                }
                StructuredDataTagChild::Table(t) => {
                    self.lose(Simplified::NestedTables);
                    self.append(&format!(" {} ", table_lines(t).join(" ")), RunMarks::default(), link)?;
                }
                StructuredDataTagChild::StructuredDataTag(t) => self.sdt_inline(t, link)?,
                StructuredDataTagChild::CommentStart(c) => self.comment_start(c),
                StructuredDataTagChild::CommentEnd(c) => self.comment_end(c)?,
                StructuredDataTagChild::BookmarkStart(_) | StructuredDataTagChild::BookmarkEnd(_) => {}
            }
        }
        Ok(())
    }

    /// A content control between paragraphs (a form, a table of contents as Word writes it): its paragraphs and tables
    /// as the body's; runs directly in it go into a paragraph of their own.
    fn sdt_block(&mut self, t: &StructuredDataTag) -> R<()> {
        let mut loose = false;
        for c in &t.children {
            match c {
                StructuredDataTagChild::Paragraph(p) => {
                    self.paragraph(p)?;
                    loose = false;
                }
                StructuredDataTagChild::Table(t) => {
                    self.table(t)?;
                    loose = false;
                }
                StructuredDataTagChild::Run(r) => {
                    if !loose {
                        let at = self.start_paragraph()?;
                        self.model.set_block(at, at, Block::PARAGRAPH)?;
                        loose = true;
                    }
                    self.run(r, None)?;
                }
                StructuredDataTagChild::StructuredDataTag(t) => {
                    self.sdt_block(t)?;
                    loose = false;
                }
                StructuredDataTagChild::CommentStart(c) => self.comment_start(c),
                StructuredDataTagChild::CommentEnd(c) => self.comment_end(c)?,
                StructuredDataTagChild::BookmarkStart(_) | StructuredDataTagChild::BookmarkEnd(_) => {}
            }
        }
        Ok(())
    }

    /// A table of contents as docx-rs builds one: its entries as plain paragraphs.
    fn toc(&mut self, toc: &TableOfContents) -> R<()> {
        for line in toc_lines(toc) {
            self.text_paragraph(&line)?;
        }
        Ok(())
    }

    /// A plain paragraph with this text.
    fn text_paragraph(&mut self, text: &str) -> R<()> {
        let at = self.start_paragraph()?;
        self.model.set_block(at, at, Block::PARAGRAPH)?;
        self.model.set_align(at, at, Align::Left)?;
        self.append(text, RunMarks::default(), None)
    }

    /// A run's marks as the model keeps them; what cannot be kept exactly is counted as text formatting.
    fn run_marks(&mut self, props: &Value, link: Option<&str>) -> RunMarks {
        let flag = |k: &str| props.get(k).and_then(Value::as_bool).unwrap_or(false);
        let text = |k: &str| props.get(k).and_then(Value::as_str).map(str::to_string);
        let mut m = RunMarks { bold: flag("bold"), italic: flag("italic"), strike: flag("strike"), ..RunMarks::default() };
        let mut inexact = false;
        if flag("dstrike") {
            m.strike = true;
            inexact = true;
        }
        match text("underline").as_deref() {
            None | Some("none") => {}
            Some("single") => m.underline = true,
            Some(_) => {
                m.underline = true;
                inexact = true;
            }
        }
        if let Some(c) = text("color").filter(|c| !c.is_empty() && c != "auto" && c != "000000") {
            match nearest(&c, Palette::text_rgb) {
                Some((p, exact)) => {
                    m.color = Some(p);
                    inexact |= !exact;
                }
                None => inexact = true,
            }
        }
        let fill = props.get("shading").and_then(|s| s.get("fill")).and_then(Value::as_str).map(str::to_string);
        let marker = text("highlight").filter(|h| h != "none");
        match (fill.filter(|f| !f.is_empty() && f != "auto"), marker) {
            (Some(f), _) => match nearest(&f, Palette::highlight_rgb) {
                Some((p, exact)) => {
                    m.highlight = Some(p);
                    inexact |= !exact;
                }
                None => inexact = true,
            },
            (None, Some(h)) => {
                m.highlight = highlight_hex(&h).and_then(|x| nearest(x, Palette::highlight_rgb)).map(|(p, _)| p);
                inexact = true;
            }
            (None, None) => {}
        }
        if let Some(fonts) = props.get("fonts") {
            let name = ["ascii", "hiAnsi", "eastAsia", "cs"].iter().find_map(|k| fonts.get(*k).and_then(Value::as_str));
            if let Some(name) = name {
                let (font, exact) = typeface(name);
                m.font = font;
                inexact |= !exact;
            }
        }
        if let Value::Object(map) = props {
            for (k, v) in map {
                let handled = v.is_null()
                    || matches!(
                        k.as_str(),
                        "bold" | "italic" | "boldCs" | "italicCs" | "underline" | "strike" | "dstrike" | "color" | "highlight" | "shading" | "fonts"
                    )
                    || (k == "style" && (link.is_some() || v.as_str() == Some("CommentReference") || v.as_str() == Some("Hyperlink")));
                if !handled {
                    inexact = true;
                }
            }
        }
        if inexact {
            self.lose(Simplified::TextFormatting);
        }
        m
    }

    fn run(&mut self, run: &DocxRun, link: Option<&str>) -> R<()> {
        let props = json(&run.run_property);
        let marks = self.run_marks(&props, link);
        for child in &run.children {
            match child {
                RunChild::Text(t) => self.append(&t.text, marks, link)?,
                RunChild::Tab(_) => self.append("\t", marks, link)?,
                RunChild::Break(_) | RunChild::CarriageReturn(_) => {
                    self.lose(Simplified::LineBreaks);
                    self.append(" ", marks, link)?;
                }
                RunChild::Drawing(d) => match &d.data {
                    Some(DrawingData::Pic(pic)) => self.picture(pic)?,
                    Some(DrawingData::TextBox(b)) => {
                        self.lose(Simplified::Shapes);
                        let text = box_text(&b.children);
                        if !text.trim().is_empty() {
                            self.append(&format!(" {text} "), marks, link)?;
                        }
                    }
                    None => self.lose(Simplified::Shapes),
                },
                // A VML shape (Word 2007 and the fallback of later ones): its text box's text, as a DrawingML one's.
                RunChild::Shape(shape) => {
                    self.lose(Simplified::Shapes);
                    let text = box_text(&shape.text_box);
                    if !text.trim().is_empty() {
                        self.append(&format!(" {text} "), marks, link)?;
                    }
                }
                RunChild::CommentStart(_) | RunChild::CommentEnd(_) => {}
                RunChild::FootnoteReference(_) => self.lose(Simplified::Footnotes),
                RunChild::FieldChar(_) | RunChild::InstrText(_) | RunChild::InstrTextString(_) => self.lose(Simplified::Fields),
                RunChild::DeleteText(_) | RunChild::DeleteInstrText(_) => self.lose(Simplified::TrackedChanges),
                RunChild::Sym(_) | RunChild::PTab(_) | RunChild::Shading(_) => self.lose(Simplified::TextFormatting),
            }
        }
        Ok(())
    }

    fn picture(&mut self, pic: &Pic) -> R<()> {
        self.deadline.check()?;
        // The reader keeps the bytes in `docx.images`, keyed by the relationship id: the headers' and footers'
        // pictures first, then the text's, so of two with one id the last is the text's own.
        let docx = self.docx;
        let bytes: &[u8] = if pic.image.is_empty() {
            docx.images.iter().rev().find(|(id, ..)| id == &pic.id).map(|(_, _, img, _)| img.0.as_slice()).unwrap_or_default()
        } else {
            &pic.image
        };
        let mime = mime(bytes);
        let size_ok = picture_size(bytes).is_some_and(|(w, h)| w > 0 && h > 0 && u64::from(w) * u64::from(h) <= MAX_PICTURE_PIXELS);
        if bytes.is_empty() || mime.is_empty() || bytes.len() > MAX_PICTURE_BYTES || !size_ok || self.pictures >= MAX_PICTURES {
            self.lose(Simplified::MissingPictures);
            return Ok(());
        }
        // A picture drawn again (the same relationship) is the same file: its bytes are kept once.
        let known = if pic.image.is_empty() { self.picture_keys.get(&pic.id).cloned() } else { None };
        let key = match known {
            Some(key) => key,
            None => {
                if bytes.len() > self.picture_bytes_left {
                    self.lose(Simplified::MissingPictures);
                    return Ok(());
                }
                self.picture_bytes_left -= bytes.len();
                let key = format!("docx-image-{}", self.images.len() + 1);
                self.images.push(ImportedImage { key: key.clone(), mime: mime.into(), bytes: bytes.to_vec() });
                if pic.image.is_empty() {
                    self.picture_keys.insert(pic.id.clone(), key.clone());
                }
                key
            }
        };
        if !matches!(pic.position_type, docx_rs::DrawingPositionType::Inline) {
            self.lose(Simplified::FloatingPictures);
        }
        self.pictures += 1;
        let at = self.end();
        self.model.insert_image(
            at,
            &ImageRef { blob: key, mime: mime.into(), width: pic.size.0 / 9525, height: pic.size.1 / 9525, alt: String::new() },
        )?;
        Ok(())
    }

    fn table(&mut self, t: &Table) -> R<()> {
        struct C<'a> {
            row: usize,
            col: usize,
            span: usize,
            vmerge: Option<String>,
            cell: &'a TableCell,
        }
        let mut cells = Vec::new();
        let mut cols = t.grid.len();
        let rows: Vec<&TableRow> = t.rows.iter().map(|TableChild::TableRow(r)| r).collect();
        for (r, row) in rows.iter().enumerate() {
            let mut c = 0;
            for TableRowChild::TableCell(cell) in &row.cells {
                let p = json(&cell.property);
                let span = p.get("gridSpan").and_then(Value::as_u64).unwrap_or(1).clamp(1, 64) as usize;
                let vmerge = p.get("verticalMerge").and_then(Value::as_str).map(str::to_string);
                if p.get("shading").is_some_and(|v| !v.is_null()) {
                    self.lose(Simplified::TableFormatting);
                }
                cells.push(C { row: r, col: c, span, vmerge, cell });
                c += span;
            }
            cols = cols.max(c);
        }
        if rows.is_empty() || cols == 0 {
            return Ok(());
        }
        if rows.len() > crate::table::MAX_ROWS || cols > crate::table::MAX_COLS {
            // Too large for a table of the model: its rows as paragraphs, cells divided by tabs.
            self.lose(Simplified::TableContent);
            for line in table_lines(t) {
                self.text_paragraph(&line)?;
            }
            return Ok(());
        }
        let at = self.start_paragraph()?;
        let id = self.model.insert_table(at, rows.len() as u32, cols as u32)?;
        self.reuse = true;
        let mut merges = Vec::new();
        for c in &cells {
            self.deadline.check()?;
            if c.vmerge.as_deref() == Some("continue") {
                continue;
            }
            let mut row_end = c.row;
            if c.vmerge.as_deref() == Some("restart") {
                while cells.iter().any(|o| o.row == row_end + 1 && o.col == c.col && o.vmerge.as_deref() == Some("continue")) {
                    row_end += 1;
                }
            }
            if row_end > c.row || c.span > 1 {
                merges.push((c.row, c.col, row_end, (c.col + c.span - 1).min(cols - 1)));
            }
            let mut first = true;
            self.cell_end = 0;
            for content in &c.cell.children {
                self.cell_content(&id, c.row, c.col, &mut first, content)?;
            }
        }
        for (r0, c0, r1, c1) in merges {
            self.model.table_edit(&id, TableEdit::Merge { r0: r0 as u32, c0: c0 as u32, r1: r1 as u32, c1: c1 as u32 })?;
        }
        if json(&t.property).get("style").is_some_and(|v| !v.is_null()) {
            self.lose(Simplified::TableFormatting);
        }
        Ok(())
    }

    /// Appends text to the cell being filled (`table` fills the cells one after another, each from its start). Where
    /// its text ends is counted here: reading it back from the table for every run reads the whole table every time.
    fn cell_append(&mut self, id: &str, row: usize, col: usize, text: &str, marks: RunMarks) -> R<()> {
        self.deadline.check()?;
        let start = self.cell_end;
        self.model.cell_replace(id, row as u32, col as u32, start, start, text)?;
        // What `cell_replace` wrote: the text without the object character.
        let end = start + text.chars().filter(|&c| c != crate::OBJECT).map(|c| c.len_utf16() as u32).sum::<u32>();
        for (mark, on) in marks.all() {
            self.model.cell_set_mark(id, row as u32, col as u32, start, end, &mark, on)?;
        }
        self.cell_end = end;
        Ok(())
    }

    /// One piece of a cell: a paragraph is a line of the cell; a nested table, a content control or a table of contents
    /// becomes lines of text.
    fn cell_content(&mut self, id: &str, row: usize, col: usize, first: &mut bool, content: &TableCellContent) -> R<()> {
        match content {
            TableCellContent::Paragraph(p) => self.cell_paragraph(id, row, col, first, p)?,
            TableCellContent::Table(t) => {
                self.lose(Simplified::NestedTables);
                for line in table_lines(t) {
                    self.cell_line(id, row, col, first, &line)?;
                }
            }
            TableCellContent::StructuredDataTag(t) => {
                self.lose(Simplified::FormFields);
                self.cell_sdt(id, row, col, first, t)?;
            }
            TableCellContent::TableOfContents(toc) => {
                self.lose(Simplified::FormFields);
                for line in toc_lines(toc) {
                    self.cell_line(id, row, col, first, &line)?;
                }
            }
        }
        Ok(())
    }

    fn cell_paragraph(&mut self, id: &str, row: usize, col: usize, first: &mut bool, p: &Paragraph) -> R<()> {
        if self.block(p).kind != BlockKind::Paragraph {
            self.lose(Simplified::TableContent);
        }
        if !*first {
            self.cell_append(id, row, col, "\n", RunMarks::default())?;
        }
        *first = false;
        for child in &p.children {
            self.cell_child(id, row, col, child)?;
        }
        Ok(())
    }

    fn cell_line(&mut self, id: &str, row: usize, col: usize, first: &mut bool, line: &str) -> R<()> {
        if !*first {
            self.cell_append(id, row, col, "\n", RunMarks::default())?;
        }
        *first = false;
        self.cell_append(id, row, col, line, RunMarks::default())
    }

    fn cell_sdt(&mut self, id: &str, row: usize, col: usize, first: &mut bool, t: &StructuredDataTag) -> R<()> {
        for c in &t.children {
            match c {
                StructuredDataTagChild::Paragraph(p) => self.cell_paragraph(id, row, col, first, p)?,
                StructuredDataTagChild::Table(t) => {
                    self.lose(Simplified::NestedTables);
                    for line in table_lines(t) {
                        self.cell_line(id, row, col, first, &line)?;
                    }
                }
                StructuredDataTagChild::Run(r) => {
                    *first = false;
                    self.cell_run(id, row, col, r)?;
                }
                StructuredDataTagChild::StructuredDataTag(t) => self.cell_sdt(id, row, col, first, t)?,
                StructuredDataTagChild::CommentStart(_) | StructuredDataTagChild::CommentEnd(_) => self.lose(Simplified::TableContent),
                StructuredDataTagChild::BookmarkStart(_) | StructuredDataTagChild::BookmarkEnd(_) => {}
            }
        }
        Ok(())
    }

    fn cell_child(&mut self, id: &str, row: usize, col: usize, child: &ParagraphChild) -> R<()> {
        match child {
            ParagraphChild::Run(r) => self.cell_run(id, row, col, r)?,
            ParagraphChild::Hyperlink(h) => {
                self.lose(Simplified::TableContent);
                for c in &h.children {
                    self.cell_child(id, row, col, c)?;
                }
            }
            ParagraphChild::Insert(i) => {
                self.lose(Simplified::TrackedChanges);
                for c in &i.children {
                    if let InsertChild::Run(r) = c {
                        self.cell_run(id, row, col, r)?;
                    }
                }
            }
            ParagraphChild::MoveTo(m) => {
                self.lose(Simplified::TrackedChanges);
                for c in &m.children {
                    if let MoveToChild::Run(r) = c {
                        self.cell_run(id, row, col, r)?;
                    }
                }
            }
            ParagraphChild::Delete(_) | ParagraphChild::MoveFrom(_) => self.lose(Simplified::TrackedChanges),
            ParagraphChild::StructuredDataTag(t) => {
                self.lose(Simplified::FormFields);
                let mut text = String::new();
                sdt_text(t, &mut text);
                self.cell_append(id, row, col, &text, RunMarks::default())?;
            }
            ParagraphChild::BookmarkStart(_) | ParagraphChild::BookmarkEnd(_) => {}
            ParagraphChild::CommentStart(_) | ParagraphChild::CommentEnd(_) => self.lose(Simplified::TableContent),
            ParagraphChild::PageNum(_) | ParagraphChild::NumPages(_) => self.lose(Simplified::Fields),
        }
        Ok(())
    }

    fn cell_run(&mut self, id: &str, row: usize, col: usize, run: &DocxRun) -> R<()> {
        let props = json(&run.run_property);
        let marks = self.run_marks(&props, None);
        for child in &run.children {
            match child {
                RunChild::Text(t) => self.cell_append(id, row, col, &t.text, marks)?,
                RunChild::Tab(_) => self.cell_append(id, row, col, "\t", marks)?,
                RunChild::Break(_) | RunChild::CarriageReturn(_) => {
                    self.lose(Simplified::LineBreaks);
                    self.cell_append(id, row, col, " ", marks)?;
                }
                RunChild::Drawing(d) => match &d.data {
                    Some(DrawingData::TextBox(b)) => {
                        self.lose(Simplified::Shapes);
                        let text = box_text(&b.children);
                        if !text.trim().is_empty() {
                            self.cell_append(id, row, col, &format!(" {text} "), marks)?;
                        }
                    }
                    _ => self.lose(Simplified::TableContent),
                },
                RunChild::Shape(shape) => {
                    self.lose(Simplified::Shapes);
                    let text = box_text(&shape.text_box);
                    if !text.trim().is_empty() {
                        self.cell_append(id, row, col, &format!(" {text} "), marks)?;
                    }
                }
                RunChild::DeleteText(_) | RunChild::DeleteInstrText(_) => self.lose(Simplified::TrackedChanges),
                RunChild::FieldChar(_) | RunChild::InstrText(_) | RunChild::InstrTextString(_) => self.lose(Simplified::Fields),
                _ => {}
            }
        }
        Ok(())
    }
}

/// The text a run shows: text, tabs, breaks as spaces, a text box's text.
fn run_text(r: &DocxRun, out: &mut String) {
    for c in &r.children {
        match c {
            RunChild::Text(t) => out.push_str(&t.text),
            RunChild::Tab(_) => out.push('\t'),
            RunChild::Break(_) | RunChild::CarriageReturn(_) => out.push(' '),
            RunChild::Drawing(d) => {
                if let Some(DrawingData::TextBox(b)) = &d.data {
                    out.push(' ');
                    out.push_str(&box_text(&b.children));
                    out.push(' ');
                }
            }
            RunChild::Shape(shape) => {
                out.push(' ');
                out.push_str(&box_text(&shape.text_box));
                out.push(' ');
            }
            _ => {}
        }
    }
}

/// The text of a paragraph's piece, tracked changes accepted.
fn child_text(c: &ParagraphChild, out: &mut String) {
    match c {
        ParagraphChild::Run(r) => run_text(r, out),
        ParagraphChild::Hyperlink(h) => h.children.iter().for_each(|c| child_text(c, out)),
        ParagraphChild::Insert(i) => i.children.iter().for_each(|c| if let InsertChild::Run(r) = c { run_text(r, out) }),
        ParagraphChild::MoveTo(m) => m.children.iter().for_each(|c| if let MoveToChild::Run(r) = c { run_text(r, out) }),
        ParagraphChild::StructuredDataTag(t) => sdt_text(t, out),
        _ => {}
    }
}

fn paragraph_text(p: &Paragraph, out: &mut String) {
    p.children.iter().for_each(|c| child_text(c, out));
}

fn sdt_text(t: &StructuredDataTag, out: &mut String) {
    for c in &t.children {
        match c {
            StructuredDataTagChild::Run(r) => run_text(r, out),
            StructuredDataTagChild::Paragraph(p) => {
                if !out.is_empty() {
                    out.push(' ');
                }
                paragraph_text(p, out);
            }
            StructuredDataTagChild::Table(t) => {
                out.push(' ');
                out.push_str(&table_lines(t).join(" "));
            }
            StructuredDataTagChild::StructuredDataTag(t) => sdt_text(t, out),
            _ => {}
        }
    }
}

/// A text box's paragraphs and tables in one line.
fn box_text(children: &[TextBoxContentChild]) -> String {
    let mut out = String::new();
    for c in children {
        if !out.is_empty() {
            out.push(' ');
        }
        match c {
            TextBoxContentChild::Paragraph(p) => paragraph_text(p, &mut out),
            TextBoxContentChild::Table(t) => out.push_str(&table_lines(t).join(" ")),
        }
    }
    out
}

/// A cell's text in one line: its paragraphs divided by spaces.
fn cell_text(cell: &TableCell) -> String {
    let mut out = String::new();
    for c in &cell.children {
        if !out.is_empty() {
            out.push(' ');
        }
        match c {
            TableCellContent::Paragraph(p) => paragraph_text(p, &mut out),
            TableCellContent::Table(t) => out.push_str(&table_lines(t).join(" ")),
            TableCellContent::StructuredDataTag(t) => sdt_text(t, &mut out),
            TableCellContent::TableOfContents(toc) => out.push_str(&toc_lines(toc).join(" ")),
        }
    }
    out
}

/// A table as text: a line per row, its cells divided by tabs.
fn table_lines(t: &Table) -> Vec<String> {
    t.rows
        .iter()
        .map(|TableChild::TableRow(r)| r.cells.iter().map(|TableRowChild::TableCell(c)| cell_text(c)).collect::<Vec<_>>().join("\t"))
        .collect()
}

/// A table of contents as lines: what comes before its entries, the entries, what comes after.
fn toc_lines(toc: &TableOfContents) -> Vec<String> {
    let content = |c: &TocContent| match c {
        TocContent::Paragraph(p) => {
            let mut s = String::new();
            paragraph_text(p, &mut s);
            vec![s]
        }
        TocContent::Table(t) => table_lines(t),
    };
    let mut lines: Vec<String> = toc.before_contents.iter().flat_map(content).collect();
    lines.extend(toc.items.iter().map(|i| i.text.clone()));
    lines.extend(toc.after_contents.iter().flat_map(content));
    lines
}

/// The longest name of a comment's author the stream keeps (event 14: a short string).
const AUTHOR_MOST: usize = 255;

/// The longest text of a comment.
const TEXT_MOST: usize = 16 * 1024;

/// At most `most` bytes of `s`, on a character's boundary.
fn cut(s: &str, most: usize) -> &str {
    let mut end = s.len().min(most);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// `w:date` as Word writes it (`2026-12-01T10:00:00Z`, fractions and an offset allowed) in seconds since 1970; none
/// for anything else, or not after the start of 1970.
fn file_date(date: &str) -> Option<u64> {
    let b = date.trim().as_bytes();
    let num = |from: usize, len: usize| -> Option<i64> {
        let part = b.get(from..from + len)?;
        part.iter().all(u8::is_ascii_digit).then(|| part.iter().fold(0i64, |n, d| n * 10 + i64::from(d - b'0')))
    };
    if b.len() < 19 || b[4] != b'-' || b[7] != b'-' || !matches!(b[10], b'T' | b't' | b' ') || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let (y, mo, d, h, mi, sec) = (num(0, 4)?, num(5, 2)?, num(8, 2)?, num(11, 2)?, num(14, 2)?, num(17, 2)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || sec > 60 {
        return None;
    }
    let mut rest = &b[19..];
    if rest.first() == Some(&b'.') {
        let digits = rest[1..].iter().take_while(|c| c.is_ascii_digit()).count();
        rest = &rest[1 + digits..];
    }
    let offset = match rest {
        [] | [b'Z' | b'z'] => 0,
        [sign @ (b'+' | b'-'), h1, h2, b':', m1, m2] if [h1, h2, m1, m2].iter().all(|c| c.is_ascii_digit()) => {
            let minutes = i64::from((h1 - b'0') * 10 + (h2 - b'0')) * 60 + i64::from((m1 - b'0') * 10 + (m2 - b'0'));
            if *sign == b'+' { minutes * 60 } else { -minutes * 60 }
        }
        _ => return None,
    };
    // Days from 1970-01-01 to the date (the proleptic Gregorian calendar).
    let (y2, m2) = if mo <= 2 { (y - 1, mo + 9) } else { (y, mo - 3) };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let doy = (153 * m2 + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let seconds = days * 86_400 + h * 3600 + mi * 60 + sec - offset;
    // docx-rs gives a comment without `w:date` the start of 1970: no date.
    u64::try_from(seconds).ok().filter(|&s| s > 0)
}

fn plain(p: &Paragraph) -> String {
    let mut s = String::new();
    paragraph_text(p, &mut s);
    s
}

/// A picture of another format (BMP, TIFF, …) as PNG for the file, within the pictures' bounds; none that reads — an
/// error, not a picture left out.
fn as_png(bytes: &[u8]) -> Result<Vec<u8>, DocxError> {
    if bytes.len() > MAX_PICTURE_BYTES {
        return Err(DocxError::UnreadablePicture);
    }
    let mut reader = image::ImageReader::new(std::io::Cursor::new(bytes)).with_guessed_format().map_err(|_| DocxError::UnreadablePicture)?;
    reader.limits(limits_for_pictures());
    let (w, h) = reader.into_dimensions().map_err(|_| DocxError::UnreadablePicture)?;
    if w == 0 || h == 0 || u64::from(w) * u64::from(h) > MAX_PICTURE_PIXELS {
        return Err(DocxError::UnreadablePicture);
    }
    let mut reader = image::ImageReader::new(std::io::Cursor::new(bytes)).with_guessed_format().map_err(|_| DocxError::UnreadablePicture)?;
    reader.limits(limits_for_pictures());
    let picture = reader.decode().map_err(|_| DocxError::UnreadablePicture)?;
    let mut out = std::io::Cursor::new(Vec::new());
    picture.write_to(&mut out, image::ImageFormat::Png).map_err(|_| DocxError::UnreadablePicture)?;
    Ok(out.into_inner())
}

fn limits_for_pictures() -> image::Limits {
    let mut limits = image::Limits::default();
    limits.max_alloc = Some(MAX_PICTURE_PIXELS * 4);
    limits
}

fn mime(bytes: &[u8]) -> &'static str {
    if bytes.starts_with(&[0x89, b'P', b'N', b'G']) {
        "image/png"
    } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        "image/jpeg"
    } else if bytes.starts_with(b"GIF8") {
        "image/gif"
    } else {
        ""
    }
}

/// `picture_bytes`: the most bytes of picture files kept ([`MAX_PICTURES_BYTES`]; tests use a small one).
fn import_here(bytes: &[u8], peer: u64, deadline: Deadline, picture_bytes: usize) -> Result<Imported, DocxError> {
    // The pictures as the file has them: a PNG copy of each (decoded and encoded again by the reader) is never used
    // here. No copy of a comment in every start of its range either: the comments are read from `docx.comments`.
    let options = docx_rs::ReadDocxOptions::default()
        .with_image_previews(false)
        .with_comments_in_ranges(false)
        .with_max_image_bytes(MAX_PICTURES_BYTES as u64);
    let docx = docx_rs::read_docx_with_options(bytes, options).map_err(|_| DocxError::NotDocx)?;
    deadline.check()?;
    let mut im = Importer {
        model: DocModel::create(peer)?,
        docx: &docx,
        images: Vec::new(),
        comments: Vec::new(),
        simplified: BTreeMap::new(),
        open: HashMap::new(),
        ranges: Vec::new(),
        reuse: true,
        lists: HashMap::new(),
        picture_keys: HashMap::new(),
        pictures: 0,
        picture_bytes_left: picture_bytes,
        cell_end: 0,
        deadline,
    };
    for child in &docx.document.children {
        im.deadline.check()?;
        match child {
            DocumentChild::Paragraph(p) => im.paragraph(p)?,
            DocumentChild::Table(t) => im.table(t)?,
            DocumentChild::BookmarkStart(_) | DocumentChild::BookmarkEnd(_) => {}
            DocumentChild::CommentStart(_) | DocumentChild::CommentEnd(_) => im.lose(Simplified::CommentDetails),
            DocumentChild::StructuredDataTag(t) => {
                im.lose(Simplified::FormFields);
                im.sdt_block(t)?;
            }
            DocumentChild::TableOfContents(toc) => {
                im.lose(Simplified::FormFields);
                im.toc(toc)?;
            }
            // The reader never makes one (sections come as a paragraph's section properties); docx-rs keeps its
            // children private.
            DocumentChild::Section(_) => im.lose(Simplified::PageSetup),
        }
    }
    if !im.open.is_empty() {
        im.lose(Simplified::CommentDetails);
    }
    im.comments()?;
    let section = json(&docx.document.section_property);
    for key in ["header", "footer", "firstHeader", "firstFooter", "evenHeader", "evenFooter"] {
        if section.get(key).is_some_and(|v| !v.is_null()) {
            im.lose(Simplified::HeadersFooters);
        }
    }
    Ok(Imported {
        state: im.model.state()?,
        images: im.images,
        comments: im.comments,
        simplified: im.simplified.into_keys().collect(),
    })
}

/// A comment to export: its anchor and what the comment stream says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportComment {
    pub anchor: String,
    pub author: String,
    pub text: String,
}

/// Builds a `.docx`. `images`: blob → bytes (a picture without bytes is left out and reported); `comments`: the
/// threads' first entries by anchor. Returns the file and what was simplified.
pub fn export(
    model: &DocModel,
    images: &HashMap<String, Vec<u8>>,
    comments: &[ExportComment],
) -> Result<(Vec<u8>, Vec<Simplified>), DocxError> {
    catch_unwind(AssertUnwindSafe(|| export_here(model, images, comments))).unwrap_or(Err(DocxError::Damaged))
}

fn export_here(
    model: &DocModel,
    images: &HashMap<String, Vec<u8>>,
    comments: &[ExportComment],
) -> Result<(Vec<u8>, Vec<Simplified>), DocxError> {
    let mut lost = BTreeMap::new();
    let mut docx = Docx::new()
        .add_style(Style::new("Heading1", StyleType::Paragraph).name("Heading 1").bold().size(32))
        .add_style(Style::new("Heading2", StyleType::Paragraph).name("Heading 2").bold().size(28))
        .add_style(Style::new("Heading3", StyleType::Paragraph).name("Heading 3").bold().size(24))
        .add_style(Style::new("Quote", StyleType::Paragraph).name("Quote").italic())
        .add_style(Style::new("Code", StyleType::Paragraph).name("Code").fonts(RunFonts::new().ascii(MONO).hi_ansi(MONO).cs(MONO)));
    // One list, one w:numId with an abstractNum of its own, so each counts from 1; items of a document
    // made before list ids, without one, use the shared 10 (bullets) and 11 (numbers).
    let runs = model.runs();
    let mut list_nums: HashMap<String, usize> = HashMap::new();
    let level_of = |kind: BlockKind, level: usize| {
        let left = 720 * (level as i32 + 1);
        let (format, text) = if matches!(kind, BlockKind::Numbered) {
            ("decimal", format!("%{}.", level + 1))
        } else {
            ("bullet", ["•", "◦", "▪"][level % 3].to_string())
        };
        Level::new(level, Start::new(1), NumberFormat::new(format), LevelText::new(text), LevelJc::new("left"))
            .indent(Some(left), Some(SpecialIndentType::Hanging(360)), None, None)
    };
    for run in &runs {
        if let (Some(b), Some(l)) = (run.attrs.block, &run.attrs.list)
            && matches!(b.kind, BlockKind::Bullet | BlockKind::Numbered | BlockKind::Task { .. })
            && !list_nums.contains_key(l)
        {
            let num = 20 + list_nums.len();
            list_nums.insert(l.clone(), num);
            let mut abs = AbstractNumbering::new(num);
            for level in 0..9usize {
                abs = abs.add_level(level_of(b.kind, level));
            }
            docx = docx.add_abstract_numbering(abs).add_numbering(Numbering::new(num, num));
        }
    }
    // docx-rs always writes its own numbering 1, so ours start at 10.
    let mut bullet = AbstractNumbering::new(10);
    let mut numbered = AbstractNumbering::new(11);
    for level in 0..9usize {
        let left = 720 * (level as i32 + 1);
        bullet = bullet.add_level(
            Level::new(level, Start::new(1), NumberFormat::new("bullet"), LevelText::new(["•", "◦", "▪"][level % 3]), LevelJc::new("left"))
                .indent(Some(left), Some(SpecialIndentType::Hanging(360)), None, None),
        );
        numbered = numbered.add_level(
            Level::new(level, Start::new(1), NumberFormat::new("decimal"), LevelText::new(format!("%{}.", level + 1)), LevelJc::new("left"))
                .indent(Some(left), Some(SpecialIndentType::Hanging(360)), None, None),
        );
    }
    docx = docx
        .add_abstract_numbering(bullet)
        .add_abstract_numbering(numbered)
        .add_numbering(Numbering::new(10, 10))
        .add_numbering(Numbering::new(11, 11));

    let by_anchor: HashMap<&str, &ExportComment> = comments.iter().map(|c| (c.anchor.as_str(), c)).collect();
    let mut numbers: HashMap<String, usize> = HashMap::new();
    let mut open: Vec<String> = Vec::new();
    let mut paragraph = Paragraph::new();
    let mut prefix_task: Option<bool> = None;
    // The paragraph mark after a table ends the table's own paragraph: no empty paragraph for it.
    let mut after_table = false;
    // The paragraph being written is a divider: an empty paragraph with a bottom border.
    let mut divider = false;

    let last = runs.len().saturating_sub(1);
    for (i, run) in runs.iter().enumerate() {
        if let Some(block) = run.attrs.block {
            // The paragraph ends here: its kind is on this `\n`.
            let mut p = std::mem::take(&mut paragraph);
            for id in open.drain(..) {
                p = p.add_comment_end(numbers[&id]);
            }
            p = match block.kind {
                BlockKind::Heading(1) => p.style("Heading1"),
                BlockKind::Heading(2) => p.style("Heading2"),
                BlockKind::Heading(_) => p.style("Heading3"),
                BlockKind::Bullet | BlockKind::Task { .. } | BlockKind::Numbered => {
                    let shared = if matches!(block.kind, BlockKind::Numbered) { 11 } else { 10 };
                    let num = run.attrs.list.as_ref().and_then(|l| list_nums.get(l)).copied().unwrap_or(shared);
                    p.numbering(NumberingId::new(num), IndentLevel::new(block.depth as usize))
                }
                BlockKind::Quote => p.style("Quote"),
                BlockKind::Code => p.style("Code"),
                BlockKind::Paragraph => p,
            };
            p = match run.attrs.align.unwrap_or_default() {
                Align::Left => p,
                Align::Center => p.align(AlignmentType::Center),
                Align::Right => p.align(AlignmentType::Right),
                Align::Justify => p.align(AlignmentType::Both),
            };
            if std::mem::take(&mut divider) {
                p.property = p.property.set_borders(
                    ParagraphBorders::with_empty()
                        .set(ParagraphBorder::new(ParagraphBorderPosition::Bottom).val(BorderType::Single).size(6)),
                );
            }
            let _ = prefix_task.take();
            let table_mark = std::mem::take(&mut after_table);
            // The body's last empty paragraph is only its end mark.
            if !table_mark && !(i == last && i > 0 && runs[i - 1].attrs.block.is_some()) {
                docx = docx.add_paragraph(p);
            }
            continue;
        }
        // A task item: its state as a glyph in front (Word has no task lists).
        if prefix_task.is_none() {
            if let Ok(Block { kind: BlockKind::Task { done }, .. }) = paragraph_block(&runs, i) {
                paragraph = paragraph.add_run(DocxRun::new().add_text(if done { "☑ " } else { "☐ " }));
                *lost.entry(Simplified::TaskLists).or_insert(0) += 1;
                prefix_task = Some(done);
            } else {
                prefix_task = Some(false);
            }
        }
        match &run.attrs.object {
            Some(Object::Divider) => {
                divider = true;
                continue;
            }
            Some(Object::Table(id)) => {
                if let Some(t) = model.table(id) {
                    docx = docx.add_table(table(&t));
                    after_table = true;
                }
                continue;
            }
            Some(Object::Image(id)) => {
                match model.image(id).and_then(|info| images.get(&info.image.blob).map(|b| (info, b))) {
                    Some((info, bytes)) => {
                        // JPEG, PNG and GIF go in as they are (a photo stays its JPEG); another format as PNG.
                        let data = match mime(bytes) {
                            "image/png" | "image/jpeg" | "image/gif" => bytes.clone(),
                            _ => as_png(bytes)?,
                        };
                        let (w, h) = (info.image.width.max(1), info.image.height.max(1));
                        let pic = Pic::new_with_dimensions(data, w, h).size(w * 9525, h * 9525);
                        paragraph = paragraph.add_run(DocxRun::new().add_image(pic));
                    }
                    // No bytes given for it (not downloaded): said on the sheet.
                    None => *lost.entry(Simplified::MissingPictures).or_insert(0) += 1,
                }
                continue;
            }
            None if run.text == crate::OBJECT.to_string() => continue,
            None => {}
        }
        for id in open.clone() {
            if !run.attrs.comments.contains(&id) {
                paragraph = paragraph.add_comment_end(numbers[&id]);
                open.retain(|o| o != &id);
            }
        }
        for id in &run.attrs.comments {
            if open.contains(id) || !by_anchor.contains_key(id.as_str()) {
                continue;
            }
            let n = numbers.len();
            numbers.insert(id.clone(), n);
            let c = by_anchor[id.as_str()];
            paragraph = paragraph.add_comment_start(
                docx_rs::Comment::new(n)
                    .author(c.author.clone())
                    .add_paragraph(Paragraph::new().add_run(DocxRun::new().add_text(c.text.clone()))),
            );
            open.push(id.clone());
        }
        let r = styled(DocxRun::new().add_text(run.text.clone()), &run.attrs);
        paragraph = match run.attrs.link.as_ref().filter(|u| crate::view::safe_link(u)) {
            Some(url) => paragraph.add_hyperlink(Hyperlink::new(url.clone(), HyperlinkType::External).add_run(r)),
            None => paragraph.add_run(r),
        };
    }
    let mut out = std::io::Cursor::new(Vec::new());
    docx.build().pack(&mut out).map_err(|_| DocxError::Damaged)?;
    Ok((out.into_inner(), lost.into_keys().collect()))
}

/// A run of the file with the text marks of `a`: colours as the palette's file values.
fn styled(mut r: DocxRun, a: &crate::Attrs) -> DocxRun {
    if a.bold {
        r = r.bold();
    }
    if a.italic {
        r = r.italic();
    }
    if a.underline {
        r = r.underline("single");
    }
    if a.strike {
        r = r.strike();
    }
    match a.font {
        Font::System => {}
        Font::Serif => r = r.fonts(RunFonts::new().ascii(SERIF).hi_ansi(SERIF).cs(SERIF)),
        Font::Mono => r = r.fonts(RunFonts::new().ascii(MONO).hi_ansi(MONO).cs(MONO)),
    }
    if let Some(c) = a.color {
        r = r.color(c.text_rgb());
    }
    if let Some(h) = a.highlight {
        r = r.shading(Shading::new().fill(h.highlight_rgb()));
    }
    r
}

/// An empty paragraph with borders: a divider (Word turns «---» into one).
fn is_divider(p: &Paragraph) -> bool {
    let empty_run = |c: &ParagraphChild| match c {
        ParagraphChild::Run(r) => r.children.iter().all(|x| matches!(x, RunChild::Text(t) if t.text.trim().is_empty())),
        _ => false,
    };
    p.property.borders.is_some() && p.children.iter().all(empty_run)
}

/// The block of the paragraph run `i` belongs to.
fn paragraph_block(runs: &[Run], i: usize) -> Result<Block, ()> {
    runs[i..].iter().find_map(|r| r.attrs.block).ok_or(())
}

fn table(t: &crate::TableView) -> Table {
    let (rows, cols) = (t.rows as usize, t.cols as usize);
    let mut owner: Vec<Option<usize>> = vec![None; rows * cols];
    for (i, c) in t.cells.iter().enumerate() {
        for r in c.row..c.row + c.row_span {
            for cc in c.col..c.col + c.col_span {
                owner[r as usize * cols + cc as usize] = Some(i);
            }
        }
    }
    let mut out = Vec::new();
    for r in 0..rows {
        let mut cells = Vec::new();
        let mut c = 0;
        while c < cols {
            let Some(i) = owner[r * cols + c] else {
                cells.push(TableCell::new().add_paragraph(Paragraph::new()));
                c += 1;
                continue;
            };
            let a = &t.cells[i];
            let mut cell = TableCell::new();
            if a.row as usize == r {
                let mut p = Paragraph::new();
                for run in &a.runs {
                    for (k, line) in run.text.split('\n').enumerate() {
                        if k > 0 {
                            cell = cell.add_paragraph(std::mem::take(&mut p));
                        }
                        p = p.add_run(styled(DocxRun::new().add_text(line), &run.attrs));
                    }
                }
                cell = cell.add_paragraph(p);
                if a.row_span > 1 {
                    cell = cell.vertical_merge(VMergeType::Restart);
                }
            } else {
                cell = cell.add_paragraph(Paragraph::new()).vertical_merge(VMergeType::Continue);
            }
            if a.col_span > 1 {
                cell = cell.grid_span(a.col_span as usize);
            }
            cells.push(cell);
            c += a.col_span as usize;
        }
        out.push(TableRow::new(cells));
    }
    Table::new(out).set_grid(vec![9000 / cols.max(1); cols])
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::io::Write as _;
    use std::time::{Duration, Instant};

    const REL: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";

    /// A file whose text draws the pictures `drawn` (relationship ids), of two pictures of 1000 bytes: rId1 and rId2.
    fn file(drawn: &[&str]) -> Vec<u8> {
        let mut picture = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 13, b'I', b'H', b'D', b'R', 0, 0, 0, 1, 0, 0, 0, 1];
        picture.resize(1000, 0);
        let drawings: String = drawn
            .iter()
            .map(|id| format!(r#"<w:p><w:r><w:drawing><wp:inline><pic:pic><pic:blipFill><a:blip r:embed="{id}"/></pic:blipFill></pic:pic></wp:inline></w:drawing></w:r></w:p>"#))
            .collect();
        let document = format!(
            r#"<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:r="{REL}" xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing" xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><w:body><w:p><w:r><w:t>text</w:t></w:r></w:p>{drawings}</w:body></w:document>"#
        );
        let parts: [(&str, Vec<u8>); 6] = [
            ("[Content_Types].xml", br#"<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>"#.to_vec()),
            ("_rels/.rels", format!(r#"<Relationships><Relationship Id="rId1" Type="{REL}/officeDocument" Target="word/document.xml"/></Relationships>"#).into_bytes()),
            (
                "word/_rels/document.xml.rels",
                format!(r#"<Relationships><Relationship Id="rId1" Type="{REL}/image" Target="media/a.png"/><Relationship Id="rId2" Type="{REL}/image" Target="media/b.png"/></Relationships>"#).into_bytes(),
            ),
            ("word/media/a.png", picture.clone()),
            ("word/media/b.png", picture),
            ("word/document.xml", document.into_bytes()),
        ];
        let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        for (name, bytes) in &parts {
            zip.start_file(*name, zip::write::SimpleFileOptions::default()).unwrap();
            zip.write_all(bytes).unwrap();
        }
        zip.finish().unwrap().into_inner()
    }

    fn in_time() -> Deadline {
        Deadline(Instant::now() + Duration::from_secs(600))
    }

    /// The picture files of an import are within their bytes together; a picture past them is reported as missing,
    /// and one already kept is still drawn again.
    #[test]
    fn picture_files_are_kept_within_their_bytes_together() {
        let bytes = file(&["rId1", "rId2", "rId1"]);
        let all = import_here(&bytes, 1, in_time(), 2000).unwrap();
        assert_eq!((all.images.len(), all.simplified.contains(&Simplified::MissingPictures)), (2, false));
        let one = import_here(&bytes, 1, in_time(), 1999).unwrap();
        assert_eq!((one.images.len(), one.simplified.contains(&Simplified::MissingPictures)), (1, true));
        assert_eq!(DocModel::open(&one.state, 1).unwrap().images().len(), 2, "rId1 twice; rId2 is missing");
    }

    /// An import asks its deadline between its steps: past it, it ends instead of working on.
    #[test]
    fn an_import_past_its_time_stops() {
        let bytes = file(&["rId1"]);
        assert!(import_here(&bytes, 1, in_time(), MAX_PICTURES_BYTES).is_ok());
        assert_eq!(import_here(&bytes, 1, Deadline(Instant::now()), MAX_PICTURES_BYTES).unwrap_err(), DocxError::TimedOut);
    }
}
