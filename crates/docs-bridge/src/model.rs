// SPDX-License-Identifier: Apache-2.0
//! The document's content for Swift and Kotlin: [`DocText`] over libzeyt's
//! `zeyt-doc-model`, and the Loro engine for [`crate::DocSession`]'s checks ([`DocText::engine`]). No Loro type crosses
//! the boundary.
//!
//! Positions are UTF-16 code units. All calls are cheap and may run on the main thread, except `state`, `verify`,
//! `docx_import` and `docx_export`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use zeyt_doc::engine::DocEngine;
use zeyt_doc_model as model;
use zeyt_doc_model::docx;

use crate::{DocAccepted, DocChange, DocEngineError, DocEngineHost, DocError, DocOp, DocSession, DocVersion};

// --- Records --------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum DocBlockKind {
    Paragraph,
    /// 1–3.
    Heading { level: u8 },
    Bullet,
    Numbered,
    Task { done: bool },
    Quote,
    /// Code: drawn in the monospaced typeface.
    Code,
}

/// A paragraph's alignment (on its `\n`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum DocAlign {
    Left,
    Center,
    Right,
    Justify,
}

/// One of three typefaces, never a font's name; the platform picks what to draw.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum DocFont {
    System,
    Serif,
    Mono,
}

/// A colour of Zeyt's palette, for text and highlight; the platform draws it for its theme.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum DocColor {
    Gray,
    Brown,
    Orange,
    Yellow,
    Green,
    Blue,
    Purple,
    Pink,
    Red,
}

/// A paragraph's kind and list level (0–8), and the list its item or attachment belongs to. `list` is
/// ignored by `set_block`: the model joins or starts lists itself.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DocBlock {
    pub kind: DocBlockKind,
    pub depth: u8,
    pub list: Option<String>,
}

/// A numbered item's number: `at` is the UTF-16 start of its paragraph.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct DocListNumber {
    pub at: u32,
    pub number: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum DocMark {
    Bold,
    Italic,
    Underline,
    Strike,
    Link { url: String },
    /// `Font { System }` with `on` clears the typeface.
    Font { font: DocFont },
    Color { color: DocColor },
    Highlight { color: DocColor },
}

/// What a U+FFFC stands for. A U+FFFC without one is drawn as nothing (its object is gone after a merge).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum DocObject {
    Table { id: String },
    Image { id: String },
    /// A horizontal rule, a paragraph of its own.
    Divider,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DocAttrs {
    pub bold: bool,
    pub italic: bool,
    pub underline: bool,
    pub strike: bool,
    pub font: DocFont,
    pub color: Option<DocColor>,
    pub highlight: Option<DocColor>,
    pub link: Option<String>,
    /// Comment anchors over the text, sorted.
    pub comments: Vec<String>,
    /// On a U+FFFC.
    pub object: Option<DocObject>,
    /// On a `\n`: the paragraph it ends.
    pub block: Option<DocBlock>,
    /// On a `\n`: its paragraph's alignment.
    pub align: Option<DocAlign>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DocRun {
    pub text: String,
    pub attrs: DocAttrs,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DocCell {
    pub row: u32,
    pub col: u32,
    pub row_span: u32,
    pub col_span: u32,
    pub runs: Vec<DocRun>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DocTable {
    pub id: String,
    pub rows: u32,
    pub cols: u32,
    /// Only the drawn cells: covered cells of a merge are left out.
    pub cells: Vec<DocCell>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum DocTableEdit {
    InsertRow { at: u32 },
    InsertCol { at: u32 },
    DeleteRow { at: u32 },
    DeleteCol { at: u32 },
    Merge { r0: u32, c0: u32, r1: u32, c1: u32 },
    Split { row: u32, col: u32 },
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DocImageRef {
    /// The storage file (or an import's key until it is uploaded).
    pub blob: String,
    pub mime: String,
    pub width: u32,
    pub height: u32,
    pub alt: String,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DocImage {
    pub id: String,
    pub image: DocImageRef,
}

/// How «Найти» matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct DocFindOptions {
    /// «Учитывать регистр».
    pub case_sensitive: bool,
    /// «Слово целиком».
    pub whole_word: bool,
}

/// A match of «Найти»: where it is, and its UTF-16 range in that text.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum DocFound {
    Text { range: DocRange },
    /// In a cell of a table (`cellReplace` replaces one).
    Cell { table: String, row: u32, col: u32, range: DocRange },
    /// In a picture's caption (`setImageAlt` replaces one).
    Caption { image: String, range: DocRange },
}

/// «Статистика» of a document.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct DocWordCount {
    pub words: u32,
    /// Graphemes, spaces included, paragraph breaks and objects not.
    pub characters: u32,
    pub characters_no_spaces: u32,
    /// Paragraphs with text.
    pub paragraphs: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct DocRange {
    pub from: u32,
    pub to: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DocAnchor {
    pub id: String,
    pub ranges: Vec<DocRange>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DocHeading {
    pub level: u8,
    pub text: String,
    pub at: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum DocOrigin {
    Local,
    Remote,
    Undo,
}

/// One step of a text delta, in UTF-16 units of the text before the change, applied in order.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum DocDeltaOp {
    /// `restyled`: re-read the runs of this range once the whole delta is applied.
    Retain { len: u32, restyled: bool },
    Insert { text: String, attrs: DocAttrs },
    Delete { len: u32 },
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum DocTextChange {
    Text { origin: DocOrigin, ops: Vec<DocDeltaOp> },
    /// Re-read [`DocText::table`].
    Table { origin: DocOrigin, id: String },
    /// Re-read [`DocText::image`].
    Image { origin: DocOrigin, id: String },
    /// The document went back to its last checked state (an edit failed while being applied): read it all again.
    Reset,
}

/// Own edits for one record: `DocSession.write_update(…, peer, n, len, prev, changes)`.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DocOutgoing {
    pub peer: u64,
    pub n: u64,
    pub len: u32,
    pub changes: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct DocStateCheck {
    pub same_version: bool,
    pub same_history: bool,
    pub same_state: bool,
}

/// What changed on the way into or out of `.docx`: one line each on the sheet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum DocSimplified {
    TextFormatting,
    ParagraphFormatting,
    PageSetup,
    HeadersFooters,
    Footnotes,
    /// Tracked changes were accepted: insertions stay as text, deletions go («исправления приняты»).
    TrackedChanges,
    /// Field codes and page numbers: the text a field shows stays.
    Fields,
    /// Text boxes and shapes: a text box's text stays, in its paragraph.
    Shapes,
    FloatingPictures,
    Bookmarks,
    TableFormatting,
    TableContent,
    ListFormatting,
    LineBreaks,
    MissingPictures,
    CommentDetails,
    TaskLists,
    /// A link that is not http, https or mailto (or longer than 2048) became plain text.
    UnsafeLinks,
    /// Content controls (form fields) and tables of contents became plain text («поля форм стали текстом»).
    FormFields,
    /// A table inside a table cell became text: its rows as lines of the cell, cells by tabs («вложенная таблица стала
    /// текстом»).
    NestedTables,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DocImportedImage {
    pub key: String,
    pub mime: String,
    pub bytes: Vec<u8>,
}

/// A comment of the imported file. It is written to the comment stream by the person who imports; `file_author` is
/// only the name in the file, shown as text («Автор в файле: …»), never as a Zeyt account.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DocImportedComment {
    /// The anchor's id in the text: `thread` in hex.
    pub anchor: String,
    /// 16 bytes: the thread to write the comment under (`DocSession.writeComment`); DocThread.id == anchor.
    pub thread: Vec<u8>,
    pub file_author: String,
    /// `w:date` of the file, seconds since 1970; none if it gives none. Written with `DocEvent.fromFile`: replies of
    /// Word share their thread's `thread` and `anchor` and come after it.
    pub file_date: Option<i64>,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DocImport {
    /// Open with [`DocText::open`].
    pub state: Vec<u8>,
    pub images: Vec<DocImportedImage>,
    pub comments: Vec<DocImportedComment>,
    /// Empty: nothing changed, no sheet.
    pub simplified: Vec<DocSimplified>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DocExportComment {
    pub anchor: String,
    pub author: String,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DocExport {
    pub bytes: Vec<u8>,
    pub simplified: Vec<DocSimplified>,
}

/// A `.md` export: the text (UTF-8, `\n`) and what Markdown cannot say.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DocTextExport {
    pub text: String,
    pub simplified: Vec<DocSimplified>,
}

/// Why the model refused. The words live in the apps' string catalogues.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, uniffi::Error)]
pub enum DocModelError {
    #[error("position {pos} is inside a character")]
    InsideCharacter { pos: u32 },
    #[error("position {pos} is outside the text")]
    OutOfRange { pos: u32 },
    #[error("no object {id}")]
    NoSuchObject { id: String },
    #[error("invalid: {why}")]
    Invalid { why: String },
    #[error("too large")]
    TooLarge,
    #[error("engine: {why}")]
    Engine { why: String },
    #[error("not a .docx")]
    DocxNotDocx,
    #[error("the .docx is damaged")]
    DocxDamaged,
    #[error("the .docx is too large")]
    DocxTooLarge,
    #[error("the .docx takes too long to read")]
    DocxTimedOut,
    /// Export to `.docx`: a picture's bytes are of no format the file can hold (not JPEG, PNG or GIF, and not readable
    /// to write as PNG) — «Картинку не удалось сохранить в файл»; nothing is left out silently.
    #[error("a picture cannot be written into the .docx")]
    DocxPictureUnreadable,
    /// A `.md` or `.txt` past the limits: larger than 16 MiB, or nested deeper than Markdown may be here.
    #[error("the file is too large or too deep")]
    TextTooLarge,
    #[error("the file is damaged")]
    TextDamaged,
    #[error("the file takes too long to read")]
    TextTimedOut,
}

type Res<T> = Result<T, DocModelError>;

impl From<model::ModelError> for DocModelError {
    fn from(e: model::ModelError) -> Self {
        match e {
            model::ModelError::InsideCharacter(pos) => DocModelError::InsideCharacter { pos },
            model::ModelError::OutOfRange(pos) => DocModelError::OutOfRange { pos },
            model::ModelError::NoSuchObject(id) => DocModelError::NoSuchObject { id },
            model::ModelError::Invalid(why) => DocModelError::Invalid { why: why.into() },
            model::ModelError::TooLarge => DocModelError::TooLarge,
            model::ModelError::Engine(why) => DocModelError::Engine { why },
        }
    }
}

impl From<docx::DocxError> for DocModelError {
    fn from(e: docx::DocxError) -> Self {
        match e {
            docx::DocxError::TooLarge => DocModelError::DocxTooLarge,
            docx::DocxError::NotDocx => DocModelError::DocxNotDocx,
            docx::DocxError::Damaged => DocModelError::DocxDamaged,
            docx::DocxError::TimedOut => DocModelError::DocxTimedOut,
            docx::DocxError::Model(why) => DocModelError::Engine { why },
            docx::DocxError::UnreadablePicture => DocModelError::DocxPictureUnreadable,
        }
    }
}

// --- Conversions ----------------------------------------------------------------------------------------------------

fn block_out(b: model::Block, list: Option<String>) -> DocBlock {
    let kind = match b.kind {
        model::BlockKind::Paragraph => DocBlockKind::Paragraph,
        model::BlockKind::Heading(level) => DocBlockKind::Heading { level },
        model::BlockKind::Bullet => DocBlockKind::Bullet,
        model::BlockKind::Numbered => DocBlockKind::Numbered,
        model::BlockKind::Task { done } => DocBlockKind::Task { done },
        model::BlockKind::Quote => DocBlockKind::Quote,
        model::BlockKind::Code => DocBlockKind::Code,
    };
    DocBlock { kind, depth: b.depth, list }
}

fn block_in(b: DocBlock) -> model::Block {
    let kind = match b.kind {
        DocBlockKind::Paragraph => model::BlockKind::Paragraph,
        DocBlockKind::Heading { level } => model::BlockKind::Heading(level.clamp(1, 3)),
        DocBlockKind::Bullet => model::BlockKind::Bullet,
        DocBlockKind::Numbered => model::BlockKind::Numbered,
        DocBlockKind::Task { done } => model::BlockKind::Task { done },
        DocBlockKind::Quote => model::BlockKind::Quote,
        DocBlockKind::Code => model::BlockKind::Code,
    };
    model::Block { kind, depth: b.depth.min(8) }
}

fn mark_in(m: DocMark) -> model::Mark {
    match m {
        DocMark::Bold => model::Mark::Bold,
        DocMark::Italic => model::Mark::Italic,
        DocMark::Underline => model::Mark::Underline,
        DocMark::Strike => model::Mark::Strike,
        DocMark::Link { url } => model::Mark::Link(url),
        DocMark::Font { font } => model::Mark::Font(font_in(font)),
        DocMark::Color { color } => model::Mark::Color(color_in(color)),
        DocMark::Highlight { color } => model::Mark::Highlight(color_in(color)),
    }
}

fn align_in(a: DocAlign) -> model::Align {
    match a {
        DocAlign::Left => model::Align::Left,
        DocAlign::Center => model::Align::Center,
        DocAlign::Right => model::Align::Right,
        DocAlign::Justify => model::Align::Justify,
    }
}

fn align_out(a: model::Align) -> DocAlign {
    match a {
        model::Align::Left => DocAlign::Left,
        model::Align::Center => DocAlign::Center,
        model::Align::Right => DocAlign::Right,
        model::Align::Justify => DocAlign::Justify,
    }
}

fn font_in(f: DocFont) -> model::Font {
    match f {
        DocFont::System => model::Font::System,
        DocFont::Serif => model::Font::Serif,
        DocFont::Mono => model::Font::Mono,
    }
}

fn font_out(f: model::Font) -> DocFont {
    match f {
        model::Font::System => DocFont::System,
        model::Font::Serif => DocFont::Serif,
        model::Font::Mono => DocFont::Mono,
    }
}

const COLORS: [(DocColor, model::Palette); 9] = [
    (DocColor::Gray, model::Palette::Gray),
    (DocColor::Brown, model::Palette::Brown),
    (DocColor::Orange, model::Palette::Orange),
    (DocColor::Yellow, model::Palette::Yellow),
    (DocColor::Green, model::Palette::Green),
    (DocColor::Blue, model::Palette::Blue),
    (DocColor::Purple, model::Palette::Purple),
    (DocColor::Pink, model::Palette::Pink),
    (DocColor::Red, model::Palette::Red),
];

fn color_in(c: DocColor) -> model::Palette {
    COLORS.iter().find(|(d, _)| *d == c).map_or(model::Palette::Gray, |(_, p)| *p)
}

fn color_out(c: model::Palette) -> DocColor {
    COLORS.iter().find(|(_, p)| *p == c).map_or(DocColor::Gray, |(d, _)| *d)
}

fn attrs_out(a: model::Attrs) -> DocAttrs {
    DocAttrs {
        bold: a.bold,
        italic: a.italic,
        underline: a.underline,
        strike: a.strike,
        font: font_out(a.font),
        color: a.color.map(color_out),
        highlight: a.highlight.map(color_out),
        link: a.link,
        comments: a.comments,
        object: a.object.map(|o| match o {
            model::Object::Table(id) => DocObject::Table { id },
            model::Object::Image(id) => DocObject::Image { id },
            model::Object::Divider => DocObject::Divider,
        }),
        block: a.block.map(|b| block_out(b, a.list.clone())),
        align: a.align.map(align_out),
    }
}

fn table_out(t: model::TableView) -> DocTable {
    DocTable {
        id: t.id,
        rows: t.rows,
        cols: t.cols,
        cells: t
            .cells
            .into_iter()
            .map(|c| DocCell { row: c.row, col: c.col, row_span: c.row_span, col_span: c.col_span, runs: runs_out(c.runs) })
            .collect(),
    }
}

fn version_in(v: Vec<DocVersion>) -> Vec<(u64, u64)> {
    v.into_iter().map(|x| (x.peer, x.next)).collect()
}

fn version_out(v: Vec<(u64, u64)>) -> Vec<DocVersion> {
    v.into_iter().map(|(peer, next)| DocVersion { peer, next }).collect()
}

fn runs_out(runs: Vec<model::Run>) -> Vec<DocRun> {
    runs.into_iter().map(|r| DocRun { text: r.text, attrs: attrs_out(r.attrs) }).collect()
}

fn origin_out(o: model::Origin) -> DocOrigin {
    match o {
        model::Origin::Local => DocOrigin::Local,
        model::Origin::Remote => DocOrigin::Remote,
        model::Origin::Undo => DocOrigin::Undo,
    }
}

fn image_out(i: model::ImageRef) -> DocImageRef {
    DocImageRef { blob: i.blob, mime: i.mime, width: i.width, height: i.height, alt: i.alt }
}

fn simplified_out(s: docx::Simplified) -> DocSimplified {
    use docx::Simplified as S;
    match s {
        S::TextFormatting => DocSimplified::TextFormatting,
        S::ParagraphFormatting => DocSimplified::ParagraphFormatting,
        S::PageSetup => DocSimplified::PageSetup,
        S::HeadersFooters => DocSimplified::HeadersFooters,
        S::Footnotes => DocSimplified::Footnotes,
        S::TrackedChanges => DocSimplified::TrackedChanges,
        S::Fields => DocSimplified::Fields,
        S::Shapes => DocSimplified::Shapes,
        S::FloatingPictures => DocSimplified::FloatingPictures,
        S::Bookmarks => DocSimplified::Bookmarks,
        S::TableFormatting => DocSimplified::TableFormatting,
        S::TableContent => DocSimplified::TableContent,
        S::ListFormatting => DocSimplified::ListFormatting,
        S::LineBreaks => DocSimplified::LineBreaks,
        S::MissingPictures => DocSimplified::MissingPictures,
        S::CommentDetails => DocSimplified::CommentDetails,
        S::TaskLists => DocSimplified::TaskLists,
        S::UnsafeLinks => DocSimplified::UnsafeLinks,
        S::FormFields => DocSimplified::FormFields,
        S::NestedTables => DocSimplified::NestedTables,
    }
}

// --- The document ---------------------------------------------------------------------------------------------------

/// One open document's content.
#[derive(Debug, uniffi::Object)]
pub struct DocText {
    model: Arc<model::DocModel>,
}

#[uniffi::export]
impl DocText {
    /// A new document: one empty paragraph.
    #[uniffi::constructor]
    pub fn create(peer: u64) -> Res<Arc<Self>> {
        Ok(Arc::new(DocText { model: Arc::new(model::DocModel::create(peer)?) }))
    }

    /// A replica built from the document's records alone, when there is no snapshot yet.
    #[uniffi::constructor]
    pub fn join(peer: u64) -> Res<Arc<Self>> {
        Ok(Arc::new(DocText { model: Arc::new(model::DocModel::join(peer)?) }))
    }

    /// Opens a checked snapshot's state or the device's local copy.
    #[uniffi::constructor]
    pub fn open(state: Vec<u8>, peer: u64) -> Res<Arc<Self>> {
        Ok(Arc::new(DocText { model: Arc::new(model::DocModel::open(&state, peer)?) }))
    }

    /// A new document from «Сохранить копию» (`DocVersionView.saveCopy`) or an import's state, written by `peer` alone:
    /// `takeOutgoing` gives all of it as the creator's first edits. Not for a document that exists — that is `open`.
    #[uniffi::constructor]
    pub fn create_from(state: Vec<u8>, peer: u64) -> Res<Arc<Self>> {
        Ok(Arc::new(DocText { model: Arc::new(model::DocModel::create_from(&state, peer)?) }))
    }

    /// Checks an edit of the document's stream with `session` and, if it passes, applies it to this document. The
    /// engine never leaves Rust: the platform cannot apply bytes past the checks (review finding 13).
    pub fn accept_update(
        &self,
        session: Arc<DocSession>,
        seq: u64,
        header: Vec<u8>,
        body: Vec<u8>,
        signature: Vec<u8>,
    ) -> Result<DocAccepted, DocError> {
        session.accept_update(seq, header, body, signature, self.engine())
    }

    /// Checks a snapshot's state against its checked manifest (version, and for a client with history the content).
    pub fn check_snapshot_state(&self, session: Arc<DocSession>, snapshot_id: Vec<u8>, state_plain: Vec<u8>) -> Result<(), DocError> {
        session.check_snapshot_state(snapshot_id, state_plain, self.engine())
    }

    pub fn peer(&self) -> u64 {
        self.model.peer()
    }

    // Reading

    pub fn length_utf16(&self) -> u32 {
        self.model.len_utf16()
    }

    pub fn runs(&self) -> Vec<DocRun> {
        runs_out(self.model.runs())
    }

    pub fn runs_in(&self, from: u32, to: u32) -> Res<Vec<DocRun>> {
        Ok(runs_out(self.model.runs_in(from, to)?))
    }

    pub fn plain_text(&self) -> String {
        self.model.plain_text()
    }

    /// A name from the first line of text, for the node while it was not renamed by hand: at most 80 graphemes, no
    /// control characters; None for an empty document.
    pub fn title_candidate(&self) -> Option<String> {
        self.model.title_candidate()
    }

    pub fn table(&self, id: String) -> Option<DocTable> {
        self.model.table(&id).map(|t| DocTable {
            id: t.id,
            rows: t.rows,
            cols: t.cols,
            cells: t
                .cells
                .into_iter()
                .map(|c| DocCell { row: c.row, col: c.col, row_span: c.row_span, col_span: c.col_span, runs: runs_out(c.runs) })
                .collect(),
        })
    }

    pub fn image(&self, id: String) -> Option<DocImage> {
        self.model.image(&id).map(|i| DocImage { id: i.id, image: image_out(i.image) })
    }

    /// Every picture of the document: what to fetch and open (`docImageBlobId` → `getDocBlob` → `docImageUnpack`), or
    /// what is still to upload (`local:`, an import's key).
    pub fn images(&self) -> Vec<DocImage> {
        self.model.images().into_iter().map(|i| DocImage { id: i.id, image: image_out(i.image) }).collect()
    }

    pub fn anchors(&self) -> Vec<DocAnchor> {
        self.model
            .anchors()
            .into_iter()
            .map(|a| DocAnchor { id: a.id, ranges: a.ranges.into_iter().map(|(from, to)| DocRange { from, to }).collect() })
            .collect()
    }

    pub fn outline(&self) -> Vec<DocHeading> {
        self.model.outline().into_iter().map(|h| DocHeading { level: h.level, text: h.text, at: h.at }).collect()
    }

    pub fn block_at(&self, pos: u32) -> Res<DocBlock> {
        Ok(block_out(self.model.block_at(pos)?, self.model.list_at(pos)?))
    }

    // Editing: each call is one unit of input.

    pub fn replace(&self, from: u32, to: u32, text: String) -> Res<()> {
        Ok(self.model.replace(from, to, &text)?)
    }

    pub fn set_mark(&self, from: u32, to: u32, mark: DocMark, on: bool) -> Res<()> {
        Ok(self.model.set_mark(from, to, &mark_in(mark), on)?)
    }

    /// Sets the kind of every paragraph touching `[from, to]`.
    pub fn set_block(&self, from: u32, to: u32, block: DocBlock) -> Res<()> {
        Ok(self.model.set_block(from, to, block_in(block))?)
    }

    /// «Начать заново с 1» on the item holding `at`.
    pub fn restart_list(&self, at: u32) -> Res<()> {
        Ok(self.model.restart_list(at)?)
    }

    /// «Продолжить нумерацию» on the item holding `at`.
    pub fn continue_list(&self, at: u32) -> Res<()> {
        Ok(self.model.continue_list(at)?)
    }

    /// The numbers of the numbered items, by the UTF-16 start of their paragraphs.
    pub fn list_numbers(&self) -> Vec<DocListNumber> {
        self.model.list_numbers().into_iter().map(|(at, number)| DocListNumber { at, number }).collect()
    }

    /// The alignment of every paragraph touching `[from, to]`; their kinds stay.
    pub fn set_align(&self, from: u32, to: u32, align: DocAlign) -> Res<()> {
        Ok(self.model.set_align(from, to, align_in(align))?)
    }

    pub fn insert_table(&self, at: u32, rows: u32, cols: u32) -> Res<String> {
        Ok(self.model.insert_table(at, rows, cols)?)
    }

    pub fn table_edit(&self, id: String, edit: DocTableEdit) -> Res<()> {
        let edit = match edit {
            DocTableEdit::InsertRow { at } => model::TableEdit::InsertRow { at },
            DocTableEdit::InsertCol { at } => model::TableEdit::InsertCol { at },
            DocTableEdit::DeleteRow { at } => model::TableEdit::DeleteRow { at },
            DocTableEdit::DeleteCol { at } => model::TableEdit::DeleteCol { at },
            DocTableEdit::Merge { r0, c0, r1, c1 } => model::TableEdit::Merge { r0, c0, r1, c1 },
            DocTableEdit::Split { row, col } => model::TableEdit::Split { row, col },
        };
        Ok(self.model.table_edit(&id, edit)?)
    }

    pub fn cell_replace(&self, id: String, row: u32, col: u32, from: u32, to: u32, text: String) -> Res<()> {
        Ok(self.model.cell_replace(&id, row, col, from, to, &text)?)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn cell_set_mark(&self, id: String, row: u32, col: u32, from: u32, to: u32, mark: DocMark, on: bool) -> Res<()> {
        Ok(self.model.cell_set_mark(&id, row, col, from, to, &mark_in(mark), on)?)
    }

    /// A divider as a paragraph of its own at the start of the paragraph holding `at`.
    pub fn insert_divider(&self, at: u32) -> Res<()> {
        Ok(self.model.insert_divider(at)?)
    }

    pub fn insert_image(&self, at: u32, image: DocImageRef) -> Res<String> {
        let image =
            model::ImageRef { blob: image.blob, mime: image.mime, width: image.width, height: image.height, alt: image.alt };
        Ok(self.model.insert_image(at, &image)?)
    }

    /// After uploading a picture (`docImagePack` → `putDocBlob`): every picture whose file is `old` — an import's key
    /// (`DocImport.images[].key`) or a local reference — now points at it. How many changed; one edit.
    pub fn set_image_blob(&self, old: String, image: DocImageRef) -> Res<u32> {
        let image = model::ImageRef { blob: image.blob, mime: image.mime, width: image.width, height: image.height, alt: image.alt };
        Ok(self.model.set_image_blob(&old, &image)?)
    }

    pub fn set_image_alt(&self, id: String, alt: String) -> Res<()> {
        Ok(self.model.set_image_alt(&id, &alt)?)
    }

    /// An anchor for a new comment; the comment itself goes to `DocSession.write_comment`.
    /// Anchors the comment thread `thread` (16 bytes, as in `DocSession.writeComment`); the anchor's id is its hex.
    pub fn add_anchor(&self, from: u32, to: u32, thread: Vec<u8>) -> Res<String> {
        let thread: [u8; 16] = thread.as_slice().try_into().map_err(|_| DocModelError::Invalid { why: "a thread id is 16 bytes".into() })?;
        Ok(self.model.add_anchor(from, to, &thread)?)
    }

    pub fn remove_anchor(&self, id: String) -> Res<()> {
        Ok(self.model.remove_anchor(&id)?)
    }

    // Undo: own edits only.

    pub fn undo(&self) -> Res<bool> {
        Ok(self.model.undo()?)
    }

    pub fn redo(&self) -> Res<bool> {
        Ok(self.model.redo()?)
    }

    pub fn can_undo(&self) -> bool {
        self.model.can_undo()
    }

    pub fn can_redo(&self) -> bool {
        self.model.can_redo()
    }

    pub fn set_undo_grouping_ms(&self, ms: i64) {
        self.model.set_undo_grouping_ms(ms)
    }

    // Changes out.

    /// Everything that changed since the last call, in order.
    pub fn take_changes(&self) -> Vec<DocTextChange> {
        self.model
            .take_changes()
            .into_iter()
            .map(|c| match c {
                model::Change::Text { origin, ops } => DocTextChange::Text {
                    origin: origin_out(origin),
                    ops: ops
                        .into_iter()
                        .map(|op| match op {
                            model::DeltaOp::Retain { len, restyled } => DocDeltaOp::Retain { len, restyled },
                            model::DeltaOp::Insert { text, attrs } => DocDeltaOp::Insert { text, attrs: attrs_out(attrs) },
                            model::DeltaOp::Delete { len } => DocDeltaOp::Delete { len },
                        })
                        .collect(),
                },
                model::Change::Table { origin, id } => DocTextChange::Table { origin: origin_out(origin), id },
                model::Change::Image { origin, id } => DocTextChange::Image { origin: origin_out(origin), id },
                model::Change::Reset => DocTextChange::Reset,
            })
            .collect()
    }

    /// Own edits not yet sent, one record each (at most 256 KiB of engine bytes).
    pub fn take_outgoing(&self) -> Res<Vec<DocOutgoing>> {
        Ok(self
            .model
            .take_outgoing(model::engine::MAX_CHANGES)?
            .into_iter()
            .map(|o| DocOutgoing { peer: o.peer, n: o.n, len: o.len, changes: o.changes })
            .collect())
    }

    // Others' cursors.

    pub fn cursor(&self, at: u32, before: bool) -> Res<Vec<u8>> {
        Ok(self.model.cursor(at, before)?)
    }

    pub fn resolve(&self, cursor: Vec<u8>) -> Option<u32> {
        self.model.resolve(&cursor)
    }

    // Snapshots: not on the main thread.

    /// The state for a snapshot (`DocSession.sealSnapshot`): exactly at what `session` accepted from the stream, so
    /// this device's edits still in the queue stay out — a snapshot names only edits the server has.
    pub fn snapshot_state(&self, session: Arc<DocSession>) -> Res<Vec<u8>> {
        let heads: Vec<(u64, u64)> = session.heads().into_iter().map(|h| (h.peer, h.next)).collect();
        Ok(self.model.state_at(&heads)?)
    }

    pub fn state(&self) -> Res<Vec<u8>> {
        Ok(self.model.state()?)
    }

    pub fn verify(&self, state: Vec<u8>) -> Res<DocStateCheck> {
        let c = self.model.verify(&state)?;
        Ok(DocStateCheck { same_version: c.same_version, same_history: c.same_history, same_state: c.same_state })
    }

    /// The version now: for each node, how many of its ops the document holds.
    pub fn version(&self) -> Vec<DocVersion> {
        version_out(self.model.version_now())
    }

    /// An earlier version, read only (one the history does not hold is an error).
    pub fn open_version(&self, version: Vec<DocVersion>) -> Res<Arc<DocVersionView>> {
        Ok(Arc::new(DocVersionView { view: self.model.open_version(&version_in(version))? }))
    }

    /// A version given as its snapshot's state (a version is a snapshot), read only.
    pub fn open_snapshot_version(&self, state: Vec<u8>) -> Res<Arc<DocVersionView>> {
        Ok(Arc::new(DocVersionView { view: self.model.open_snapshot_version(&state)? }))
    }

    /// «Восстановить эту версию» from its snapshot: a new edit on top, one undo step, even after the covered edits
    /// are gone.
    pub fn restore_snapshot_version(&self, state: Vec<u8>) -> Res<()> {
        Ok(self.model.restore_snapshot_version(&state)?)
    }

    /// «Восстановить эту версию»: a new edit on top, one undo step.
    pub fn restore_version(&self, version: Vec<DocVersion>) -> Res<()> {
        Ok(self.model.restore_version(&version_in(version))?)
    }

    /// The document as Markdown (`.md`), and what Markdown cannot say.
    pub fn markdown_export(&self) -> DocTextExport {
        let (text, lost) = model::markdown::export_markdown(&self.model);
        DocTextExport { text, simplified: lost.into_iter().map(simplified_out).collect() }
    }

    /// «Найти»: every match in the document's order — in the text, a table's cell or a picture's caption,
    /// with the object's address and UTF-16 positions in that text; at most 10 000. «е» and «ё» are one letter.
    pub fn find(&self, query: String, options: DocFindOptions) -> Vec<DocFound> {
        self.model
            .find(&query, model::FindOptions { case_sensitive: options.case_sensitive, whole_word: options.whole_word })
            .into_iter()
            .map(|f| match f {
                model::Found::Text { from, to } => DocFound::Text { range: DocRange { from, to } },
                model::Found::Cell { table, row, col, from, to } => DocFound::Cell { table, row, col, range: DocRange { from, to } },
                model::Found::Caption { image, from, to } => DocFound::Caption { image, range: DocRange { from, to } },
            })
            .collect()
    }

    /// False for a document too large to edit here: show it read only, «Документ слишком большой для правки».
    pub fn editable(&self) -> bool {
        self.model.editable()
    }

    /// «Заменить все»: one edit and one undo step; how many were replaced. One match is replaced with `replace`.
    pub fn replace_all(&self, query: String, with: String, options: DocFindOptions) -> Res<u32> {
        Ok(self.model.replace_all(&query, &with, model::FindOptions { case_sensitive: options.case_sensitive, whole_word: options.whole_word })?)
    }

    /// «Статистика»: words, characters with and without spaces, paragraphs.
    pub fn word_count(&self) -> DocWordCount {
        let c = self.model.word_count();
        DocWordCount { words: c.words, characters: c.characters, characters_no_spaces: c.characters_no_spaces, paragraphs: c.paragraphs }
    }

    /// The document as plain text (`.txt`): a line per paragraph, a table's rows as tab-separated lines.
    pub fn text_export(&self) -> String {
        model::markdown::export_text(&self.model)
    }

    /// Exports `.docx`: `images` blob → bytes, `comments` the threads' first entries. Not on the main thread.
    pub fn docx_export(&self, images: HashMap<String, Vec<u8>>, comments: Vec<DocExportComment>) -> Res<DocExport> {
        let comments: Vec<docx::ExportComment> =
            comments.into_iter().map(|c| docx::ExportComment { anchor: c.anchor, author: c.author, text: c.text }).collect();
        let (bytes, lost) = docx::export(&self.model, &images, &comments)?;
        Ok(DocExport { bytes, simplified: lost.into_iter().map(simplified_out).collect() })
    }
}

/// A random node for a new local copy of a document.
#[uniffi::export]
pub fn doc_new_peer() -> u64 {
    model::DocModel::new_peer()
}

/// Imports a `.docx` as a new document under node `peer`. Not on the main thread (up to 30 s on a hostile file).
#[uniffi::export]
pub fn doc_docx_import(bytes: Vec<u8>, peer: u64) -> Res<DocImport> {
    let imported = docx::import(bytes, peer)?;
    Ok(DocImport {
        state: imported.state,
        images: imported.images.into_iter().map(|i| DocImportedImage { key: i.key, mime: i.mime, bytes: i.bytes }).collect(),
        comments: imported
            .comments
            .into_iter()
            .map(|c| DocImportedComment { anchor: c.anchor, thread: c.thread.to_vec(), file_author: c.file_author, file_date: c.file_date.map(|t| t as i64), text: c.text })
            .collect(),
        simplified: imported.simplified.into_iter().map(simplified_out).collect(),
    })
}

/// A piece of «Показать изменения»: kept, inserted by a node, or taken out (by a node when one made every change).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum DocRedline {
    Kept { text: String },
    Inserted { text: String, peer: u64 },
    Deleted { text: String, peer: Option<u64> },
}

/// A table's cells that differ between two versions.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DocTableChange {
    pub id: String,
    pub cells: Vec<DocRange>,
}

/// «Показать изменения» between two versions; a cell is `DocRange { from: row, to: col }`.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DocChanges {
    pub text: Vec<DocRedline>,
    pub tables: Vec<DocTableChange>,
}

/// An earlier version of a document, read only.
#[derive(Debug, uniffi::Object)]
pub struct DocVersionView {
    view: model::DocVersionView,
}

#[uniffi::export]
impl DocVersionView {
    pub fn version(&self) -> Vec<DocVersion> {
        version_out(self.view.version_now())
    }

    pub fn runs(&self) -> Vec<DocRun> {
        runs_out(self.view.runs())
    }

    pub fn plain_text(&self) -> String {
        self.view.plain_text()
    }

    pub fn table(&self, id: String) -> Option<DocTable> {
        self.view.table(&id).map(table_out)
    }

    pub fn image(&self, id: String) -> Option<DocImage> {
        self.view.image(&id).map(|i| DocImage { id: i.id, image: image_out(i.image) })
    }

    pub fn outline(&self) -> Vec<DocHeading> {
        self.view.outline().into_iter().map(|h| DocHeading { level: h.level, text: h.text, at: h.at }).collect()
    }

    /// «Показать изменения» from `since` to this version.
    pub fn changes(&self, since: Vec<DocVersion>) -> Res<DocChanges> {
        let c = self.view.changes(&version_in(since))?;
        Ok(DocChanges {
            text: c
                .text
                .into_iter()
                .map(|r| match r {
                    model::Redline::Kept(text) => DocRedline::Kept { text },
                    model::Redline::Inserted { text, peer } => DocRedline::Inserted { text, peer },
                    model::Redline::Deleted { text, peer } => DocRedline::Deleted { text, peer },
                })
                .collect(),
            tables: c
                .tables
                .into_iter()
                .map(|(id, cells)| DocTableChange { id, cells: cells.into_iter().map(|(from, to)| DocRange { from, to }).collect() })
                .collect(),
        })
    }

    /// «Сохранить копию»: the state of a new document with this content and none of its history, written by `peer`.
    pub fn save_copy(&self, peer: u64) -> Res<Vec<u8>> {
        Ok(self.view.save_copy(peer)?)
    }
}

/// What a `.md`/`.txt` import's failure is to the screen.
fn text_error(e: docx::DocxError) -> DocModelError {
    match e {
        docx::DocxError::TooLarge => DocModelError::TextTooLarge,
        docx::DocxError::TimedOut => DocModelError::TextTimedOut,
        docx::DocxError::Model(why) => DocModelError::Engine { why },
        docx::DocxError::NotDocx | docx::DocxError::Damaged | docx::DocxError::UnreadablePicture => DocModelError::TextDamaged,
    }
}

fn import_out(imported: docx::Imported) -> DocImport {
    DocImport {
        state: imported.state,
        images: Vec::new(),
        comments: Vec::new(),
        simplified: imported.simplified.into_iter().map(simplified_out).collect(),
    }
}

/// Imports a `.md` (CommonMark + GFM) as a new document under node `peer`. Not on the main thread.
#[uniffi::export]
pub fn doc_markdown_import(bytes: Vec<u8>, peer: u64) -> Res<DocImport> {
    model::markdown::import_markdown(bytes, peer).map(import_out).map_err(text_error)
}

/// Imports a `.txt` (UTF-8, or Windows-1251) as a new document: a paragraph per line. Not on the main thread.
#[uniffi::export]
pub fn doc_text_import(bytes: Vec<u8>, peer: u64) -> Res<DocImport> {
    model::markdown::import_text(bytes, peer).map(import_out).map_err(text_error)
}

impl DocText {
    /// The Loro engine over this document, for the session's checks; not exported.
    pub(crate) fn engine(&self) -> Arc<dyn DocEngineHost> {
        Arc::new(LoroEngineHost { engine: Mutex::new(model::engine::LoroEngine::new(self.model.clone())) })
    }
}

// --- The engine for the checks --------------------------------------------------------------------------------------

/// Engine 1 (Loro) as [`DocEngineHost`], made in Rust: Swift and Kotlin only pass it on. Over a document or a book.
#[derive(Debug)]
pub(crate) struct LoroEngineHost<T: model::engine::Replica + ?Sized = model::DocModel> {
    pub(crate) engine: Mutex<model::engine::LoroEngine<T>>,
}

pub(crate) fn refused(why: impl ToString) -> DocEngineError {
    DocEngineError::Refused { why: why.to_string() }
}

impl<T: model::engine::Replica + ?Sized + 'static> DocEngineHost for LoroEngineHost<T> {
    fn engine(&self) -> u16 {
        zeyt_doc::EngineId::Loro.number()
    }

    fn describe(&self, changes: Vec<u8>) -> Result<Vec<DocChange>, DocEngineError> {
        let list = model::engine::describe(&changes).map_err(refused)?;
        Ok(list
            .into_iter()
            .map(|c| DocChange {
                peer: c.peer,
                start: c.start,
                len: c.len,
                deps: c.deps.into_iter().map(|d| DocOp { peer: d.peer, counter: d.counter }).collect(),
            })
            .collect())
    }

    fn contains(&self, op: DocOp) -> bool {
        let engine = self.engine.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        engine.contains(zeyt_doc::engine::OpId { peer: op.peer, counter: op.counter })
    }

    fn apply(&self, changes: Vec<u8>) -> Result<(), DocEngineError> {
        let mut engine = self.engine.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        engine.apply(&changes).map_err(refused)
    }

    fn state_version(&self, state: Vec<u8>) -> Result<Vec<DocVersion>, DocEngineError> {
        let list = model::engine::state_version(&state).map_err(refused)?;
        Ok(list.into_iter().map(|(peer, next)| DocVersion { peer, next }).collect())
    }

    fn same_state(&self, state: Vec<u8>, version: Vec<DocVersion>) -> Result<bool, DocEngineError> {
        let engine = self.engine.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let version: Vec<(u64, u64)> = version.into_iter().map(|v| (v.peer, v.next)).collect();
        engine.same_state(&state, &version).map_err(refused)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    //! The real engine through the records: Anna writes with `DocText`, the records are sealed and signed by
    //! `DocSession`, Boris's session checks them and applies them to his `DocText` through `DocText::engine`.
    use super::*;
    use crate::{DeviceKeys, DocAuthor, DocDevice, DocError, DocKind, DocNode, DocNumbered, DocRefusalCode, DocSession};

    struct Person {
        seed: Vec<u8>,
        author: DocAuthor,
        device: DocDevice,
    }

    fn person(account: &str, seed: u8) -> Person {
        let account_key = zeyt_keys::AccountSecret::from_seed(&[seed; 32]).unwrap();
        let device_seed = vec![seed.wrapping_add(1); 32];
        let keys = DeviceKeys::from_seed(&device_seed).unwrap();
        let id = vec![seed; 16];
        let record =
            zeyt_drive::DeviceRecord::issue(&account_key, account, id.clone().try_into().unwrap(), keys.public()).unwrap();
        let device = DocDevice {
            record: record.to_bytes().to_vec(),
            account: account.into(),
            account_key: account_key.public().as_bytes().to_vec(),
            removed_at: None,
        };
        Person { seed: device_seed, author: DocAuthor { account: account.into(), device: id }, device }
    }

    #[test]
    fn edits_travel_as_records_and_forgeries_are_refused() {
        let anna = person("anna", 0x31);
        let boris = person("boris", 0x41);
        let (volume, doc_id, node) = (vec![0x10; 16], vec![0x20; 16], vec![0x30; 16]);
        let volume_key = vec![0x51; 32];
        let binding =
            crate::doc_binding_make(anna.seed.clone(), anna.author.clone(), volume.clone(), doc_id.clone(), node.clone(), DocKind::Doc, 0, vec![])
                .unwrap();
        let epoch = crate::doc_epoch_make(anna.seed.clone(), anna.author.clone(), volume_key.clone(), volume.clone(), doc_id.clone(), 1, 1).unwrap();
        let open = || {
            let session = DocSession::open(
                DocNode { volume: volume.clone(), node: node.clone(), kind: DocKind::Doc, doc_id: doc_id.clone() },
                vec![DocNumbered { seq: 1, bytes: binding.bytes.clone(), signature: binding.signature.clone() }],
                vec![anna.device.clone(), boris.device.clone()],
                vec![],
                1,
            )
            .unwrap();
            session
                .add_epoch(DocNumbered { seq: 2, bytes: epoch.record.bytes.clone(), signature: epoch.record.signature.clone() }, volume_key.clone())
                .unwrap();
            session
        };
        let (anna_session, boris_session) = (open(), open());
        let a = DocText::create(0xA1).unwrap();
        let b = DocText::join(0xB2).unwrap();
        let mut seq = 2;

        // Anna's first record carries the paragraph mark and her text.
        a.replace(0, 0, "Привет, Борис".into()).unwrap();
        a.set_mark(0, 6, DocMark::Bold, true).unwrap();
        let mut anna_prev = Vec::new();
        for out in a.take_outgoing().unwrap() {
            let sealed = anna_session
                .write_update(anna.seed.clone(), anna.author.clone(), out.peer, out.n, out.len, anna_prev.clone(), out.changes)
                .unwrap();
            anna_prev = sealed.hash.clone();
            seq += 1;
            b.accept_update(boris_session.clone(), seq, sealed.header, sealed.body, sealed.signature).unwrap();
        }
        assert_eq!(b.plain_text(), "Привет, Борис\n");
        assert!(b.runs()[0].attrs.bold);
        assert!(b.take_changes().iter().any(|c| matches!(c, DocTextChange::Text { origin: DocOrigin::Remote, .. })));

        // Boris answers; Anna's session checks his record.
        b.replace(13, 13, "! Привет, Анна".into()).unwrap();
        let mut boris_prev = Vec::new();
        let mut next_b = 0;
        for out in b.take_outgoing().unwrap() {
            next_b = out.n + u64::from(out.len);
            let sealed = boris_session
                .write_update(boris.seed.clone(), boris.author.clone(), out.peer, out.n, out.len, boris_prev.clone(), out.changes)
                .unwrap();
            boris_prev = sealed.hash.clone();
            seq += 1;
            a.accept_update(anna_session.clone(), seq, sealed.header, sealed.body, sealed.signature).unwrap();
        }
        assert_eq!(a.plain_text(), b.plain_text());

        // Boris writes with Anna's node inside a record under his own: the real engine shows it before applying.
        let forger = DocText::open(b.state().unwrap(), 0xA1).unwrap();
        forger.replace(0, 0, "Фальшивка ".into()).unwrap();
        let fake = forger.take_outgoing().unwrap().pop().unwrap();
        let sealed = boris_session
            .write_update(boris.seed.clone(), boris.author.clone(), 0xB2, next_b, fake.len, boris_prev.clone(), fake.changes)
            .unwrap();
        seq += 1;
        match a.accept_update(anna_session.clone(), seq, sealed.header, sealed.body, sealed.signature) {
            Err(DocError::Refused { code, .. }) => assert_eq!(code, DocRefusalCode::ChangesMismatch),
            other => panic!("not refused: {other:?}"),
        }
        assert!(!a.plain_text().contains("Фальшивка"));

        // The snapshot state's version is read without loading it; a state checks against the document.
        assert!(a.verify(b.state().unwrap()).unwrap().same_history);
        let state = b.state().unwrap();
        let host = a.engine();
        let version = host.state_version(state.clone()).unwrap();
        assert!(host.same_state(state, version).unwrap(), "Boris's state is Anna's at that version");
    }
}
