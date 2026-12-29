// SPDX-License-Identifier: Apache-2.0
//! A book of Zeyt Tables for Swift and Kotlin («Zeyt Tables» T3): [`SheetBook`]
//! over libzeyt's `zeyt-sheet-model`, its records through the same [`crate::DocSession`] checks as a document's. No
//! Loro or IronCalc type crosses the boundary.
//!
//! Positions are the indices on screen. All calls are cheap and may run on the main thread, except `state`,
//! `verify`, `xlsx_export` and [`sheet_xlsx_import`].

use std::sync::{Arc, Mutex};

use zeyt_sheet_model as sm;

use crate::model::{DocOutgoing, DocStateCheck, LoroEngineHost};
use crate::{DocAccepted, DocEngineHost, DocError, DocOrigin, DocSession};

// --- Records --------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SheetInfo {
    pub id: String,
    pub name: String,
    pub color: Option<String>,
    pub hidden: bool,
    pub rows: u32,
    pub cols: u32,
    pub frozen_rows: u32,
    pub frozen_cols: u32,
}

/// Cells by screen indices, inclusive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct SheetArea {
    pub row0: u32,
    pub col0: u32,
    pub row1: u32,
    pub col1: u32,
}

/// Rows or columns `[from, from + count)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct SheetSpan {
    pub from: u32,
    pub count: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SheetValueKind {
    Empty,
    Number,
    Text,
    Boolean,
    Error,
}

/// Which error a cell shows: the screen names it from its own strings, in the interface's language (`#ДЕЛ/0!`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SheetCellError {
    Ref,
    Name,
    Value,
    Div0,
    Na,
    Num,
    Null,
    Spill,
    /// The recalculation ran out of its budget (with `calc_stopped`).
    Calc,
    Circular,
    NotImplemented,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SheetCell {
    pub row: u32,
    pub col: u32,
    /// For an error, the canonical English name; the screen shows `error` instead.
    pub display: String,
    pub kind: SheetValueKind,
    /// Set exactly when `kind` is `Error`.
    pub error: Option<SheetCellError>,
    /// The style key for [`SheetBook::style`]; empty — the default style.
    pub style: String,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SheetLine {
    pub index: u32,
    pub id: String,
    /// Points; 0 — the default.
    pub size: u32,
    pub hidden: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SheetWindow {
    pub rows: Vec<SheetLine>,
    pub cols: Vec<SheetLine>,
    pub cells: Vec<SheetCell>,
    pub merges: Vec<SheetArea>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SheetAlign {
    General,
    Left,
    Center,
    Right,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SheetStyle {
    pub bold: bool,
    pub italic: bool,
    /// `#RRGGBB`.
    pub color: Option<String>,
    pub fill: Option<String>,
    pub align: SheetAlign,
    pub wrap: bool,
    /// Excel's code (`0.00`, `# ##0 ₽`, `dd.mm.yyyy`).
    pub number_format: Option<String>,
}

/// A change of a style: `None` keeps what is there; for `color`, `fill` and `number_format` an empty string removes it.
#[derive(Debug, Clone, PartialEq, Eq, Default, uniffi::Record)]
pub struct SheetStylePatch {
    pub bold: Option<bool>,
    pub italic: Option<bool>,
    pub color: Option<String>,
    pub fill: Option<String>,
    pub align: Option<SheetAlign>,
    pub wrap: Option<bool>,
    pub number_format: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SheetCellId {
    pub row: String,
    pub col: String,
}

/// A change for the grid (the design notes T4).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum SheetChange {
    /// These cells show something new: read them again. `areas` — the same cells at the screen's indices when the
    /// change was taken, joined into rectangles, for a partial redraw.
    Values { origin: DocOrigin, sheet: String, cells: Vec<SheetCellId>, areas: Vec<SheetArea> },
    Styles { origin: DocOrigin, sheet: String, cells: Vec<SheetCellId>, areas: Vec<SheetArea> },
    /// Read the window again; an empty sheet — every sheet.
    Structure { origin: DocOrigin, sheet: String },
    Sheets { origin: DocOrigin },
    Reset,
}

/// This person's filter on a column (not in the book).
#[derive(Debug, Clone, PartialEq, uniffi::Enum)]
pub enum SheetFilter {
    Values { values: Vec<String> },
    Greater { than: f64 },
    Less { than: f64 },
    Contains { text: String },
    Empty,
    NotEmpty,
}

/// What did not cross on the way into or out of `.xlsx`: one line each on «Часть оформления изменится».
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SheetSimplified {
    Charts,
    Pictures,
    ConditionalFormatting,
    DataValidation,
    PivotTables,
    Macros,
    Comments,
    NamedRanges,
    Hyperlinks,
    ExternalLinks,
    Protection,
    Formatting,
    UnknownFunctions,
    /// `.csv`: formulas went out as their values.
    FormulasAsValues,
    /// `.csv`: only one sheet went out.
    OtherSheets,
}

/// How a `.csv` is written or read, by the device's region (the design notes T6.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SheetCsvSeparator {
    Comma,
    Semicolon,
    Tab,
    Auto,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SheetCsvEncoding {
    Utf8,
    Windows1251,
    Auto,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SheetCsvDecimal {
    Point,
    Comma,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct SheetCsvOptions {
    pub separator: SheetCsvSeparator,
    pub encoding: SheetCsvEncoding,
    pub decimal: SheetCsvDecimal,
}

fn csv_options(o: SheetCsvOptions) -> sm::csv::CsvOptions {
    use sm::csv::{CsvDecimal, CsvEncoding, CsvSeparator};
    sm::csv::CsvOptions {
        separator: match o.separator {
            SheetCsvSeparator::Comma => CsvSeparator::Comma,
            SheetCsvSeparator::Semicolon => CsvSeparator::Semicolon,
            SheetCsvSeparator::Tab => CsvSeparator::Tab,
            SheetCsvSeparator::Auto => CsvSeparator::Auto,
        },
        encoding: match o.encoding {
            SheetCsvEncoding::Utf8 => CsvEncoding::Utf8,
            SheetCsvEncoding::Windows1251 => CsvEncoding::Windows1251,
            SheetCsvEncoding::Auto => CsvEncoding::Auto,
        },
        decimal: match o.decimal {
            SheetCsvDecimal::Point => CsvDecimal::Point,
            SheetCsvDecimal::Comma => CsvDecimal::Comma,
        },
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SheetImport {
    pub state: Vec<u8>,
    pub simplified: Vec<SheetSimplified>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SheetExport {
    pub bytes: Vec<u8>,
    pub simplified: Vec<SheetSimplified>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, uniffi::Error)]
pub enum SheetModelError {
    #[error("no sheet {id}")]
    NoSuchSheet { id: String },
    #[error("position {pos} is outside the sheet")]
    OutOfRange { pos: u32 },
    #[error("over a limit: {what}")]
    Limit { what: String },
    #[error("invalid: {why}")]
    Invalid { why: String },
    /// A formula the book cannot take; `why` is for logs, the screen says «Ошибка в формуле».
    #[error("formula: {why}")]
    Formula { why: String },
    #[error("engine: {why}")]
    Engine { why: String },
    /// The recalculation failed: «Не удалось пересчитать таблицу», «Открыть заново» (open a new SheetBook from `state`).
    #[error("the book's recalculation failed")]
    BookFailed,
    #[error("not an .xlsx")]
    XlsxNotXlsx,
    #[error("the .xlsx is damaged")]
    XlsxDamaged,
    #[error("the .xlsx is too large")]
    XlsxTooLarge,
    #[error("the .xlsx takes too long to read")]
    XlsxTimedOut,
    /// A formula in the file the book cannot take; the screen says the file cannot be opened.
    #[error("the .xlsx has a formula the book cannot take")]
    XlsxFormula,
}

type Res<T> = Result<T, SheetModelError>;

impl From<sm::SheetError> for SheetModelError {
    fn from(e: sm::SheetError) -> Self {
        match e {
            sm::SheetError::NoSuchSheet(id) => SheetModelError::NoSuchSheet { id },
            sm::SheetError::OutOfRange(pos) => SheetModelError::OutOfRange { pos },
            sm::SheetError::Limit(what) => SheetModelError::Limit { what: what.into() },
            sm::SheetError::Invalid(why) => SheetModelError::Invalid { why: why.into() },
            sm::SheetError::Formula(why) => SheetModelError::Formula { why },
            sm::SheetError::Engine(why) => SheetModelError::Engine { why },
            sm::SheetError::BookFailed => SheetModelError::BookFailed,
        }
    }
}

impl From<sm::XlsxError> for SheetModelError {
    fn from(e: sm::XlsxError) -> Self {
        match e {
            sm::XlsxError::TooLarge => SheetModelError::XlsxTooLarge,
            sm::XlsxError::NotXlsx => SheetModelError::XlsxNotXlsx,
            sm::XlsxError::Damaged => SheetModelError::XlsxDamaged,
            sm::XlsxError::TimedOut => SheetModelError::XlsxTimedOut,
            sm::XlsxError::Limit(what) => SheetModelError::Limit { what: what.into() },
            sm::XlsxError::Formula => SheetModelError::XlsxFormula,
            sm::XlsxError::Model(why) => SheetModelError::Engine { why },
        }
    }
}

// --- Conversions ----------------------------------------------------------------------------------------------------

fn area_in(a: SheetArea) -> sm::Area {
    sm::Area { row0: a.row0, col0: a.col0, row1: a.row1, col1: a.col1 }
}

fn area_out(a: sm::Area) -> SheetArea {
    SheetArea { row0: a.row0, col0: a.col0, row1: a.row1, col1: a.col1 }
}

fn origin_out(o: sm::SheetOrigin) -> DocOrigin {
    match o {
        sm::SheetOrigin::Local => DocOrigin::Local,
        sm::SheetOrigin::Remote => DocOrigin::Remote,
        sm::SheetOrigin::Undo => DocOrigin::Undo,
    }
}

fn align_out(a: sm::Align) -> SheetAlign {
    match a {
        sm::Align::General => SheetAlign::General,
        sm::Align::Left => SheetAlign::Left,
        sm::Align::Center => SheetAlign::Center,
        sm::Align::Right => SheetAlign::Right,
    }
}

fn align_in(a: SheetAlign) -> sm::Align {
    match a {
        SheetAlign::General => sm::Align::General,
        SheetAlign::Left => sm::Align::Left,
        SheetAlign::Center => sm::Align::Center,
        SheetAlign::Right => sm::Align::Right,
    }
}

fn kind_out(k: sm::ValueKind) -> SheetValueKind {
    match k {
        sm::ValueKind::Empty => SheetValueKind::Empty,
        sm::ValueKind::Number => SheetValueKind::Number,
        sm::ValueKind::Text => SheetValueKind::Text,
        sm::ValueKind::Boolean => SheetValueKind::Boolean,
        sm::ValueKind::Error => SheetValueKind::Error,
    }
}

fn line_out(l: sm::LineView) -> SheetLine {
    SheetLine { index: l.index, id: l.id, size: l.size, hidden: l.hidden }
}

fn cells_out(cells: Vec<(String, String)>) -> Vec<SheetCellId> {
    cells.into_iter().map(|(row, col)| SheetCellId { row, col }).collect()
}

fn change_out(book: &sm::SheetBook, c: sm::SheetChange) -> SheetChange {
    let areas = |sheet: &str, cells: &[(String, String)]| book.areas(sheet, cells).into_iter().map(area_out).collect();
    match c {
        sm::SheetChange::Values { origin, sheet, cells } => {
            let areas = areas(&sheet, &cells);
            SheetChange::Values { origin: origin_out(origin), sheet, cells: cells_out(cells), areas }
        }
        sm::SheetChange::Styles { origin, sheet, cells } => {
            let areas = areas(&sheet, &cells);
            SheetChange::Styles { origin: origin_out(origin), sheet, cells: cells_out(cells), areas }
        }
        sm::SheetChange::Structure { origin, sheet } => SheetChange::Structure { origin: origin_out(origin), sheet },
        sm::SheetChange::Sheets { origin } => SheetChange::Sheets { origin: origin_out(origin) },
        sm::SheetChange::Reset => SheetChange::Reset,
    }
}

fn filter_in(f: SheetFilter) -> sm::Filter {
    match f {
        SheetFilter::Values { values } => sm::Filter::Values(values),
        SheetFilter::Greater { than } => sm::Filter::Greater(than),
        SheetFilter::Less { than } => sm::Filter::Less(than),
        SheetFilter::Contains { text } => sm::Filter::Contains(text),
        SheetFilter::Empty => sm::Filter::Empty,
        SheetFilter::NotEmpty => sm::Filter::NotEmpty,
    }
}

fn simplified_out(s: sm::SheetSimplified) -> SheetSimplified {
    use sm::SheetSimplified as S;
    match s {
        S::Charts => SheetSimplified::Charts,
        S::Pictures => SheetSimplified::Pictures,
        S::ConditionalFormatting => SheetSimplified::ConditionalFormatting,
        S::DataValidation => SheetSimplified::DataValidation,
        S::PivotTables => SheetSimplified::PivotTables,
        S::Macros => SheetSimplified::Macros,
        S::Comments => SheetSimplified::Comments,
        S::NamedRanges => SheetSimplified::NamedRanges,
        S::Hyperlinks => SheetSimplified::Hyperlinks,
        S::ExternalLinks => SheetSimplified::ExternalLinks,
        S::Protection => SheetSimplified::Protection,
        S::Formatting => SheetSimplified::Formatting,
        S::UnknownFunctions => SheetSimplified::UnknownFunctions,
        S::FormulasAsValues => SheetSimplified::FormulasAsValues,
        S::OtherSheets => SheetSimplified::OtherSheets,
    }
}

fn sheets_out(list: Vec<sm::SheetInfo>) -> Vec<SheetInfo> {
    list.into_iter()
        .map(|s| SheetInfo {
            id: s.id,
            name: s.name,
            color: s.color,
            hidden: s.hidden,
            rows: s.rows,
            cols: s.cols,
            frozen_rows: s.frozen_rows,
            frozen_cols: s.frozen_cols,
        })
        .collect()
}

fn window_out(w: sm::Window) -> SheetWindow {
    SheetWindow {
        rows: w.rows.into_iter().map(line_out).collect(),
        cols: w.cols.into_iter().map(line_out).collect(),
        cells: w
            .cells
            .into_iter()
            .map(|c| SheetCell {
                row: c.row,
                col: c.col,
                display: c.display,
                kind: kind_out(c.kind),
                error: c.error.map(cell_error_out),
                style: c.style,
            })
            .collect(),
        merges: w.merges.into_iter().map(|m| area_out(m.area)).collect(),
    }
}

fn cell_error_out(e: sm::CellError) -> SheetCellError {
    match e {
        sm::CellError::Ref => SheetCellError::Ref,
        sm::CellError::Name => SheetCellError::Name,
        sm::CellError::Value => SheetCellError::Value,
        sm::CellError::Div0 => SheetCellError::Div0,
        sm::CellError::Na => SheetCellError::Na,
        sm::CellError::Num => SheetCellError::Num,
        sm::CellError::Null => SheetCellError::Null,
        sm::CellError::Spill => SheetCellError::Spill,
        sm::CellError::Calc => SheetCellError::Calc,
        sm::CellError::Circular => SheetCellError::Circular,
        sm::CellError::NotImplemented => SheetCellError::NotImplemented,
        sm::CellError::Other => SheetCellError::Other,
    }
}

fn style_out(s: sm::Style) -> SheetStyle {
    SheetStyle {
        bold: s.bold,
        italic: s.italic,
        color: s.color,
        fill: s.fill,
        align: align_out(s.align),
        wrap: s.wrap,
        number_format: s.number_format,
    }
}

fn version_in(v: Vec<crate::DocVersion>) -> Vec<(u64, u64)> {
    v.into_iter().map(|x| (x.peer, x.next)).collect()
}

fn version_out(v: Vec<(u64, u64)>) -> Vec<crate::DocVersion> {
    v.into_iter().map(|(peer, next)| crate::DocVersion { peer, next }).collect()
}

/// A cell whose input differs between two versions, by ids.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SheetCellChange {
    pub sheet: String,
    pub row: String,
    pub col: String,
    pub before: String,
    pub after: String,
}

/// A row or column by (sheet, id).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SheetLineId {
    pub sheet: String,
    pub id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SheetChanges {
    pub cells: Vec<SheetCellChange>,
    pub rows_added: Vec<SheetLineId>,
    pub rows_removed: Vec<SheetLineId>,
    pub cols_added: Vec<SheetLineId>,
    pub cols_removed: Vec<SheetLineId>,
}

/// An earlier version of a book, read only.
#[derive(Debug, uniffi::Object)]
pub struct SheetVersionView {
    view: sm::SheetVersionView,
}

#[uniffi::export]
impl SheetVersionView {
    pub fn version(&self) -> Vec<crate::DocVersion> {
        version_out(self.view.version())
    }

    pub fn sheets(&self) -> Vec<SheetInfo> {
        sheets_out(self.view.sheets())
    }

    pub fn window(&self, sheet: String, rows: SheetSpan, cols: SheetSpan) -> Res<SheetWindow> {
        Ok(window_out(self.view.window(&sheet, rows.from, rows.count, cols.from, cols.count)?))
    }

    pub fn style(&self, key: String) -> SheetStyle {
        style_out(self.view.style(&key))
    }

    pub fn formula_bar_input(&self, sheet: String, row: u32, col: u32) -> Res<String> {
        Ok(self.view.input(&sheet, row, col)?)
    }

    /// The cells, rows and columns that differ from `since` to this version.
    pub fn changes(&self, since: Vec<crate::DocVersion>) -> Res<SheetChanges> {
        let c = self.view.changes(&version_in(since))?;
        let lines = |v: Vec<(String, String)>| v.into_iter().map(|(sheet, id)| SheetLineId { sheet, id }).collect();
        Ok(SheetChanges {
            cells: c
                .cells
                .into_iter()
                .map(|x| SheetCellChange { sheet: x.sheet, row: x.row, col: x.col, before: x.before, after: x.after })
                .collect(),
            rows_added: lines(c.rows_added),
            rows_removed: lines(c.rows_removed),
            cols_added: lines(c.cols_added),
            cols_removed: lines(c.cols_removed),
        })
    }

    /// «Сохранить копию»: a new book's state with this content and none of its history, written by `peer`.
    pub fn save_copy(&self, peer: u64) -> Res<Vec<u8>> {
        Ok(self.view.save_copy(peer)?)
    }
}

/// An optional colour or format: an empty string removes it.
fn clearable(v: Option<String>) -> Option<Option<String>> {
    v.map(|s| (!s.is_empty()).then_some(s))
}

fn id16(bytes: &[u8]) -> Res<[u8; 16]> {
    bytes.try_into().map_err(|_| SheetModelError::Invalid { why: "an id is 16 bytes".into() })
}

/// The size of a new sheet: rows, columns.
const NEW_SHEET: (u32, u32) = (100, 26);

// --- The book -------------------------------------------------------------------------------------------------------

/// One open book.
#[derive(Debug, uniffi::Object)]
pub struct SheetBook {
    book: Arc<sm::SheetBook>,
}

#[uniffi::export]
impl SheetBook {
    /// A new book of one sheet, 100 × 26; the sheet's name comes from the platform's strings («Лист 1»).
    #[uniffi::constructor]
    pub fn create(peer: u64, first_sheet_name: String) -> Res<Arc<Self>> {
        let book = sm::SheetBook::create(peer, &first_sheet_name, NEW_SHEET.0, NEW_SHEET.1)?;
        Ok(Arc::new(SheetBook { book: Arc::new(book) }))
    }

    /// A replica built from the book's records alone.
    #[uniffi::constructor]
    pub fn join(peer: u64) -> Res<Arc<Self>> {
        Ok(Arc::new(SheetBook { book: Arc::new(sm::SheetBook::join(peer)?) }))
    }

    /// Opens a checked snapshot's state or the device's local copy.
    #[uniffi::constructor]
    pub fn open(state: Vec<u8>, peer: u64) -> Res<Arc<Self>> {
        Ok(Arc::new(SheetBook { book: Arc::new(sm::SheetBook::open(&state, peer)?) }))
    }

    /// A new book from «Сохранить копию» (`SheetVersionView.saveCopy`) or an import (`sheetXlsxImport`,
    /// `sheetCsvImport`), written by `peer` alone: `takeOutgoing` gives all of it as the creator's first edits.
    #[uniffi::constructor]
    pub fn create_from(state: Vec<u8>, peer: u64) -> Res<Arc<Self>> {
        Ok(Arc::new(SheetBook { book: Arc::new(sm::SheetBook::create_from(&state, peer)?) }))
    }

    /// Checks an edit of the book's stream with `session` and, if it passes, applies it here; the engine stays in Rust.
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

    pub fn check_snapshot_state(&self, session: Arc<DocSession>, snapshot_id: Vec<u8>, state_plain: Vec<u8>) -> Result<(), DocError> {
        session.check_snapshot_state(snapshot_id, state_plain, self.engine())
    }

    pub fn peer(&self) -> u64 {
        self.book.peer()
    }

    /// Own edits not yet written, one record each.
    pub fn take_outgoing(&self) -> Res<Vec<DocOutgoing>> {
        let list = self.book.take_outgoing(zeyt_doc_model::engine::MAX_CHANGES)?;
        Ok(list.into_iter().map(|o| DocOutgoing { peer: o.peer, n: o.n, len: o.len, changes: o.changes }).collect())
    }

    pub fn take_changes(&self) -> Vec<SheetChange> {
        self.book.take_changes().into_iter().map(|c| change_out(&self.book, c)).collect()
    }

    pub fn state(&self) -> Res<Vec<u8>> {
        Ok(self.book.state()?)
    }

    pub fn verify(&self, state: Vec<u8>) -> Res<DocStateCheck> {
        let c = self.book.verify(&state)?;
        Ok(DocStateCheck { same_version: c.same_version, same_history: c.same_history, same_state: c.same_state })
    }

    // Reading.

    pub fn sheets(&self) -> Vec<SheetInfo> {
        sheets_out(self.book.sheets())
    }

    pub fn window(&self, sheet: String, rows: SheetSpan, cols: SheetSpan) -> Res<SheetWindow> {
        Ok(window_out(self.book.window(&sheet, rows.from, rows.count, cols.from, cols.count)?))
    }

    pub fn style(&self, key: String) -> SheetStyle {
        style_out(self.book.style(&key))
    }

    /// What the formula bar shows: a formula in A1 at the current positions.
    pub fn formula_bar_input(&self, sheet: String, row: u32, col: u32) -> Res<String> {
        Ok(self.book.input(&sheet, row, col)?)
    }

    pub fn row_id(&self, sheet: String, index: u32) -> Option<String> {
        self.book.row_id(&sheet, index)
    }

    pub fn row_index(&self, sheet: String, id: String) -> Option<u32> {
        self.book.row_index(&sheet, &id)
    }

    pub fn col_id(&self, sheet: String, index: u32) -> Option<String> {
        self.book.col_id(&sheet, index)
    }

    pub fn col_index(&self, sheet: String, id: String) -> Option<u32> {
        self.book.col_index(&sheet, &id)
    }

    /// The last recalculation ran out of work; the screen says «Пересчёт остановлен: слишком сложная формула».
    pub fn calc_stopped(&self) -> bool {
        self.book.calc_stopped()
    }

    pub fn can_undo(&self) -> bool {
        self.book.can_undo()
    }

    pub fn can_redo(&self) -> bool {
        self.book.can_redo()
    }

    // Editing: positions are the indices on screen; each call is one unit of input.

    pub fn set_input(&self, sheet: String, row: u32, col: u32, text: String) -> Res<()> {
        Ok(self.book.set_input(&sheet, row, col, &text)?)
    }

    pub fn paste(&self, sheet: String, row: u32, col: u32, grid: Vec<Vec<String>>) -> Res<()> {
        Ok(self.book.paste(&sheet, row, col, &grid)?)
    }

    pub fn fill(&self, sheet: String, from: SheetArea, to: SheetArea) -> Res<()> {
        Ok(self.book.fill(&sheet, area_in(from), area_in(to))?)
    }

    pub fn clear(&self, sheet: String, area: SheetArea) -> Res<()> {
        Ok(self.book.clear(&sheet, area_in(area))?)
    }

    pub fn set_style(&self, sheet: String, area: SheetArea, patch: SheetStylePatch) -> Res<()> {
        let patch = sm::StylePatch {
            bold: patch.bold,
            italic: patch.italic,
            color: clearable(patch.color),
            fill: clearable(patch.fill),
            align: patch.align.map(align_in),
            wrap: patch.wrap,
            number_format: clearable(patch.number_format),
        };
        Ok(self.book.set_style(&sheet, area_in(area), &patch)?)
    }

    pub fn sort_rows(&self, sheet: String, rows: SheetSpan, by_col: u32, ascending: bool) -> Res<()> {
        Ok(self.book.sort_rows(&sheet, rows.from, rows.count, by_col, ascending)?)
    }

    pub fn insert_rows(&self, sheet: String, at: u32, count: u32) -> Res<()> {
        Ok(self.book.insert_rows(&sheet, at, count)?)
    }

    pub fn delete_rows(&self, sheet: String, rows: SheetSpan) -> Res<()> {
        Ok(self.book.delete_rows(&sheet, rows.from, rows.count)?)
    }

    pub fn insert_cols(&self, sheet: String, at: u32, count: u32) -> Res<()> {
        Ok(self.book.insert_cols(&sheet, at, count)?)
    }

    pub fn delete_cols(&self, sheet: String, cols: SheetSpan) -> Res<()> {
        Ok(self.book.delete_cols(&sheet, cols.from, cols.count)?)
    }

    pub fn set_row_height(&self, sheet: String, rows: SheetSpan, points: u32) -> Res<()> {
        Ok(self.book.set_row_height(&sheet, rows.from, rows.count, points)?)
    }

    pub fn set_col_width(&self, sheet: String, cols: SheetSpan, points: u32) -> Res<()> {
        Ok(self.book.set_col_width(&sheet, cols.from, cols.count, points)?)
    }

    pub fn set_rows_hidden(&self, sheet: String, rows: SheetSpan, hidden: bool) -> Res<()> {
        Ok(self.book.set_rows_hidden(&sheet, rows.from, rows.count, hidden)?)
    }

    pub fn set_cols_hidden(&self, sheet: String, cols: SheetSpan, hidden: bool) -> Res<()> {
        Ok(self.book.set_cols_hidden(&sheet, cols.from, cols.count, hidden)?)
    }

    pub fn merge(&self, sheet: String, area: SheetArea) -> Res<()> {
        Ok(self.book.merge(&sheet, area_in(area))?)
    }

    pub fn unmerge(&self, sheet: String, row: u32, col: u32) -> Res<()> {
        Ok(self.book.unmerge(&sheet, row, col)?)
    }

    pub fn freeze(&self, sheet: String, rows: u32, cols: u32) -> Res<()> {
        Ok(self.book.freeze(&sheet, rows, cols)?)
    }

    /// A new sheet of 100 × 26 at the end; the platform picks the name («Лист 2»).
    pub fn add_sheet(&self, name: String) -> Res<String> {
        Ok(self.book.add_sheet(&name, NEW_SHEET.0, NEW_SHEET.1)?)
    }

    pub fn rename_sheet(&self, sheet: String, name: String) -> Res<()> {
        Ok(self.book.rename_sheet(&sheet, &name)?)
    }

    pub fn set_sheet_color(&self, sheet: String, color: Option<String>) -> Res<()> {
        Ok(self.book.set_sheet_color(&sheet, color.as_deref())?)
    }

    pub fn set_sheet_hidden(&self, sheet: String, hidden: bool) -> Res<()> {
        Ok(self.book.set_sheet_hidden(&sheet, hidden)?)
    }

    pub fn delete_sheet(&self, sheet: String) -> Res<()> {
        Ok(self.book.delete_sheet(&sheet)?)
    }

    pub fn undo(&self) -> Res<bool> {
        Ok(self.book.undo()?)
    }

    pub fn redo(&self) -> Res<bool> {
        Ok(self.book.redo()?)
    }

    // The personal view: on this device only (the design notes T5).

    pub fn personal_view(&self, doc_id: Vec<u8>, view_id: Vec<u8>) -> Res<Vec<u8>> {
        Ok(self.book.personal_view(id16(&doc_id)?, id16(&view_id)?))
    }

    pub fn set_personal_view(&self, doc_id: Vec<u8>, view_id: Vec<u8>, view: Vec<u8>) -> Res<()> {
        Ok(self.book.set_personal_view(id16(&doc_id)?, id16(&view_id)?, &view)?)
    }

    pub fn set_filter(&self, sheet: String, col: u32, filter: Option<SheetFilter>) -> Res<()> {
        Ok(self.book.set_filter(&sheet, col, filter.map(filter_in))?)
    }

    /// The version now: for each node, how many of its ops the book holds.
    pub fn version(&self) -> Vec<crate::DocVersion> {
        version_out(self.book.version_now())
    }

    /// An earlier version, read only.
    pub fn open_version(&self, version: Vec<crate::DocVersion>) -> Res<Arc<SheetVersionView>> {
        Ok(Arc::new(SheetVersionView { view: self.book.open_version(&version_in(version))? }))
    }

    /// A version given as its snapshot's state, read only.
    pub fn open_snapshot_version(&self, state: Vec<u8>) -> Res<Arc<SheetVersionView>> {
        Ok(Arc::new(SheetVersionView { view: self.book.open_snapshot_version(&state)? }))
    }

    /// «Восстановить эту версию» from its snapshot: a new edit on top, even after the covered edits are gone.
    pub fn restore_snapshot_version(&self, state: Vec<u8>) -> Res<()> {
        Ok(self.book.restore_snapshot_version(&state)?)
    }

    /// «Восстановить эту версию»: a new edit on top.
    pub fn restore_version(&self, version: Vec<crate::DocVersion>) -> Res<()> {
        Ok(self.book.restore_version(&version_in(version))?)
    }

    /// A sheet as `.csv`: values, formulas as their values; not on the main thread.
    pub fn csv_export(&self, sheet: String, options: SheetCsvOptions) -> Res<SheetExport> {
        let out = self.book.csv_export(&sheet, csv_options(options))?;
        Ok(SheetExport { bytes: out.bytes, simplified: out.simplified.into_iter().map(simplified_out).collect() })
    }

    /// The book as an `.xlsx`; not on the main thread.
    pub fn xlsx_export(&self) -> Res<SheetExport> {
        let out = self.book.xlsx_export()?;
        Ok(SheetExport { bytes: out.bytes, simplified: out.simplified.into_iter().map(simplified_out).collect() })
    }
}

impl SheetBook {
    /// Engine 1 over this book, for the checks; made in Rust, never by the platforms.
    pub(crate) fn engine(&self) -> Arc<dyn DocEngineHost> {
        Arc::new(LoroEngineHost { engine: Mutex::new(zeyt_doc_model::engine::LoroEngine::new(self.book.clone())) })
    }
}

/// Reads a `.csv` into a new book of one sheet named `sheet_name` (the platform's string). Not on the main thread.
#[uniffi::export]
pub fn sheet_csv_import(bytes: Vec<u8>, peer: u64, options: SheetCsvOptions, sheet_name: String) -> Res<SheetImport> {
    let out = sm::csv::csv_import(bytes, peer, csv_options(options), sheet_name)?;
    Ok(SheetImport { state: out.state, simplified: out.simplified.into_iter().map(simplified_out).collect() })
}

/// Reads an `.xlsx` into a new book of `peer`: its state for a new document and what did not come across. Not on the
/// main thread (up to 30 s).
#[uniffi::export]
pub fn sheet_xlsx_import(bytes: Vec<u8>, peer: u64) -> Res<SheetImport> {
    let out = sm::xlsx_import(bytes, peer)?;
    Ok(SheetImport { state: out.state, simplified: out.simplified.into_iter().map(simplified_out).collect() })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_book_through_the_bridge() {
        let a = SheetBook::create(1, "Лист 1".into()).unwrap();
        let s = a.sheets()[0].id.clone();
        a.set_input(s.clone(), 0, 0, "2".into()).unwrap();
        a.set_input(s.clone(), 1, 0, "=A1*21".into()).unwrap();
        let w = a.window(s.clone(), SheetSpan { from: 0, count: 5 }, SheetSpan { from: 0, count: 2 }).unwrap();
        assert_eq!(w.cells[1].display, "42");
        assert!(matches!(a.set_input(s.clone(), 2, 0, "=Нет!A1".into()), Err(SheetModelError::Formula { .. })));
        a.set_style(s.clone(), SheetArea { row0: 0, col0: 0, row1: 0, col1: 0 }, SheetStylePatch { fill: Some("#FFEE00".into()), ..Default::default() })
            .unwrap();
        a.set_style(s.clone(), SheetArea { row0: 0, col0: 0, row1: 0, col1: 0 }, SheetStylePatch { fill: Some(String::new()), ..Default::default() })
            .unwrap();
        let w = a.window(s.clone(), SheetSpan { from: 0, count: 1 }, SheetSpan { from: 0, count: 1 }).unwrap();
        assert!(w.cells[0].style.is_empty(), "an empty string removed the fill");
        // Records go through the engine the checks use.
        let b = SheetBook::join(2).unwrap();
        let engine = b.engine();
        for r in a.take_outgoing().unwrap() {
            engine.apply(r.changes).unwrap();
        }
        assert_eq!(b.formula_bar_input(s.clone(), 1, 0).unwrap(), "=A1*21");
        let out = a.xlsx_export().unwrap();
        let back = sheet_xlsx_import(out.bytes, 3).unwrap();
        let c = SheetBook::open(back.state, 3).unwrap();
        let t = c.sheets()[0].id.clone();
        assert_eq!(c.window(t, SheetSpan { from: 1, count: 1 }, SheetSpan { from: 0, count: 1 }).unwrap().cells[0].display, "42");
        assert!(a.personal_view(vec![1; 15], vec![2; 16]).is_err());
    }
}
