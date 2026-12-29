// SPDX-License-Identifier: Apache-2.0
//! The book model of Zeyt Tables over the Loro CRDT.
//!
//! - [`SheetBook`] is one open book: sheets; per sheet, ordered lists of row and column ids; cells keyed by
//!   (row id, column id) holding what a person typed; styles in a dictionary of their own; sizes, hiding, merges and
//!   freezing by id; the tombstones of deleted rows and columns.
//! - Positions in the API are the indices on screen; the model turns them into ids, so an edit and another person's
//!   insertion above merge on their own.
//! - Records go through the same stream, checks and engine as a document (`zeyt_doc_model::engine::LoroEngine`).
//! - The personal view (filters) is not in the book: [`personal`] encodes it for the device's local base.
//!
//! No Loro type is public: the platforms see strings, numbers and bytes.
#![forbid(unsafe_code)]

// The imports of untrusted files run under `catch_unwind`, which only works when panics unwind.
#[cfg(panic = "abort")]
compile_error!("zeyt-sheet-model needs panic = \"unwind\"");

mod book;
mod calc;
pub mod csv;
mod events;
pub mod personal;
mod sort;
mod style;
mod versions;
mod xlsx;

pub use book::{SheetBook, SheetInfo};
pub use events::{SheetChange, SheetOrigin};
pub use personal::{Filter, PersonalView};
pub use style::{Align, Style, StylePatch};
pub use versions::{SheetCellChange, SheetChanges, SheetVersionView};
pub use xlsx::{
    MAX_XLSX, SheetExport, SheetImport, SheetSimplified, XLSX_TIMEOUT, XlsxError, xlsx_import,
};

/// The most sheets in a book.
pub const MAX_SHEETS: usize = 200;
/// The most rows in a sheet.
pub const MAX_ROWS: usize = 100_000;
/// The most columns in a sheet.
pub const MAX_COLS: usize = 1024;
/// The longest input of a cell, in characters (Excel's limit).
pub const MAX_INPUT: usize = 32_767;
/// The most distinct styles in a book.
pub const MAX_STYLES: usize = 65_536;
/// The longest sheet name (Excel's and IronCalc's).
pub const MAX_NAME: usize = 31;

/// Why the book refused a call.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SheetError {
    #[error("no sheet {0}")]
    NoSuchSheet(String),
    #[error("position {0} is outside the sheet")]
    OutOfRange(u32),
    #[error("over a limit: {0}")]
    Limit(&'static str),
    #[error("invalid: {0}")]
    Invalid(&'static str),
    #[error("engine: {0}")]
    Engine(String),
    /// The recalculation engine was lost to a panic: open the book again from its state (the design notes T3).
    #[error("the book's recalculation failed")]
    BookFailed,
    /// A formula the book cannot take: no such sheet, a reference off the sheet, a refused function, too long.
    #[error("formula: {0}")]
    Formula(String),
}

impl From<loro::LoroError> for SheetError {
    fn from(e: loro::LoroError) -> Self {
        SheetError::Engine(e.to_string())
    }
}

impl From<loro::LoroEncodeError> for SheetError {
    fn from(e: loro::LoroEncodeError) -> Self {
        SheetError::Engine(e.to_string())
    }
}

impl From<zeyt_doc_model::ModelError> for SheetError {
    fn from(e: zeyt_doc_model::ModelError) -> Self {
        SheetError::Engine(e.to_string())
    }
}

/// A rectangle of cells by screen indices, inclusive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Area {
    pub row0: u32,
    pub col0: u32,
    pub row1: u32,
    pub col1: u32,
}

/// Cells at screen indices joined into as few rectangles as runs allow: each row's cells into runs of columns, then
/// equal runs on consecutive rows into one area. Sorted by the first row, then the first column; repeats count once.
pub fn rectangles(mut cells: Vec<(u32, u32)>) -> Vec<Area> {
    cells.sort_unstable();
    cells.dedup();
    let mut runs: Vec<(u32, u32, u32)> = Vec::new();
    for (row, col) in cells {
        match runs.last_mut() {
            Some((r, _, c1)) if *r == row && *c1 + 1 == col => *c1 = col,
            _ => runs.push((row, col, col)),
        }
    }
    let mut open: std::collections::HashMap<(u32, u32), Area> = std::collections::HashMap::new();
    let mut done = Vec::new();
    for (row, c0, c1) in runs {
        match open.get_mut(&(c0, c1)) {
            Some(a) if a.row1 + 1 == row => a.row1 = row,
            _ => {
                let fresh = Area { row0: row, col0: c0, row1: row, col1: c1 };
                if let Some(old) = open.insert((c0, c1), fresh) {
                    done.push(old);
                }
            }
        }
    }
    done.extend(open.into_values());
    done.sort_unstable_by_key(|a| (a.row0, a.col0));
    done
}

/// What kind of value a cell shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueKind {
    Empty,
    Number,
    Text,
    Boolean,
    Error,
}

/// Which error a cell shows, so the screen names it in the interface's language (`#ДЕЛ/0!`, «Деление на ноль») from its
/// own strings: the engine writes errors in English only, the canonical names Excel stores.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CellError {
    /// `#REF!`: a reference to a cell that is gone.
    Ref,
    /// `#NAME?`: an unknown function or name.
    Name,
    /// `#VALUE!`: a value of the wrong kind.
    Value,
    /// `#DIV/0!`.
    Div0,
    /// `#N/A`: no value.
    Na,
    /// `#NUM!`: a number out of range.
    Num,
    /// `#NULL!`: ranges that do not intersect.
    Null,
    /// `#SPILL!`: an array result with no room.
    Spill,
    /// `#CALC!`: the recalculation ran out of its work budget (with `calc_stopped`), or a calculation the engine refused.
    Calc,
    /// `#CIRC!`: a circular reference.
    Circular,
    /// `#N/IMPL`: a function the engine knows by name but does not compute.
    NotImplemented,
    /// Any other `#…` the engine or the input gives (`#ERROR!`).
    Other,
}

impl CellError {
    /// The error a cell's text names, in the engine's canonical (English) spelling.
    pub fn of(display: &str) -> CellError {
        match display.trim() {
            "#REF!" => CellError::Ref,
            "#NAME?" => CellError::Name,
            "#VALUE!" => CellError::Value,
            "#DIV/0!" => CellError::Div0,
            "#N/A" => CellError::Na,
            "#NUM!" => CellError::Num,
            "#NULL!" => CellError::Null,
            "#SPILL!" => CellError::Spill,
            "#CALC!" => CellError::Calc,
            "#CIRC!" => CellError::Circular,
            "#N/IMPL" | "#N/IMPL!" => CellError::NotImplemented,
            _ => CellError::Other,
        }
    }
}

/// One cell of a window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CellView {
    pub row: u32,
    pub col: u32,
    /// What the grid shows; for an error, the canonical name — the screen shows [`CellView::error`] in its language.
    pub display: String,
    pub kind: ValueKind,
    /// Set exactly when `kind` is [`ValueKind::Error`].
    pub error: Option<CellError>,
    /// The style key (see [`SheetBook::style`]); empty — the default style.
    pub style: String,
}

/// A row or a column of a window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LineView {
    pub index: u32,
    pub id: String,
    /// Height of a row or width of a column in points; 0 — the default.
    pub size: u32,
    /// Hidden for everyone, or by this person's filter.
    pub hidden: bool,
}

/// A merge as drawn, in screen indices.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MergeView {
    pub area: Area,
}

/// The visible part of a sheet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Window {
    pub rows: Vec<LineView>,
    pub cols: Vec<LineView>,
    /// Non-empty cells only.
    pub cells: Vec<CellView>,
    pub merges: Vec<MergeView>,
}
