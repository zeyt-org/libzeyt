// Zeyt's change to IronCalc (libzeyt/crates/sheet-calc/README.md): a cache of cell values shared by every formula of
// one evaluation pass, so that a range read by many formulas costs one walk, not one per formula.
//
// It changes no result. A value is kept only when nothing can change it before the pass ends: a constant or an empty
// cell, or a formula already evaluated in this pass. A spill cell, a formula still running or not yet run, and any
// read made while the pass is being abandoned or the recursion unwinds go through `evaluate_cell` every time, exactly
// as before. Reads are made in the same order as before, so the records the dynamic arrays keep (the first reader of
// each position) are the same: a later reader of a kept value would not have changed a record that is already there.
// The cache lives for one pass: `run_pass` clears it, and outside a pass it is not used at all.

use std::collections::HashMap;
use std::sync::Arc;

use crate::calc_result::CalcResult;
use crate::evaluation::{CellKey, CellState, KeyBuild};
use crate::expressions::types::CellReferenceIndex;
use crate::number_format::to_excel_precision;
use crate::model::Model;
use crate::types::Cell;

const UNKNOWN: u8 = 0;
const NUMBER: u8 = 1;
const EMPTY: u8 = 2;
const OTHER: u8 = 3;

/// One column of one sheet, by row.
#[derive(Default)]
struct Column {
    kind: Vec<u8>,
    number: Vec<f64>,
    other: HashMap<i32, CalcResult, KeyBuild>,
}

/// A first column (or row) of a lookup table, read whole, and an index of its numbers for exact matches.
pub(crate) struct LookupVector {
    pub(crate) values: Vec<CalcResult>,
    /// The first position of each number whose magnitude is at least 1, by the bits of its 15-digit value. Below 1,
    /// `compare_values` treats numbers closer than `f64::EPSILON` as equal, which a hash cannot; those go the linear way.
    exact: HashMap<u64, usize, KeyBuild>,
}

impl LookupVector {
    pub(crate) fn from_values(values: Vec<CalcResult>) -> Self {
        Self::new(values)
    }

    fn new(values: Vec<CalcResult>) -> Self {
        let mut exact = HashMap::default();
        for (position, value) in values.iter().enumerate() {
            if let CalcResult::Number(n) = value {
                if let Some(bits) = exact_key(*n) {
                    exact.entry(bits).or_insert(position);
                }
            }
        }
        LookupVector { values, exact }
    }

    /// The first position equal to `target` by `compare_values`, when the index can say it; `None` when it cannot
    /// (the caller then searches as before). `Some(None)`: not there.
    pub(crate) fn find_number(&self, target: f64) -> Option<Option<usize>> {
        let bits = exact_key(target)?;
        if self.exact.is_empty() {
            // Built without an index (the published path): search as before.
            return None;
        }
        Some(self.exact.get(&bits).copied())
    }
}

/// The key of a number for exact matches: its 15-digit value, if its magnitude is at least 1 (where two different
/// 15-digit values always differ by more than `f64::EPSILON`, so equal by `compare_values` means equal keys).
fn exact_key(n: f64) -> Option<u64> {
    let v = to_excel_precision(n, 15);
    if v.is_finite() && v.abs() >= 1.0 {
        Some(v.to_bits())
    } else {
        None
    }
}

/// The cache of one pass. Columns are kept in a vector and found by an index, so that a loop holds a column's
/// position instead of hashing its key on every row.
#[derive(Default)]
pub(crate) struct RangeCache {
    index: HashMap<(u32, i32), usize, KeyBuild>,
    columns: Vec<Column>,
    lookups: HashMap<(CellKey, CellKey), Arc<LookupVector>, KeyBuild>,
}

impl RangeCache {
    pub(crate) fn clear(&mut self) {
        self.index.clear();
        self.columns.clear();
        self.lookups.clear();
    }

    /// Where the column is kept, if this pass kept anything of it.
    pub(crate) fn column(&self, sheet: u32, column: i32) -> Option<usize> {
        self.index.get(&(sheet, column)).copied()
    }

    fn column_mut(&mut self, sheet: u32, column: i32) -> &mut Column {
        let next = self.columns.len();
        let at = *self.index.entry((sheet, column)).or_insert(next);
        if at == next {
            self.columns.push(Column::default());
        }
        &mut self.columns[at]
    }

    /// What the kept column `at` holds at `row`; `None` if it was not kept.
    #[inline]
    pub(crate) fn peek(&self, at: usize, row: i32) -> Option<Read> {
        let column = &self.columns[at];
        let index = row as usize;
        match column.kind.get(index).copied().unwrap_or(UNKNOWN) {
            NUMBER => Some(Read::Number(column.number[index])),
            EMPTY => Some(Read::Value(CalcResult::EmptyCell)),
            OTHER => column.other.get(&row).map(|v| Read::Value(v.clone())),
            _ => None,
        }
    }

    /// Adds, in row order from `*offset`, the numbers kept at the rows of column `at` that `meets` selects (row =
    /// `top + offset`); stops at the first selected row that is not kept, which the caller reads and then calls
    /// again. An error kept at a selected row is returned, as the loop it replaces returns it.
    pub(crate) fn add_kept<F: FnMut(f64)>(
        &self,
        at: usize,
        top: i32,
        meets: &[bool],
        offset: &mut usize,
        apply: &mut F,
    ) -> Result<(), CalcResult> {
        let column = &self.columns[at];
        while *offset < meets.len() {
            if !meets[*offset] {
                *offset += 1;
                continue;
            }
            let row = top as usize + *offset;
            match column.kind.get(row).copied().unwrap_or(UNKNOWN) {
                NUMBER => apply(column.number[row]),
                EMPTY => {}
                OTHER => {
                    if let Some(error @ CalcResult::Error { .. }) = column.other.get(&(row as i32)) {
                        return Err(error.clone());
                    }
                }
                _ => return Ok(()),
            }
            *offset += 1;
        }
        Ok(())
    }

    /// The kinds and numbers of rows `top..=bottom` of column `at`, which the caller knows are all kept.
    pub(crate) fn numbers(&self, at: usize, top: i32, bottom: i32) -> (&[u8], &[f64]) {
        let column = &self.columns[at];
        (&column.kind[top as usize..=bottom as usize], &column.number[top as usize..=bottom as usize])
    }

    /// Whether a kind is a number.
    #[inline]
    pub(crate) fn is_number(kind: u8) -> bool {
        kind == NUMBER
    }

    /// Whether every row `top..=bottom` of column `at` is kept.
    pub(crate) fn knows(&self, at: usize, top: i32, bottom: i32) -> bool {
        top >= 1
            && bottom >= top
            && self.columns[at].kind.get(top as usize..=bottom as usize).is_some_and(|kinds| kinds.iter().all(|&k| k != UNKNOWN))
    }
}

/// What a cached read found.
pub(crate) enum Read {
    Number(f64),
    Value(CalcResult),
}

impl Read {
    /// A number always as `Read::Number`, whatever path read it.
    pub(crate) fn of(value: CalcResult) -> Read {
        match value {
            CalcResult::Number(n) => Read::Number(n),
            other => Read::Value(other),
        }
    }

    pub(crate) fn into_value(self) -> CalcResult {
        match self {
            Read::Number(n) => CalcResult::Number(n),
            Read::Value(v) => v,
        }
    }
}

impl Model<'_> {
    /// The value of a cell as `evaluate_cell` gives it, from the cache when the pass already read it.
    pub(crate) fn cached_read(&mut self, cell: CellReferenceIndex) -> Read {
        if !self.evaluation.in_pass || self.evaluation.zeyt_off {
            return Read::of(self.evaluate_cell(cell));
        }
        let cache = &self.evaluation.range_cache;
        if let Some(found) = cache.column(cell.sheet, cell.column).and_then(|at| cache.peek(at, cell.row)) {
            return found;
        }
        let value = self.evaluate_cell(cell);
        if self.lasts_the_pass(cell) {
            let column = self.evaluation.range_cache.column_mut(cell.sheet, cell.column);
            let row = cell.row as usize;
            if column.kind.len() <= row {
                column.kind.resize(row + 1, UNKNOWN);
                column.number.resize(row + 1, 0.0);
            }
            match &value {
                CalcResult::Number(n) => {
                    column.kind[row] = NUMBER;
                    column.number[row] = *n;
                }
                CalcResult::EmptyCell => column.kind[row] = EMPTY,
                other => {
                    column.kind[row] = OTHER;
                    column.other.insert(cell.row, other.clone());
                }
            }
        }
        Read::of(value)
    }

    /// Whether what `evaluate_cell` just gave for `cell` stays its value until the pass ends.
    fn lasts_the_pass(&self, cell: CellReferenceIndex) -> bool {
        if !self.evaluation.in_pass || self.evaluation.restart.is_some() || self.evaluation.unwinding {
            return false;
        }
        match self.fetch_cell(cell).as_deref() {
            None | Some(Cell::EmptyCell { .. }) => true,
            Some(Cell::SpillCell { .. }) => false,
            Some(found) => match crate::evaluation::FormulaCell::of(found) {
                Some(_) => {
                    let key = (cell.sheet, cell.row, cell.column);
                    matches!(self.evaluation.cells.get(&key), Some(CellState::Evaluated))
                        // In an incremental pass a formula the edit does not reach keeps its stored value.
                        || self.evaluation.zeyt_dirty.as_ref().is_some_and(|dirty| !dirty.contains(&key))
                }
                None => true,
            },
        }
    }

    /// The cells from `left` to `right` (a single row or column) read in order as `evaluate_cell` reads them, shared
    /// by every formula of the pass that reads the same vector when all of it lasts the pass.
    pub(crate) fn cached_vector(&mut self, left: CellReferenceIndex, right: CellReferenceIndex) -> Arc<LookupVector> {
        let key = ((left.sheet, left.row, left.column), (right.sheet, right.row, right.column));
        if self.evaluation.zeyt_off {
            let values = (left.row..=right.row)
                .flat_map(|row| (left.column..=right.column).map(move |column| (row, column)))
                .map(|(row, column)| self.evaluate_cell(CellReferenceIndex { sheet: left.sheet, row, column }))
                .collect();
            return Arc::new(LookupVector { values, exact: HashMap::default() });
        }
        if self.evaluation.in_pass {
            if let Some(found) = self.evaluation.range_cache.lookups.get(&key) {
                return found.clone();
            }
        }
        let mut values = Vec::new();
        let mut lasting = true;
        for row in left.row..=right.row {
            for column in left.column..=right.column {
                let cell = CellReferenceIndex { sheet: left.sheet, row, column };
                values.push(self.cached_read(cell).into_value());
                lasting = lasting && self.lasts_the_pass(cell);
            }
        }
        let vector = Arc::new(LookupVector::new(values));
        if lasting && self.evaluation.in_pass {
            self.evaluation.range_cache.lookups.insert(key, vector.clone());
        }
        vector
    }
}

impl Model<'_> {
    /// Zeyt, for comparisons only: `true` evaluates exactly as the published IronCalc does, without the range cache
    /// and the fast paths over it. Fuzzing evaluates the same book both ways and compares every cell.
    /// Only with the feature `zeyt-compare`, which no product build turns on.
    #[cfg(feature = "zeyt-compare")]
    #[doc(hidden)]
    pub fn zeyt_set_published_evaluation(&mut self, published: bool) {
        self.evaluation.zeyt_off = published;
    }
}

impl Model<'_> {
    /// Zeyt: whether `set_user_input` takes `value` as a formula: it starts with `=`, or with `+` or `-` and is not a
    /// number (`formula_without_prefix`). Guards that check formulas before the engine use the engine's own answer.
    pub fn zeyt_is_formula(&self, value: &str) -> bool {
        self.formula_without_prefix(value).is_some()
    }
}

/// Zeyt: the longest text a cell or any step of a formula may hold, in characters: Excel's 32 767, the same as the
/// longest input of a cell, so that a formula can give back whatever a cell may hold. Text grows by `&`, CONCAT and
/// TEXTJOIN; unbounded, a chain of cells doubling it reaches gigabytes in thirty steps.
pub(crate) const TEXT_MOST: usize = 32_767;

/// The most bytes a text of [`TEXT_MOST`] characters takes: what a function checks while it is still collecting text,
/// without counting characters at every step. The result is checked in characters when the step is over.
pub(crate) const TEXT_BYTES_MOST: usize = 4 * TEXT_MOST;

/// Whether a text is longer than [`TEXT_MOST`] characters. A text of fewer bytes than that is not, and is not counted.
pub(crate) fn text_is_too_long(text: &str) -> bool {
    text.len() > TEXT_MOST && text.chars().count() > TEXT_MOST
}

/// The error of a text over [`TEXT_MOST`].
pub(crate) fn text_too_long(cell: CellReferenceIndex) -> CalcResult {
    CalcResult::new_error(crate::expressions::token::Error::VALUE, cell, "Text is too long".to_string())
}
