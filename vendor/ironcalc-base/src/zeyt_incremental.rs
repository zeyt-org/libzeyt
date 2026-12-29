// Zeyt's change to IronCalc (libzeyt/crates/sheet-calc/README.md): recalculate only the formulas an edit reaches.
//
// After a full `evaluate()` the model knows, for every formula, which cells and rectangles it reads: taken from its
// parsed formula, with relative references placed at the cell (the parser keeps them as offsets). An edit then marks
// the edited cells, the formulas that read them, the formulas that read those, and so on, plus the formulas whose
// reads cannot be known from the text (INDIRECT, OFFSET, names, tables, `A1#`, user functions…) and the volatile ones
// (NOW, RAND, CELL…), with everything that reads them. Only the marked formulas run; a formula that is not marked
// gives its stored value. Results are the same as a full evaluation's because a formula's value depends only on what
// it reads.
//
// Where that is not so, the full evaluation runs instead and the function says so:
// - the book has array formulas (dynamic or CSE): what a spill covers depends on the order of evaluation;
// - the last evaluation found a cycle, or this one does: a cycle's verdict depends on where it was entered;
// - the reads are not known yet (no full evaluation with this mode on since the model was made);
// - the last evaluation ran out of work (`zeyt_budget.rs`): what it did not reach holds #CALC!.
// Structural changes (rows, columns, sheets, names, moves, undo) are not edits of cells: after one, the caller runs
// `evaluate()`, which also rebuilds what is known of the reads.

use std::collections::{HashMap, HashSet};

use crate::evaluation::{CellKey, FormulaCell, KeyBuild};
use crate::expressions::parser::Node;
use crate::expressions::types::CellReferenceIndex;
use crate::functions::Function;
use crate::model::Model;
use crate::types::Cell;

/// Rectangles taller than this are kept per column and checked one by one; smaller ones go into row blocks.
const TALL: i32 = 4096;
/// Rows per block of the index of small rectangles.
const BLOCK: i32 = 64;
/// The most places of the index the rectangles of one formula may take. A rectangle is indexed under every column
/// it covers, and a small one under every block of rows of each: a few wide ranges in the text of one formula were
/// hundreds of megabytes of index. A formula past it is not indexed by its rectangles: it runs on every
/// recalculation, as a volatile one does. A table of 26 columns and 4096 rows is 1664 places, a whole column one.
const INDEXED_MOST: usize = 4096;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
struct Rect {
    sheet: u32,
    top: i32,
    left: i32,
    bottom: i32,
    right: i32,
}

impl Rect {
    fn contains(&self, (sheet, row, column): CellKey) -> bool {
        sheet == self.sheet && (self.top..=self.bottom).contains(&row) && (self.left..=self.right).contains(&column)
    }

    /// How many places of the index the rectangle takes (`Dependencies::add`).
    fn indexed(&self) -> usize {
        let columns = (self.right - self.left + 1).max(0) as usize;
        if self.bottom - self.top + 1 > TALL {
            columns
        } else {
            columns.saturating_mul((self.bottom / BLOCK - self.top / BLOCK + 1).max(0) as usize)
        }
    }
}

/// What a formula reads.
#[derive(Default, Clone)]
struct Reads {
    cells: Vec<CellKey>,
    rects: Vec<Rect>,
    /// Reads that the text does not show, or a volatile function: it runs on every recalculation.
    always: bool,
}

/// Which formulas read what, kept between evaluations.
#[derive(Default)]
pub(crate) struct Dependencies {
    /// On: `evaluate()` records the reads, and `zeyt_evaluate_incremental` may use them.
    pub(crate) enabled: bool,
    /// The reads are known for the book as it is now.
    pub(crate) known: bool,
    reads: HashMap<CellKey, Reads, KeyBuild>,
    readers: HashMap<CellKey, HashSet<CellKey, KeyBuild>, KeyBuild>,
    rects: HashMap<Rect, HashSet<CellKey, KeyBuild>, KeyBuild>,
    blocks: HashMap<(u32, i32, i32), Vec<Rect>, KeyBuild>,
    tall: HashMap<(u32, i32), Vec<Rect>, KeyBuild>,
    always: HashSet<CellKey, KeyBuild>,
    /// The book has an array formula somewhere.
    arrays: bool,
    /// The formulas the last incremental evaluation ran, by position.
    pub(crate) last_cells: Vec<CellKey>,
}

impl Dependencies {
    fn clear(&mut self) {
        self.known = false;
        self.reads.clear();
        self.readers.clear();
        self.rects.clear();
        self.blocks.clear();
        self.tall.clear();
        self.always.clear();
        self.arrays = false;
    }

    fn add(&mut self, formula: CellKey, reads: Reads) {
        let mut reads = reads;
        // The rectangles of one formula take so many places of the index and no more (`INDEXED_MOST`); one already
        // indexed for another formula takes none.
        let mut indexed = 0usize;
        for rect in &reads.rects {
            if !self.rects.contains_key(rect) {
                indexed = indexed.saturating_add(rect.indexed());
            }
        }
        if indexed > INDEXED_MOST {
            reads.rects.clear();
            reads.always = true;
        }
        for &cell in &reads.cells {
            self.readers.entry(cell).or_default().insert(formula);
        }
        for &rect in &reads.rects {
            // A rectangle is put into the blocks once, when it is first read. One that lost its readers is still
            // there (`remove`): putting it in again made the blocks longer with every edit of its formula.
            let known = self.rects.contains_key(&rect);
            let readers = self.rects.entry(rect).or_default();
            if !known {
                if rect.bottom - rect.top + 1 > TALL {
                    for column in rect.left..=rect.right {
                        self.tall.entry((rect.sheet, column)).or_default().push(rect);
                    }
                } else {
                    for column in rect.left..=rect.right {
                        for block in rect.top / BLOCK..=rect.bottom / BLOCK {
                            self.blocks.entry((rect.sheet, column, block)).or_default().push(rect);
                        }
                    }
                }
            }
            readers.insert(formula);
        }
        if reads.always {
            self.always.insert(formula);
        }
        self.reads.insert(formula, reads);
    }

    fn remove(&mut self, formula: CellKey) {
        let Some(reads) = self.reads.remove(&formula) else {
            return;
        };
        for cell in reads.cells {
            if let Some(readers) = self.readers.get_mut(&cell) {
                readers.remove(&formula);
            }
        }
        for rect in reads.rects {
            if let Some(readers) = self.rects.get_mut(&rect) {
                readers.remove(&formula);
                // An unread rectangle stays in the blocks; it costs a look and nothing else, and it is reused when a
                // formula reads it again.
            }
        }
        self.always.remove(&formula);
    }

    /// The formulas that read `cell`.
    fn readers_of(&self, cell: CellKey, out: &mut Vec<CellKey>) {
        if let Some(readers) = self.readers.get(&cell) {
            out.extend(readers.iter().copied());
        }
        let (sheet, row, column) = cell;
        let rects = self
            .blocks
            .get(&(sheet, column, row / BLOCK))
            .into_iter()
            .flatten()
            .chain(self.tall.get(&(sheet, column)).into_iter().flatten());
        for rect in rects {
            if rect.contains(cell) {
                if let Some(readers) = self.rects.get(rect) {
                    out.extend(readers.iter().copied());
                }
            }
        }
    }
}

/// What a parsed formula reads, placed at `at`.
fn reads_of(node: &Node, at: CellReferenceIndex, reads: &mut Reads) {
    let place = |absolute: bool, value: i32, base: i32| if absolute { value } else { value + base };
    match node {
        Node::ReferenceKind { sheet_index, absolute_row, absolute_column, row, column, .. } => {
            reads.cells.push((*sheet_index, place(*absolute_row, *row, at.row), place(*absolute_column, *column, at.column)));
        }
        Node::RangeKind {
            sheet_index, absolute_row1, absolute_column1, row1, column1, absolute_row2, absolute_column2, row2, column2, ..
        } => {
            let (r1, c1) = (place(*absolute_row1, *row1, at.row), place(*absolute_column1, *column1, at.column));
            let (r2, c2) = (place(*absolute_row2, *row2, at.row), place(*absolute_column2, *column2, at.column));
            reads.rects.push(Rect { sheet: *sheet_index, top: r1.min(r2), left: c1.min(c2), bottom: r1.max(r2), right: c1.max(c2) });
        }
        Node::OpRangeKind { left, right } => {
            // `A1:B2` written with the range operator reads the rectangle between its ends only when both are plain
            // references; anything else (`A1:INDEX(…)`) is known when it runs.
            match (left.as_ref(), right.as_ref()) {
                (Node::ReferenceKind { .. }, Node::ReferenceKind { .. }) => {
                    let mut ends = Reads::default();
                    reads_of(left, at, &mut ends);
                    reads_of(right, at, &mut ends);
                    if let [a, b] = ends.cells[..] {
                        if a.0 == b.0 {
                            reads.rects.push(Rect {
                                sheet: a.0,
                                top: a.1.min(b.1),
                                left: a.2.min(b.2),
                                bottom: a.1.max(b.1),
                                right: a.2.max(b.2),
                            });
                            return;
                        }
                    }
                    reads.always = true;
                }
                _ => {
                    reads.always = true;
                    reads_of(left, at, reads);
                    reads_of(right, at, reads);
                }
            }
        }
        Node::FunctionKind { kind, args } => {
            if matches!(
                kind,
                Function::Indirect
                    | Function::Offset
                    | Function::Now
                    | Function::Today
                    | Function::Rand
                    | Function::Randbetween
                    | Function::Randarray
                    | Function::Cell
                    | Function::Info
                    | Function::Sheet
                    | Function::Sheets
            ) {
                reads.always = true;
            }
            for arg in args {
                reads_of(arg, at, reads);
            }
        }
        Node::OpConcatenateKind { left, right }
        | Node::OpSumKind { left, right, .. }
        | Node::OpProductKind { left, right, .. }
        | Node::OpPowerKind { left, right }
        | Node::CompareKind { left, right, .. } => {
            reads_of(left, at, reads);
            reads_of(right, at, reads);
        }
        Node::UnaryKind { right, .. } => reads_of(right, at, reads),
        Node::ImplicitIntersection { child, .. } => reads_of(child, at, reads),
        Node::LambdaDefKind { body, .. } => reads_of(body, at, reads),
        Node::LambdaCallKind { lambda, args } => {
            reads_of(lambda, at, reads);
            for arg in args {
                reads_of(arg, at, reads);
            }
        }
        // Names, tables, user functions, the spill operator: what they read is known only when they run.
        Node::DefinedNameKind(_) | Node::TableNameKind(_) | Node::NamedFunctionKind { .. } | Node::SpillRangeOperator { .. } => {
            reads.always = true;
            if let Node::NamedFunctionKind { args, .. } = node {
                for arg in args {
                    reads_of(arg, at, reads);
                }
            }
            if let Node::SpillRangeOperator { child } = node {
                reads_of(child, at, reads);
            }
        }
        Node::BooleanKind(_)
        | Node::NumberKind(_)
        | Node::StringKind(_)
        | Node::WrongReferenceKind { .. }
        | Node::WrongRangeKind { .. }
        | Node::ArrayKind(_)
        | Node::NamedVariableKind { .. }
        | Node::ErrorKind(_)
        | Node::ParseErrorKind { .. }
        | Node::EmptyArgKind => {}
    }
}

impl Model<'_> {
    /// Zeyt: from now on `evaluate()` records what every formula reads, so that `zeyt_evaluate_incremental` can run
    /// only the formulas an edit reaches.
    pub fn zeyt_enable_incremental(&mut self) {
        self.zeyt_dependencies.enabled = true;
        self.zeyt_dependencies.known = false;
    }

    /// Zeyt: how many formulas the last incremental evaluation ran (for tests and measurements).
    #[doc(hidden)]
    pub fn zeyt_last_incremental_run(&self) -> usize {
        self.zeyt_dependencies.last_cells.len()
    }

    /// Zeyt: the formulas (sheet, row, column) the last incremental evaluation ran: the only cells besides the edited
    /// ones whose values it may have changed. Empty after a full evaluation, which may have changed any.
    pub fn zeyt_last_incremental_cells(&self) -> &[(u32, i32, i32)] {
        &self.zeyt_dependencies.last_cells
    }

    /// What the formula at `cell` reads, or `None` if the cell holds no formula. The second value: it is an array.
    fn zeyt_reads_at(&self, cell: CellReferenceIndex) -> Option<(Reads, bool)> {
        let found = self.fetch_cell(cell)?;
        let formula = FormulaCell::of(&found)?;
        let is_array = matches!(found.as_ref(), Cell::ArrayFormula { .. });
        let node = &self.parsed_formulas.get(cell.sheet as usize)?.get(formula.f as usize)?.0;
        let mut reads = Reads::default();
        reads_of(node, cell, &mut reads);
        Some((reads, is_array))
    }

    /// Records the reads of every formula of the book. Called by `evaluate()` when the mode is on.
    pub(crate) fn zeyt_record_dependencies(&mut self) {
        if !self.zeyt_dependencies.enabled {
            return;
        }
        let mut dependencies = std::mem::take(&mut self.zeyt_dependencies);
        dependencies.clear();
        for cell in self.zeyt_formula_positions() {
            if let Some((reads, is_array)) = self.zeyt_reads_at(cell) {
                dependencies.arrays |= is_array;
                dependencies.add((cell.sheet, cell.row, cell.column), reads);
            }
        }
        dependencies.known = true;
        dependencies.last_cells.clear();
        self.zeyt_dependencies = dependencies;
    }

    /// Zeyt: recalculates after the cells `edited` (sheet, row, column) were given new input, and nothing else
    /// changed since the last evaluation. Runs only the formulas that the edit reaches and returns `true`; or runs the
    /// full `evaluate()` and returns `false` when only that gives the same results (see the top of this file).
    pub fn zeyt_evaluate_incremental(&mut self, edited: &[(u32, i32, i32)]) -> bool {
        // After a pass that ran out of work, formulas it never reached hold #CALC! and are in no dirty set: the next
        // recalculation is a full one (and stays so for as long as passes run out).
        if !self.zeyt_dependencies.enabled
            || !self.zeyt_dependencies.known
            || self.zeyt_dependencies.arrays
            || self.evaluation.zeyt_exhausted
        {
            self.evaluate();
            return false;
        }
        // The edited cells' own reads change with their input.
        for &(sheet, row, column) in edited {
            let cell = CellReferenceIndex { sheet, row, column };
            self.zeyt_dependencies.remove((sheet, row, column));
            if let Some((reads, is_array)) = self.zeyt_reads_at(cell) {
                if is_array {
                    self.zeyt_dependencies.arrays = true;
                    self.evaluate();
                    return false;
                }
                self.zeyt_dependencies.add((sheet, row, column), reads);
            }
        }
        // What the edit reaches.
        let mut dirty: HashSet<CellKey, KeyBuild> = HashSet::default();
        let mut queue: Vec<CellKey> = Vec::new();
        for &cell in edited {
            queue.push(cell);
            if self.zeyt_dependencies.reads.contains_key(&cell) {
                dirty.insert(cell);
            }
        }
        for &cell in &self.zeyt_dependencies.always {
            if dirty.insert(cell) {
                queue.push(cell);
            }
        }
        let mut readers = Vec::new();
        while let Some(cell) = queue.pop() {
            readers.clear();
            self.zeyt_dependencies.readers_of(cell, &mut readers);
            for &reader in &readers {
                if dirty.insert(reader) {
                    queue.push(reader);
                }
            }
        }
        if !self.zeyt_run_incremental_pass(&dirty) {
            self.evaluate();
            return false;
        }
        true
    }

    /// Runs the formulas in `dirty`, the others giving their stored values. `false` if it met a cycle, which only
    /// the full evaluation decides the same way every time.
    fn zeyt_run_incremental_pass(&mut self, dirty: &HashSet<CellKey, KeyBuild>) -> bool {
        let state = &mut self.evaluation;
        if !state.circular.is_empty() {
            return false;
        }
        state.cells.clear();
        state.stack.clear();
        state.seen.clear();
        state.seen_ranges.clear();
        state.range_cache.clear();
        state.zeyt_left = state.zeyt_budget.unwrap_or(0);
        state.zeyt_exhausted = false;
        state.zeyt_lambda_depth = 0;
        state.zeyt_spilled = 0;
        state.restart = None;
        state.depth = 0;
        state.unwinding = false;
        state.in_pass = true;
        state.zeyt_dirty = Some(dirty.clone());
        self.clear_variable_stack();
        self.clear_lambdas();
        let mut order: Vec<CellKey> = dirty.iter().copied().collect();
        order.sort_unstable();
        for (sheet, row, column) in order.iter().copied() {
            let cell = CellReferenceIndex { sheet, row, column };
            self.evaluation.root = Some(cell);
            self.zeyt_evaluate_root(cell);
            if self.evaluation.restart.is_some() || !self.evaluation.circular.is_empty() {
                break;
            }
        }
        let clean = self.evaluation.restart.is_none() && self.evaluation.circular.is_empty();
        self.evaluation.in_pass = false;
        self.evaluation.root = None;
        self.evaluation.zeyt_dirty = None;
        self.zeyt_dependencies.last_cells = order;
        if clean {
            self.evaluate_conditional_formatting();
        }
        clean
    }

    fn zeyt_formula_positions(&self) -> Vec<CellReferenceIndex> {
        let mut found = Vec::new();
        for (sheet, worksheet) in self.workbook.worksheets.iter().enumerate() {
            for (row, column, cell) in worksheet.sheet_data.cells() {
                if FormulaCell::of(&cell).is_some() {
                    found.push(CellReferenceIndex { sheet: sheet as u32, row, column });
                }
            }
        }
        found
    }
}
