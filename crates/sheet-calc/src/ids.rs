// SPDX-License-Identifier: Apache-2.0
//! The thin adapter between the sheet model by ids and the engine by positions.
//!
//! The model keeps a list of row ids and a list of column ids; a cell is (row id, column id); a formula refers to
//! cells by ids, written `{row|column}` (`={r7|c2}+SUM({r1|c3}:{r9|c3})`), so that another person inserting a row does
//! not touch it. **The ids are the truth**: the adapter keeps every input as written by ids and gives the engine
//! (IronCalc) A1 at the current positions. An edit of cells recalculates incrementally; a structural change writes
//! every formula into the engine again from its ids and recalculates in full.
//!
//! **Deleted rows and columns.** A deleted row leaves a tombstone: the rows next to it when it went. A reference to
//! it is `#REF!`. The end of a range on it moves inward to the nearest row still there, found through the tombstones,
//! so `SUM(A5:A8)` with row 8 deleted reads A5:A7, as in Excel; a range with no row left is `#REF!`. Chasing
//! tombstones makes the answer the same whatever order two replicas deleted rows in. Columns alike.
//!
//! The product's own model over Loro comes from the model's engineer; this is what it needs from the formula side.

use std::collections::HashMap;

use ironcalc_base::Model;

/// What a change cost the engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recalculated {
    /// Only the formulas the edit reaches ran.
    Incremental,
    /// The whole book was evaluated (a structural change, an array formula or a cycle).
    Full,
}

/// One axis — rows or columns — by ids: the live order and the tombstones of what was deleted.
#[derive(Debug, Default)]
struct Axis {
    order: Vec<String>,
    at: HashMap<String, i32>,
    /// A deleted id and its neighbours (before, after) when it went.
    tombs: HashMap<String, (Option<String>, Option<String>)>,
}

impl Axis {
    fn with_tombs(order: Vec<String>, tombs: Vec<Tomb>) -> Self {
        let tombs = tombs.into_iter().map(|t| (t.id, (t.before, t.after))).collect();
        let mut axis = Axis { order, tombs, ..Axis::default() };
        axis.reindex();
        axis
    }

    fn reindex(&mut self) {
        self.at = self.order.iter().enumerate().map(|(i, id)| (id.clone(), i as i32 + 1)).collect();
    }

    fn position(&self, id: &str) -> Option<i32> {
        self.at.get(id).copied()
    }

    fn insert(&mut self, index: usize, id: &str) -> i32 {
        let index = index.min(self.order.len());
        self.order.insert(index, id.to_string());
        self.tombs.remove(id);
        self.reindex();
        index as i32 + 1
    }

    fn delete(&mut self, id: &str) -> Result<(i32, Tomb), String> {
        let index = self.order.iter().position(|r| r == id).ok_or_else(|| format!("no {id}"))?;
        let before = index.checked_sub(1).map(|i| self.order[i].clone());
        let after = self.order.get(index + 1).cloned();
        self.order.remove(index);
        self.tombs.insert(id.to_string(), (before.clone(), after.clone()));
        self.reindex();
        Ok((index as i32 + 1, Tomb { id: id.to_string(), before, after }))
    }

    /// The position of the nearest live id after (`forward`) or before a deleted one, through the tombstones.
    fn nearest(&self, id: &str, forward: bool) -> Option<i32> {
        let mut id = id.to_string();
        for _ in 0..=self.tombs.len() {
            if let Some(position) = self.position(&id) {
                return Some(position);
            }
            let (before, after) = self.tombs.get(&id)?;
            id = if forward { after.clone()? } else { before.clone()? };
        }
        None
    }

    /// The span of a range between ends `a` and `b`, whichever order they were written in, with a deleted end moved
    /// inward; `None` when nothing of it is left.
    fn span(&self, a: &str, b: &str) -> Option<(i32, i32)> {
        match (self.position(a), self.position(b)) {
            (Some(x), Some(y)) => Some((x.min(y), x.max(y))),
            (Some(live), None) | (None, Some(live)) => {
                let gone = if self.position(a).is_none() { a } else { b };
                // Above the live end, the deleted one moves down to it; below, up.
                if let Some(down) = self.nearest(gone, true).filter(|&p| p <= live) {
                    return Some((down, live));
                }
                self.nearest(gone, false).filter(|&p| p >= live).map(|up| (live, up))
            }
            (None, None) => {
                let first = (self.nearest(a, true), self.nearest(b, false));
                let second = (self.nearest(b, true), self.nearest(a, false));
                [first, second].into_iter().find_map(|ends| match ends {
                    (Some(top), Some(bottom)) if top <= bottom => Some((top, bottom)),
                    _ => None,
                })
            }
        }
    }
}

/// A deleted row or column and its neighbours when it went: what the model writes into the document, so that ranges
/// on it resolve the same after the book is opened again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tomb {
    /// The deleted id.
    pub id: String,
    /// The id before it then, if any.
    pub before: Option<String>,
    /// The id after it then, if any.
    pub after: Option<String>,
}

/// A cell by ids.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CellId {
    /// The sheet.
    pub sheet: String,
    /// The row.
    pub row: String,
    /// The column.
    pub column: String,
}

impl CellId {
    /// From its three ids.
    pub fn new(sheet: &str, row: &str, column: &str) -> Self {
        CellId { sheet: sheet.to_string(), row: row.to_string(), column: column.to_string() }
    }
}

/// Which cells show another value after the last change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Changed {
    /// These cells, by ids.
    Cells(Vec<CellId>),
    /// Anything may have moved or changed (a structural change): redraw everything.
    All,
}

/// A cell's value before formatting.
#[derive(Debug, Clone, PartialEq)]
pub enum Raw {
    /// Nothing.
    Empty,
    /// A number.
    Number(f64),
    /// Text.
    Text(String),
    /// TRUE or FALSE.
    Boolean(bool),
    /// An error, as the engine names it (`#DIV/0!`).
    Error(String),
}

/// What a sheet is when a book is opened.
#[derive(Debug, Clone, Default)]
pub struct SheetSpec {
    /// The sheet's id.
    pub id: String,
    /// The name people see (unique in the book).
    pub name: String,
    /// Row ids in order.
    pub rows: Vec<String>,
    /// Column ids in order.
    pub columns: Vec<String>,
    /// Deleted rows, in the order they were deleted.
    pub row_tombs: Vec<Tomb>,
    /// Deleted columns, in the order they were deleted.
    pub column_tombs: Vec<Tomb>,
}

struct SheetIds {
    id: String,
    rows: Axis,
    columns: Axis,
}

/// The book itself, behind [`IdBook`]: its changes run on whatever thread holds it.
pub(crate) struct Book {
    model: Model<'static>,
    sheets: Vec<SheetIds>,
    /// Every input as written, by cell ids.
    inputs: HashMap<CellId, String>,
    /// What every cell with an input shows now, to tell what a change changed.
    shown: HashMap<CellId, String>,
    /// The cells whose input the guard refused when the book was opened: the engine holds an error in their place.
    refused: std::collections::HashSet<CellId>,
    changed: Changed,
}

impl std::fmt::Debug for Book {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdBook").field("sheets", &self.sheets.len()).field("cells", &self.inputs.len()).finish()
    }
}

fn letters(column: i32) -> String {
    let mut c = column;
    let mut out = Vec::new();
    while c > 0 {
        out.push(char::from(b'A' + u8::try_from((c - 1) % 26).unwrap_or(0)));
        c = (c - 1) / 26;
    }
    out.iter().rev().collect()
}

/// A reference by ids as written: `{[sheet!][$]row|[$]column}`; `$` marks a part that stays when the formula is
/// copied (as in A1), see [`IdBook::shift`].
#[derive(Debug, Clone, Copy)]
struct Ref<'a> {
    sheet: Option<&'a str>,
    row: &'a str,
    column: &'a str,
    absolute_row: bool,
    absolute_column: bool,
}

impl Ref<'_> {
    fn write(&self, sheet: Option<&str>, row: &str, column: &str) -> String {
        let (dr, dc) = (if self.absolute_row { "$" } else { "" }, if self.absolute_column { "$" } else { "" });
        match sheet {
            Some(sheet) => format!("{{{sheet}!{dr}{row}|{dc}{column}}}"),
            None => format!("{{{dr}{row}|{dc}{column}}}"),
        }
    }
}

/// A reference `{…}` at `start` of `input`, and where it ends.
fn reference_at(input: &str, start: usize) -> Option<(Ref<'_>, usize)> {
    let rest = input.get(start..)?;
    if !rest.starts_with('{') {
        return None;
    }
    let end = rest.find('}')?;
    let inner = &rest[1..end];
    let (sheet, cell) = match inner.split_once('!') {
        Some((sheet, cell)) => (Some(sheet), cell),
        None => (None, inner),
    };
    let (row, column) = cell.split_once('|')?;
    let (absolute_row, row) = row.strip_prefix('$').map_or((false, row), |r| (true, r));
    let (absolute_column, column) = column.strip_prefix('$').map_or((false, column), |c| (true, c));
    Some((Ref { sheet, row, column, absolute_row, absolute_column }, start + end + 1))
}

/// `A1` with `$` where the reference has it.
fn a1(row: i32, column: i32, absolute_row: bool, absolute_column: bool) -> String {
    format!("{}{}{}{row}", if absolute_column { "$" } else { "" }, letters(column), if absolute_row { "$" } else { "" })
}

/// What the engine is given in place of an input the guard refused when a book was opened: the error a formula the
/// parser refuses shows.
const REFUSED: &str = "#ERROR!";

/// A sheet name as a formula writes it: always quoted, quotes doubled.
fn quoted_sheet(name: &str) -> String {
    format!("'{}'!", name.replace('\'', "''"))
}

impl Book {
    /// Opens a book: its sheets (at least one) and every cell's input by ids. Evaluates it in full.
    fn open_here(sheets: Vec<SheetSpec>, cells: Vec<(CellId, String)>) -> Result<Self, String> {
        let first = sheets.first().ok_or("a book has a sheet")?;
        let mut model = Model::new_empty("book", "en", "UTC", "en")?;
        model.zeyt_enable_incremental();
        model.zeyt_set_work_budget(Some(crate::guard::WORK_MOST));
        model.rename_sheet_by_index(0, &first.name)?;
        for (index, sheet) in sheets.iter().enumerate().skip(1) {
            model.insert_sheet(&sheet.name, index as u32, None)?;
        }
        let sheets: Vec<SheetIds> = sheets
            .into_iter()
            .map(|spec| SheetIds {
                id: spec.id,
                rows: Axis::with_tombs(spec.rows, spec.row_tombs),
                columns: Axis::with_tombs(spec.columns, spec.column_tombs),
            })
            .collect();
        if sheets.len() > crate::guard::SHEETS_MOST || cells.len() > crate::guard::CELLS_MOST {
            return Err("book: more sheets or cells than a book may have".to_string());
        }
        let mut book = Book { model, sheets, inputs: HashMap::new(), shown: HashMap::new(), refused: Default::default(), changed: Changed::All };
        for (cell, input) in cells {
            if let Ok((sheet, row, column)) = book.position(&cell) {
                // An input the guard refuses is one cell's trouble, not the book's: the cell shows an error, and
                // the rest is calculated. (A formula can come to be refused without anyone writing it: its A1 form
                // grows with the names of the sheets it reads.)
                match book.prepare(sheet, &input) {
                    Ok((kept, a1)) => {
                        book.write_input(sheet, row, column, a1)?;
                        book.inputs.insert(cell, kept);
                    }
                    Err(_) => {
                        book.write_input(sheet, row, column, REFUSED.to_string())?;
                        book.refused.insert(cell);
                    }
                }
            }
        }
        book.model.evaluate();
        book.reshow_all();
        Ok(book)
    }

    fn sheet_index(&self, id: &str) -> Option<u32> {
        self.sheets.iter().position(|s| s.id == id).map(|i| i as u32)
    }

    fn position(&self, cell: &CellId) -> Result<(u32, i32, i32), String> {
        let sheet = self.sheet_index(&cell.sheet).ok_or_else(|| format!("no sheet {}", cell.sheet))?;
        let ids = &self.sheets[sheet as usize];
        match (ids.rows.position(&cell.row), ids.columns.position(&cell.column)) {
            (Some(r), Some(c)) => Ok((sheet, r, c)),
            _ => Err(format!("no cell {}!{}|{}", cell.sheet, cell.row, cell.column)),
        }
    }

    fn cell_at(&self, sheet: u32, row: i32, column: i32) -> Option<CellId> {
        let ids = self.sheets.get(sheet as usize)?;
        let row = ids.rows.order.get(usize::try_from(row - 1).ok()?)?;
        let column = ids.columns.order.get(usize::try_from(column - 1).ok()?)?;
        Some(CellId { sheet: ids.id.clone(), row: row.clone(), column: column.clone() })
    }

    /// The input of a cell of sheet `sheet` (engine index) with every reference by ids written as A1 at the current
    /// positions: a deleted cell or sheet is `#REF!`, a range with a deleted end is what is left of it. Text in double
    /// quotes is left as it is.
    fn to_a1(&self, sheet: u32, input: &str) -> String {
        if !input.starts_with('=') {
            return input.to_string();
        }
        let mut out = String::with_capacity(input.len());
        let mut quoted = false;
        let mut i = 0;
        while i < input.len() {
            let Some(ch) = input[i..].chars().next() else { break };
            if ch == '"' {
                quoted = !quoted;
            }
            if let Some((first, after)) = reference_at(input, i).filter(|_| !quoted) {
                let target = match first.sheet {
                    Some(id) => self.sheet_index(id),
                    None => Some(sheet),
                };
                let range = input[after..].starts_with(':').then(|| reference_at(input, after + 1)).flatten();
                let end = range.map_or(after, |(_, end)| end);
                let written = target.and_then(|target| {
                    let ids = &self.sheets[target as usize];
                    let prefix = if target == sheet { String::new() } else { quoted_sheet(&self.model.workbook.worksheets[target as usize].name) };
                    match range {
                        Some((second, _)) => {
                            if second.sheet.is_some_and(|other| Some(other) != first.sheet.or(Some(ids.id.as_str()))) {
                                return None;
                            }
                            let (top, bottom) = ids.rows.span(first.row, second.row)?;
                            let (left, right) = ids.columns.span(first.column, second.column)?;
                            // The ends' `$` follow them when the range is written the other way round.
                            let rows_swapped = ids.rows.position(first.row).zip(ids.rows.position(second.row)).is_some_and(|(a, b)| a > b);
                            let columns_swapped =
                                ids.columns.position(first.column).zip(ids.columns.position(second.column)).is_some_and(|(a, b)| a > b);
                            let (top_end, bottom_end) = if rows_swapped { (&second, &first) } else { (&first, &second) };
                            let (left_end, right_end) = if columns_swapped { (&second, &first) } else { (&first, &second) };
                            Some(format!(
                                "{prefix}{}:{}",
                                a1(top, left, top_end.absolute_row, left_end.absolute_column),
                                a1(bottom, right, bottom_end.absolute_row, right_end.absolute_column)
                            ))
                        }
                        None => {
                            let (r, c) = (ids.rows.position(first.row)?, ids.columns.position(first.column)?);
                            Some(format!("{prefix}{}", a1(r, c, first.absolute_row, first.absolute_column)))
                        }
                    }
                });
                out.push_str(written.as_deref().unwrap_or("#REF!"));
                i = end;
                continue;
            }
            out.push(ch);
            i += ch.len_utf8();
        }
        out
    }

    /// An input made ready for the engine: written with `=` if the engine takes it as a formula (`+…`, `-…`), and its
    /// A1 form checked by the guard, which is what the engine parses. Returns the input to keep, by ids, and its A1.
    fn prepare(&self, sheet: u32, input: &str) -> Result<(String, String), String> {
        if input.len() > crate::guard::ID_INPUT_MOST {
            return Err("input: too long".to_string());
        }
        let kept = if !input.starts_with('=') && self.model.zeyt_is_formula(input) { format!("={input}") } else { input.to_string() };
        let a1 = self.to_a1(sheet, &kept);
        crate::guard::check_formula(&a1)?;
        Ok((kept, a1))
    }

    /// A cell's own link that is not one people may open (IronCalc makes `ftp://…` typed in a cell a link, a file
    /// may bring `javascript:` or `file:`): removed, so that neither the screen nor an export gets it.
    fn drop_unsafe_link(&mut self, sheet: u32, row: i32, column: i32) -> Result<(), String> {
        use ironcalc_base::types::Link;
        if let Some(Link::External { target, .. }) = self.model.get_cell_link(sheet, row, column)?
            && !crate::guard::safe_link(&target)
        {
            self.model.delete_cell_link(sheet, row, column)?;
        }
        Ok(())
    }

    /// Writes an input into the engine keeping the cell's style. IronCalc's `set_user_input` gives a formula the number
    /// format its references suggest (`compute_node_units`); in a book by ids formats are the model's to keep, the
    /// same on every replica whatever the order of edits, so the engine never picks one by itself.
    fn write_input(&mut self, sheet: u32, row: i32, column: i32, a1: String) -> Result<(), String> {
        let style = self.model.get_style_for_cell(sheet, row, column)?;
        self.model.set_user_input(sheet, row, column, a1)?;
        if self.model.get_style_for_cell(sheet, row, column)? != style {
            self.model.set_cell_style(sheet, row, column, &style)?;
        }
        self.drop_unsafe_link(sheet, row, column)
    }

    /// The styles of the cells with formulas, by ids: taken before a structural change, given back after it.
    fn formula_styles(&self) -> Vec<(CellId, ironcalc_base::types::Style)> {
        self.inputs
            .iter()
            .filter(|(_, input)| input.starts_with('='))
            .filter_map(|(cell, _)| {
                let (sheet, row, column) = self.position(cell).ok()?;
                Some((cell.clone(), self.model.get_style_for_cell(sheet, row, column).ok()?))
            })
            .collect()
    }

    fn shown_now(&self, cell: &CellId) -> Option<String> {
        let (sheet, row, column) = self.position(cell).ok()?;
        self.model.get_formatted_cell_value(sheet, row, column).ok()
    }

    fn reshow_all(&mut self) {
        let cells: Vec<CellId> = self.inputs.keys().cloned().collect();
        self.shown = cells.into_iter().filter_map(|cell| self.shown_now(&cell).map(|v| (cell, v))).collect();
    }

    /// Notes the cells among `cells` whose shown value differs from before.
    fn note_changes(&mut self, cells: Vec<CellId>) {
        let mut changed = Vec::new();
        for cell in cells {
            let now = self.shown_now(&cell);
            let before = match &now {
                Some(value) if self.inputs.contains_key(&cell) || !value.is_empty() => self.shown.insert(cell.clone(), value.clone()),
                _ => self.shown.remove(&cell),
            };
            if before.as_deref().unwrap_or("") != now.as_deref().unwrap_or("") {
                changed.push(cell);
            }
        }
        changed.sort();
        changed.dedup();
        self.changed = Changed::Cells(changed);
    }

    /// Sets the input of cells, written with ids, and recalculates what they reach.
    fn set_here(&mut self, edits: &[(CellId, &str)]) -> Result<Recalculated, String> {
        let mut edited = Vec::with_capacity(edits.len());
        let mut cells = Vec::with_capacity(edits.len());
        // Every edit checked before any is written: a refused one leaves the book as it was.
        let mut prepared = Vec::with_capacity(edits.len());
        for (cell, input) in edits {
            let (sheet, row, column) = self.position(cell)?;
            prepared.push((self.prepare(sheet, input)?, (sheet, row, column)));
        }
        for ((cell, _), ((kept, a1), (sheet, row, column))) in edits.iter().zip(prepared) {
            self.write_input(sheet, row, column, a1)?;
            self.refused.remove(cell);
            if kept.is_empty() {
                self.inputs.remove(cell);
            } else {
                self.inputs.insert(cell.clone(), kept);
            }
            edited.push((sheet, row, column));
            cells.push(cell.clone());
        }
        let recalculated = if self.model.zeyt_evaluate_incremental(&edited) {
            let ran: Vec<(u32, i32, i32)> = self.model.zeyt_last_incremental_cells().to_vec();
            cells.extend(ran.into_iter().filter_map(|(s, r, c)| self.cell_at(s, r, c)));
            Recalculated::Incremental
        } else {
            // A full evaluation may have changed any formula.
            cells.extend(self.inputs.iter().filter(|(_, input)| input.starts_with('=')).map(|(cell, _)| cell.clone()));
            Recalculated::Full
        };
        self.note_changes(cells);
        Ok(recalculated)
    }

    /// Which cells show another value after the last change.
    pub fn changed(&self) -> &Changed {
        &self.changed
    }

    /// Whether the last recalculation ran out of work: the screen says «Пересчёт остановлен: слишком сложная формула»;
    /// the formulas it stopped on show #CALC!.
    pub fn out_of_work(&self) -> bool {
        self.model.zeyt_out_of_work()
    }

    /// The work a recalculation may do ([`crate::guard::WORK_MOST`] by default).
    pub fn set_work_budget(&mut self, budget: u64) {
        self.model.zeyt_set_work_budget(Some(budget));
    }

    /// The value of a cell as it is shown (with its number format).
    pub fn value(&self, cell: &CellId) -> Result<String, String> {
        let (sheet, row, column) = self.position(cell)?;
        self.model.get_formatted_cell_value(sheet, row, column)
    }

    /// The value of a cell before formatting.
    pub fn raw_value(&self, cell: &CellId) -> Result<Raw, String> {
        use ironcalc_base::cell::CellValue;
        let (sheet, row, column) = self.position(cell)?;
        let value = self.model.get_cell_value_by_index(sheet, row, column)?;
        if let CellValue::None = value {
            return Ok(Raw::Empty);
        }
        if matches!(self.model.get_cell_type(sheet, row, column)?, ironcalc_base::types::CellType::ErrorValue) {
            return Ok(Raw::Error(self.model.get_formatted_cell_value(sheet, row, column)?));
        }
        Ok(match value {
            CellValue::None => Raw::Empty,
            CellValue::Number(n) => Raw::Number(n),
            CellValue::String(s) => Raw::Text(s),
            CellValue::Boolean(b) => Raw::Boolean(b),
        })
    }

    /// Sets a cell's number format (Excel's codes: `0.00`, `#,##0`, `dd.mm.yyyy`…); its shown value follows.
    pub fn set_number_format(&mut self, cell: &CellId, code: &str) -> Result<(), String> {
        let (sheet, row, column) = self.position(cell)?;
        let mut style = self.model.get_style_for_cell(sheet, row, column)?;
        style.num_fmt = code.to_string();
        self.model.set_cell_style(sheet, row, column, &style)?;
        self.note_changes(vec![cell.clone()]);
        Ok(())
    }

    /// The input of a cell as the engine holds it now (A1), for the formula bar and tests.
    pub fn engine_input(&self, cell: &CellId) -> Result<String, String> {
        if self.refused.contains(cell) {
            // The engine holds an error in place of the input: the input is the document's to show.
            return Err("the input was refused".to_string());
        }
        let (sheet, row, column) = self.position(cell)?;
        self.model.get_localized_cell_content(sheet, row, column)
    }

    /// The input of a cell as written, by ids.
    pub fn input(&self, cell: &CellId) -> Option<&str> {
        self.inputs.get(cell).map(String::as_str)
    }

    /// After a structural change: every formula written again from its ids, a full evaluation, everything redrawn.
    fn rewrite_formulas(&mut self, styles: Vec<(CellId, ironcalc_base::types::Style)>) -> Result<Recalculated, String> {
        let formulas: Vec<(CellId, String)> =
            self.inputs.iter().filter(|(_, input)| input.starts_with('=')).map(|(k, v)| (k.clone(), v.clone())).collect();
        for (cell, input) in formulas {
            if let Ok((sheet, row, column)) = self.position(&cell) {
                let a1 = self.to_a1(sheet, &input);
                self.model.set_user_input(sheet, row, column, a1)?;
            }
        }
        // The styles the formulas had before the change, wherever their cells are now.
        for (cell, style) in styles {
            if let Ok((sheet, row, column)) = self.position(&cell) {
                self.model.set_cell_style(sheet, row, column, &style)?;
            }
        }
        self.model.evaluate();
        self.reshow_all();
        self.changed = Changed::All;
        Ok(Recalculated::Full)
    }

    fn sheet_mut(&mut self, sheet: &str) -> Result<(u32, &mut SheetIds), String> {
        let index = self.sheet_index(sheet).ok_or_else(|| format!("no sheet {sheet}"))?;
        Ok((index, &mut self.sheets[index as usize]))
    }

    /// Inserts the row `id` before position `index` (0-based; the end if past it) of a sheet.
    fn insert_row_here(&mut self, sheet: &str, index: usize, id: &str) -> Result<Recalculated, String> {
        let styles = self.formula_styles();
        let (s, ids) = self.sheet_mut(sheet)?;
        let at = ids.rows.insert(index, id);
        self.model.insert_rows(s, at, 1)?;
        self.rewrite_formulas(styles)
    }

    /// Deletes the row `id` of a sheet: its cells go, references to it become `#REF!`, ranges ending on it shrink.
    /// Returns its tombstone, for the document.
    fn delete_row_here(&mut self, sheet: &str, id: &str) -> Result<Tomb, String> {
        let styles = self.formula_styles();
        let (s, ids) = self.sheet_mut(sheet)?;
        let (at, tomb) = ids.rows.delete(id)?;
        self.inputs.retain(|cell, _| !(cell.sheet == sheet && cell.row == id));
        self.model.delete_rows(s, at, 1)?;
        self.rewrite_formulas(styles)?;
        Ok(tomb)
    }

    /// Inserts the column `id` before position `index` (0-based; the end if past it) of a sheet.
    fn insert_column_here(&mut self, sheet: &str, index: usize, id: &str) -> Result<Recalculated, String> {
        let styles = self.formula_styles();
        let (s, ids) = self.sheet_mut(sheet)?;
        let at = ids.columns.insert(index, id);
        self.model.insert_columns(s, at, 1)?;
        self.rewrite_formulas(styles)
    }

    /// Deletes the column `id` of a sheet, as `delete_row` does a row.
    fn delete_column_here(&mut self, sheet: &str, id: &str) -> Result<Tomb, String> {
        let styles = self.formula_styles();
        let (s, ids) = self.sheet_mut(sheet)?;
        let (at, tomb) = ids.columns.delete(id)?;
        self.inputs.retain(|cell, _| !(cell.sheet == sheet && cell.column == id));
        self.model.delete_columns(s, at, 1)?;
        self.rewrite_formulas(styles)?;
        Ok(tomb)
    }

    /// Adds a sheet before position `index` (0-based; the end if past it).
    fn add_sheet_here(&mut self, index: usize, spec: SheetSpec) -> Result<Recalculated, String> {
        let styles = self.formula_styles();
        if self.sheet_index(&spec.id).is_some() {
            return Err(format!("sheet {} exists", spec.id));
        }
        let index = index.min(self.sheets.len());
        self.model.insert_sheet(&spec.name, index as u32, None)?;
        self.sheets.insert(
            index,
            SheetIds { id: spec.id, rows: Axis::with_tombs(spec.rows, spec.row_tombs), columns: Axis::with_tombs(spec.columns, spec.column_tombs) },
        );
        self.rewrite_formulas(styles)
    }

    /// Renames a sheet; formulas that name it follow.
    fn rename_sheet_here(&mut self, sheet: &str, name: &str) -> Result<Recalculated, String> {
        let styles = self.formula_styles();
        let index = self.sheet_index(sheet).ok_or_else(|| format!("no sheet {sheet}"))?;
        self.model.rename_sheet_by_index(index, name)?;
        self.rewrite_formulas(styles)
    }

    /// Deletes a sheet; references to it become `#REF!`.
    fn delete_sheet_here(&mut self, sheet: &str) -> Result<Recalculated, String> {
        let styles = self.formula_styles();
        let index = self.sheet_index(sheet).ok_or_else(|| format!("no sheet {sheet}"))?;
        self.model.delete_sheet(index)?;
        self.sheets.remove(index as usize);
        self.inputs.retain(|cell, _| cell.sheet != sheet);
        self.rewrite_formulas(styles)
    }

    /// The links of a sheet the platforms may open, by cell: a cell's own link or one a formula made (HYPERLINK), to
    /// the web or mail only ([`crate::guard::safe_link`]); a link to a place in the book as its location (`Лист!A30`).
    /// Anything else (a file, a script, another program) is left out.
    pub fn links(&self, sheet: &str) -> Result<Vec<(CellId, BookLink)>, String> {
        use ironcalc_base::types::Link;
        let index = self.sheet_index(sheet).ok_or_else(|| format!("no sheet {sheet}"))?;
        let mut out = Vec::new();
        for view in self.model.get_links_list(index)? {
            let Some(cell) = self.cell_at(index, view.row, view.column) else { continue };
            match view.link {
                Link::External { target, .. } if crate::guard::safe_link(&target) => out.push((cell, BookLink::Web(target))),
                Link::Internal { location, .. } => out.push((cell, BookLink::InBook(location))),
                Link::External { .. } => {}
            }
        }
        Ok(out)
    }

    /// The engine model, always in A1 at the current positions: what an export writes (`save_xlsx_to_writer`).
    pub fn model(&self) -> &Model<'static> {
        &self.model
    }

    /// What a person typed in a cell of `sheet`, with A1 references (`=SUM(B2:B9)+'Лист 2'!A1`), written by ids at
    /// the current positions: the form the document keeps. The engine's own lexer finds the references, so text in
    /// quotes, names and functions stay as typed. `$` stays, as `{$row|$column}`: it matters when a formula is copied
    /// ([`IdBook::shift`]).
    /// A whole column or row (`B:B`) becomes the range from the sheet's first to its last row (or column) now.
    /// A reference outside the sheet's rows and columns, or to a sheet the book does not have, is an error.
    pub fn ids_of_a1(&self, sheet: &str, input: &str) -> Result<String, String> {
        let here = self.sheet_index(sheet).ok_or_else(|| format!("no sheet {sheet}"))?;
        crate::guard::check_formula(input)?;
        // `+A1` and `-A1` are formulas to the engine: kept as `=+A1`, `=-A1`, as Excel shows them.
        if !input.starts_with('=') && self.model.zeyt_is_formula(input) {
            return a1_to_ids(&self.model, &self.sheets, here, &format!("={input}"));
        }
        a1_to_ids(&self.model, &self.sheets, here, input)
    }

    /// A formula by ids as it is when copied from cell `from` to cell `to` of `sheet` (fill down or right, paste):
    /// every part without `$` moves by the distance between the two cells in the sheet's current order, on whatever
    /// sheet it points to; parts with `$` stay. A reference moved off the sheet is `#REF!`, as in Excel.
    pub fn shift(&self, sheet: &str, input: &str, from: (&str, &str), to: (&str, &str)) -> Result<String, String> {
        if !input.starts_with('=') {
            return Ok(input.to_string());
        }
        let here = self.sheet_index(sheet).ok_or_else(|| format!("no sheet {sheet}"))?;
        let ids = &self.sheets[here as usize];
        let distance = |axis: &Axis, a: &str, b: &str| -> Result<i32, String> {
            match (axis.position(a), axis.position(b)) {
                (Some(x), Some(y)) => Ok(y - x),
                _ => Err(format!("no {a} or {b}")),
            }
        };
        let (rows, columns) = (distance(&ids.rows, from.0, to.0)?, distance(&ids.columns, from.1, to.1)?);
        let moved = |axis: &Axis, id: &str, by: i32, absolute: bool| -> Option<String> {
            if absolute || by == 0 {
                return Some(id.to_string());
            }
            // A deleted id has no place to move from: it stays, and reads as #REF! (or shrinks a range) as before.
            let Some(at) = axis.position(id) else { return Some(id.to_string()) };
            axis.order.get(usize::try_from(at + by - 1).ok()?).cloned()
        };
        let mut out = String::with_capacity(input.len());
        let mut quoted = false;
        let mut i = 0;
        while i < input.len() {
            let Some(ch) = input[i..].chars().next() else { break };
            if ch == '"' {
                quoted = !quoted;
            }
            if let Some((first, after)) = reference_at(input, i).filter(|_| !quoted) {
                let target = first.sheet.map_or(Some(here), |id| self.sheet_index(id));
                let range = input[after..].starts_with(':').then(|| reference_at(input, after + 1)).flatten();
                let end = range.map_or(after, |(_, end)| end);
                let shifted = target.and_then(|t| {
                    let axes = &self.sheets[t as usize];
                    let one = |r: &Ref<'_>, with_sheet: bool| -> Option<String> {
                        let row = moved(&axes.rows, r.row, rows, r.absolute_row)?;
                        let column = moved(&axes.columns, r.column, columns, r.absolute_column)?;
                        Some(r.write(if with_sheet { r.sheet } else { None }, &row, &column))
                    };
                    match range {
                        Some((second, _)) => Some(format!("{}:{}", one(&first, true)?, one(&second, true)?)),
                        None => one(&first, true),
                    }
                });
                match shifted {
                    Some(text) => out.push_str(&text),
                    // Off the sheet, or on a sheet that is gone: #REF!, which also stays #REF! in the engine.
                    None => out.push_str("#REF!"),
                }
                i = end;
                continue;
            }
            out.push(ch);
            i += ch.len_utf8();
        }
        Ok(out)
    }

    /// Moves the row `id` of a sheet to position `index` (0-based, in the order without it): sorting by moving rows.
    /// References by ids follow their cells; a range covers what lies between its ends in the new order. The engine
    /// moves the cells with their styles; every formula is then written again from its ids, and the book evaluated.
    fn move_row_here(&mut self, sheet: &str, id: &str, index: usize) -> Result<Recalculated, String> {
        let styles = self.formula_styles();
        let (s, ids) = self.sheet_mut(sheet)?;
        let from = ids.rows.position(id).ok_or_else(|| format!("no row {id}"))?;
        ids.rows.order.retain(|r| r != id);
        let index = index.min(ids.rows.order.len());
        ids.rows.order.insert(index, id.to_string());
        ids.rows.reindex();
        let to = index as i32 + 1;
        self.model.move_rows_action(s, from, 1, to - from)?;
        self.rewrite_formulas(styles)
    }

    /// Puts the rows of a sheet in a new order (all its row ids, each once): a sort, as moves of single rows.
    fn reorder_rows_here(&mut self, sheet: &str, order: &[String]) -> Result<Recalculated, String> {
        let styles = self.formula_styles();
        let index = self.sheet_index(sheet).ok_or_else(|| format!("no sheet {sheet}"))?;
        let current = &self.sheets[index as usize].rows.order;
        let mut sorted_new: Vec<&String> = order.iter().collect();
        let mut sorted_now: Vec<&String> = current.iter().collect();
        sorted_new.sort();
        sorted_now.sort();
        if sorted_new != sorted_now {
            return Err("reorder: not the sheet's rows, each once".to_string());
        }
        for (target, id) in order.iter().enumerate() {
            let at = self.sheets[index as usize].rows.position(id).ok_or("reorder: lost a row")?;
            if at as usize - 1 != target {
                let (s, ids) = self.sheet_mut(sheet)?;
                ids.rows.order.retain(|r| r != id);
                ids.rows.order.insert(target, id.clone());
                ids.rows.reindex();
                self.model.move_rows_action(s, at, 1, target as i32 + 1 - at)?;
            }
        }
        self.rewrite_formulas(styles)
    }

    /// A book by ids over a model made elsewhere — an imported `.xlsx` (`ironcalc::import`): it keeps the model, its
    /// styles and formats, gives every sheet, used row and used column an id from `new_id`, and keeps every input by
    /// ids. Evaluates it in full. A sheet gets ids as far as its formulas and those of other sheets read it, up to
    /// `sheet_most` (rows, columns).
    fn from_model_here(
        model: Model<'static>,
        sheet_most: (usize, usize),
        mut new_id: impl FnMut(IdKind) -> String + Send,
    ) -> Result<Self, String> {
        let mut model = model;
        let workbook = &model.workbook;
        if workbook.worksheets.len() > crate::guard::SHEETS_MOST {
            return Err("book: more sheets than a book may have".to_string());
        }
        let all = model.get_all_cells();
        if all.len() > crate::guard::CELLS_MOST {
            return Err("book: more cells than a book may have".to_string());
        }
        // Rows and columns get ids up to the last one used on each sheet (empty rows in between keep their places),
        // and as far as a formula reads: `=SUM(B2:B100)` over twenty rows of data is an ordinary formula, and a
        // reference needs an id to be written by. Their total is bounded before any id is made.
        let mut sizes: Vec<(i32, i32)> = workbook
            .worksheets
            .iter()
            .map(|w| {
                let d = w.dimension();
                (d.max_row.max(1), d.max_column.max(1))
            })
            .collect();
        let mut contents = Vec::with_capacity(all.len());
        for cell in &all {
            let content = model.get_localized_cell_content(cell.index, cell.row, cell.column)?;
            if content.starts_with('=') {
                crate::guard::check_formula(&content)?;
                reach_of_a1(&model, cell.index, &content, sheet_most, &mut sizes)?;
            }
            contents.push(content);
        }
        let (rows, columns) = sizes.iter().fold((0usize, 0usize), |(r, c), &(rows, columns)| (r + rows as usize, c + columns as usize));
        if rows > crate::guard::ROWS_MOST || columns > crate::guard::COLUMNS_MOST {
            return Err("book: more rows or columns than a book may have".to_string());
        }
        let merges: usize = workbook.worksheets.iter().map(|w| w.merged_cells.len()).sum();
        if workbook.defined_names.len() > crate::guard::NAMES_MOST
            || merges > crate::guard::MERGES_MOST
            || workbook.styles.cell_xfs.len() > crate::guard::STYLES_MOST
        {
            return Err("book: more names, merged areas or styles than a book may have".to_string());
        }
        for name in &workbook.defined_names {
            crate::guard::check_xlsx_formula(name.formula.trim_start_matches('='))?;
        }
        let mut sheets = Vec::new();
        for &(rows, columns) in &sizes {
            let rows = (1..=rows).map(|_| new_id(IdKind::Row)).collect();
            let columns = (1..=columns).map(|_| new_id(IdKind::Column)).collect();
            sheets.push(SheetIds { id: new_id(IdKind::Sheet), rows: Axis::with_tombs(rows, vec![]), columns: Axis::with_tombs(columns, vec![]) });
        }
        let mut inputs = HashMap::new();
        for (cell, content) in all.into_iter().zip(contents) {
            if content.is_empty() {
                continue;
            }
            let ids = &sheets[cell.index as usize];
            let (Some(row), Some(column)) = (ids.rows.order.get(cell.row as usize - 1), ids.columns.order.get(cell.column as usize - 1)) else {
                continue;
            };
            crate::guard::check_formula(&content)?;
            let input = if content.starts_with('=') { a1_to_ids(&model, &sheets, cell.index, &content)? } else { content };
            inputs.insert(CellId { sheet: ids.id.clone(), row: row.clone(), column: column.clone() }, input);
        }
        model.zeyt_enable_incremental();
        model.zeyt_set_work_budget(Some(crate::guard::WORK_MOST));
        let mut book = Book { model, sheets, inputs, shown: HashMap::new(), refused: Default::default(), changed: Changed::All };
        // Links a file brought that people may not open are removed before anything shows or exports them.
        let linked: Vec<(u32, i32, i32)> = book
            .model
            .workbook
            .worksheets
            .iter()
            .enumerate()
            .flat_map(|(index, w)| w.links.keys().map(move |&(row, column)| (index as u32, row, column)))
            .collect();
        for (sheet, row, column) in linked {
            book.drop_unsafe_link(sheet, row, column)?;
        }
        book.model.evaluate();
        book.reshow_all();
        Ok(book)
    }
}

/// The stack of the engine's thread. A formula within the bounds (nesting 128, 1024 operators) is a tree a few hundred
/// frames deep, evaluated by recursion, as is a chain of 64 formulas (IronCalc's own bound between cells): far more
/// than the 512 KiB of a background thread on iOS. Only the pages touched are used.
const ENGINE_STACK: usize = 32 * 1024 * 1024;

/// Runs `work` on a thread of its own with [`ENGINE_STACK`], and waits for it: the book's parsing and evaluation never
/// run on the caller's stack, whatever thread the platform calls from. Public for what parses formulas outside the
/// book — reading an `.xlsx` into a model (`ironcalc::import`) before `IdBook::from_model`.
pub fn on_engine_stack<R: Send>(work: impl FnOnce() -> R + Send) -> Result<R, String> {
    std::thread::scope(|scope| {
        let handle = std::thread::Builder::new()
            .name("zeyt-sheet-calc".into())
            .stack_size(ENGINE_STACK)
            .spawn_scoped(scope, work)
            .map_err(|e| format!("engine thread: {e}"))?;
        handle.join().map_err(|panic| std::panic::resume_unwind(panic))
    })
}

/// The most operators and brackets of a formula that [`IdBook::engine_input`] writes back on the caller's stack.
const WRITTEN_IN_PLACE_MOST: usize = 16;

/// What a book's engine thread runs.
type Job = Box<dyn FnOnce() + Send>;

std::thread_local! {
    /// Whether this thread is a book's engine thread.
    static ON_ENGINE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// A book's own engine thread, with [`ENGINE_STACK`]: it takes the book's changes one at a time and ends with the
/// book. A thread of its own per call cost milliseconds under a background QoS, more than an edit; one per book also
/// keeps books apart — one book's long recalculation does not hold up another's, a panic in one touches no other.
struct Engine {
    queue: Option<std::sync::mpsc::Sender<Job>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Engine {
    fn start() -> Result<Engine, String> {
        let (queue, jobs) = std::sync::mpsc::channel::<Job>();
        let thread = std::thread::Builder::new()
            .name("zeyt-sheet-calc".into())
            .stack_size(ENGINE_STACK)
            .spawn(move || {
                ON_ENGINE.with(|on| on.set(true));
                for job in jobs {
                    job();
                }
            })
            .map_err(|e| format!("engine thread: {e}"))?;
        Ok(Engine { queue: Some(queue), thread: Some(thread) })
    }

    /// Runs `work` on the thread at the caller's QoS (a person's typing stays `userInitiated`, a background sync stays
    /// background) and waits for it. On an engine thread, runs it in place. A panic of `work` is caught there and comes
    /// back as an error; the thread lives on.
    fn run<R: Send + 'static>(&self, work: impl FnOnce() -> R + Send + 'static) -> Result<R, String> {
        if ON_ENGINE.with(std::cell::Cell::get) {
            return Ok(work());
        }
        let qos = zeyt_thread_qos::Qos::current();
        let (send, reply) = std::sync::mpsc::sync_channel(1);
        let job: Job = Box::new(move || {
            qos.set_current();
            let _ = send.send(std::panic::catch_unwind(std::panic::AssertUnwindSafe(work)));
        });
        let gone = || "engine thread: gone".to_string();
        self.queue.as_ref().ok_or_else(gone)?.send(job).map_err(|_| gone())?;
        match reply.recv() {
            Ok(Ok(done)) => Ok(done),
            Ok(Err(panic)) => {
                let what = panic
                    .downcast_ref::<&str>()
                    .map(|s| s.to_string())
                    .or_else(|| panic.downcast_ref::<String>().cloned())
                    .unwrap_or_default();
                Err(format!("engine: a panic ({what}); the book is lost"))
            }
            Err(_) => Err(gone()),
        }
    }
}

impl Drop for Engine {
    /// The queue closes, the thread finishes its loop and ends; the book waits for it.
    fn drop(&mut self) {
        drop(self.queue.take());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// A book by ids over one engine model: sheet `i` of the book is sheet `i` of the engine.
///
/// A reference to a cell of the same sheet is `{row|column}`, of another sheet `{sheet!row|column}`; a range is two
/// references joined by `:` (`{s2!r1|c1}:{r9|c1}`: the second end is on the first one's sheet). A reference to a deleted
/// sheet is `#REF!`.
///
/// Parsing and evaluation never run on the caller's stack: every change goes to the book's own engine thread
/// ([`ENGINE_STACK`], the caller's QoS) and back; reads run in place. The thread ends when the book is dropped. A book
/// whose change panicked in the engine is lost: changes to it are errors from then on, and it reads as empty.
pub struct IdBook {
    book: Option<Box<Book>>,
    engine: Option<Engine>,
}

impl std::fmt::Debug for IdBook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.here().fmt(f)
    }
}

/// What a lost book reads as.
fn lost_book() -> &'static Book {
    static LOST: std::sync::OnceLock<Book> = std::sync::OnceLock::new();
    LOST.get_or_init(|| {
        let model = Model::new_empty("lost", "en", "UTC", "en").expect("an empty model");
        Book { model, sheets: Vec::new(), inputs: HashMap::new(), shown: HashMap::new(), refused: Default::default(), changed: Changed::All }
    })
}

/// The error of every change of a lost book; the first one, of the change that panicked, starts with `engine: a panic`.
pub const LOST: &str = "the book was lost to a panic of the engine";

impl IdBook {
    pub(crate) fn here(&self) -> &Book {
        match self.book.as_deref() {
            Some(book) => book,
            None => lost_book(),
        }
    }

    /// Runs a change of the book on its engine thread, started if it has none (a book from `from_model`, or after the
    /// thread was gone). The book goes there and comes back; if the change panics, it does not come back.
    fn change<R: Send + 'static>(
        &mut self,
        work: impl FnOnce(&mut Book) -> Result<R, String> + Send + 'static,
    ) -> Result<R, String> {
        let mut book = self.book.take().ok_or(LOST)?;
        if self.engine.is_none() {
            match Engine::start() {
                Ok(engine) => self.engine = Some(engine),
                Err(e) => {
                    self.book = Some(book);
                    return Err(e);
                }
            }
        }
        let engine = self.engine.as_ref().ok_or(LOST)?;
        let ran = engine.run(move || {
            let done = work(&mut book);
            (book, done)
        });
        match ran {
            Ok((book, done)) => {
                self.book = Some(book);
                done
            }
            Err(e) => {
                // The book is lost; a thread that is gone is started again by the next call (and refused, as lost).
                self.engine = None;
                Err(e)
            }
        }
    }

    /// Opens a book: its sheets (at least one) and every cell's input by ids. Evaluates it in full.
    pub fn open(sheets: Vec<SheetSpec>, cells: Vec<(CellId, String)>) -> Result<Self, String> {
        let engine = Engine::start()?;
        let book = engine.run(move || Book::open_here(sheets, cells))??;
        Ok(IdBook { book: Some(Box::new(book)), engine: Some(engine) })
    }

    /// A book by ids over a model made elsewhere — an imported `.xlsx` (`ironcalc::import`): it keeps the model, its
    /// styles and formats, gives every sheet, used row and used column an id from `new_id`, and keeps every input by
    /// ids. Evaluates it in full. Runs on a thread of its own ([`on_engine_stack`]), as `new_id` may borrow; the book's
    /// engine thread starts with its first change.
    pub fn from_model(model: Model<'static>, new_id: impl FnMut(IdKind) -> String + Send) -> Result<Self, String> {
        Self::from_model_sized(model, (crate::guard::ROWS_MOST, crate::guard::COLUMNS_MOST), new_id)
    }

    /// [`IdBook::from_model`] for a caller whose sheets have a size of their own: a sheet gets ids as far as a
    /// formula reads it (`=SUM(B2:B100)` over twenty rows of data), up to `sheet_most` (rows, columns) and no
    /// further. A reference past that is an error, as one outside the sheet is to [`IdBook::from_a1`].
    pub fn from_model_sized(
        model: Model<'static>,
        sheet_most: (usize, usize),
        new_id: impl FnMut(IdKind) -> String + Send,
    ) -> Result<Self, String> {
        let book = on_engine_stack(move || Book::from_model_here(model, sheet_most, new_id))??;
        Ok(IdBook { book: Some(Box::new(book)), engine: None })
    }

    /// Sets the input of cells, written with ids, and recalculates what they reach.
    pub fn set(&mut self, edits: &[(CellId, &str)]) -> Result<Recalculated, String> {
        let edits: Vec<(CellId, String)> = edits.iter().map(|(cell, input)| (cell.clone(), (*input).to_string())).collect();
        self.change(move |book| {
            let edits: Vec<(CellId, &str)> = edits.iter().map(|(cell, input)| (cell.clone(), input.as_str())).collect();
            book.set_here(&edits)
        })
    }

    /// Inserts the row `id` before position `index` (0-based; the end if past it) of a sheet.
    pub fn insert_row(&mut self, sheet: &str, index: usize, id: &str) -> Result<Recalculated, String> {
        let (sheet, id) = (sheet.to_string(), id.to_string());
        self.change(move |book| book.insert_row_here(&sheet, index, &id))
    }

    /// Deletes the row `id` of a sheet: its cells go, references to it become `#REF!`, ranges ending on it shrink.
    /// Returns its tombstone, for the document.
    pub fn delete_row(&mut self, sheet: &str, id: &str) -> Result<Tomb, String> {
        let (sheet, id) = (sheet.to_string(), id.to_string());
        self.change(move |book| book.delete_row_here(&sheet, &id))
    }

    /// Inserts the column `id` before position `index` (0-based; the end if past it) of a sheet.
    pub fn insert_column(&mut self, sheet: &str, index: usize, id: &str) -> Result<Recalculated, String> {
        let (sheet, id) = (sheet.to_string(), id.to_string());
        self.change(move |book| book.insert_column_here(&sheet, index, &id))
    }

    /// Deletes the column `id` of a sheet, as `delete_row` does a row.
    pub fn delete_column(&mut self, sheet: &str, id: &str) -> Result<Tomb, String> {
        let (sheet, id) = (sheet.to_string(), id.to_string());
        self.change(move |book| book.delete_column_here(&sheet, &id))
    }

    /// Adds a sheet before position `index` (0-based; the end if past it).
    pub fn add_sheet(&mut self, index: usize, spec: SheetSpec) -> Result<Recalculated, String> {
        self.change(move |book| book.add_sheet_here(index, spec))
    }

    /// Renames a sheet; formulas that name it follow.
    pub fn rename_sheet(&mut self, sheet: &str, name: &str) -> Result<Recalculated, String> {
        let (sheet, name) = (sheet.to_string(), name.to_string());
        self.change(move |book| book.rename_sheet_here(&sheet, &name))
    }

    /// Deletes a sheet; references to it become `#REF!`.
    pub fn delete_sheet(&mut self, sheet: &str) -> Result<Recalculated, String> {
        let sheet = sheet.to_string();
        self.change(move |book| book.delete_sheet_here(&sheet))
    }

    /// Moves the row `id` of a sheet to position `index` (0-based, in the order without it): sorting by moving rows.
    /// References by ids follow their cells; a range covers what lies between its ends in the new order. The engine
    /// moves the cells with their styles; every formula is then written again from its ids, and the book evaluated.
    pub fn move_row(&mut self, sheet: &str, id: &str, index: usize) -> Result<Recalculated, String> {
        let (sheet, id) = (sheet.to_string(), id.to_string());
        self.change(move |book| book.move_row_here(&sheet, &id, index))
    }

    /// Puts the rows of a sheet in a new order (all its row ids, each once): a sort, as moves of single rows.
    pub fn reorder_rows(&mut self, sheet: &str, order: &[String]) -> Result<Recalculated, String> {
        let (sheet, order) = (sheet.to_string(), order.to_vec());
        self.change(move |book| book.reorder_rows_here(&sheet, &order))
    }

    /// Whether a change panicked in the engine and took the book with it: the screen says so (`book_failed`) and
    /// offers to open the document again from its last checked state — a new book from the model.
    pub fn lost(&self) -> bool {
        self.book.is_none()
    }

    /// Which cells show another value after the last change.
    pub fn changed(&self) -> &Changed {
        self.here().changed()
    }

    /// Whether the last recalculation ran out of work: the screen says «Пересчёт остановлен: слишком сложная формула»;
    /// the formulas it stopped on show #CALC!.
    pub fn out_of_work(&self) -> bool {
        self.here().out_of_work()
    }

    /// The work a recalculation may do ([`crate::guard::WORK_MOST`] by default).
    pub fn set_work_budget(&mut self, budget: u64) {
        if let Some(book) = self.book.as_deref_mut() {
            book.set_work_budget(budget);
        }
    }

    /// The value of a cell as it is shown (with its number format).
    pub fn value(&self, cell: &CellId) -> Result<String, String> {
        self.here().value(cell)
    }

    /// The value of a cell before formatting.
    pub fn raw_value(&self, cell: &CellId) -> Result<Raw, String> {
        self.here().raw_value(cell)
    }

    /// Sets a cell's number format (Excel's codes: `0.00`, `#,##0`, `dd.mm.yyyy`…); its shown value follows.
    pub fn set_number_format(&mut self, cell: &CellId, code: &str) -> Result<(), String> {
        self.book.as_deref_mut().ok_or(LOST)?.set_number_format(cell, code)
    }

    /// The input of a cell as the engine holds it now (A1), for the formula bar and tests.
    pub fn engine_input(&self, cell: &CellId) -> Result<String, String> {
        // The engine writes a formula back by recursion, a frame for every operator and bracket nested in it. One
        // with more than a few of them is written on a thread with the engine's stack ([`on_engine_stack`]), not on
        // whatever thread the screen reads from: at the bounds of a formula that is megabytes.
        let nested = |input: &str| input.chars().filter(|c| "+-*/^&=<>%(".contains(*c)).count();
        if self.here().input(cell).is_some_and(|input| nested(input) > WRITTEN_IN_PLACE_MOST) {
            return on_engine_stack(|| self.here().engine_input(cell))?;
        }
        self.here().engine_input(cell)
    }

    /// The input of a cell as written, by ids.
    pub fn input(&self, cell: &CellId) -> Option<&str> {
        self.here().input(cell)
    }

    /// The links of a sheet the platforms may open, by cell: a cell's own link or one a formula made (HYPERLINK), to
    /// the web or mail only ([`crate::guard::safe_link`]); a link to a place in the book as its location (`Лист!A30`).
    /// Anything else (a file, a script, another program) is left out.
    pub fn links(&self, sheet: &str) -> Result<Vec<(CellId, BookLink)>, String> {
        self.here().links(sheet)
    }

    /// The engine model, always in A1 at the current positions: what an export writes (`save_xlsx_to_writer`).
    pub fn model(&self) -> &Model<'static> {
        self.here().model()
    }

    /// What a person typed in a cell of `sheet`, with A1 references (`=SUM(B2:B9)+'Лист 2'!A1`), written by ids at
    /// the current positions: the form the document keeps. The engine's own lexer finds the references, so text in
    /// quotes, names and functions stay as typed. `$` stays, as `{$row|$column}`: it matters when a formula is copied
    /// ([`IdBook::shift`]).
    /// A whole column or row (`B:B`) becomes the range from the sheet's first to its last row (or column) now.
    /// A reference outside the sheet's rows and columns, or to a sheet the book does not have, is an error.
    pub fn from_a1(&self, sheet: &str, input: &str) -> Result<String, String> {
        self.here().ids_of_a1(sheet, input)
    }

    /// A formula by ids as it is when copied from cell `from` to cell `to` of `sheet` (fill down or right, paste):
    /// every part without `$` moves by the distance between the two cells in the sheet's current order, on whatever
    /// sheet it points to; parts with `$` stay. A reference moved off the sheet is `#REF!`, as in Excel.
    pub fn shift(&self, sheet: &str, input: &str, from: (&str, &str), to: (&str, &str)) -> Result<String, String> {
        self.here().shift(sheet, input, from, to)
    }
}

/// A link the platforms may open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BookLink {
    /// To the web or mail.
    Web(String),
    /// To a place in the book (`Лист!A30` or a name).
    InBook(String),
}

/// What `from_model` asks a new id for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdKind {
    /// A sheet.
    Sheet,
    /// A row.
    Row,
    /// A column.
    Column,
}

/// The rows and columns of the sheets (`sizes`, by engine index) grown to what the formula `input` of sheet `here`
/// reads, up to `most` (rows, columns) a sheet. A whole column or row reads to the engine's last row or column and
/// grows nothing (`a1_to_ids` gives it the sheet's last id); a sheet the book does not have is `a1_to_ids`' to refuse.
fn reach_of_a1(model: &Model<'_>, here: u32, input: &str, most: (usize, usize), sizes: &mut [(i32, i32)]) -> Result<(), String> {
    use ironcalc_base::expressions::lexer::{Lexer, LexerMode};
    use ironcalc_base::expressions::token::TokenType;
    let Some(body) = input.strip_prefix('=') else { return Ok(()) };
    let locale = ironcalc_base::locale::get_locale("en")?;
    let language = ironcalc_base::language::get_language("en")?;
    let mut lexer = Lexer::new(body, LexerMode::A1, locale, language);
    let mut reach = |sheet: &Option<String>, row: i32, column: i32| {
        let index = match sheet {
            None => Some(here as usize),
            Some(name) => model.workbook.worksheets.iter().position(|w| w.name.to_uppercase() == name.to_uppercase()),
        };
        let Some(index) = index else { return };
        let Some((rows, columns)) = sizes.get_mut(index) else { return };
        if row < WHOLE_COLUMN_FROM && usize::try_from(row).is_ok_and(|row| row <= most.0) {
            *rows = (*rows).max(row);
        }
        if column < WHOLE_ROW_FROM && usize::try_from(column).is_ok_and(|column| column <= most.1) {
            *columns = (*columns).max(column);
        }
    };
    loop {
        match lexer.next_token() {
            TokenType::EOF | TokenType::Illegal(_) => return Ok(()),
            TokenType::Reference { sheet, row, column, .. } => reach(&sheet, row, column),
            TokenType::Range { sheet, left, right } => {
                reach(&sheet, left.row, left.column);
                reach(&sheet, right.row, right.column);
            }
            _ => {}
        }
    }
}

/// A row from which a reference is the end of a whole column, and a column from which it is the end of a whole row:
/// the sheet's last id stands for it.
const WHOLE_COLUMN_FROM: i32 = 1_000_000;
/// See [`WHOLE_COLUMN_FROM`].
const WHOLE_ROW_FROM: i32 = 16_000;

/// `from_a1` over a model and the sheets' ids.
fn a1_to_ids(model: &Model<'_>, sheets: &[SheetIds], here: u32, input: &str) -> Result<String, String> {
    use ironcalc_base::expressions::lexer::{Lexer, LexerMode};
    use ironcalc_base::expressions::token::TokenType;
    if !input.starts_with('=') {
        return Ok(input.to_string());
    }
    let chars: Vec<char> = input.chars().collect();
    let body: String = chars[1..].iter().collect();
    let locale = ironcalc_base::locale::get_locale("en")?;
    let language = ironcalc_base::language::get_language("en")?;
    let mut lexer = Lexer::new(&body, LexerMode::A1, locale, language);
    let sheet_of = |name: &Option<String>| -> Result<u32, String> {
        match name {
            None => Ok(here),
            Some(name) => model
                .workbook
                .worksheets
                .iter()
                .position(|w| w.name.to_uppercase() == name.to_uppercase())
                .map(|i| i as u32)
                .ok_or_else(|| format!("no sheet named {name}")),
        }
    };
    let id_of = |sheet: u32, row: i32, column: i32| -> Result<(String, String), String> {
        let ids = &sheets[sheet as usize];
        let clamp = |n: i32, len: usize| (n as usize).clamp(1, len.max(1));
        // A whole column or row reaches to the engine's last row or column: the sheet's last id stands for it.
        let row = if row > ids.rows.order.len() as i32 && row >= WHOLE_COLUMN_FROM { clamp(row, ids.rows.order.len()) as i32 } else { row };
        let column = if column > ids.columns.order.len() as i32 && column >= WHOLE_ROW_FROM { clamp(column, ids.columns.order.len()) as i32 } else { column };
        match (ids.rows.order.get((row - 1) as usize), ids.columns.order.get((column - 1) as usize)) {
            (Some(r), Some(c)) if row >= 1 && column >= 1 => Ok((r.clone(), c.clone())),
            _ => Err(format!("{}{} is outside the sheet", letters(column), row)),
        }
    };
    let written = |sheet: u32, (row, column): (String, String), absolute_row: bool, absolute_column: bool, with_sheet: bool| {
        let r = Ref { sheet: None, row: &row, column: &column, absolute_row, absolute_column };
        if sheet == here || !with_sheet { r.write(None, &row, &column) } else { r.write(Some(&sheets[sheet as usize].id), &row, &column) }
    };
    let mut out = String::from("=");
    let mut copied = 0usize;
    loop {
        let before = lexer.get_position() as usize;
        let token = lexer.next_token();
        let after = lexer.get_position() as usize;
        let start = before + chars[1 + before..1 + after.max(before)].iter().take_while(|c| c.is_whitespace()).count();
        let replacement = match token {
            TokenType::EOF => break,
            TokenType::Illegal(error) => return Err(format!("{error:?}")),
            TokenType::Reference { sheet, row, column, absolute_row, absolute_column } => {
                let s = sheet_of(&sheet)?;
                Some(written(s, id_of(s, row, column)?, absolute_row, absolute_column, true))
            }
            TokenType::Range { sheet, left, right } => {
                let s = sheet_of(&sheet)?;
                let (a, b) = (id_of(s, left.row, left.column)?, id_of(s, right.row, right.column)?);
                Some(format!(
                    "{}:{}",
                    written(s, a, left.absolute_row, left.absolute_column, true),
                    written(s, b, right.absolute_row, right.absolute_column, false)
                ))
            }
            _ => None,
        };
        if let Some(replacement) = replacement {
            out.extend(&chars[1 + copied..1 + start]);
            out.push_str(&replacement);
            copied = after;
        }
    }
    out.extend(&chars[1 + copied..]);
    Ok(out)
}

/// One sheet by ids: a book of one sheet, for callers that need no more.
pub struct IdSheet {
    book: IdBook,
}

impl std::fmt::Debug for IdSheet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.book.fmt(f)
    }
}

const ONLY: &str = "sheet";

impl IdSheet {
    /// A sheet with these rows and columns, in order, and nothing in its cells.
    pub fn new(rows: Vec<String>, columns: Vec<String>) -> Result<Self, String> {
        let spec = SheetSpec { id: ONLY.into(), name: "Sheet1".into(), rows, columns, ..SheetSpec::default() };
        Ok(IdSheet { book: IdBook::open(vec![spec], Vec::new())? })
    }

    fn cell(row: &str, column: &str) -> CellId {
        CellId::new(ONLY, row, column)
    }

    /// The input with every `{row|column}` written as A1 at the current positions.
    pub fn to_a1(&self, input: &str) -> String {
        self.book.here().to_a1(0, input)
    }

    /// Sets the input of cells, written with ids, and recalculates what they reach.
    pub fn set(&mut self, edits: &[(&str, &str, &str)]) -> Result<Recalculated, String> {
        let edits: Vec<(CellId, &str)> = edits.iter().map(|&(r, c, input)| (Self::cell(r, c), input)).collect();
        self.book.set(&edits)
    }

    /// The value of a cell as the sheet shows it.
    pub fn value(&self, row: &str, column: &str) -> Result<String, String> {
        self.book.value(&Self::cell(row, column))
    }

    /// The input of a cell as the engine holds it now (A1).
    pub fn engine_input(&self, row: &str, column: &str) -> Result<String, String> {
        self.book.engine_input(&Self::cell(row, column))
    }

    /// Inserts the row `id` before position `index`.
    pub fn insert_row(&mut self, index: usize, id: &str) -> Result<Recalculated, String> {
        self.book.insert_row(ONLY, index, id)
    }

    /// Deletes the row `id`.
    pub fn delete_row(&mut self, id: &str) -> Result<Tomb, String> {
        self.book.delete_row(ONLY, id)
    }

    /// Inserts the column `id` before position `index`.
    pub fn insert_column(&mut self, index: usize, id: &str) -> Result<Recalculated, String> {
        self.book.insert_column(ONLY, index, id)
    }

    /// Deletes the column `id`.
    pub fn delete_column(&mut self, id: &str) -> Result<Tomb, String> {
        self.book.delete_column(ONLY, id)
    }

    /// The engine.
    pub fn engine(&self) -> &Model<'static> {
        self.book.model()
    }

    /// The book underneath.
    pub fn book(&self) -> &IdBook {
        &self.book
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn ids(prefix: &str, n: usize) -> Vec<String> {
        (0..n).map(|i| format!("{prefix}{i}")).collect()
    }

    /// Rows r0..r9 holding 1, 2, …, 10 in column c0, and `total` in c1 of row r0.
    fn ten(total: &str) -> IdSheet {
        let mut sheet = IdSheet::new(ids("r", 10), ids("c", 4)).unwrap();
        let values: Vec<(String, String)> = (0..10).map(|i| (format!("r{i}"), format!("{}", i + 1))).collect();
        let edits: Vec<(&str, &str, &str)> = values.iter().map(|(r, v)| (r.as_str(), "c0", v.as_str())).collect();
        sheet.set(&edits).unwrap();
        sheet.set(&[("r0", "c1", total)]).unwrap();
        sheet
    }

    #[test]
    fn formulas_by_id_survive_inserted_rows_and_recalculate_incrementally() {
        let mut sheet = IdSheet::new(ids("r", 4), ids("c", 3)).unwrap();
        sheet.set(&[("r0", "c0", "2"), ("r1", "c0", "3"), ("r2", "c0", "5")]).unwrap();
        sheet.set(&[("r3", "c0", "=SUM({r0|c0}:{r2|c0})"), ("r0", "c1", "={r2|c0}*10")]).unwrap();
        assert_eq!(sheet.value("r3", "c0").unwrap(), "10");
        assert_eq!(sheet.insert_row(0, "new").unwrap(), Recalculated::Full);
        assert_eq!(sheet.engine_input("r3", "c0").unwrap(), "=SUM(A2:A4)");
        assert_eq!(sheet.set(&[("r2", "c0", "7")]).unwrap(), Recalculated::Incremental);
        assert_eq!(sheet.value("r3", "c0").unwrap(), "12");
        assert_eq!(sheet.value("r0", "c1").unwrap(), "70");
        // A row inserted inside the range is inside it, as in Excel.
        sheet.insert_row(2, "mid").unwrap();
        sheet.set(&[("mid", "c0", "100")]).unwrap();
        assert_eq!(sheet.value("r3", "c0").unwrap(), "112");
        // Text in quotes is not a reference; an id that is gone is #REF!.
        assert_eq!(sheet.to_a1("=\"{r0|c0}\"&{r0|c0}"), "=\"{r0|c0}\"&A2");
        assert_eq!(sheet.to_a1("={gone|c0}+1"), "=#REF!+1");
    }

    #[test]
    fn deleting_the_ends_of_a_range_shrinks_it() {
        // The last row of the range.
        let mut sheet = ten("=SUM({r2|c0}:{r5|c0})");
        assert_eq!(sheet.value("r0", "c1").unwrap(), "18");
        sheet.delete_row("r5").unwrap();
        assert_eq!(sheet.engine_input("r0", "c1").unwrap(), "=SUM(A3:A5)");
        assert_eq!(sheet.value("r0", "c1").unwrap(), "12");
        // The first row.
        sheet.delete_row("r2").unwrap();
        assert_eq!(sheet.engine_input("r0", "c1").unwrap(), "=SUM(A3:A4)");
        assert_eq!(sheet.value("r0", "c1").unwrap(), "9");
        // A middle row: the range simply has one row less.
        let mut middle = ten("=SUM({r2|c0}:{r5|c0})");
        middle.delete_row("r3").unwrap();
        assert_eq!(middle.engine_input("r0", "c1").unwrap(), "=SUM(A3:A5)");
        assert_eq!(middle.value("r0", "c1").unwrap(), "14");
        // The ends written the other way round.
        let mut reversed = ten("=SUM({r5|c0}:{r2|c0})");
        reversed.delete_row("r5").unwrap();
        assert_eq!(reversed.value("r0", "c1").unwrap(), "12");
        // The whole range: #REF!.
        let mut whole = ten("=SUM({r3|c0}:{r4|c0})");
        whole.delete_row("r3").unwrap();
        assert_eq!(whole.value("r0", "c1").unwrap(), "5");
        whole.delete_row("r4").unwrap();
        assert_eq!(whole.engine_input("r0", "c1").unwrap(), "=SUM(#REF!)");
        assert_eq!(whole.value("r0", "c1").unwrap(), "#REF!");
        // A single reference to a deleted row.
        let mut single = ten("={r4|c0}*2");
        single.delete_row("r4").unwrap();
        assert_eq!(single.value("r0", "c1").unwrap(), "#REF!");
    }

    #[test]
    fn deleting_the_ends_of_a_range_shrinks_it_across_columns() {
        let mut sheet = IdSheet::new(ids("r", 3), ids("c", 6)).unwrap();
        sheet.set(&[("r0", "c1", "1"), ("r0", "c2", "2"), ("r0", "c3", "4"), ("r0", "c4", "8")]).unwrap();
        sheet.set(&[("r2", "c0", "=SUM({r0|c1}:{r0|c4})")]).unwrap();
        assert_eq!(sheet.value("r2", "c0").unwrap(), "15");
        sheet.delete_column("c4").unwrap();
        assert_eq!(sheet.engine_input("r2", "c0").unwrap(), "=SUM(B1:D1)");
        assert_eq!(sheet.value("r2", "c0").unwrap(), "7");
        sheet.delete_column("c1").unwrap();
        assert_eq!(sheet.value("r2", "c0").unwrap(), "6");
        sheet.delete_column("c2").unwrap();
        sheet.delete_column("c3").unwrap();
        assert_eq!(sheet.value("r2", "c0").unwrap(), "#REF!");
    }

    #[test]
    fn two_replicas_agree_whatever_the_order() {
        // Replica A writes the formula and then deletes rows; replica B deletes first, in another order, then the
        // formula arrives. Both end with the same engine input and value.
        let mut a = ten("=1");
        let mut b = ten("=1");
        let formula = "=SUM({r2|c0}:{r6|c0})+{r8|c0}";
        a.set(&[("r1", "c1", formula)]).unwrap();
        a.delete_row("r6").unwrap();
        a.delete_row("r5").unwrap();
        a.delete_row("r2").unwrap();
        b.delete_row("r2").unwrap();
        b.delete_row("r5").unwrap();
        b.delete_row("r6").unwrap();
        b.set(&[("r1", "c1", formula)]).unwrap();
        assert_eq!(a.engine_input("r1", "c1").unwrap(), b.engine_input("r1", "c1").unwrap());
        assert_eq!(a.value("r1", "c1").unwrap(), b.value("r1", "c1").unwrap());
        // r3 + r4 + r8 = 4 + 5 + 9.
        assert_eq!(a.value("r1", "c1").unwrap(), "18");
        // A concurrent edit of a cell inside the range lands the same on both.
        a.set(&[("r3", "c0", "40")]).unwrap();
        b.set(&[("r3", "c0", "40")]).unwrap();
        assert_eq!(a.value("r1", "c1").unwrap(), "54");
        assert_eq!(b.value("r1", "c1").unwrap(), "54");
    }

    fn spec(id: &str, name: &str, rows: usize, columns: usize) -> SheetSpec {
        SheetSpec { id: id.into(), name: name.into(), rows: ids("r", rows), columns: ids("c", columns), ..SheetSpec::default() }
    }

    fn at(sheet: &str, row: &str, column: &str) -> CellId {
        CellId::new(sheet, row, column)
    }

    #[test]
    fn a_book_reads_across_sheets_by_ids() {
        let mut book = IdBook::open(
            vec![spec("s1", "Итоги", 4, 3), spec("s2", "Данные", 6, 3)],
            vec![(at("s2", "r0", "c0"), "5".into()), (at("s2", "r1", "c0"), "7".into())],
        )
        .unwrap();
        book.set(&[(at("s1", "r0", "c0"), "=SUM({s2!r0|c0}:{r1|c0})*{s2!r1|c0}")]).unwrap();
        assert_eq!(book.engine_input(&at("s1", "r0", "c0")).unwrap(), "=SUM(Данные!A1:A2)*Данные!A2");
        assert_eq!(book.value(&at("s1", "r0", "c0")).unwrap(), "84");
        // What changed: the edited cell and the formula that reads it, nothing else.
        assert_eq!(book.set(&[(at("s2", "r1", "c0"), "8")]).unwrap(), Recalculated::Incremental);
        assert_eq!(book.changed(), &Changed::Cells(vec![at("s1", "r0", "c0"), at("s2", "r1", "c0")]));
        assert_eq!(book.value(&at("s1", "r0", "c0")).unwrap(), "104");
        // The same value again changes nothing that shows.
        book.set(&[(at("s2", "r1", "c0"), "8")]).unwrap();
        assert_eq!(book.changed(), &Changed::Cells(vec![]));
        // Rows inserted on the other sheet: the ids keep the reference.
        book.insert_row("s2", 0, "top").unwrap();
        assert_eq!(book.changed(), &Changed::All);
        assert_eq!(book.engine_input(&at("s1", "r0", "c0")).unwrap(), "=SUM(Данные!A2:A3)*Данные!A3");
        // A rename: the formula follows. A deleted sheet: #REF!.
        book.rename_sheet("s2", "Факты").unwrap();
        assert_eq!(book.engine_input(&at("s1", "r0", "c0")).unwrap(), "=SUM(Факты!A2:A3)*Факты!A3");
        assert_eq!(book.value(&at("s1", "r0", "c0")).unwrap(), "104");
        book.add_sheet(2, spec("s3", "Ещё", 2, 2)).unwrap();
        book.set(&[(at("s3", "r0", "c0"), "={s1!r0|c0}+1")]).unwrap();
        assert_eq!(book.value(&at("s3", "r0", "c0")).unwrap(), "105");
        book.delete_sheet("s2").unwrap();
        assert_eq!(book.value(&at("s1", "r0", "c0")).unwrap(), "#REF!");
        assert_eq!(book.value(&at("s3", "r0", "c0")).unwrap(), "#REF!");
        // A range whose ends name two different sheets is no range.
        book.set(&[(at("s1", "r1", "c0"), "=SUM({s1!r0|c0}:{s3!r1|c0})")]).unwrap();
        assert_eq!(book.value(&at("s1", "r1", "c0")).unwrap(), "#REF!");
    }

    #[test]
    fn raw_values_and_number_formats() {
        let mut book = IdBook::open(vec![spec("s", "S", 3, 3)], vec![]).unwrap();
        book.set(&[
            (at("s", "r0", "c0"), "1234.5"),
            (at("s", "r0", "c1"), "=1/0"),
            (at("s", "r0", "c2"), "текст"),
            (at("s", "r1", "c0"), "=1<2"),
        ])
        .unwrap();
        assert_eq!(book.raw_value(&at("s", "r0", "c0")).unwrap(), Raw::Number(1234.5));
        assert_eq!(book.raw_value(&at("s", "r0", "c1")).unwrap(), Raw::Error("#DIV/0!".into()));
        assert_eq!(book.raw_value(&at("s", "r0", "c2")).unwrap(), Raw::Text("текст".into()));
        assert_eq!(book.raw_value(&at("s", "r1", "c0")).unwrap(), Raw::Boolean(true));
        assert_eq!(book.raw_value(&at("s", "r2", "c2")).unwrap(), Raw::Empty);
        book.set_number_format(&at("s", "r0", "c0"), "#,##0.00").unwrap();
        assert_eq!(book.value(&at("s", "r0", "c0")).unwrap(), "1,234.50");
        assert_eq!(book.changed(), &Changed::Cells(vec![at("s", "r0", "c0")]));
        // A formula does not take the format of what it reads: formats are the model's (IronCalc alone would).
        book.set(&[(at("s", "r2", "c0"), "={r0|c0}")]).unwrap();
        assert_eq!(book.value(&at("s", "r2", "c0")).unwrap(), "1234.5");
    }

    #[test]
    fn tombstones_outlive_the_book() {
        // Delete, keep the tombstones as the document would, open again: the range resolves the same.
        let mut first = ten("=SUM({r2|c0}:{r5|c0})");
        let tomb = first.delete_row("r5").unwrap();
        assert_eq!(tomb, Tomb { id: "r5".into(), before: Some("r4".into()), after: Some("r6".into()) });
        let expected = first.value("r0", "c1").unwrap();
        let rows: Vec<String> = ids("r", 10).into_iter().filter(|r| r != "r5").collect();
        let spec = SheetSpec { id: ONLY.into(), name: "Sheet1".into(), rows, columns: ids("c", 4), row_tombs: vec![tomb], ..SheetSpec::default() };
        let cells: Vec<(CellId, String)> = (0..10)
            .filter(|&i| i != 5)
            .map(|i| (CellId::new(ONLY, &format!("r{i}"), "c0"), format!("{}", i + 1)))
            .chain([(CellId::new(ONLY, "r0", "c1"), "=SUM({r2|c0}:{r5|c0})".to_string())])
            .collect();
        let again = IdBook::open(vec![spec], cells).unwrap();
        assert_eq!(again.value(&CellId::new(ONLY, "r0", "c1")).unwrap(), expected);
        assert_eq!(again.engine_input(&CellId::new(ONLY, "r0", "c1")).unwrap(), "=SUM(A3:A5)");
    }

    #[test]
    fn what_a_person_types_becomes_ids_and_back() {
        let book = IdBook::open(vec![spec("s1", "Итоги", 10, 5), spec("s2", "Лист 2", 10, 5)], vec![]).unwrap();
        let cases = [
            ("=SUM(B2:B4)+'Лист 2'!A1*2", "=SUM({r1|c1}:{r3|c1})+{s2!r0|c0}*2", "=SUM(B2:B4)+'Лист 2'!A1*2"),
            ("=$C$3+c3+C$3+$C3", "={$r2|$c2}+{r2|c2}+{$r2|c2}+{r2|$c2}", "=$C$3+C3+C$3+$C3"),
            ("=SUM($A$1:B2)", "=SUM({$r0|$c0}:{r1|c1})", "=SUM($A$1:B2)"),
            ("=\"A1\"&A1", "=\"A1\"&{r0|c0}", "=\"A1\"&A1"),
            ("=SUM('Лист 2'!A1:B2)", "=SUM({s2!r0|c0}:{r1|c1})", "=SUM('Лист 2'!A1:B2)"),
            ("=  A1 +  B1", "=  {r0|c0} +  {r0|c1}", "=A1+B1"),
            // A whole column: IronCalc marks its rows absolute, as Excel does.
            ("=SUM(A:A)", "=SUM({$r0|c0}:{$r9|c0})", "=SUM(A$1:A$10)"),
            ("42", "42", "42"),
            ("=LOG10(100)+PI()", "=LOG10(100)+PI()", "=LOG10(100)+PI()"),
        ];
        for (typed, by_ids, shown) in cases {
            let ids = book.from_a1("s1", typed).unwrap();
            assert_eq!(ids, by_ids, "{typed}");
            // Back to A1 for the engine; spaces between tokens do not matter.
            assert_eq!(book.here().to_a1(0, &ids).replace(' ', ""), shown.replace(' ', ""), "{typed}");
        }
        assert!(book.from_a1("s1", "=Нет!A1").is_err());
        assert!(book.from_a1("s1", "=Z99").is_err());
        assert!(book.from_a1("s9", "=A1").is_err());
    }

    #[test]
    fn a_book_from_an_engine_model_keeps_its_formats() {
        // What an .xlsx import gives: a model with A1 formulas, two sheets, a number format.
        let mut model = Model::new_empty("import", "en", "UTC", "en").unwrap();
        model.add_sheet("Second").unwrap();
        model.set_user_input(0, 1, 1, "2".into()).unwrap();
        model.set_user_input(0, 2, 1, "3".into()).unwrap();
        model.set_user_input(0, 3, 1, "=SUM(A1:A2)*Second!B2".into()).unwrap();
        model.set_user_input(1, 2, 2, "10".into()).unwrap();
        let mut style = model.get_style_for_cell(0, 3, 1).unwrap();
        style.num_fmt = "0.00".into();
        model.set_cell_style(0, 3, 1, &style).unwrap();
        let mut n = 0;
        let mut book = IdBook::from_model(model, |kind| {
            n += 1;
            format!("{kind:?}{n}")
        })
        .unwrap();
        let sheet = book.here().sheets[0].id.clone();
        let other = book.here().sheets[1].id.clone();
        let (r1, r3) = (book.here().sheets[0].rows.order[0].clone(), book.here().sheets[0].rows.order[2].clone());
        let c1 = book.here().sheets[0].columns.order[0].clone();
        let total = CellId::new(&sheet, &r3, &c1);
        assert_eq!(book.value(&total).unwrap(), "50.00");
        let input = book.input(&total).unwrap().to_string();
        assert!(input.starts_with(&format!("=SUM({{{r1}|{c1}}}:")) && input.contains(&format!("{{{other}!")), "{input}");
        // It lives on as a book by ids: rows inserted, the reference follows; an edit recalculates incrementally.
        book.insert_row(&sheet, 0, "new").unwrap();
        assert_eq!(book.engine_input(&total).unwrap(), "=SUM(A2:A3)*Second!B2");
        assert_eq!(book.set(&[(CellId::new(&sheet, &r1, &c1), "4")]).unwrap(), Recalculated::Incremental);
        assert_eq!(book.value(&total).unwrap(), "70.00");
    }

    #[test]
    fn a_copied_formula_moves_its_relative_parts() {
        let book = IdBook::open(vec![spec("s1", "A", 10, 5), spec("s2", "B", 10, 5)], vec![]).unwrap();
        // =A1+$B$1+'B'!C2, filled one row down and one column right.
        let typed = book.from_a1("s1", "=A1+$B$1+B!C2+SUM(A$1:A1)").unwrap();
        let down = book.shift("s1", &typed, ("r2", "c2"), ("r3", "c3")).unwrap();
        assert_eq!(book.here().to_a1(0, &down), "=B2+$B$1+'B'!D3+SUM(B$1:B2)");
        // Copied up past the first row: what leaves the sheet is #REF!, the rest moves.
        let up = book.shift("s1", &typed, ("r2", "c2"), ("r0", "c2")).unwrap();
        assert_eq!(book.here().to_a1(0, &up), "=#REF!+$B$1+#REF!+SUM(#REF!)");
        // Text is not touched; text without references is the same.
        assert_eq!(book.shift("s1", "=\"{r0|c0}\"&1", ("r0", "c0"), ("r5", "c0")).unwrap(), "=\"{r0|c0}\"&1");
        assert_eq!(book.shift("s1", "42", ("r0", "c0"), ("r5", "c0")).unwrap(), "42");
    }

    #[test]
    fn sorting_moves_rows_with_their_cells_and_references() {
        let mut book = IdBook::open(vec![spec("s", "S", 5, 3)], vec![]).unwrap();
        let cell = |r: &str, c: &str| at("s", r, c);
        book.set(&[(cell("r0", "c0"), "30"), (cell("r1", "c0"), "10"), (cell("r2", "c0"), "20")]).unwrap();
        book.set(&[(cell("r0", "c1"), "={r0|c0}*2"), (cell("r4", "c0"), "=SUM({r0|c0}:{r1|c0})")]).unwrap();
        book.set_number_format(&cell("r1", "c0"), "0.0").unwrap();
        assert_eq!(book.value(&cell("r4", "c0")).unwrap(), "40");
        // Sort ascending by c0: r1 (10), r2 (20), r0 (30), then r3, r4.
        let order: Vec<String> = ["r1", "r2", "r0", "r3", "r4"].iter().map(|s| s.to_string()).collect();
        assert_eq!(book.reorder_rows("s", &order).unwrap(), Recalculated::Full);
        // Cells and formats moved with their rows; the reference by ids follows its cell.
        assert_eq!(book.engine_input(&cell("r0", "c1")).unwrap(), "=A3*2");
        assert_eq!(book.value(&cell("r0", "c1")).unwrap(), "60");
        assert_eq!(book.value(&cell("r1", "c0")).unwrap(), "10.0");
        // The range covers what lies between its ends now: r1..r0 = rows 1..3.
        assert_eq!(book.engine_input(&cell("r4", "c0")).unwrap(), "=SUM(A1:A3)");
        assert_eq!(book.value(&cell("r4", "c0")).unwrap(), "60");
        // One row moved back to the top.
        book.move_row("s", "r0", 0).unwrap();
        assert_eq!(book.engine_input(&cell("r0", "c1")).unwrap(), "=A1*2");
        assert!(book.reorder_rows("s", &["r0".to_string()]).is_err());
    }

    #[test]
    fn untrusted_formulas_stay_inside_the_book() {
        let mut book = IdBook::open(vec![spec("s", "S", 3, 3)], vec![]).unwrap();
        for refused in ["=WEBSERVICE(\"https://x\")", "=[Book.xlsx]Sheet1!A1", &format!("={}", "1+".repeat(5000))] {
            assert!(book.set(&[(at("s", "r0", "c0"), refused)]).is_err(), "{refused}");
            assert!(book.from_a1("s", refused).is_err(), "{refused}");
        }
        // In a book that is opened a refused formula is its cell's trouble: the cell shows an error, the engine never
        // sees the formula, and the rest of the book is calculated.
        let opened = IdBook::open(
            vec![spec("s", "S", 3, 3)],
            vec![(at("s", "r0", "c0"), "=WEBSERVICE(A1)".into()), (at("s", "r1", "c0"), "=1+1".into())],
        )
        .unwrap();
        assert_eq!(opened.value(&at("s", "r0", "c0")).unwrap(), "#ERROR!");
        assert_eq!(opened.raw_value(&at("s", "r0", "c0")).unwrap(), Raw::Error("#ERROR!".into()));
        assert!(opened.engine_input(&at("s", "r0", "c0")).is_err());
        assert_eq!(opened.input(&at("s", "r0", "c0")), None);
        assert_eq!(opened.value(&at("s", "r1", "c0")).unwrap(), "2");
        // Links: only to the web, mail or a place in the book.
        book.set(&[
            (at("s", "r0", "c0"), "=HYPERLINK(\"https://zeyt.org\",\"сайт\")"),
            (at("s", "r1", "c0"), "=HYPERLINK(\"file:///etc/passwd\",\"файл\")"),
            (at("s", "r2", "c0"), "=HYPERLINK(\"javascript:alert(1)\",\"x\")"),
        ])
        .unwrap();
        assert_eq!(book.links("s").unwrap(), vec![(at("s", "r0", "c0"), BookLink::Web("https://zeyt.org".into()))]);
    }

    #[test]
    fn an_imported_model_with_an_outside_formula_is_refused() {
        let mut model = Model::new_empty("import", "en", "UTC", "en").unwrap();
        model.set_user_input(0, 1, 1, "=WEBSERVICE(\"https://x\")".into()).unwrap();
        assert!(IdBook::from_model(model, |_| "id".to_string()).is_err());
    }

    /// The book lives in a replica shared between threads (UniFFI objects): it, and the engine under it, must be
    /// `Send + Sync`.
    /// Where a change of `book` runs, and at what QoS, asked from a thread of class `qos`.
    fn ran_at(book: IdBook, qos: zeyt_thread_qos::Qos) -> (IdBook, std::thread::ThreadId, zeyt_thread_qos::Qos) {
        std::thread::spawn(move || {
            let mut book = book;
            qos.set_current();
            let (thread, class) = book.change(|_| Ok((std::thread::current().id(), zeyt_thread_qos::Qos::current()))).unwrap();
            (book, thread, class)
        })
        .join()
        .unwrap()
    }

    #[test]
    fn a_book_has_its_own_engine_thread_at_the_callers_qos() {
        use zeyt_thread_qos::Qos;
        let book = IdBook::open(vec![spec("s", "S", 3, 3)], vec![]).unwrap();
        let other = IdBook::open(vec![spec("s", "S", 3, 3)], vec![]).unwrap();
        // One thread per book, the same for every change of it, never the caller's.
        assert!(!book.lost());
        let (book, first, typing) = ran_at(book, Qos::USER_INITIATED);
        let (mut book, second, syncing) = ran_at(book, Qos::BACKGROUND);
        let (other, third, _) = ran_at(other, Qos::USER_INITIATED);
        assert_eq!(first, second);
        assert_ne!(first, third);
        assert_ne!(first, std::thread::current().id());
        // The change runs at the class of whoever asked for it.
        if cfg!(target_vendor = "apple") {
            assert_eq!((typing, syncing), (Qos::USER_INITIATED, Qos::BACKGROUND));
        }
        drop(other);
        // Used from another thread, one at a time.
        let book_ = std::thread::spawn(move || {
            book.set(&[(at("s", "r0", "c0"), "2"), (at("s", "r1", "c0"), "={r0|c0}*21")]).unwrap();
            book
        });
        let mut book = book_.join().unwrap();
        assert_eq!(book.value(&at("s", "r1", "c0")).unwrap(), "42");
        // A panic comes back as an error and the book is lost; its thread lives on.
        let err = book.change(|_| -> Result<(), String> { panic!("boom") }).unwrap_err();
        assert!(err.contains("boom"), "{err}");
        assert!(book.lost());
        assert_eq!(book.set(&[(at("s", "r0", "c0"), "3")]).unwrap_err(), LOST);
        assert!(book.value(&at("s", "r0", "c0")).is_err());
        assert!(book.model().workbook.worksheets.len() <= 1);
    }

    #[test]
    fn the_engine_thread_ends_with_the_book_and_outlives_a_panic() {
        std::thread_local! {
            static KEPT: std::cell::RefCell<Option<std::sync::Arc<()>>> = const { std::cell::RefCell::new(None) };
        }
        let engine = Engine::start().unwrap();
        let alive = std::sync::Arc::new(());
        let kept = alive.clone();
        let thread = engine.run(move || {
            KEPT.with(|k| *k.borrow_mut() = Some(kept));
            std::thread::current().id()
        });
        assert!(engine.run(|| panic!("boom")).unwrap_err().contains("boom"));
        assert_eq!(engine.run(|| std::thread::current().id()).unwrap(), thread.unwrap());
        // Work from an engine thread runs in place.
        assert_eq!(engine.run(|| Engine::start().unwrap().run(|| 7).unwrap()).unwrap(), 7);
        assert_eq!(std::sync::Arc::strong_count(&alive), 2);
        // Dropped: the thread ends, and with it what it kept.
        drop(engine);
        assert_eq!(std::sync::Arc::strong_count(&alive), 1);
        // A book's thread ends with the book.
        let book = IdBook::open(vec![spec("s", "S", 3, 3)], vec![]).unwrap();
        let alive = std::sync::Arc::new(());
        let (kept, mut book) = (alive.clone(), book);
        book.change(move |_| {
            KEPT.with(|k| *k.borrow_mut() = Some(kept));
            Ok(())
        })
        .unwrap();
        assert_eq!(std::sync::Arc::strong_count(&alive), 2);
        drop(book);
        assert_eq!(std::sync::Arc::strong_count(&alive), 1);
    }

    #[test]
    fn the_book_can_be_shared_between_threads() {
        fn shared<T: Send + Sync>() {}
        shared::<Model<'static>>();
        shared::<IdBook>();
        shared::<IdSheet>();
    }

    /// Runs `scenario` in a child process of this test binary, on a thread with a 512 KiB stack (a background thread
    /// on iOS), and says whether the process ended normally: a stack overflow ends a process, it is not a panic.
    fn survives(scenario: &str) -> bool {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "ids::tests::hostile_child", "--test-threads=1"])
            .env("ZEYT_HOSTILE", scenario)
            .output()
            .unwrap();
        // A test that was not found passes too: the child must say it ran the one test.
        let said = String::from_utf8_lossy(&output.stdout);
        output.status.success() && said.contains("1 passed")
    }

    /// The child's side of [`survives`]; does nothing when not asked.
    #[test]
    fn hostile_child() {
        let Ok(scenario) = std::env::var("ZEYT_HOSTILE") else { return };
        let small = std::thread::Builder::new().stack_size(512 * 1024).spawn(move || match scenario.as_str() {
            "book" => {
                let mut book = IdBook::open(vec![spec("s", "S", 4, 4)], vec![]).unwrap();
                let cell = at("s", "r0", "c0");
                for refused in [
                    format!("={}1", "-".repeat(8000)),
                    format!("=1{}", "+1".repeat(50_000)),
                    format!("+{}1{}", "(".repeat(100_000), ")".repeat(100_000)),
                    format!("-{}", "-".repeat(8000)),
                ] {
                    assert!(book.set(&[(cell.clone(), &refused)]).is_err());
                }
                // At the bounds: accepted, evaluated on the engine's stack, dropped on this one.
                let long = format!("=1{}", "+1".repeat(crate::guard::OPERATORS_MOST - 1));
                book.set(&[(cell.clone(), &long)]).unwrap();
                assert_eq!(book.value(&cell).unwrap(), crate::guard::OPERATORS_MOST.to_string());
                let deep = format!("={}1{}", "(".repeat(crate::guard::NESTING_MOST), ")".repeat(crate::guard::NESTING_MOST));
                book.set(&[(at("s", "r1", "c0"), &deep)]).unwrap();
                let chain: Vec<(CellId, String)> =
                    (1..4).map(|i| (at("s", &format!("r{i}"), "c1"), format!("{{r{}|c1}}*{}", i - 1, "1+".repeat(300)) + "0")).collect();
                let chain: Vec<(CellId, String)> = chain.into_iter().map(|(c, f)| (c, format!("={f}"))).collect();
                let edits: Vec<(CellId, &str)> = chain.iter().map(|(c, f)| (c.clone(), f.as_str())).collect();
                book.set(&edits).unwrap();
                // The formula bar reads a formula at the bounds back on this stack.
                assert_eq!(book.engine_input(&cell).unwrap(), long);
                assert!(book.engine_input(&at("s", "r1", "c0")).is_ok());
                // A LAMBDA that calls itself, by its name or handed to itself: an error, not the end of the stack.
                let own = at("s", "r2", "c2");
                for endless in ["=LET(f,LAMBDA(x,f(x)),f(1))", "=LAMBDA(f,f(f))(LAMBDA(g,g(g)))"] {
                    book.set(&[(own.clone(), endless)]).unwrap();
                    assert_eq!(book.value(&own).unwrap(), "#CALC!", "{endless}");
                    assert!(!book.out_of_work(), "{endless}");
                }
                // One that calls itself twice at every depth is stopped by the work it does, as any long formula.
                book.set_work_budget(1_000_000);
                for endless in ["=LET(f,LAMBDA(x,f(f(x))),f(1))", "=LET(f,LAMBDA(x,SUM(MAP(SEQUENCE(2),LAMBDA(y,f(y))))),f(1))"] {
                    book.set(&[(own.clone(), endless)]).unwrap();
                    assert_eq!(book.value(&own).unwrap(), "#CALC!", "{endless}");
                }
                book.set_work_budget(crate::guard::WORK_MOST);
                // One that ends is not held back: sixty calls deep.
                book.set(&[(own.clone(), "=LET(f,LAMBDA(n,IF(n<=1,1,n+f(n-1))),f(60))")]).unwrap();
                assert_eq!(book.value(&own).unwrap(), "1830");
                // A size the formula asks for is no size to make room for.
                for (huge, error) in [
                    ("=EXPAND(1,1E15)", "#VALUE!"),
                    ("=EXPAND(1,2,1E15)", "#VALUE!"),
                    ("=WRAPROWS(1,1E15)", "#VALUE!"),
                    ("=WRAPCOLS(1,1E15)", "#VALUE!"),
                    ("=BASE(1,2,1E15)", "#NUM!"),
                ] {
                    book.set(&[(own.clone(), huge)]).unwrap();
                    assert_eq!(book.value(&own).unwrap(), error, "{huge}");
                }
                drop(book);
            }
            "engine" => {
                // The engine alone, with no guard in front: the parser's bounds stop what is too deep.
                let mut model = Model::new_empty("m", "en", "UTC", "en").unwrap();
                model.set_user_input(0, 1, 1, format!("={}1", "-".repeat(8000))).unwrap();
                model.set_user_input(0, 2, 1, format!("=1{}", "+1".repeat(50_000))).unwrap();
                model.set_user_input(0, 3, 1, format!("={}1{}", "(".repeat(100_000), ")".repeat(100_000))).unwrap();
                model.evaluate();
                drop(model);
            }
            "overflow" => {
                // What the check must catch: unbounded recursion ends the process.
                fn down(n: u64) -> u64 {
                    let pad = std::hint::black_box([n; 64]);
                    if n == 0 { 0 } else { down(n - 1) + pad[0] }
                }
                std::hint::black_box(down(10_000_000));
            }
            _ => {}
        });
        assert!(small.unwrap().join().is_ok());
    }

    #[test]
    fn hostile_formulas_do_not_end_the_process() {
        assert!(survives("book"), "the book ended the process");
        assert!(survives("engine"), "the engine alone ended the process");
        // The check itself: a real stack overflow in the child is seen as one.
        assert!(!survives("overflow"));
    }

    #[test]
    fn formulas_with_a_sign_go_the_way_of_formulas() {
        let mut book = IdBook::open(vec![spec("s", "S", 3, 3)], vec![(at("s", "r0", "c0"), "21".into())]).unwrap();
        book.set(&[(at("s", "r1", "c0"), "+{r0|c0}*2")]).unwrap();
        assert_eq!(book.input(&at("s", "r1", "c0")), Some("=+{r0|c0}*2"));
        assert_eq!(book.value(&at("s", "r1", "c0")).unwrap(), "42");
        assert!(book.set(&[(at("s", "r2", "c0"), "+WEBSERVICE(\"https://x\")")]).is_err());
        assert!(book.set(&[(at("s", "r2", "c0"), "-WEBSERVICE(A1)")]).is_err());
        assert_eq!(book.from_a1("s", "-A1").unwrap(), "=-{r0|c0}");
        // A number with a sign is a number.
        book.set(&[(at("s", "r2", "c0"), "-5")]).unwrap();
        assert_eq!(book.input(&at("s", "r2", "c0")), Some("-5"));
        assert_eq!(book.raw_value(&at("s", "r2", "c0")).unwrap(), Raw::Number(-5.0));
    }

    #[test]
    fn a_recalculation_runs_out_of_work_and_says_so() {
        let mut book = IdBook::open(vec![spec("s", "S", 5, 3)], vec![]).unwrap();
        book.set_work_budget(100_000);
        book.set(&[(at("s", "r0", "c1"), "=1+1")]).unwrap();
        // A huge explicit range: past the budget, #CALC!, and the book says the recalculation stopped.
        book.set(&[(at("s", "r1", "c2"), "=COUNTIF(A1:A100000,\">0\")")]).unwrap();
        assert_eq!(book.value(&at("s", "r1", "c2")).unwrap(), "#CALC!");
        assert!(book.out_of_work());
        assert_eq!(book.value(&at("s", "r0", "c1")).unwrap(), "2");
        // Text: REPT and & stop at a cell's 32 767 characters, without growing further.
        book.set_work_budget(crate::guard::WORK_MOST);
        book.set(&[(at("s", "r1", "c2"), "")]).unwrap();
        book.set(&[(at("s", "r2", "c1"), "=REPT(\"a\",1E9)")]).unwrap();
        assert_eq!(book.value(&at("s", "r2", "c1")).unwrap(), "#VALUE!");
        assert!(!book.out_of_work());
        let mut doubling = IdBook::open(vec![spec("d", "D", 40, 1)], vec![(at("d", "r0", "c0"), "x".repeat(1000))]).unwrap();
        let edits: Vec<(CellId, String)> = (1..40).map(|i| (at("d", &format!("r{i}"), "c0"), format!("={{r{}|c0}}&{{r{}|c0}}", i - 1, i - 1))).collect();
        let edits: Vec<(CellId, &str)> = edits.iter().map(|(c, f)| (c.clone(), f.as_str())).collect();
        doubling.set(&edits).unwrap();
        assert_eq!(doubling.value(&at("d", "r39", "c0")).unwrap(), "#VALUE!");
        assert_eq!(doubling.raw_value(&at("d", "r5", "c0")).unwrap(), Raw::Text("x".repeat(32_000)));
    }

    #[test]
    fn an_imported_model_is_bounded_before_ids_are_made() {
        let mut far = Model::new_empty("far", "en", "UTC", "en").unwrap();
        far.set_user_input(0, 1_048_576, 1, "1".into()).unwrap();
        assert!(IdBook::from_model(far, |_| "id".to_string()).is_err());
        // A name as a file may bring it: IronCalc itself would not define it.
        for formula in ["[1]Sheet1!$A$1", "WEBSERVICE(\"https://x\")"] {
            let mut named = Model::new_empty("named", "en", "UTC", "en").unwrap();
            named.workbook.defined_names.push(ironcalc_base::types::DefinedName {
                name: "Outside".into(),
                formula: formula.into(),
                sheet_id: None,
            });
            assert!(IdBook::from_model(named, |_| "id".to_string()).is_err(), "{formula}");
        }
    }

    #[test]
    fn links_people_may_not_open_never_leave_the_book() {
        use ironcalc_base::types::Link;
        // Typed: IronCalc makes ftp://… a link; the book removes it.
        let mut book = IdBook::open(vec![spec("s", "S", 3, 3)], vec![]).unwrap();
        book.set(&[(at("s", "r0", "c0"), "ftp://example.org/file"), (at("s", "r1", "c0"), "https://zeyt.org")]).unwrap();
        assert_eq!(book.model().get_cell_link(0, 1, 1).unwrap(), None);
        assert!(book.model().get_cell_link(0, 2, 1).unwrap().is_some());
        // From a file: a javascript: link is gone before anything exports it.
        let mut model = Model::new_empty("links", "en", "UTC", "en").unwrap();
        model.set_user_input(0, 1, 1, "x".into()).unwrap();
        model.set_cell_link(0, 1, 1, Link::External { target: "javascript:alert(1)".into(), tooltip: None }).unwrap();
        let mut n = 0;
        let imported = IdBook::from_model(model, |_| {
            n += 1;
            format!("i{n}")
        })
        .unwrap();
        assert_eq!(imported.model().get_cell_link(0, 1, 1).unwrap(), None);
    }

    #[test]
    fn after_running_out_of_work_the_next_edit_recalculates_everything() {
        let cells = vec![
            (at("s", "r0", "c0"), "1".to_string()),
            (at("s", "r1", "c1"), "={r0|c0}*2".to_string()),
            (at("s", "r2", "c1"), "={r0|c0}*3".to_string()),
        ];
        let mut book = IdBook::open(vec![spec("s", "S", 4, 3)], cells.clone()).unwrap();
        // A heavy formula that reads A1 too, set while the budget allows it.
        book.set(&[(at("s", "r0", "c2"), "=COUNTIF(A1:A100000,\">0\")+{r0|c0}")]).unwrap();
        assert!(!book.out_of_work());
        // With a small budget, an edit of A1 runs the heavy formula first (by position), it spends the budget, and
        // the two others are never reached: #CALC!.
        book.set_work_budget(100_000);
        assert_eq!(book.set(&[(at("s", "r0", "c0"), "5")]).unwrap(), Recalculated::Incremental);
        assert!(book.out_of_work());
        assert_eq!(book.value(&at("s", "r1", "c1")).unwrap(), "#CALC!");
        assert_eq!(book.value(&at("s", "r2", "c1")).unwrap(), "#CALC!");
        // The heavy formula is removed: the next edit recalculates in full, and nothing is left #CALC!.
        assert_eq!(book.set(&[(at("s", "r0", "c2"), "")]).unwrap(), Recalculated::Full);
        assert!(!book.out_of_work());
        assert_eq!(book.value(&at("s", "r1", "c1")).unwrap(), "10");
        assert_eq!(book.value(&at("s", "r2", "c1")).unwrap(), "15");
        // The same as a book evaluated in full from the start.
        let fresh = IdBook::open(
            vec![spec("s", "S", 4, 3)],
            vec![
                (at("s", "r0", "c0"), "5".to_string()),
                (at("s", "r1", "c1"), "={r0|c0}*2".to_string()),
                (at("s", "r2", "c1"), "={r0|c0}*3".to_string()),
            ],
        )
        .unwrap();
        for (row, column) in [("r0", "c0"), ("r0", "c2"), ("r1", "c1"), ("r2", "c1")] {
            assert_eq!(book.value(&at("s", row, column)).unwrap(), fresh.value(&at("s", row, column)).unwrap());
        }
        // And edits go back to incremental.
        assert_eq!(book.set(&[(at("s", "r0", "c0"), "6")]).unwrap(), Recalculated::Incremental);
        assert_eq!(book.value(&at("s", "r2", "c1")).unwrap(), "18");
    }

    /// The message of the error a formula cell holds: which check refused it.
    fn message(book: &IdBook, cell: &CellId) -> String {
        use ironcalc_base::types::{Cell, FormulaValue};
        let (sheet, row, column) = book.here().position(cell).unwrap();
        match book.model().workbook.worksheets[sheet as usize].cell(row, column).as_deref() {
            Some(Cell::CellFormula { v: FormulaValue::Error { d, .. }, .. }) | Some(Cell::ArrayFormula { v: FormulaValue::Error { d, .. }, .. }) => d.m.clone(),
            other => panic!("not an error: {other:?}"),
        }
    }

    #[test]
    fn an_array_is_bounded_before_it_is_built() {
        let mut book = IdBook::open(vec![spec("s", "S", 4, 4)], vec![]).unwrap();
        let cell = at("s", "r0", "c3");
        // A column against a row is their product: 2100 × 2100 elements are more than an array may have. Each of
        // these gave a number before, from an array of 140 MB and more.
        for product in [
            "=SUM(SEQUENCE(2100)*SEQUENCE(1,2100))",
            "=SUM(--(SEQUENCE(2100)=SEQUENCE(1,2100)))",
            "=SUM(IF(SEQUENCE(2100)>0,SEQUENCE(1,2100),0))",
            "=SUM(IFERROR(SEQUENCE(2100),SEQUENCE(1,2100)))",
            "=SUM(DATE(SEQUENCE(2100),SEQUENCE(1,2100),1))",
            "=SUM(HSTACK(SEQUENCE(2100),SEQUENCE(1,2100)))",
            "=SUM(VSTACK(SEQUENCE(2100),SEQUENCE(1,2100)))",
            "=SUM(EXPAND(1,2100,2100,0))",
        ] {
            book.set(&[(cell.clone(), product)]).unwrap();
            assert_eq!(book.value(&cell).unwrap(), "#VALUE!", "{product}");
            assert_eq!(message(&book, &cell), "Array is too large", "{product}");
        }
        for product in ["=SUM(--(SEQUENCE(2100)&SEQUENCE(1,2100)))", "=SUM(--LEFT(SEQUENCE(2100),SEQUENCE(1,2100)))"] {
            book.set(&[(cell.clone(), product)]).unwrap();
            assert_eq!(book.value(&cell).unwrap(), "#VALUE!", "{product}");
            assert_eq!(message(&book, &cell), "Array is too large", "{product}");
        }
        // The product of two matrices is as large as one is tall and the other wide.
        book.set(&[(cell.clone(), "=SUM(MMULT(SEQUENCE(1100),SEQUENCE(1,1100)))")]).unwrap();
        assert_eq!(book.value(&cell).unwrap(), "#ERROR!");
        // The text of an array, all its elements together: 2200 of 32 000 bytes are more than it may hold.
        for text in ["=SUM(--(REPT(\"1\",32000)&SEQUENCE(2200)))", "=SUM(--REPT(\"1\",SEQUENCE(2200)*0+32000))"] {
            book.set(&[(cell.clone(), text)]).unwrap();
            assert_eq!(book.value(&cell).unwrap(), "#VALUE!", "{text}");
            assert_eq!(message(&book, &cell), "Array is too large", "{text}");
        }
        // Within the bounds arrays work as they did.
        book.set(&[(cell.clone(), "=SUM(SEQUENCE(1000)*SEQUENCE(1,1000))")]).unwrap();
        assert_eq!(book.raw_value(&cell).unwrap(), Raw::Number(250_500_250_000.0));
        book.set(&[(cell.clone(), "=SUM(--(SEQUENCE(100)&SEQUENCE(1,100)))")]).unwrap();
        assert_eq!(book.raw_value(&cell).unwrap(), Raw::Number(51_459_500.0));
        book.set(&[(cell.clone(), "=SUM(MMULT(SEQUENCE(10,3),SEQUENCE(3,10)))")]).unwrap();
        assert_eq!(book.raw_value(&cell).unwrap(), Raw::Number(74_075.0));
        assert!(!book.out_of_work());
    }

    #[test]
    fn a_text_is_measured_before_it_is_built() {
        let mut book = IdBook::open(vec![spec("s", "S", 4, 4)], vec![]).unwrap();
        let cell = at("s", "r0", "c3");
        // Three thousand letters, each replaced by three thousand: nine million, refused by its length alone. Before,
        // the text was built and then found too long.
        book.set(&[(cell.clone(), "=SUBSTITUTE(REPT(\"a\",3000),\"a\",REPT(\"b\",3000))")]).unwrap();
        assert_eq!(book.value(&cell).unwrap(), "#VALUE!");
        assert_ne!(message(&book, &cell), "Text is too long");
        book.set(&[(cell.clone(), "=SUBSTITUTE(\"a-b-c\",\"-\",\"--\")&SUBSTITUTE(\"a-b-c\",\"-\",\"+\",2)")]).unwrap();
        assert_eq!(book.value(&cell).unwrap(), "a--b--ca-b+c");
        // Lengths that are the formula's to choose.
        for (asked, error) in [("=FIXED(1,200)", "#VALUE!"), ("=DOLLAR(1,200)", "#VALUE!"), ("=BASE(1,2,300)", "#NUM!")] {
            book.set(&[(cell.clone(), asked)]).unwrap();
            assert_eq!(book.value(&cell).unwrap(), error, "{asked}");
        }
        book.set(&[(cell.clone(), "=FIXED(1.5,3)&BASE(5,2,8)")]).unwrap();
        assert_eq!(book.value(&cell).unwrap(), "1.50000000101");
        // REGEXREPLACE, one replacement at a time, gives what it gave.
        book.set(&[(cell.clone(), "=REGEXREPLACE(\"a1b22\",\"[0-9]+\",\"<$0>\")&REGEXREPLACE(\"abc\",\"\",\"-\")")]).unwrap();
        assert_eq!(book.value(&cell).unwrap(), "a<1>b<22>-a-b-c-");
        book.set(&[(cell.clone(), "=REGEXREPLACE(REPT(\"a\",3000),\"a\",REPT(\"b\",3000))")]).unwrap();
        assert_eq!(book.value(&cell).unwrap(), "#VALUE!");
    }

    #[test]
    fn a_cell_and_a_formula_hold_the_same_length_of_text() {
        // The longest input is counted in characters, and so is the longest text of a formula: twenty thousand
        // Cyrillic letters are forty thousand bytes, and a formula reads them back.
        let long = "я".repeat(20_000);
        let mut book = IdBook::open(vec![spec("s", "S", 4, 4)], vec![(at("s", "r0", "c0"), long.clone())]).unwrap();
        book.set(&[(at("s", "r1", "c0"), "={r0|c0}"), (at("s", "r2", "c0"), "={r0|c0}&{r0|c0}"), (at("s", "r3", "c0"), "=LEN(REPT(\"я\",30000))")]).unwrap();
        assert_eq!(book.raw_value(&at("s", "r1", "c0")).unwrap(), Raw::Text(long));
        assert_eq!(book.value(&at("s", "r2", "c0")).unwrap(), "#VALUE!");
        assert_eq!(book.value(&at("s", "r3", "c0")).unwrap(), "30000");
    }

    #[test]
    fn work_a_step_does_on_its_own_is_paid_for() {
        let mut book = IdBook::open(vec![spec("s", "S", 4, 4)], vec![]).unwrap();
        let cell = at("s", "r0", "c3");
        let stopped = |book: &mut IdBook, budget: u64, formula: &str| {
            book.set_work_budget(crate::guard::WORK_MOST);
            book.set(&[(cell.clone(), "")]).unwrap();
            book.set_work_budget(budget);
            book.set(&[(cell.clone(), formula)]).unwrap();
            (book.value(&cell).unwrap(), book.out_of_work())
        };
        let out = ("#CALC!".to_string(), true);
        // The days between two dates, one by one: 2.9 million of them.
        assert_eq!(stopped(&mut book, 100_000, "=NETWORKDAYS(1,2958465)"), out);
        assert_eq!(stopped(&mut book, 100_000, "=NETWORKDAYS.INTL(1,2958465)"), out);
        assert_eq!(stopped(&mut book, 100_000, "=WORKDAY(1,2000000)"), out);
        assert!(!stopped(&mut book, 100_000, "=NETWORKDAYS(1,366)").1);
        // A range read as an array: every cell of it, a constant or empty.
        assert_eq!(stopped(&mut book, 100_000, "=SUM(--(A1:A200000=1))"), out);
        assert_eq!(stopped(&mut book, 100_000, "=SUM(MMULT(A1:A200000,1))"), out);
        // A range past the size of an array is refused before a cell of it is read: an error, and no work spent.
        assert_eq!(stopped(&mut book, 100_000, "=SUM(--(A1:E838861=1))"), ("#VALUE!".to_string(), false));
        assert_eq!(stopped(&mut book, 100_000, "=SUM(A1:E838861*1)"), ("#VALUE!".to_string(), false));
        // An array costs its elements: built, and spilled into the sheet.
        assert_eq!(stopped(&mut book, 50_000, "=SUM(SEQUENCE(300,300))"), out);
        assert_eq!(stopped(&mut book, 150_000, "=SEQUENCE(300,300)"), out);
        assert_eq!(stopped(&mut book, 250_000, "=SEQUENCE(300,300)"), ("1".to_string(), false));
        // The multiplications of a product of matrices, and of a determinant.
        assert_eq!(stopped(&mut book, 500_000, "=SUM(MMULT(SEQUENCE(300,300),SEQUENCE(300,300)))"), out);
        assert_eq!(stopped(&mut book, 500_000, "=MDETERM(SEQUENCE(300,300))"), out);
        assert!(!stopped(&mut book, 500_000, "=SUM(MMULT(SEQUENCE(30,30),SEQUENCE(30,30)))").1);
        // Text costs its length.
        assert_eq!(stopped(&mut book, 50_000, "=SUM(LEN(REPT(\"x\",32000)&SEQUENCE(100)))"), out);
    }

    #[test]
    fn one_budget_for_all_the_passes_of_an_evaluation() {
        let mut book = IdBook::open(vec![spec("s", "S", 4, 6)], vec![]).unwrap();
        book.set_work_budget(100_000);
        // A1 reads D2, empty, and 60 000 cells besides; D1 then spills into D2, so the pass starts again with D1
        // first, and A1 runs a second time. Each pass is within the budget, the two together are not.
        book.set(&[(at("s", "r0", "c0"), "=SEQUENCE(2)+{r1|c3}*0+COUNTIF(F1:F60000,\">0\")")]).unwrap();
        assert!(!book.out_of_work());
        book.set(&[(at("s", "r0", "c3"), "=SEQUENCE(3)")]).unwrap();
        assert!(book.out_of_work());
    }

    #[test]
    fn a_formula_of_wide_ranges_runs_on_every_edit_instead_of_filling_the_index() {
        // SUM(A1:AMJ4096) would take 65 536 places of the index of what reads what; a formula may take 4096.
        let mut book = IdBook::open(vec![spec("s", "S", 4100, 1024)], vec![]).unwrap();
        let wide = at("s", "r4097", "c0");
        book.set(&[(wide.clone(), "=IF(1,1,SUM({r0|c0}:{r4095|c1023}))"), (at("s", "r4098", "c0"), "=SUM({r0|c0}:{r9|c3})")]).unwrap();
        assert_eq!(book.engine_input(&wide).unwrap(), "=IF(1,1,SUM(A1:AMJ4096))");
        // An edit outside both ranges: the narrow formula is found by the index and left alone, the wide one runs.
        assert_eq!(book.set(&[(at("s", "r4099", "c1"), "1")]).unwrap(), Recalculated::Incremental);
        assert_eq!(book.model().zeyt_last_incremental_cells(), &[(0, 4098, 1)]);
        assert_eq!(book.value(&wide).unwrap(), "1");
    }

    #[test]
    fn a_model_gets_ids_as_far_as_its_formulas_read() {
        // What an ordinary .xlsx brings: data in B2:B20, and a total over B2:B100.
        let mut model = Model::new_empty("import", "en", "UTC", "en").unwrap();
        model.add_sheet("Second").unwrap();
        for row in 2..=20 {
            model.set_user_input(0, row, 2, "1".into()).unwrap();
        }
        model.set_user_input(0, 1, 4, "=SUM(B2:B100)+Second!C7+SUM(B:B)".into()).unwrap();
        let mut n = 0;
        let new_id = |kind: IdKind| {
            n += 1;
            format!("{kind:?}{n}")
        };
        let book = IdBook::from_model_sized(model, (1000, 100), new_id).unwrap();
        let (first, second) = (&book.here().sheets[0], &book.here().sheets[1]);
        assert_eq!((first.rows.order.len(), first.columns.order.len()), (100, 4));
        assert_eq!((second.rows.order.len(), second.columns.order.len()), (7, 3));
        let total = CellId::new(&first.id, &first.rows.order[0], &first.columns.order[3]);
        assert_eq!(book.value(&total).unwrap(), "38");
        // By ids the whole column is the sheet's first row to its last, the hundredth.
        let (column, other) = (&first.columns.order[1], &second.id);
        let by_ids = format!(
            "=SUM({{{}|{column}}}:{{{}|{column}}})+{{{other}!{}|{}}}+SUM({{${}|{column}}}:{{${}|{column}}})",
            first.rows.order[1], first.rows.order[99], second.rows.order[6], second.columns.order[2], first.rows.order[0], first.rows.order[99]
        );
        assert_eq!(book.input(&total), Some(by_ids.as_str()));
        // Past the size a sheet may have nothing grows, and the reference is refused as before.
        let mut model = Model::new_empty("import", "en", "UTC", "en").unwrap();
        model.set_user_input(0, 1, 1, "=SUM(B2:B2000)".into()).unwrap();
        assert!(IdBook::from_model_sized(model, (1000, 100), |_| "id".to_string()).is_err());
    }
}
