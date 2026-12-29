// SPDX-License-Identifier: Apache-2.0
//! Tables in the text: a U+FFFC with the mark `table = <id>`; under `tables/<id>` the row
//! and column id lists (movable lists) and the cells, keyed `row|col`. Cells are Loro's mergeable maps: two people
//! typing into the same empty cell at once land in one cell. A merged cell keeps the ids of its last row and column, so
//! a row inserted inside a merge joins it; overlapping merges made at once are resolved when drawn, the earlier cell in
//! reading order winning — the same on every replica, without edits.

use crate::model::DocModel;
use crate::utf16;
use crate::view::{self, Run};
use crate::{Mark, ModelError, OBJECT};
use loro::{Container, LoroMap, LoroMovableList, LoroText, LoroValue, TextDelta, ValueOrContainer};
use std::collections::HashMap;

type R<T> = Result<T, ModelError>;

/// Largest table one call creates or grows to (a table is drawn as one attachment; beyond this — Zeyt Tables).
pub const MAX_ROWS: usize = 1000;
pub const MAX_COLS: usize = 64;

/// A cell as drawn: covered cells of a merge are left out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CellView {
    pub row: u32,
    pub col: u32,
    pub row_span: u32,
    pub col_span: u32,
    pub runs: Vec<Run>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableView {
    pub id: String,
    pub rows: u32,
    pub cols: u32,
    pub cells: Vec<CellView>,
}

/// A change of a table's shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TableEdit {
    InsertRow { at: u32 },
    InsertCol { at: u32 },
    DeleteRow { at: u32 },
    DeleteCol { at: u32 },
    /// Merges `[r0, r1] × [c0, c1]`: the top-left cell spans it and takes the others' text (Word, Google Docs).
    Merge { r0: u32, c0: u32, r1: u32, c1: u32 },
    /// Undoes a merge whose top-left cell is (row, col).
    Split { row: u32, col: u32 },
}

fn list(m: &LoroMap, key: &str) -> R<LoroMovableList> {
    match m.get(key) {
        Some(ValueOrContainer::Container(Container::MovableList(l))) => Ok(l),
        _ => Err(ModelError::Invalid("table without row or column list")),
    }
}

fn cells_map(m: &LoroMap) -> R<LoroMap> {
    match m.get("cells") {
        Some(ValueOrContainer::Container(Container::Map(l))) => Ok(l),
        _ => Err(ModelError::Invalid("table without cells")),
    }
}

fn ids(l: &LoroMovableList) -> Vec<String> {
    (0..l.len())
        .filter_map(|i| match l.get(i) {
            Some(ValueOrContainer::Value(LoroValue::String(s))) => Some(s.to_string()),
            _ => None,
        })
        .collect()
}

impl DocModel {
    fn table_map(&self, id: &str) -> R<LoroMap> {
        match self.tables().get(id) {
            Some(ValueOrContainer::Container(Container::Map(m))) => Ok(m),
            _ => Err(ModelError::NoSuchObject(id.into())),
        }
    }

    /// Whether the lists a co-author's record made longer (each with its length now) are within what a table may
    /// have: [`MAX_COLS`] for a table's `cols`, [`MAX_ROWS`] for its `rows` — the model has no other lists. The
    /// calls here keep to them; a record is not a call, and a table of 60 000 × 60 000 from two small records took
    /// gigabytes on every replica that drew it.
    pub(crate) fn table_lists_within_limits(&self, grown: &[(loro::ContainerID, usize)]) -> bool {
        let doc = self.doc();
        grown.iter().all(|(list, len)| {
            // Where the list is: the last step of its path is its key in the table. A list no longer in the document
            // has no path, and is not drawn.
            let Some(path) = doc.get_path_to_container(list) else { return true };
            let cols = matches!(path.last(), Some((_, loro::Index::Key(key))) if key.as_str() == "cols");
            *len <= if cols { MAX_COLS } else { MAX_ROWS }
        })
    }

    /// The numbers of rows and columns, without reading the cells.
    pub(crate) fn table_shape(&self, id: &str) -> Option<(usize, usize)> {
        let t = self.table_map(id).ok()?;
        Some((list(&t, "rows").ok()?.len(), list(&t, "cols").ok()?.len()))
    }

    /// Inserts a table as its own paragraph at a UTF-16 position at the start of a paragraph. Returns its id.
    pub fn insert_table(&self, at: u32, rows: u32, cols: u32) -> R<String> {
        if rows == 0 || cols == 0 || rows as usize > MAX_ROWS || cols as usize > MAX_COLS {
            return Err(ModelError::Invalid("table size"));
        }
        let body = self.body();
        let u = utf16::to_unicode(&body, at)?;
        if u > 0 && body.slice(u - 1, u)? != "\n" {
            return Err(ModelError::Invalid("a table starts a paragraph"));
        }
        let id = self.new_id("t", 0);
        let table = self.tables().insert_container(&id, LoroMap::new())?;
        let row_ids = table.insert_container("rows", LoroMovableList::new())?;
        let col_ids = table.insert_container("cols", LoroMovableList::new())?;
        table.insert_container("cells", LoroMap::new())?;
        for i in 0..rows as usize {
            row_ids.push(self.new_id("r", i))?;
        }
        for i in 0..cols as usize {
            col_ids.push(self.new_id("c", i))?;
        }
        // A table right after an item of a list belongs to it: an attachment of the list.
        let list = if at > 0 { self.runs_in(at - 1, at)?.into_iter().next().and_then(|r| r.attrs.list) } else { None };
        body.insert(u, &format!("{OBJECT}\n"))?;
        body.mark(u..u + 1, view::TABLE, id.as_str())?;
        // The table's own paragraph is plain.
        body.unmark(u + 1..u + 2, view::BLOCK)?;
        body.unmark(u + 1..u + 2, view::DEPTH)?;
        match list {
            Some(l) => body.mark(u + 1..u + 2, view::LIST, l.as_str())?,
            None => body.unmark(u + 1..u + 2, view::LIST)?,
        };
        self.commit();
        Ok(id)
    }

    /// Changes a table's shape.
    pub fn table_edit(&self, id: &str, edit: TableEdit) -> R<()> {
        let t = self.table_map(id)?;
        let rows = list(&t, "rows")?;
        let cols = list(&t, "cols")?;
        match edit {
            TableEdit::InsertRow { at } => {
                if rows.len() >= MAX_ROWS || at as usize > rows.len() {
                    return Err(ModelError::Invalid("row"));
                }
                rows.insert(at as usize, self.new_id("r", 0))?;
            }
            TableEdit::InsertCol { at } => {
                if cols.len() >= MAX_COLS || at as usize > cols.len() {
                    return Err(ModelError::Invalid("column"));
                }
                cols.insert(at as usize, self.new_id("c", 0))?;
            }
            TableEdit::DeleteRow { at } => {
                if rows.len() <= 1 || at as usize >= rows.len() {
                    return Err(ModelError::Invalid("row"));
                }
                rows.delete(at as usize, 1)?;
            }
            TableEdit::DeleteCol { at } => {
                if cols.len() <= 1 || at as usize >= cols.len() {
                    return Err(ModelError::Invalid("column"));
                }
                cols.delete(at as usize, 1)?;
            }
            TableEdit::Merge { r0, c0, r1, c1 } => self.merge(&t, r0, c0, r1, c1)?,
            TableEdit::Split { row, col } => {
                let (r, c) = (ids(&rows), ids(&cols));
                let (Some(r), Some(c)) = (r.get(row as usize), c.get(col as usize)) else {
                    return Err(ModelError::Invalid("cell"));
                };
                if let Some(ValueOrContainer::Container(Container::Map(cell))) = cells_map(&t)?.get(&format!("{r}|{c}")) {
                    cell.delete("row_end")?;
                    cell.delete("col_end")?;
                }
            }
        }
        self.commit();
        Ok(())
    }

    fn merge(&self, t: &LoroMap, r0: u32, c0: u32, r1: u32, c1: u32) -> R<()> {
        let rows = ids(&list(t, "rows")?);
        let cols = ids(&list(t, "cols")?);
        let (r0, c0, r1, c1) = (r0 as usize, c0 as usize, r1 as usize, c1 as usize);
        if r1 >= rows.len() || c1 >= cols.len() || r0 > r1 || c0 > c1 {
            return Err(ModelError::Invalid("merge outside the table"));
        }
        let cells = cells_map(t)?;
        let anchor = cells.ensure_mergeable_map(&format!("{}|{}", rows[r0], cols[c0]))?;
        let anchor_text = anchor.ensure_mergeable_text("text")?;
        for (r, row) in rows.iter().enumerate().take(r1 + 1).skip(r0) {
            for (c, col) in cols.iter().enumerate().take(c1 + 1).skip(c0) {
                if r == r0 && c == c0 {
                    continue;
                }
                let Some(ValueOrContainer::Container(Container::Map(other))) = cells.get(&format!("{row}|{col}")) else { continue };
                let Some(ValueOrContainer::Container(Container::Text(text))) = other.get("text") else { continue };
                if text.len_unicode() == 0 {
                    continue;
                }
                let at = anchor_text.len_unicode();
                let mut moved = vec![TextDelta::Retain { retain: at, attributes: None }];
                if at > 0 {
                    moved.push(TextDelta::Insert { insert: "\n".into(), attributes: None });
                }
                moved.extend(text.to_delta());
                anchor_text.apply_delta(&moved)?;
                text.delete(0, text.len_unicode())?;
            }
        }
        anchor.insert("row_end", rows[r1].as_str())?;
        anchor.insert("col_end", cols[c1].as_str())?;
        Ok(())
    }

    fn cell_text(&self, id: &str, row: u32, col: u32) -> R<LoroText> {
        let t = self.table_map(id)?;
        let rows = ids(&list(&t, "rows")?);
        let cols = ids(&list(&t, "cols")?);
        let (Some(r), Some(c)) = (rows.get(row as usize), cols.get(col as usize)) else {
            return Err(ModelError::NoSuchObject(format!("{id}:{row}:{col}")));
        };
        let cell = cells_map(&t)?.ensure_mergeable_map(&format!("{r}|{c}"))?;
        Ok(cell.ensure_mergeable_text("text")?)
    }

    /// Replaces UTF-16 `[from, to)` of a cell's text. A `\n` in a cell is a line break of the cell.
    pub fn cell_replace(&self, id: &str, row: u32, col: u32, from: u32, to: u32, text: &str) -> R<()> {
        if text.len() > crate::MAX_INSERT {
            return Err(ModelError::TooLarge);
        }
        let cell = self.cell_text(id, row, col)?;
        let (uf, ut) = utf16::range(&cell, from, to)?;
        if ut > uf {
            cell.delete(uf, ut - uf)?;
        }
        // No tables or pictures inside cells.
        let text: String = text.chars().filter(|&c| c != OBJECT).collect();
        if !text.is_empty() {
            cell.insert(uf, &text)?;
        }
        self.commit();
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn cell_set_mark(&self, id: &str, row: u32, col: u32, from: u32, to: u32, mark: &Mark, on: bool) -> R<()> {
        if let (Mark::Link(url), true) = (mark, on)
            && !view::safe_link(url)
        {
            return Err(ModelError::Invalid("link: http, https or mailto, at most 2048 bytes"));
        }
        let cell = self.cell_text(id, row, col)?;
        let (uf, ut) = utf16::range(&cell, from, to)?;
        if ut == uf {
            return Ok(());
        }
        view::apply_mark(&cell, uf, ut, mark, on)?;
        self.commit();
        Ok(())
    }

    /// A table as drawn. `None` if it is gone, or larger than a table may be ([`MAX_ROWS`], [`MAX_COLS`]): no call
    /// here makes one, but a state from elsewhere may hold it, and drawing it takes memory for rows × columns.
    pub fn table(&self, id: &str) -> Option<TableView> {
        let t = self.table_map(id).ok()?;
        let (row_ids, col_ids) = (list(&t, "rows").ok()?, list(&t, "cols").ok()?);
        if row_ids.len() > MAX_ROWS || col_ids.len() > MAX_COLS {
            return None;
        }
        let rows = ids(&row_ids);
        let cols = ids(&col_ids);
        let cells = cells_map(&t).ok()?;
        let row_index: HashMap<&str, usize> = rows.iter().enumerate().map(|(i, r)| (r.as_str(), i)).collect();
        let col_index: HashMap<&str, usize> = cols.iter().enumerate().map(|(i, c)| (c.as_str(), i)).collect();
        let w = cols.len();
        let mut covered = vec![false; rows.len() * w];
        let mut out = Vec::new();
        for (r, row) in rows.iter().enumerate() {
            for (c, col) in cols.iter().enumerate() {
                if covered[r * w + c] {
                    continue;
                }
                let cell = match cells.get(&format!("{row}|{col}")) {
                    Some(ValueOrContainer::Container(Container::Map(m))) => Some(m),
                    _ => None,
                };
                let end = |key: &str, index: &HashMap<&str, usize>, from: usize| -> usize {
                    let Some(m) = &cell else { return from };
                    match m.get(key) {
                        // An end row or column deleted, or moved before the start: the merge collapses.
                        Some(ValueOrContainer::Value(LoroValue::String(s))) => {
                            index.get(s.as_str()).copied().filter(|&e| e >= from).unwrap_or(from)
                        }
                        _ => from,
                    }
                };
                let mut r_end = end("row_end", &row_index, r);
                let mut c_end = end("col_end", &col_index, c);
                let free = |re: usize, ce: usize, covered: &[bool]| (r..=re).all(|rr| (c..=ce).all(|cc| !covered[rr * w + cc]));
                while !free(r_end, c_end, &covered) {
                    if c_end > c {
                        c_end -= 1;
                    } else {
                        r_end -= 1;
                    }
                }
                for rr in r..=r_end {
                    for cc in c..=c_end {
                        covered[rr * w + cc] = true;
                    }
                }
                let runs = match &cell {
                    Some(m) => match m.get("text") {
                        Some(ValueOrContainer::Container(Container::Text(text))) => self.cell_runs(&text),
                        _ => Vec::new(),
                    },
                    None => Vec::new(),
                };
                out.push(CellView {
                    row: r as u32,
                    col: c as u32,
                    row_span: (r_end - r + 1) as u32,
                    col_span: (c_end - c + 1) as u32,
                    runs,
                });
            }
        }
        Some(TableView { id: id.to_string(), rows: rows.len() as u32, cols: w as u32, cells: out })
    }

    fn cell_runs(&self, text: &LoroText) -> Vec<Run> {
        let mut runs = Vec::new();
        let none = |_: &view::Object| false;
        for item in text.to_delta() {
            if let TextDelta::Insert { insert, attributes } = item {
                view::push_run(&mut runs, &insert, view::attrs_from(&attributes.unwrap_or_default(), false, &none));
            }
        }
        runs
    }
}
