// SPDX-License-Identifier: Apache-2.0
//! One open book («Zeyt Tables» T2–T3).

use crate::events::{self, EventState, SheetChange, SheetOrigin};
use crate::personal::{Filter, PersonalView};
use crate::style::{Style, StylePatch};
use crate::{
    Area, CellView, LineView, MAX_COLS, MAX_INPUT, MAX_NAME, MAX_ROWS, MAX_SHEETS, MAX_STYLES,
    MergeView, SheetError, ValueKind, Window,
};
use loro::{
    Container, ExportMode, LoroDoc, LoroMap, LoroMovableList, LoroValue, Subscription, UndoManager,
    ValueOrContainer,
};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use zeyt_doc_model::{Outgoing, StateCheck};
use zeyt_sheet_calc::guard;
use zeyt_sheet_calc::ids::{CellId, IdBook, SheetSpec, Tomb};

type R<T> = Result<T, SheetError>;

pub(crate) const SHEETS: &str = "sheets";
pub(crate) const SHEET: &str = "sheet";
pub(crate) const STYLES: &str = "styles";

pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A sheet as the tab bar shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SheetInfo {
    pub id: String,
    /// The name; two sheets renamed alike at once show «Имя (2)».
    pub name: String,
    pub color: Option<String>,
    pub hidden: bool,
    pub rows: u32,
    pub cols: u32,
    pub frozen_rows: u32,
    pub frozen_cols: u32,
}

/// One open book. All calls are cheap except `state`, `verify`, sorting a large range and `.xlsx`.
pub struct SheetBook {
    doc: RwLock<LoroDoc>,
    peer: u64,
    undo: Mutex<UndoManager>,
    sent: Mutex<u64>,
    pub(crate) events: Arc<Mutex<EventState>>,
    subscription: Mutex<Subscription>,
    personal: Mutex<PersonalView>,
    /// Formulas and values (`calc.rs`); `None` until first needed, or when the book cannot be calculated.
    pub(crate) calc: Mutex<Option<crate::calc::Calc>>,
}

impl std::fmt::Debug for SheetBook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SheetBook")
            .field("peer", &self.peer)
            .finish_non_exhaustive()
    }
}

fn get_map(m: &LoroMap, key: &str) -> Option<LoroMap> {
    match m.get(key) {
        Some(ValueOrContainer::Container(Container::Map(x))) => Some(x),
        _ => None,
    }
}

fn get_list(m: &LoroMap, key: &str) -> Option<LoroMovableList> {
    match m.get(key) {
        Some(ValueOrContainer::Container(Container::MovableList(x))) => Some(x),
        _ => None,
    }
}

pub(crate) fn get_string(m: &LoroMap, key: &str) -> Option<String> {
    match m.get(key) {
        Some(ValueOrContainer::Value(LoroValue::String(s))) => Some(s.to_string()),
        _ => None,
    }
}

pub(crate) fn get_i64(m: &LoroMap, key: &str) -> Option<i64> {
    match m.get(key) {
        Some(ValueOrContainer::Value(LoroValue::I64(v))) => Some(v),
        _ => None,
    }
}

pub(crate) fn get_bool(m: &LoroMap, key: &str) -> bool {
    matches!(
        m.get(key),
        Some(ValueOrContainer::Value(LoroValue::Bool(true)))
    )
}

/// The book's value without empty root containers: a root that was only looked up on one replica is not a difference.
fn canonical(doc: &LoroDoc) -> LoroValue {
    match doc.get_deep_value() {
        LoroValue::Map(m) => {
            let kept: std::collections::HashMap<String, LoroValue> = m
                .iter()
                .filter(|(_, v)| match v {
                    LoroValue::Map(x) => !x.is_empty(),
                    LoroValue::List(x) => !x.is_empty(),
                    _ => true,
                })
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            LoroValue::from(kept)
        }
        other => other,
    }
}

pub(crate) fn ids(l: &LoroMovableList) -> Vec<String> {
    (0..l.len())
        .filter_map(|i| match l.get(i) {
            Some(ValueOrContainer::Value(LoroValue::String(s))) => Some(s.to_string()),
            _ => None,
        })
        .collect()
}

pub(crate) fn cell_key(row: &str, col: &str) -> String {
    format!("{row}|{col}")
}

/// What a cell's input shows while formulas are not computed here yet (`sheet-calc`'s IdBook comes next): the
/// input itself; a number is a number, `TRUE`/`FALSE` a boolean.
pub(crate) fn plain_value(input: &str) -> (String, ValueKind) {
    if input.is_empty() {
        return (String::new(), ValueKind::Empty);
    }
    if input.trim().parse::<f64>().is_ok_and(f64::is_finite) {
        return (input.trim().to_string(), ValueKind::Number);
    }
    match input.to_ascii_uppercase().as_str() {
        "TRUE" | "FALSE" => (input.to_ascii_uppercase(), ValueKind::Boolean),
        _ if input.starts_with('#') && input.ends_with('!') => {
            (input.to_string(), ValueKind::Error)
        }
        _ => (input.to_string(), ValueKind::Text),
    }
}

/// A sheet's containers.
pub(crate) struct Sheet {
    pub(crate) map: LoroMap,
    pub(crate) rows: LoroMovableList,
    pub(crate) cols: LoroMovableList,
    pub(crate) cells: LoroMap,
    pub(crate) style: LoroMap,
    pub(crate) row: LoroMap,
    pub(crate) col: LoroMap,
    pub(crate) merges: LoroMap,
    pub(crate) frozen: LoroMap,
    pub(crate) tombs: LoroMap,
}

impl SheetBook {
    /// A new book with one sheet of `rows` × `cols` named `name` (the platform's string: «Лист 1»).
    pub fn create(peer: u64, name: &str, rows: u32, cols: u32) -> R<Self> {
        let book = Self::wrap(LoroDoc::new(), peer, 0)?;
        // The first sheet is the creator's first edit, before anything can be undone.
        book.add_sheet_inner(name, rows, cols)?;
        book.doc().commit();
        let mut undo = lock(&book.undo);
        *undo = UndoManager::new(&book.doc());
        undo.set_merge_interval(0);
        drop(undo);
        Ok(book)
    }

    /// A replica built from the records alone.
    pub fn join(peer: u64) -> R<Self> {
        Self::wrap(LoroDoc::new(), peer, 0)
    }

    /// Opens a state (a checked snapshot's or the device's local copy).
    pub fn open(state: &[u8], peer: u64) -> R<Self> {
        zeyt_doc_model::check_state_within(state, zeyt_doc_model::MAX_STATE_UNPACKED)?;
        let doc = LoroDoc::from_snapshot(state)?;
        let sent = doc.oplog_vv().get(&peer).copied().unwrap_or(0) as u64;
        let book = Self::wrap(doc, peer, sent)?;
        if !book.within_limits() {
            return Err(SheetError::Limit("book"));
        }
        Ok(book)
    }

    /// A new book whose first content is `state` — «Сохранить копию» or an imported `.xlsx` / `.csv`, written by `peer`
    /// alone: all of it is this peer's not yet sent, so `take_outgoing` hands it out as the creator's first edits. A
    /// state with another peer's edits is refused.
    pub fn create_from(state: &[u8], peer: u64) -> R<Self> {
        zeyt_doc_model::check_state_within(state, zeyt_doc_model::MAX_STATE_UNPACKED)?;
        let doc = LoroDoc::from_snapshot(state)?;
        if doc.oplog_vv().iter().any(|(p, n)| *p != peer && *n > 0) {
            return Err(SheetError::Invalid("a new book's state has another peer's edits"));
        }
        let book = Self::wrap(doc, peer, 0)?;
        if !book.within_limits() {
            return Err(SheetError::Limit("book"));
        }
        Ok(book)
    }

    pub(crate) fn wrap(doc: LoroDoc, peer: u64, sent: u64) -> R<Self> {
        doc.set_peer_id(peer)?;
        let events = Arc::new(Mutex::new(EventState::default()));
        let subscription = events::subscribe(&doc, events.clone());
        let mut undo = UndoManager::new(&doc);
        undo.set_merge_interval(0);
        undo.set_max_undo_steps(1000);
        Ok(SheetBook {
            doc: RwLock::new(doc),
            peer,
            undo: Mutex::new(undo),
            sent: Mutex::new(sent),
            events,
            subscription: Mutex::new(subscription),
            personal: Mutex::new(PersonalView::default()),
            calc: Mutex::new(None),
        })
    }

    #[doc(hidden)]
    pub fn doc(&self) -> LoroDoc {
        self.doc
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub fn peer(&self) -> u64 {
        self.peer
    }

    fn commit(&self) {
        lock(&self.events).origin = SheetOrigin::Local;
        self.doc().commit();
    }

    fn new_id(&self, prefix: &str, index: usize) -> String {
        let next = self.doc().oplog_vv().get(&self.peer).copied().unwrap_or(0);
        format!("{prefix}{:x}.{next:x}.{index:x}", self.peer)
    }

    /// The listed sheets; if everyone deleted every sheet at once, the sheet with the greatest id (the design notes T2).
    fn sheet_ids(&self) -> Vec<String> {
        let doc = self.doc();
        let listed = ids(&doc.get_movable_list(SHEETS));
        if !listed.is_empty() {
            return listed;
        }
        doc.get_map(SHEET)
            .keys()
            .map(|k| k.to_string())
            .max()
            .into_iter()
            .collect()
    }

    pub(crate) fn sheet(&self, id: &str) -> R<Sheet> {
        let map = get_map(&self.doc().get_map(SHEET), id)
            .ok_or_else(|| SheetError::NoSuchSheet(id.into()))?;
        let field = |k: &str| get_map(&map, k).ok_or(SheetError::Invalid("sheet without a part"));
        let list = |k: &str| get_list(&map, k).ok_or(SheetError::Invalid("sheet without an axis"));
        Ok(Sheet {
            rows: list("rows")?,
            cols: list("cols")?,
            cells: field("cells")?,
            style: field("style")?,
            row: field("row")?,
            col: field("col")?,
            merges: field("merges")?,
            frozen: field("frozen")?,
            tombs: field("tombs")?,
            map,
        })
    }

    // --- Sheets ---------------------------------------------------------------------------------------------------

    fn add_sheet_inner(&self, name: &str, rows: u32, cols: u32) -> R<String> {
        if self.sheet_ids().len() >= MAX_SHEETS {
            return Err(SheetError::Limit("sheets"));
        }
        if rows as usize > MAX_ROWS || cols as usize > MAX_COLS || rows == 0 || cols == 0 {
            return Err(SheetError::Limit("sheet size"));
        }
        let (all_rows, all_cols) = self.totals();
        if all_rows + rows as usize > guard::ROWS_MOST
            || all_cols + cols as usize > guard::COLUMNS_MOST
        {
            return Err(SheetError::Limit("book size"));
        }
        let name = clean_name(name)?;
        let doc = self.doc();
        let list = doc.get_movable_list(SHEETS);
        if list.is_empty() {
            // The sheet shown after everyone deleted every sheet comes back to the list first.
            for kept in self.sheet_ids() {
                list.push(kept.as_str())?;
            }
        }
        let id = self.new_id("s", 0);
        let map = doc.get_map(SHEET).insert_container(&id, LoroMap::new())?;
        map.insert("name", name.as_str())?;
        let r = map.insert_container("rows", LoroMovableList::new())?;
        let c = map.insert_container("cols", LoroMovableList::new())?;
        for k in ["cells", "style", "row", "col", "merges", "frozen", "tombs"] {
            map.insert_container(k, LoroMap::new())?;
        }
        for i in 0..rows as usize {
            r.push(self.new_id("r", i))?;
        }
        for i in 0..cols as usize {
            c.push(self.new_id("c", i))?;
        }
        doc.get_movable_list(SHEETS).push(id.as_str())?;
        Ok(id)
    }

    /// Adds a sheet at the end. Returns its id.
    pub fn add_sheet(&self, name: &str, rows: u32, cols: u32) -> R<String> {
        self.alive()?;
        let id = self.add_sheet_inner(name, rows, cols)?;
        self.commit();
        Ok(id)
    }

    pub fn rename_sheet(&self, sheet: &str, name: &str) -> R<()> {
        self.alive()?;
        let s = self.sheet(sheet)?;
        s.map.insert("name", clean_name(name)?.as_str())?;
        self.commit();
        Ok(())
    }

    pub fn set_sheet_color(&self, sheet: &str, color: Option<&str>) -> R<()> {
        self.alive()?;
        let s = self.sheet(sheet)?;
        match color {
            Some(c)
                if c.len() == 7
                    && c.starts_with('#')
                    && c[1..].chars().all(|x| x.is_ascii_hexdigit()) =>
            {
                s.map.insert("color", c)?
            }
            Some(_) => return Err(SheetError::Invalid("colour")),
            None => s.map.delete("color")?,
        }
        self.commit();
        Ok(())
    }

    pub fn set_sheet_hidden(&self, sheet: &str, hidden: bool) -> R<()> {
        self.alive()?;
        let s = self.sheet(sheet)?;
        if hidden
            && self
                .sheets()
                .iter()
                .filter(|x| !x.hidden && x.id != sheet)
                .count()
                == 0
        {
            return Err(SheetError::Invalid("the last visible sheet"));
        }
        s.map.insert("hidden", hidden)?;
        self.commit();
        Ok(())
    }

    /// Deletes a sheet; the last one stays.
    pub fn delete_sheet(&self, sheet: &str) -> R<()> {
        self.alive()?;
        let all = self.sheet_ids();
        if all.len() <= 1 {
            return Err(SheetError::Invalid("the last sheet"));
        }
        let at = all
            .iter()
            .position(|s| s == sheet)
            .ok_or_else(|| SheetError::NoSuchSheet(sheet.into()))?;
        let doc = self.doc();
        // The contents stay: a concurrent deletion of every other sheet must leave one to show.
        doc.get_movable_list(SHEETS).delete(at, 1)?;
        self.commit();
        Ok(())
    }

    /// The sheets in order; names that came out alike after a merge get « (2)», « (3)» in order.
    pub fn sheets(&self) -> Vec<SheetInfo> {
        let mut seen: HashMap<String, u32> = HashMap::new();
        let mut out = Vec::new();
        let mut listed = HashSet::new();
        for id in self.sheet_ids() {
            // A sheet listed twice (two people re-adding at once cannot happen: ids are unique) or without a map
            // (deleted at once with an edit) is skipped.
            if !listed.insert(id.clone()) {
                continue;
            }
            let Ok(s) = self.sheet(&id) else { continue };
            // Names as Excel and IronCalc take them; alike ones get « (2)», « (3)» in order. Alike is what the engine
            // finds alike, which compares names in upper case («ß» and «SS», «i» and «ı»): two names it takes for one
            // would leave the whole book without its formulas.
            let base = get_string(&s.map, "name").unwrap_or_default();
            let mut n = 1;
            let mut name = crate::calc::excel_name(&base, n);
            while seen.contains_key(&name.to_uppercase()) {
                n += 1;
                name = crate::calc::excel_name(&base, n);
            }
            seen.insert(name.to_uppercase(), n);
            let rows = ids(&s.rows);
            let cols = ids(&s.cols);
            let frozen = |key: &str, axis: &[String]| {
                get_string(&s.frozen, key)
                    .and_then(|id| axis.iter().position(|x| *x == id))
                    .map_or(0, |p| p as u32 + 1)
            };
            out.push(SheetInfo {
                frozen_rows: frozen("rows", &rows),
                frozen_cols: frozen("cols", &cols),
                id,
                name,
                color: get_string(&s.map, "color"),
                hidden: get_bool(&s.map, "hidden"),
                rows: rows.len() as u32,
                cols: cols.len() as u32,
            });
        }
        out
    }

    // --- Reading --------------------------------------------------------------------------------------------------

    pub(crate) fn input_of(&self, s: &Sheet, row: &str, col: &str) -> String {
        get_string(&s.cells, &cell_key(row, col)).unwrap_or_default()
    }

    /// The input of a cell as the formula bar shows it.
    /// A formula shows with A1 references at the current positions; other input as typed.
    pub fn input(&self, sheet: &str, row: u32, col: u32) -> R<String> {
        self.alive()?;
        let s = self.sheet(sheet)?;
        let (r, c) = self.ids_at(&s, row, col)?;
        let input = self.input_of(&s, &r, &c);
        if !input.starts_with('=') {
            return Ok(input);
        }
        self.sync_calc();
        let calc = lock(&self.calc);
        Ok(calc
            .as_ref()
            .and_then(|b| b.0.engine_input(&CellId::new(sheet, &r, &c)).ok())
            .unwrap_or(input))
    }

    fn ids_at(&self, s: &Sheet, row: u32, col: u32) -> R<(String, String)> {
        let r = match s.rows.get(row as usize) {
            Some(ValueOrContainer::Value(LoroValue::String(x))) => x.to_string(),
            _ => return Err(SheetError::OutOfRange(row)),
        };
        let c = match s.cols.get(col as usize) {
            Some(ValueOrContainer::Value(LoroValue::String(x))) => x.to_string(),
            _ => return Err(SheetError::OutOfRange(col)),
        };
        Ok((r, c))
    }

    pub fn row_id(&self, sheet: &str, index: u32) -> Option<String> {
        let s = self.sheet(sheet).ok()?;
        match s.rows.get(index as usize) {
            Some(ValueOrContainer::Value(LoroValue::String(x))) => Some(x.to_string()),
            _ => None,
        }
    }

    pub fn row_index(&self, sheet: &str, id: &str) -> Option<u32> {
        let s = self.sheet(sheet).ok()?;
        ids(&s.rows).iter().position(|x| x == id).map(|p| p as u32)
    }

    pub fn col_id(&self, sheet: &str, index: u32) -> Option<String> {
        let s = self.sheet(sheet).ok()?;
        match s.cols.get(index as usize) {
            Some(ValueOrContainer::Value(LoroValue::String(x))) => Some(x.to_string()),
            _ => None,
        }
    }

    pub fn col_index(&self, sheet: &str, id: &str) -> Option<u32> {
        let s = self.sheet(sheet).ok()?;
        ids(&s.cols).iter().position(|x| x == id).map(|p| p as u32)
    }

    /// The cells of a [`SheetChange::Values`] or [`SheetChange::Styles`] at the indices of now, joined into rectangles
    /// ([`crate::rectangles`]) for the grid to redraw; cells whose row or column is gone are left out.
    pub fn areas(&self, sheet: &str, cells: &[(String, String)]) -> Vec<Area> {
        let Ok(s) = self.sheet(sheet) else {
            return Vec::new();
        };
        let index = |l: &LoroMovableList| -> HashMap<String, u32> {
            ids(l).into_iter().enumerate().map(|(i, id)| (id, i as u32)).collect()
        };
        let (rows, cols) = (index(&s.rows), index(&s.cols));
        crate::rectangles(cells.iter().filter_map(|(r, c)| Some((*rows.get(r)?, *cols.get(c)?))).collect())
    }

    /// A style by its key; an unknown key is the default style.
    pub fn style(&self, key: &str) -> Style {
        get_string(&self.doc().get_map(crate::book::STYLES), key)
            .map(|j| Style::parse(&j))
            .unwrap_or_default()
    }

    /// The visible part of a sheet: rows `[row0, row0 + rows)` and columns `[col0, col0 + cols)` by screen index.
    pub fn window(&self, sheet: &str, row0: u32, rows: u32, col0: u32, cols: u32) -> R<Window> {
        self.alive()?;
        let s = self.sheet(sheet)?;
        let all_rows = ids(&s.rows);
        let all_cols = ids(&s.cols);
        self.sync_calc();
        let calc = lock(&self.calc);
        let hidden_by_filter =
            self.filtered_rows(calc.as_ref().map(|c| &c.0), sheet, &s, &all_rows, &all_cols);
        let pick = |axis: &[String],
                    from: u32,
                    n: u32,
                    props: &LoroMap,
                    filtered: &HashSet<String>|
         -> Vec<LineView> {
            axis.iter()
                .enumerate()
                .skip(from as usize)
                .take(n as usize)
                .map(|(i, id)| LineView {
                    index: i as u32,
                    id: id.clone(),
                    size: get_i64(props, &format!("h:{id}")).map_or(0, |v| v.clamp(0, 2000) as u32),
                    hidden: get_bool(props, &format!("x:{id}")) || filtered.contains(id),
                })
                .collect()
        };
        let none = HashSet::new();
        let row_views = pick(&all_rows, row0, rows, &s.row, &hidden_by_filter);
        let col_views = pick(&all_cols, col0, cols, &s.col, &none);
        let mut cells = Vec::new();
        for r in &row_views {
            for c in &col_views {
                let key = cell_key(&r.id, &c.id);
                let input = get_string(&s.cells, &key).unwrap_or_default();
                let style = get_string(&s.style, &key).unwrap_or_default();
                if input.is_empty() && style.is_empty() {
                    continue;
                }
                let crate::calc::Shown { display, kind, .. } = crate::calc::shown(
                    calc.as_ref().map(|c| &c.0),
                    &CellId::new(sheet, &r.id, &c.id),
                    &input,
                );
                cells.push(CellView {
                    row: r.index,
                    col: c.index,
                    error: (kind == ValueKind::Error).then(|| crate::CellError::of(&display)),
                    display,
                    kind,
                    style,
                });
            }
        }
        let merges = self
            .merges_of(&s, &all_rows, &all_cols)
            .into_iter()
            .filter(|a| {
                a.row1 >= row0 && a.row0 < row0 + rows && a.col1 >= col0 && a.col0 < col0 + cols
            })
            .map(|area| MergeView { area })
            .collect();
        Ok(Window {
            rows: row_views,
            cols: col_views,
            cells,
            merges,
        })
    }

    /// Merges in screen indices: those whose ends still exist; overlaps — the earlier in reading order wins.
    pub(crate) fn merges_of(&self, s: &Sheet, rows: &[String], cols: &[String]) -> Vec<Area> {
        let ri: HashMap<&str, u32> = rows
            .iter()
            .enumerate()
            .map(|(i, x)| (x.as_str(), i as u32))
            .collect();
        let ci: HashMap<&str, u32> = cols
            .iter()
            .enumerate()
            .map(|(i, x)| (x.as_str(), i as u32))
            .collect();
        let mut areas = Vec::new();
        s.merges.for_each(|_, v| {
            if let ValueOrContainer::Value(LoroValue::String(text)) = v {
                let p: Vec<&str> = text.split('|').collect();
                if let [r0, c0, r1, c1] = p[..]
                    && let (Some(&r0), Some(&c0), Some(&r1), Some(&c1)) =
                        (ri.get(r0), ci.get(c0), ri.get(r1), ci.get(c1))
                {
                    let (r0, r1) = (r0.min(r1), r0.max(r1));
                    let (c0, c1) = (c0.min(c1), c0.max(c1));
                    if r1 > r0 || c1 > c0 {
                        areas.push(Area {
                            row0: r0,
                            col0: c0,
                            row1: r1,
                            col1: c1,
                        });
                    }
                }
            }
        });
        areas.sort_by_key(|a| (a.row0, a.col0, a.row1, a.col1));
        // The kept areas that reach down to the row of the one looked at, by their first column: `(last column, last
        // row)`. They all cross that row and do not overlap, so their columns do not either, and only the nearest
        // one on the left can overlap the newcomer. One that ended above is dropped when it is met. A sheet may have
        // a hundred thousand merges, and this runs for every window shown: comparing each with all the kept ones
        // was billions of comparisons.
        let mut open: std::collections::BTreeMap<u32, (u32, u32)> = std::collections::BTreeMap::new();
        let mut kept: Vec<Area> = Vec::new();
        for a in areas {
            let overlaps = loop {
                let Some((&col0, &(col1, row1))) = open.range(..=a.col1).next_back() else {
                    break false;
                };
                if row1 < a.row0 {
                    open.remove(&col0);
                    continue;
                }
                break col1 >= a.col0;
            };
            if !overlaps {
                open.insert(a.col0, (a.col1, a.row1));
                kept.push(a);
            }
        }
        kept
    }

    // --- Editing --------------------------------------------------------------------------------------------------

    fn check_input(text: &str) -> R<()> {
        if text.chars().count() > MAX_INPUT {
            return Err(SheetError::Limit("cell input"));
        }
        Ok(())
    }

    /// Sets what a cell holds (empty clears it).
    pub fn set_input(&self, sheet: &str, row: u32, col: u32, text: &str) -> R<()> {
        self.alive()?;
        Self::check_input(text)?;
        let s = self.sheet(sheet)?;
        let (r, c) = self.ids_at(&s, row, col)?;
        let key = cell_key(&r, &c);
        let stored = self.stored(sheet, text)?;
        if stored.is_empty() {
            s.cells.delete(&key)?;
        } else {
            s.cells.insert(&key, stored.as_str())?;
        }
        self.commit();
        Ok(())
    }

    /// Pastes a grid of inputs from (row, col), as one unit of input.
    pub fn paste(&self, sheet: &str, row: u32, col: u32, grid: &[Vec<String>]) -> R<()> {
        self.alive()?;
        let s = self.sheet(sheet)?;
        for (i, line) in grid.iter().enumerate() {
            for (j, text) in line.iter().enumerate() {
                Self::check_input(text)?;
                let (r, c) = self.ids_at(&s, row + i as u32, col + j as u32)?;
                let key = cell_key(&r, &c);
                let stored = self.stored(sheet, text)?;
                if stored.is_empty() {
                    s.cells.delete(&key)?;
                } else {
                    s.cells.insert(&key, stored.as_str())?;
                }
            }
        }
        self.commit();
        Ok(())
    }

    /// The cells of an imported file, (row, column, text), as one unit of input: each as a person would type it. A
    /// text that starts like a formula and that the engine cannot read as one (`-"abc`) stays the text it is, marked
    /// the way a person marks text (`'`); a formula the guard refuses is still refused.
    pub(crate) fn import_cells(&self, sheet: &str, cells: &[(u32, u32, String)]) -> R<()> {
        self.alive()?;
        let s = self.sheet(sheet)?;
        for (row, col, text) in cells {
            Self::check_input(text)?;
            let (r, c) = self.ids_at(&s, *row, *col)?;
            let stored = match self.stored(sheet, text) {
                Err(SheetError::Formula(_)) if guard::check_formula(text).is_ok() => format!("'{text}"),
                stored => stored?,
            };
            if !stored.is_empty() {
                s.cells.insert(&cell_key(&r, &c), stored.as_str())?;
            }
        }
        self.commit();
        Ok(())
    }

    /// What the book stores for typed text: a formula by ids (`=SUM(B2:B9)` → `=SUM({r2|c2}:{r9|c2})`), other text
    /// as typed.
    fn stored(&self, sheet: &str, text: &str) -> R<String> {
        // `+A1` and `-A1` are formulas to the engine too (`from_a1` keeps them as `=+A1`); `-5` stays a number.
        if !text.starts_with(['=', '+', '-']) {
            return Ok(text.to_string());
        }
        self.sync_calc();
        let calc = lock(&self.calc);
        let book = calc
            .as_ref()
            .ok_or_else(|| SheetError::Formula("the book cannot calculate".into()))?;
        let stored = book.0.from_a1(sheet, text).map_err(SheetError::Formula)?;
        if !input_within_limits(&stored) {
            return Err(SheetError::Formula("too long written by ids".into()));
        }
        Ok(stored)
    }

    /// Refuses with [`SheetError::BookFailed`] once the recalculation engine was lost to a panic (`IdBook::lost`): the
    /// platform opens the book again from its state (the design notes T3).
    pub(crate) fn alive(&self) -> R<()> {
        if lock(&self.calc).as_ref().is_some_and(|c| c.0.lost()) {
            return Err(SheetError::BookFailed);
        }
        Ok(())
    }

    /// The number a cell holds, before its format: computed for a formula.
    pub fn raw_number(&self, sheet: &str, row: u32, col: u32) -> Option<f64> {
        let s = self.sheet(sheet).ok()?;
        let (r, c) = self.ids_at(&s, row, col).ok()?;
        self.sync_calc();
        let calc = lock(&self.calc);
        crate::calc::shown(
            calc.as_ref().map(|c| &c.0),
            &CellId::new(sheet, &r, &c),
            &self.input_of(&s, &r, &c),
        )
        .number
    }

    /// Whether the last recalculation ran out of work (`guard::WORK_MOST`): the formulas it stopped on show #CALC!.
    pub fn calc_stopped(&self) -> bool {
        self.sync_calc();
        lock(&self.calc).as_ref().is_some_and(|c| c.0.out_of_work())
    }

    /// «Fill» and pasting cells copied inside the book: the inputs and styles of `from` repeat over `to`; references
    /// without `$` move with the cell, those with `$` stay, a reference moved off the sheet is `#REF!`. One edit.
    pub fn fill(&self, sheet: &str, from: Area, to: Area) -> R<()> {
        self.alive()?;
        let s = self.sheet(sheet)?;
        let (src_rows, src_cols) = self.area_ids(&s, from)?;
        let (dst_rows, dst_cols) = self.area_ids(&s, to)?;
        self.sync_calc();
        let mut writes = Vec::new();
        {
            let calc = lock(&self.calc);
            for (i, r) in dst_rows.iter().enumerate() {
                for (j, c) in dst_cols.iter().enumerate() {
                    let (sr, sc) = (&src_rows[i % src_rows.len()], &src_cols[j % src_cols.len()]);
                    let input = self.input_of(&s, sr, sc);
                    let moved = if input.starts_with('=') {
                        let book = calc.as_ref().ok_or_else(|| {
                            SheetError::Formula("the book cannot calculate".into())
                        })?;
                        book.0
                            .shift(sheet, &input, (sr, sc), (r, c))
                            .map_err(SheetError::Formula)?
                    } else {
                        input
                    };
                    let style = get_string(&s.style, &cell_key(sr, sc));
                    writes.push((cell_key(r, c), moved, style));
                }
            }
        }
        for (key, input, style) in writes {
            if !input_within_limits(&input) {
                return Err(SheetError::Limit("cell input"));
            }
            if input.is_empty() {
                s.cells.delete(&key)?;
            } else {
                s.cells.insert(&key, input.as_str())?;
            }
            match style {
                Some(st) => s.style.insert(&key, st.as_str())?,
                None => s.style.delete(&key)?,
            }
        }
        self.commit();
        Ok(())
    }

    // --- Formulas -------------------------------------------------------------------------------------------------

    /// Brings the formulas' view up to date with the book (the design notes T8): a rebuild after anything structural, `set`
    /// for edited cells, number formats for restyled ones; values that changed with them become `Values` events.
    pub(crate) fn sync_calc(&self) {
        let (built, cells, styles, origin) = {
            let mut e = lock(&self.events);
            let built = e.calc_built;
            e.calc_built = true;
            (
                built,
                std::mem::take(&mut e.calc_cells),
                std::mem::take(&mut e.calc_styles),
                e.origin,
            )
        };
        let mut calc = lock(&self.calc);
        // A book the engine refused stays without its view until something structural changes: building it again on
        // every read would be the whole book's work for every window shown.
        if !built {
            let had = calc.is_some();
            *calc = self.build_calc().map(crate::calc::Calc);
            if had {
                // Values anywhere may have moved: the grid reads its window again.
                lock(&self.events).changes.push(SheetChange::Structure {
                    origin,
                    sheet: String::new(),
                });
            }
            return;
        }
        let Some(crate::calc::Calc(book)) = calc.as_mut() else {
            return;
        };
        let mut changed: Vec<CellId> = Vec::new();
        if !cells.is_empty() {
            let doc = self.doc();
            let mut edits: Vec<(CellId, String)> = Vec::new();
            let mut seen = HashSet::new();
            for (sheet, row, col) in cells {
                if !seen.insert((sheet.clone(), row.clone(), col.clone())) {
                    continue;
                }
                let input =
                    match get_map(&doc.get_map(SHEET), &sheet).and_then(|m| get_map(&m, "cells")) {
                        Some(m) => get_string(&m, &cell_key(&row, &col)).unwrap_or_default(),
                        None => String::new(),
                    };
                edits.push((CellId::new(&sheet, &row, &col), input));
            }
            // A cell on a row or column that is gone is not in the view: skip it.
            let edits: Vec<(CellId, &str)> =
                edits.iter().map(|(c, i)| (c.clone(), i.as_str())).collect();
            for chunk in [edits] {
                if book.set(&chunk).is_err() {
                    // One bad cell (a deleted row) must not stop the others: one by one.
                    for edit in &chunk {
                        if book.set(std::slice::from_ref(edit)).is_ok()
                            && let zeyt_sheet_calc::ids::Changed::Cells(c) = book.changed()
                        {
                            changed.extend(c.iter().cloned());
                        }
                    }
                } else if let zeyt_sheet_calc::ids::Changed::Cells(c) = book.changed() {
                    changed.extend(c.iter().cloned());
                }
            }
        }
        for (sheet, row, col) in styles {
            let cell = CellId::new(&sheet, &row, &col);
            let key = self
                .sheet(&sheet)
                .ok()
                .and_then(|s| get_string(&s.style, &cell_key(&row, &col)))
                .unwrap_or_default();
            let code = self
                .style(&key)
                .number_format
                .unwrap_or_else(|| "general".to_string());
            if book.set_number_format(&cell, &code).is_ok() {
                changed.push(cell);
            }
        }
        let mut by_sheet: HashMap<String, Vec<(String, String)>> = HashMap::new();
        for c in changed {
            by_sheet.entry(c.sheet).or_default().push((c.row, c.column));
        }
        let mut e = lock(&self.events);
        for (sheet, cells) in by_sheet {
            e.changes.push(SheetChange::Values {
                origin,
                sheet,
                cells,
            });
        }
    }

    /// The formulas' view built from the book: its sheets, rows, columns, tombstones, inputs and number formats.
    /// `None` when the engine refuses the book; values then show as typed.
    fn build_calc(&self) -> Option<IdBook> {
        let mut specs = Vec::new();
        let mut cells = Vec::new();
        let mut formats = Vec::new();
        for info in self.sheets() {
            let Ok(s) = self.sheet(&info.id) else {
                continue;
            };
            let (mut row_tombs, mut column_tombs) = (Vec::new(), Vec::new());
            s.tombs.for_each(|k, v| {
                if let ValueOrContainer::Value(LoroValue::String(t)) = v
                    && let Some((before, after)) = t.split_once('|')
                {
                    let some = |x: &str| (!x.is_empty()).then(|| x.to_string());
                    let tomb = Tomb {
                        id: k.to_string(),
                        before: some(before),
                        after: some(after),
                    };
                    // Row ids begin with `r`, column ids with `c` (`new_id`).
                    if k.starts_with('c') {
                        column_tombs.push(tomb)
                    } else {
                        row_tombs.push(tomb)
                    }
                }
            });
            s.cells.for_each(|k, v| {
                if let ValueOrContainer::Value(LoroValue::String(t)) = v
                    && let Some((r, c)) = k.split_once('|')
                {
                    cells.push((CellId::new(&info.id, r, c), t.to_string()));
                }
            });
            s.style.for_each(|k, v| {
                if let ValueOrContainer::Value(LoroValue::String(key)) = v
                    && let Some((r, c)) = k.split_once('|')
                    && let Some(code) = self.style(key.as_str()).number_format
                {
                    formats.push((CellId::new(&info.id, r, c), code));
                }
            });
            specs.push(SheetSpec {
                id: info.id.clone(),
                name: info.name.clone(),
                rows: ids(&s.rows),
                columns: ids(&s.cols),
                row_tombs,
                column_tombs,
            });
        }
        let mut book = IdBook::open(specs, cells).ok()?;
        for (cell, code) in formats {
            let _ = book.set_number_format(&cell, &code);
        }
        Some(book)
    }

    fn area_ids(&self, s: &Sheet, area: Area) -> R<(Vec<String>, Vec<String>)> {
        let rows = ids(&s.rows);
        let cols = ids(&s.cols);
        if area.row1 < area.row0 || area.col1 < area.col0 {
            return Err(SheetError::Invalid("area"));
        }
        let r = rows
            .get(area.row0 as usize..=area.row1 as usize)
            .ok_or(SheetError::OutOfRange(area.row1))?
            .to_vec();
        let c = cols
            .get(area.col0 as usize..=area.col1 as usize)
            .ok_or(SheetError::OutOfRange(area.col1))?
            .to_vec();
        Ok((r, c))
    }

    /// Clears the inputs of an area (styles stay).
    pub fn clear(&self, sheet: &str, area: Area) -> R<()> {
        self.alive()?;
        let s = self.sheet(sheet)?;
        let (rows, cols) = self.area_ids(&s, area)?;
        for r in &rows {
            for c in &cols {
                s.cells.delete(&cell_key(r, c))?;
            }
        }
        self.commit();
        Ok(())
    }

    /// Changes the style of an area.
    pub fn set_style(&self, sheet: &str, area: Area, patch: &StylePatch) -> R<()> {
        self.alive()?;
        let s = self.sheet(sheet)?;
        let (rows, cols) = self.area_ids(&s, area)?;
        let styles = self.doc().get_map(STYLES);
        for r in &rows {
            for c in &cols {
                let key = cell_key(r, c);
                let old = get_string(&s.style, &key)
                    .map(|k| self.style(&k))
                    .unwrap_or_default();
                let new = old.apply(patch);
                if !new.valid() {
                    return Err(SheetError::Invalid("style"));
                }
                if new.is_default() {
                    s.style.delete(&key)?;
                    continue;
                }
                let k = new.key();
                if get_string(&styles, &k).is_none() {
                    if styles.len() >= MAX_STYLES {
                        return Err(SheetError::Limit("styles"));
                    }
                    styles.insert(&k, new.canonical().as_str())?;
                }
                s.style.insert(&key, k.as_str())?;
            }
        }
        self.commit();
        Ok(())
    }

    pub fn insert_rows(&self, sheet: &str, at: u32, count: u32) -> R<()> {
        self.alive()?;
        let s = self.sheet(sheet)?;
        if s.rows.len() + count as usize > MAX_ROWS
            || at as usize > s.rows.len()
            || self.totals().0 + count as usize > guard::ROWS_MOST
        {
            return Err(SheetError::Limit("rows"));
        }
        for i in 0..count as usize {
            s.rows.insert(at as usize + i, self.new_id("r", i))?;
        }
        self.commit();
        Ok(())
    }

    pub fn insert_cols(&self, sheet: &str, at: u32, count: u32) -> R<()> {
        self.alive()?;
        let s = self.sheet(sheet)?;
        if s.cols.len() + count as usize > MAX_COLS
            || at as usize > s.cols.len()
            || self.totals().1 + count as usize > guard::COLUMNS_MOST
        {
            return Err(SheetError::Limit("columns"));
        }
        for i in 0..count as usize {
            s.cols.insert(at as usize + i, self.new_id("c", i))?;
        }
        self.commit();
        Ok(())
    }

    /// Deletes rows `[from, from + count)`; their tombstones (neighbours now) go into the book. One row stays.
    pub fn delete_rows(&self, sheet: &str, from: u32, count: u32) -> R<()> {
        self.alive()?;
        let s = self.sheet(sheet)?;
        self.delete_line(&s.rows, &s.tombs, from, count)?;
        self.commit();
        Ok(())
    }

    pub fn delete_cols(&self, sheet: &str, from: u32, count: u32) -> R<()> {
        self.alive()?;
        let s = self.sheet(sheet)?;
        self.delete_line(&s.cols, &s.tombs, from, count)?;
        self.commit();
        Ok(())
    }

    fn delete_line(&self, list: &LoroMovableList, tombs: &LoroMap, from: u32, count: u32) -> R<()> {
        let all = ids(list);
        let (from, count) = (from as usize, count as usize);
        if count == 0 || from + count > all.len() {
            return Err(SheetError::OutOfRange((from + count) as u32));
        }
        if count == all.len() {
            return Err(SheetError::Invalid("the last row or column"));
        }
        let before = from
            .checked_sub(1)
            .map(|i| all[i].clone())
            .unwrap_or_default();
        let after = all.get(from + count).cloned().unwrap_or_default();
        for id in &all[from..from + count] {
            tombs.insert(id, format!("{before}|{after}").as_str())?;
        }
        list.delete(from, count)?;
        Ok(())
    }

    fn set_line_prop(
        &self,
        props: &LoroMap,
        axis: &[String],
        from: u32,
        count: u32,
        key: char,
        value: Option<LoroValue>,
    ) -> R<()> {
        let ids = axis
            .get(from as usize..(from + count) as usize)
            .ok_or(SheetError::OutOfRange(from + count))?;
        for id in ids {
            let k = format!("{key}:{id}");
            match &value {
                Some(v) => props.insert(&k, v.clone())?,
                None => props.delete(&k)?,
            }
        }
        Ok(())
    }

    /// Height of rows in points (0 — the default).
    pub fn set_row_height(&self, sheet: &str, from: u32, count: u32, points: u32) -> R<()> {
        self.alive()?;
        let s = self.sheet(sheet)?;
        let v = (points > 0).then(|| LoroValue::I64(i64::from(points.min(2000))));
        self.set_line_prop(&s.row, &ids(&s.rows), from, count, 'h', v)?;
        self.commit();
        Ok(())
    }

    pub fn set_col_width(&self, sheet: &str, from: u32, count: u32, points: u32) -> R<()> {
        self.alive()?;
        let s = self.sheet(sheet)?;
        let v = (points > 0).then(|| LoroValue::I64(i64::from(points.min(2000))));
        self.set_line_prop(&s.col, &ids(&s.cols), from, count, 'h', v)?;
        self.commit();
        Ok(())
    }

    pub fn set_rows_hidden(&self, sheet: &str, from: u32, count: u32, hidden: bool) -> R<()> {
        self.alive()?;
        let s = self.sheet(sheet)?;
        self.set_line_prop(
            &s.row,
            &ids(&s.rows),
            from,
            count,
            'x',
            hidden.then_some(LoroValue::Bool(true)),
        )?;
        self.commit();
        Ok(())
    }

    pub fn set_cols_hidden(&self, sheet: &str, from: u32, count: u32, hidden: bool) -> R<()> {
        self.alive()?;
        let s = self.sheet(sheet)?;
        self.set_line_prop(
            &s.col,
            &ids(&s.cols),
            from,
            count,
            'x',
            hidden.then_some(LoroValue::Bool(true)),
        )?;
        self.commit();
        Ok(())
    }

    pub fn merge(&self, sheet: &str, area: Area) -> R<()> {
        self.alive()?;
        let s = self.sheet(sheet)?;
        let (rows, cols) = self.area_ids(&s, area)?;
        if rows.len() * cols.len() < 2 {
            return Err(SheetError::Invalid("one cell"));
        }
        let (r0, r1) = (&rows[0], &rows[rows.len() - 1]);
        let (c0, c1) = (&cols[0], &cols[cols.len() - 1]);
        let all_rows = ids(&s.rows);
        let all_cols = ids(&s.cols);
        // Merges this one overlaps go: the newest merge is what the person sees.
        for old in self.merges_of(&s, &all_rows, &all_cols) {
            if area.row0 <= old.row1
                && old.row0 <= area.row1
                && area.col0 <= old.col1
                && old.col0 <= area.col1
            {
                self.unmerge_at(&s, old.row0, old.col0)?;
            }
        }
        let merges: usize = self
            .sheet_ids()
            .iter()
            .filter_map(|id| self.sheet(id).ok())
            .map(|x| x.merges.len())
            .sum();
        if merges >= guard::MERGES_MOST {
            return Err(SheetError::Limit("merges"));
        }
        let id = self.new_id("m", 0);
        s.merges
            .insert(&id, format!("{r0}|{c0}|{r1}|{c1}").as_str())?;
        self.commit();
        Ok(())
    }

    fn unmerge_at(&self, s: &Sheet, row: u32, col: u32) -> R<()> {
        let (r, c) = self.ids_at(s, row, col)?;
        let prefix = format!("{r}|{c}|");
        let mut gone = Vec::new();
        s.merges.for_each(|k, v| {
            if let ValueOrContainer::Value(LoroValue::String(text)) = v
                && text.starts_with(&prefix)
            {
                gone.push(k.to_string());
            }
        });
        for k in gone {
            s.merges.delete(&k)?;
        }
        Ok(())
    }

    /// Undoes the merge whose top-left cell is (row, col).
    pub fn unmerge(&self, sheet: &str, row: u32, col: u32) -> R<()> {
        self.alive()?;
        let s = self.sheet(sheet)?;
        self.unmerge_at(&s, row, col)?;
        self.commit();
        Ok(())
    }

    /// Freezes the first `rows` rows and `cols` columns (0 — none).
    pub fn freeze(&self, sheet: &str, rows: u32, cols: u32) -> R<()> {
        self.alive()?;
        let s = self.sheet(sheet)?;
        for (key, n, axis) in [("rows", rows, ids(&s.rows)), ("cols", cols, ids(&s.cols))] {
            if n == 0 {
                s.frozen.delete(key)?;
            } else {
                let id = axis.get(n as usize - 1).ok_or(SheetError::OutOfRange(n))?;
                s.frozen.insert(key, id.as_str())?;
            }
        }
        self.commit();
        Ok(())
    }

    /// Sorts rows `[from, from + count)` by the values in column `col`, stable; numbers, then text (case ignored),
    /// then booleans, errors and empty cells last, as Excel does. One edit: the rows' ids move, cells stay with them.
    pub fn sort_rows(
        &self,
        sheet: &str,
        from: u32,
        count: u32,
        col: u32,
        ascending: bool,
    ) -> R<()> {
        self.alive()?;
        let s = self.sheet(sheet)?;
        let rows = ids(&s.rows);
        let span = rows
            .get(from as usize..(from + count) as usize)
            .ok_or(SheetError::OutOfRange(from + count))?;
        let col_id = ids(&s.cols)
            .get(col as usize)
            .cloned()
            .ok_or(SheetError::OutOfRange(col))?;
        // By what the cells show: a formula sorts by its value.
        self.sync_calc();
        let keys: Vec<crate::sort::Key> = {
            let calc = lock(&self.calc);
            span.iter()
                .map(|r| {
                    crate::calc::shown(
                        calc.as_ref().map(|c| &c.0),
                        &CellId::new(sheet, r, &col_id),
                        &self.input_of(&s, r, &col_id),
                    )
                    .key
                })
                .collect()
        };
        let order = crate::sort::order(&keys, ascending);
        crate::sort::apply(&s.rows, from as usize, &order)?;
        self.commit();
        Ok(())
    }

    // --- Undo -----------------------------------------------------------------------------------------------------

    pub fn undo(&self) -> R<bool> {
        self.alive()?;
        lock(&self.events).origin = SheetOrigin::Undo;
        let done = lock(&self.undo).undo()?;
        lock(&self.events).origin = SheetOrigin::Local;
        Ok(done)
    }

    pub fn redo(&self) -> R<bool> {
        self.alive()?;
        lock(&self.events).origin = SheetOrigin::Undo;
        let done = lock(&self.undo).redo()?;
        lock(&self.events).origin = SheetOrigin::Local;
        Ok(done)
    }

    pub fn can_undo(&self) -> bool {
        lock(&self.undo).can_undo()
    }

    pub fn can_redo(&self) -> bool {
        lock(&self.undo).can_redo()
    }

    // --- Changes out ----------------------------------------------------------------------------------------------

    pub fn take_changes(&self) -> Vec<SheetChange> {
        self.sync_calc();
        std::mem::take(&mut lock(&self.events).changes)
    }

    pub fn take_outgoing(&self, max_bytes: usize) -> R<Vec<Outgoing>> {
        Ok(zeyt_doc_model::engine::take_outgoing(
            &self.doc(),
            self.peer,
            &mut lock(&self.sent),
            max_bytes,
        )?)
    }

    // --- Snapshots ------------------------------------------------------------------------------------------------

    pub fn state(&self) -> R<Vec<u8>> {
        Ok(self.doc().export(ExportMode::Snapshot)?)
    }

    /// Checks a snapshot state against this verified book, as a document does (version, changes, state).
    pub fn verify(&self, state: &[u8]) -> R<StateCheck> {
        zeyt_doc_model::check_state_within(state, zeyt_doc_model::MAX_STATE_UNPACKED)?;
        let other = LoroDoc::from_snapshot(state)?;
        let mine = self.doc();
        let same_version = other.oplog_vv() == mine.oplog_vv()
            && other.oplog_frontiers() == mine.oplog_frontiers();
        let mut same_history = same_version;
        if same_version {
            for (peer, end) in mine.oplog_vv().iter() {
                let span = loro::IdSpan::new(*peer, 0, *end);
                let a = serde_json::to_vec(&mine.export_json_in_id_span(span)).unwrap_or_default();
                let b = serde_json::to_vec(&other.export_json_in_id_span(span)).unwrap_or_default();
                if a != b {
                    same_history = false;
                    break;
                }
            }
        }
        let same_state = same_history && canonical(&other) == canonical(&mine);
        Ok(StateCheck {
            same_version,
            same_history,
            same_state,
        })
    }

    // --- The personal view ----------------------------------------------------------------------------------------

    /// This person's filters, for the device's local base under (`doc_id`, `view_id`) (the design notes T5).
    pub fn personal_view(&self, doc_id: [u8; 16], view_id: [u8; 16]) -> Vec<u8> {
        let mut view = lock(&self.personal).clone();
        view.doc_id = doc_id;
        view.view_id = view_id;
        view.encode()
    }

    /// Sets this person's filters from the local base; bytes of another document or view are refused.
    pub fn set_personal_view(&self, doc_id: [u8; 16], view_id: [u8; 16], bytes: &[u8]) -> R<()> {
        let view = PersonalView::decode(bytes).ok_or(SheetError::Invalid("personal view"))?;
        if view.doc_id != doc_id {
            return Err(SheetError::Invalid("personal view of another document"));
        }
        if view.view_id != view_id {
            return Err(SheetError::Invalid("another personal view"));
        }
        *lock(&self.personal) = view;
        lock(&self.events).changes.push(SheetChange::Structure {
            origin: SheetOrigin::Local,
            sheet: String::new(),
        });
        Ok(())
    }

    /// Sets or clears this person's filter on a column.
    pub fn set_filter(&self, sheet: &str, col: u32, filter: Option<Filter>) -> R<()> {
        let s = self.sheet(sheet)?;
        let col_id = ids(&s.cols)
            .get(col as usize)
            .cloned()
            .ok_or(SheetError::OutOfRange(col))?;
        lock(&self.personal).set(sheet, &col_id, filter)?;
        lock(&self.events).changes.push(SheetChange::Structure {
            origin: SheetOrigin::Local,
            sheet: sheet.into(),
        });
        Ok(())
    }

    fn filtered_rows(
        &self,
        calc: Option<&IdBook>,
        sheet: &str,
        s: &Sheet,
        rows: &[String],
        cols: &[String],
    ) -> HashSet<String> {
        let view = lock(&self.personal);
        let Some(filters) = view.sheet(sheet) else {
            return HashSet::new();
        };
        let mut out = HashSet::new();
        for (col, filter) in filters {
            // A filter on a column that is gone does nothing.
            if !cols.contains(col) {
                continue;
            }
            for r in rows {
                let shown = crate::calc::shown(
                    calc,
                    &CellId::new(sheet, r, col),
                    &self.input_of(s, r, col),
                );
                if !filter.keeps(&shown.display, shown.number) {
                    out.insert(r.clone());
                }
            }
        }
        out
    }

    // --- Limits ---------------------------------------------------------------------------------------------------

    /// Whether every limit holds (after an import, a book from a snapshot).
    pub fn within_limits(&self) -> bool {
        let (full, changed) = {
            let mut e = lock(&self.events);
            let full = !e.limits_known;
            e.limits_known = true;
            (full, std::mem::take(&mut e.limit_cells))
        };
        let ok = self.within_limits_of(full, &changed);
        if !ok {
            // A refused record is rolled back; the next check starts from the whole book again.
            lock(&self.events).limits_known = false;
        }
        ok
    }

    /// The counts of every sheet (cheap: lengths), and the inputs of `changed` cells — or of every cell when `full`.
    fn within_limits_of(&self, full: bool, changed: &[(String, String, String)]) -> bool {
        let doc = self.doc();
        let sheets = self.sheet_ids();
        if sheets.len() > MAX_SHEETS || doc.get_map(STYLES).len() > MAX_STYLES {
            return false;
        }
        let (mut cells, mut rows, mut cols, mut merges) = (0usize, 0usize, 0usize, 0usize);
        for id in &sheets {
            let Ok(s) = self.sheet(id) else { continue };
            if s.rows.len() > MAX_ROWS || s.cols.len() > MAX_COLS {
                return false;
            }
            if get_string(&s.map, "name").is_some_and(|n| n.chars().count() > MAX_NAME) {
                return false;
            }
            rows += s.rows.len();
            cols += s.cols.len();
            merges += s.merges.len();
            cells += s.cells.len();
            if cells > guard::CELLS_MOST {
                return false;
            }
            if full {
                let mut bad = false;
                s.cells.for_each(|_, v| {
                    if let ValueOrContainer::Value(LoroValue::String(t)) = v {
                        bad |= !input_within_limits(t.as_str());
                    }
                });
                if bad {
                    return false;
                }
            }
        }
        if !full {
            for (sheet, row, col) in changed {
                let Ok(s) = self.sheet(sheet) else { continue };
                if get_string(&s.cells, &cell_key(row, col))
                    .is_some_and(|t| !input_within_limits(&t))
                {
                    return false;
                }
            }
        }
        rows <= guard::ROWS_MOST && cols <= guard::COLUMNS_MOST && merges <= guard::MERGES_MOST
    }

    /// Rows and columns of all sheets together (`guard` bounds the book, not a sheet).
    fn totals(&self) -> (usize, usize) {
        self.sheet_ids()
            .iter()
            .filter_map(|id| self.sheet(id).ok())
            .fold((0, 0), |(r, c), s| (r + s.rows.len(), c + s.cols.len()))
    }

    /// For tests: Loro's updates since a version.
    #[cfg(feature = "testing")]
    pub fn updates_since(&self, version: &[u8]) -> R<Vec<u8>> {
        let vv = if version.is_empty() {
            loro::VersionVector::default()
        } else {
            loro::VersionVector::decode(version)?
        };
        Ok(self.doc().export(ExportMode::updates(&vv))?)
    }

    #[cfg(feature = "testing")]
    pub fn version(&self) -> Vec<u8> {
        self.doc().oplog_vv().encode()
    }

    #[cfg(feature = "testing")]
    pub fn import_raw(&self, bytes: &[u8]) -> R<()> {
        self.doc().import(bytes)?;
        Ok(())
    }

    #[cfg(feature = "testing")]
    pub fn deep_value(&self) -> LoroValue {
        canonical(&self.doc())
    }
}

/// A stored input within the engine's bounds: text up to Excel's length; a formula, written by ids, up to
/// `ID_INPUT_MOST`, and its shape (nesting, operators, signs, functions) by `guard` with every reference by ids read as
/// one A1 reference — the A1 length itself is the engine's to check when it writes the formula at current positions.
pub(crate) fn input_within_limits(t: &str) -> bool {
    if !t.starts_with(['=', '+', '-']) {
        return t.chars().count() <= MAX_INPUT;
    }
    if t.len() > guard::ID_INPUT_MOST {
        return false;
    }
    let mut a1 = String::with_capacity(t.len().min(guard::FORMULA_MOST + 16));
    let mut quoted = false;
    let mut i = 0;
    while i < t.len() {
        let Some(ch) = t[i..].chars().next() else {
            break;
        };
        if ch == '"' {
            quoted = !quoted;
            a1.push(ch);
            i += 1;
            continue;
        }
        // Only collapse syntactically valid id references `{[sheet!][$]row|[$]col}` (matching `ids::reference_at`),
        // leaving array literals `{...}` intact so `guard::check_formula` checks their real contents.
        if ch == '{'
            && !quoted
            && let Some(end) = t[i + 1..].find('}')
        {
            let inner = &t[i + 1..i + 1 + end];
            let cell = inner.split_once('!').map_or(inner, |(_, cell)| cell);
            if !inner.contains('{') && cell.contains('|') {
                a1.push_str("A1");
                i += end + 2;
                continue;
            }
        }
        a1.push(ch);
        i += ch.len_utf8();
    }
    a1.chars().count() <= MAX_INPUT && guard::check_formula(&a1).is_ok()
}

/// A sheet name as Excel takes it: 1–31 characters, none of `\ / * ? : [ ]`, no `'` at either end.
fn clean_name(name: &str) -> R<String> {
    let name = name.trim();
    if name.is_empty()
        || name.chars().count() > MAX_NAME
        || name
            .chars()
            .any(|c| c.is_control() || "\\/*?:[]".contains(c))
        || name.starts_with('\'')
        || name.ends_with('\'')
    {
        return Err(SheetError::Invalid("sheet name"));
    }
    Ok(name.to_string())
}

impl zeyt_doc_model::engine::Replica for SheetBook {
    fn loro(&self) -> LoroDoc {
        self.doc()
    }

    fn remote_next(&self) {
        lock(&self.events).origin = SheetOrigin::Remote;
    }

    fn rollback_to(&self, before: &loro::Frontiers) -> Result<(), zeyt_doc_model::ModelError> {
        let doc = self.doc().fork_at(before)?;
        doc.set_peer_id(self.peer)?;
        {
            let mut events = lock(&self.events);
            *events = EventState::default();
            events.changes.push(SheetChange::Reset);
        }
        let subscription = events::subscribe(&doc, self.events.clone());
        let mut undo = UndoManager::new(&doc);
        undo.set_merge_interval(0);
        *lock(&self.subscription) = subscription;
        *lock(&self.undo) = undo;
        *self.doc.write().unwrap_or_else(PoisonError::into_inner) = doc;
        Ok(())
    }

    fn same_state_at(
        &self,
        state: &[u8],
        version: &[(u64, u64)],
    ) -> Result<bool, zeyt_doc_model::ModelError> {
        zeyt_doc_model::check_state_within(state, zeyt_doc_model::MAX_STATE_UNPACKED)?;
        let mut vv = loro::VersionVector::default();
        for &(peer, next) in version {
            let next =
                i32::try_from(next).map_err(|_| zeyt_doc_model::ModelError::Invalid("counter"))?;
            if next > 0 {
                vv.insert(peer, next);
            }
        }
        let mine = self.doc();
        if vv
            .iter()
            .any(|(p, n)| mine.oplog_vv().get(p).copied().unwrap_or(0) < *n)
        {
            return Ok(false);
        }
        let other = LoroDoc::from_snapshot(state)?;
        if other.oplog_vv() != vv {
            return Ok(false);
        }
        let ours = if mine.oplog_vv() == vv {
            canonical(&mine)
        } else {
            canonical(&mine.fork_at(&mine.vv_to_frontiers(&vv))?)
        };
        Ok(canonical(&other) == ours)
    }

    fn within_limits(&self) -> bool {
        SheetBook::within_limits(self)
    }
}
