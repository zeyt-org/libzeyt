// SPDX-License-Identifier: Apache-2.0
//! `.xlsx` in and out through IronCalc (the design notes T6), with the protections of `.docx`: the archive checked by
//! `zeyt_doc_model::ooxml` first, the reader on a thread of its own under `catch_unwind` with a time limit, the book's
//! limits checked on IronCalc's `Workbook` before a model is built, formulas through `sheet-calc`'s guard.

use crate::book::{SHEET, SHEETS, STYLES, cell_key, get_bool, get_i64, get_string, ids};
use crate::style::{Align, Style};
use crate::{MAX_COLS, MAX_ROWS, MAX_SHEETS, SheetBook, SheetError};
use ironcalc_base::Model;
use ironcalc_base::types::{Color, HorizontalAlignment, MergedCell, SheetState};
use loro::{LoroDoc, LoroMap, LoroMovableList, LoroValue};
use std::collections::{BTreeSet, HashMap};
use std::panic::{AssertUnwindSafe, catch_unwind};
use zeyt_sheet_calc::ids::{CellId, IdBook, IdKind};

/// The largest `.xlsx` the import reads.
pub const MAX_XLSX: usize = 64 * 1024 * 1024;

/// How long the import may read before it gives up.
///
/// What goes on after it: a thread cannot be stopped safely from outside, so the reading thread runs on until IronCalc
/// returns (or for ever, if it loops), holding the memory it took — bounded by the archive's 256 MiB and the book's
/// limits. Its result is thrown away. While [`IMPORTS_LEFT_RUNNING_MOST`] such threads still run, a new import answers
/// [`XlsxError::TimedOut`] at once instead of starting another (review finding 8).
pub const XLSX_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Imports past their time that may still run before new ones are refused.
pub const IMPORTS_LEFT_RUNNING_MOST: usize = 2;

/// Imports that timed out and still run.
static LEFT_RUNNING: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// IronCalc's setters take pixels: `ROW_HEIGHT_FACTOR` a point of height, `COLUMN_WIDTH_FACTOR` a character of width
/// (`vendor/ironcalc-base/src/constants.rs`, private there).
const ROW_HEIGHT_FACTOR: f64 = 1.5625;
const COLUMN_WIDTH_FACTOR: f64 = 9.0;

/// The least rows and columns an imported sheet gets: those of a new sheet, room to type.
const MIN_ROWS: i32 = 100;
const MIN_COLS: i32 = 26;

/// Excel's column width unit (one character of the default font) in points, near enough for the grid.
const POINTS_PER_CHAR: f64 = 5.25;

/// What changed on the way in or out: codes for the screens' string catalogues («Часть оформления изменится»).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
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
    /// Fonts, sizes, underline, strikethrough, borders, theme colours, vertical alignment, Excel tables.
    Formatting,
    /// Formulas IronCalc does not know: on export they stay as typed and show `#NAME?` until Excel computes them.
    UnknownFunctions,
    /// `.csv`: formulas went out as their values.
    FormulasAsValues,
    /// `.csv`: only one sheet went out.
    OtherSheets,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum XlsxError {
    #[error("the file is too large")]
    TooLarge,
    #[error("not an .xlsx file")]
    NotXlsx,
    #[error("the file is damaged")]
    Damaged,
    #[error("the file takes too long to read")]
    TimedOut,
    #[error("over a limit: {0}")]
    Limit(&'static str),
    /// A formula in the file the engine's guard refuses (too long, too deep, a function reaching outside the book).
    #[error("a formula the book cannot take")]
    Formula,
    #[error("model: {0}")]
    Model(String),
}

impl From<SheetError> for XlsxError {
    fn from(e: SheetError) -> Self {
        XlsxError::Model(e.to_string())
    }
}

/// An imported book: its state for a new document, and what did not come across.
#[derive(Debug, Clone)]
pub struct SheetImport {
    pub state: Vec<u8>,
    pub simplified: Vec<SheetSimplified>,
}

/// An exported file and what it lost.
#[derive(Debug, Clone)]
pub struct SheetExport {
    pub bytes: Vec<u8>,
    pub simplified: Vec<SheetSimplified>,
}

/// Reads an `.xlsx` into a new book of `peer`. Not on the main thread: up to [`XLSX_TIMEOUT`].
pub fn xlsx_import(bytes: Vec<u8>, peer: u64) -> Result<SheetImport, XlsxError> {
    if bytes.len() > MAX_XLSX {
        return Err(XlsxError::TooLarge);
    }
    zeyt_doc_model::ooxml::precheck(&bytes).map_err(|e| match e {
        zeyt_doc_model::ooxml::OoxmlError::NotArchive => XlsxError::NotXlsx,
        zeyt_doc_model::ooxml::OoxmlError::TooLarge => XlsxError::TooLarge,
        zeyt_doc_model::ooxml::OoxmlError::Damaged => XlsxError::Damaged,
    })?;
    use std::sync::atomic::Ordering::SeqCst;
    const RUNNING: u8 = 0;
    const TIMED_OUT: u8 = 1;
    const DONE: u8 = 2;

    if LEFT_RUNNING.load(SeqCst) >= IMPORTS_LEFT_RUNNING_MOST {
        return Err(XlsxError::TimedOut);
    }
    let (tx, rx) = std::sync::mpsc::channel();
    let state = std::sync::Arc::new(std::sync::atomic::AtomicU8::new(RUNNING));
    let mine = state.clone();
    std::thread::Builder::new()
        .name("zeyt-xlsx-import".into())
        .stack_size(8 * 1024 * 1024)
        .spawn(move || {
            let result = catch_unwind(AssertUnwindSafe(|| import_here(&bytes, peer)))
                .unwrap_or(Err(XlsxError::Damaged));
            if mine.swap(DONE, SeqCst) == TIMED_OUT {
                LEFT_RUNNING.fetch_sub(1, SeqCst);
            }
            let _ = tx.send(result);
        })
        .map_err(|_| XlsxError::Damaged)?;
    match rx.recv_timeout(XLSX_TIMEOUT) {
        Ok(result) => result,
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            LEFT_RUNNING.fetch_add(1, SeqCst);
            if state.compare_exchange(RUNNING, TIMED_OUT, SeqCst, SeqCst).is_err() {
                LEFT_RUNNING.fetch_sub(1, SeqCst);
            }
            Err(XlsxError::TimedOut)
        }
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => Err(XlsxError::Damaged),
    }
}

use zeyt_doc_model::ooxml::normalize_part_path;

/// What the archive holds that IronCalc drops, by its parts.
fn simplified_by_parts(bytes: &[u8]) -> Result<BTreeSet<SheetSimplified>, XlsxError> {
    // The sheets as IronCalc finds them: by the workbook's relationships, wherever their parts lie.
    let (_, rels) = zeyt_doc_model::ooxml::parts(bytes, |n| {
        normalize_part_path(n) == "xl/_rels/workbook.xml.rels"
    })
    .map_err(|_| XlsxError::Damaged)?;
    let sheets: std::collections::HashSet<String> = rels
        .first()
        .map(|(_, x)| sheet_parts(x))
        .transpose()?
        .unwrap_or_default();
    let wanted = |n: &str| {
        let norm = normalize_part_path(n);
        norm == "xl/workbook.xml"
            || sheets.contains(&norm)
            || (norm.starts_with("xl/worksheets/") && norm.ends_with(".xml"))
    };
    let (names, xml) =
        zeyt_doc_model::ooxml::parts(bytes, wanted).map_err(|_| XlsxError::Damaged)?;
    let mut out = BTreeSet::new();
    for n in &names {
        let n = normalize_part_path(n);
        let found = [
            ("xl/charts/", SheetSimplified::Charts),
            ("xl/media/", SheetSimplified::Pictures),
            ("xl/drawings/", SheetSimplified::Pictures),
            ("xl/pivottables/", SheetSimplified::PivotTables),
            ("xl/pivotcache/", SheetSimplified::PivotTables),
            ("xl/vbaproject", SheetSimplified::Macros),
            ("xl/externallinks/", SheetSimplified::ExternalLinks),
            ("xl/comments", SheetSimplified::Comments),
            ("xl/threadedcomments/", SheetSimplified::Comments),
        ];
        out.extend(
            found
                .iter()
                .filter(|(p, _)| n.starts_with(p))
                .map(|(_, s)| *s),
        );
    }
    let has = |x: &[u8], needle: &[u8]| x.windows(needle.len()).any(|w| w == needle);
    for (name, x) in &xml {
        zeyt_doc_model::ooxml::check_xml(x).map_err(|_| XlsxError::Damaged)?;
        let is_workbook = normalize_part_path(name) == "xl/workbook.xml";
        // Every formula of the sheets — of cells, conditional formats and data validations — and every defined name,
        // as the archive has them, before IronCalc parses any.
        let elements: &[&[u8]] = if is_workbook {
            &[b"definedName"]
        } else {
            &[b"f", b"formula", b"formula1", b"formula2"]
        };
        for text in element_texts(x, elements)? {
            zeyt_sheet_calc::guard::check_xlsx_formula(&text).map_err(|_| XlsxError::Formula)?;
        }
        if is_workbook {
            if has(x, b"<workbookProtection") {
                out.insert(SheetSimplified::Protection);
            }
            continue;
        }
        if has(x, b"<dataValidations") {
            out.insert(SheetSimplified::DataValidation);
        }
        if has(x, b"<sheetProtection") {
            out.insert(SheetSimplified::Protection);
        }
        if has(x, b" t=\"array\"") {
            out.insert(SheetSimplified::Formatting);
        }
    }
    Ok(out)
}

/// The texts of every `element` in an XML part (entities resolved), for the formula checks.
/// The parts the workbook's relationships name as worksheets (`Target` relative to `xl/`, or absolute from the root).
fn sheet_parts(rels: &[u8]) -> Result<std::collections::HashSet<String>, XlsxError> {
    use quick_xml::events::Event;
    let mut reader = quick_xml::Reader::from_reader(rels);
    let mut buf = Vec::new();
    let mut out = std::collections::HashSet::new();
    loop {
        match reader
            .read_event_into(&mut buf)
            .map_err(|_| XlsxError::Damaged)?
        {
            Event::Start(e) | Event::Empty(e) if e.local_name().as_ref() == b"Relationship" => {
                let attr = |k: &[u8]| {
                    e.attributes()
                        .flatten()
                        .find(|a| a.key.local_name().as_ref() == k)
                        .and_then(|a| {
                            a.decoded_and_normalized_value(
                                quick_xml::XmlVersion::Implicit1_0,
                                reader.decoder(),
                            )
                            .ok()
                            .map(|v| v.to_string())
                        })
                };
                if attr(b"Type").is_some_and(|t| t.ends_with("/worksheet"))
                    && let Some(target) = attr(b"Target")
                {
                    let raw = if target.starts_with(['/', '\\']) {
                        target
                    } else {
                        format!("xl/{target}")
                    };
                    out.insert(normalize_part_path(&raw));
                }
            }
            Event::Eof => break,
            _ => {}
        }
        buf.clear();
    }
    Ok(out)
}

fn element_texts(xml: &[u8], elements: &[&[u8]]) -> Result<Vec<String>, XlsxError> {
    use quick_xml::events::Event;
    let mut reader = quick_xml::Reader::from_reader(xml);
    let mut buf = Vec::new();
    let mut out = Vec::new();
    let mut current: Option<String> = None;
    loop {
        match reader
            .read_event_into(&mut buf)
            .map_err(|_| XlsxError::Damaged)?
        {
            Event::Start(e) if elements.contains(&e.local_name().as_ref()) => {
                current = Some(String::new())
            }
            Event::End(e) if elements.contains(&e.local_name().as_ref()) => {
                if let Some(text) = current.take() {
                    out.push(text);
                }
            }
            Event::Text(t) => {
                if let Some(c) = current.as_mut() {
                    c.push_str(&t.decode().map_err(|_| XlsxError::Damaged)?);
                }
            }
            Event::CData(t) => {
                if let Some(c) = current.as_mut() {
                    c.push_str(std::str::from_utf8(&t).map_err(|_| XlsxError::Damaged)?);
                }
            }
            Event::GeneralRef(r) => {
                if let Some(c) = current.as_mut() {
                    if r.is_char_ref() {
                        c.push(
                            r.resolve_char_ref()
                                .ok()
                                .flatten()
                                .ok_or(XlsxError::Damaged)?,
                        );
                    } else {
                        let name = r.decode().map_err(|_| XlsxError::Damaged)?;
                        c.push_str(match name.as_ref() {
                            "lt" => "<",
                            "gt" => ">",
                            "amp" => "&",
                            "quot" => "\"",
                            "apos" => "'",
                            _ => return Err(XlsxError::Damaged),
                        });
                    }
                }
            }
            Event::Eof => break,
            _ => {}
        }
        buf.clear();
    }
    Ok(out)
}

fn color_of(c: &Color, lost: &mut BTreeSet<SheetSimplified>) -> Option<String> {
    match c {
        Color::Rgb(s) => {
            let hex: String = s.trim_start_matches('#').chars().collect();
            let hex = if hex.len() == 8 {
                hex[2..].to_string()
            } else {
                hex
            };
            (hex.len() == 6 && hex.chars().all(|x| x.is_ascii_hexdigit()))
                .then(|| format!("#{}", hex.to_uppercase()))
        }
        Color::Theme(..) => {
            lost.insert(SheetSimplified::Formatting);
            None
        }
        Color::None => None,
    }
}

fn import_here(bytes: &[u8], peer: u64) -> Result<SheetImport, XlsxError> {
    let mut lost = simplified_by_parts(bytes)?;
    // IronCalc parses formulas recursively: on the engine's own large stack, as everything of the book does.
    let mut workbook = zeyt_sheet_calc::ids::on_engine_stack(|| {
        ironcalc::import::load_from_xlsx_bytes(bytes, "book", "en", "UTC")
    })
    .map_err(|_| XlsxError::Damaged)?
    .map_err(|_| XlsxError::Damaged)?;
    // The book's limits on what was read, before a model or ids are made for it.
    if workbook.worksheets.is_empty() || workbook.worksheets.len() > MAX_SHEETS {
        return Err(XlsxError::Limit("sheets"));
    }
    let mut cells_total = 0usize;
    for ws in &workbook.worksheets {
        let d = ws.dimension();
        if d.max_row as usize > MAX_ROWS || d.max_column as usize > MAX_COLS {
            return Err(XlsxError::Limit("sheet size"));
        }
        // A sheet has at most one `<col>` for each of Excel's columns; each is a span that is walked below.
        if ws.cols.len() > zeyt_sheet_calc::guard::COLUMNS_MOST {
            return Err(XlsxError::Limit("columns"));
        }
        cells_total += ws.sheet_data.cells().count();
    }
    if cells_total > zeyt_sheet_calc::guard::CELLS_MOST {
        return Err(XlsxError::Limit("cells"));
    }
    if !workbook.defined_names.is_empty() {
        lost.insert(SheetSimplified::NamedRanges);
    }
    if !workbook.tables.is_empty() {
        lost.insert(SheetSimplified::Formatting);
    }
    let default_font = workbook.styles.fonts.first().cloned();
    // Per sheet: what the book keeps beside the cells.
    struct Extra {
        name: String,
        hidden: bool,
        color: Option<String>,
        frozen: (i32, i32),
        merges: Vec<MergedCell>,
        rows: Vec<(i32, Option<u32>, bool)>,
        cols: Vec<(i32, i32, Option<u32>, bool)>,
    }
    let mut extras = Vec::new();
    for ws in &mut workbook.worksheets {
        if !ws.comments.is_empty() {
            lost.insert(SheetSimplified::Comments);
        }
        if !ws.links.is_empty() {
            lost.insert(SheetSimplified::Hyperlinks);
        }
        if !ws.conditional_formatting.is_empty() {
            lost.insert(SheetSimplified::ConditionalFormatting);
            // Drop conditional formatting before Model::from_workbook evaluates it without a work budget.
            ws.conditional_formatting.clear();
        }
        extras.push(Extra {
            name: ws.name.clone(),
            hidden: !matches!(ws.state, SheetState::Visible),
            color: color_of(&ws.color, &mut lost),
            frozen: (ws.frozen_rows, ws.frozen_columns),
            merges: ws.merged_cells.clone(),
            rows: ws
                .rows
                .iter()
                .map(|r| {
                    (
                        r.r,
                        r.custom_height
                            .then(|| r.height.clamp(0.0, 2000.0).round() as u32),
                        r.hidden,
                    )
                })
                .collect(),
            cols: ws
                .cols
                .iter()
                .map(|c| {
                    let w = c
                        .custom_width
                        .then(|| (c.width * POINTS_PER_CHAR).clamp(0.0, 2000.0).round() as u32);
                    (c.min, c.max.min(MAX_COLS as i32), w, c.hidden)
                })
                .collect(),
        });
    }
    let model = zeyt_sheet_calc::ids::on_engine_stack(|| Model::from_workbook(workbook, "en"))
        .map_err(|_| XlsxError::Damaged)?
        .map_err(|_| XlsxError::Damaged)?;
    // Cell styles before the model goes into the IdBook.
    let all = model.get_all_cells();
    let mut styles: Vec<(u32, i32, i32, Style)> = Vec::new();
    for cell in &all {
        let Ok(st) = model.get_style_for_cell(cell.index, cell.row, cell.column) else {
            continue;
        };
        let font = &st.font;
        if font.u || font.strike || st.border != Default::default() {
            lost.insert(SheetSimplified::Formatting);
        }
        if let Some(d) = &default_font
            && (font.sz != d.sz || font.name != d.name)
        {
            lost.insert(SheetSimplified::Formatting);
        }
        let align = match st.alignment.as_ref().map(|a| &a.horizontal) {
            Some(HorizontalAlignment::Left) => Align::Left,
            Some(HorizontalAlignment::Center) => Align::Center,
            Some(HorizontalAlignment::Right) => Align::Right,
            Some(HorizontalAlignment::General) | None => Align::General,
            Some(_) => {
                lost.insert(SheetSimplified::Formatting);
                Align::General
            }
        };
        let mine = Style {
            bold: font.b,
            italic: font.i,
            color: color_of(&font.color, &mut lost),
            fill: color_of(&st.fill.color, &mut lost),
            align,
            wrap: st.alignment.as_ref().is_some_and(|a| a.wrap_text),
            number_format: (st.num_fmt != "general"
                && !st.num_fmt.is_empty()
                && st.num_fmt.chars().count() <= 255)
                .then(|| st.num_fmt.clone()),
        };
        if !mine.is_default() && mine.valid() {
            styles.push((cell.index, cell.row, cell.column, mine));
        }
    }
    // Ids: rows and columns `rx…`/`cx…`, sheets `sx…`, in the order IdBook::from_model asks for them.
    let mut asked: Vec<(IdKind, String)> = Vec::new();
    let mut n = 0u64;
    let book = IdBook::from_model_sized(model, (MAX_ROWS, MAX_COLS), |kind| {
        n += 1;
        let id = match kind {
            IdKind::Row => format!("rx{n:x}"),
            IdKind::Column => format!("cx{n:x}"),
            IdKind::Sheet => format!("sx{n:x}"),
        };
        asked.push((kind, id.clone()));
        id
    })
    .map_err(|e| {
        if e.contains("more") {
            XlsxError::Limit("book")
        } else {
            XlsxError::Model(e)
        }
    })?;
    let mut sheets: Vec<(String, Vec<String>, Vec<String>)> = Vec::new();
    let (mut rows, mut cols) = (Vec::new(), Vec::new());
    for (kind, id) in asked {
        match kind {
            IdKind::Row => rows.push(id),
            IdKind::Column => cols.push(id),
            IdKind::Sheet => {
                sheets.push((id, std::mem::take(&mut rows), std::mem::take(&mut cols)))
            }
        }
    }
    if sheets.len() != extras.len() {
        return Err(XlsxError::Damaged);
    }
    // IronCalc's ids reach the last cell with data; merges, sizes, hiding and freezing may lie past it, and a grid
    // needs room to type: at least the size of a new sheet, at most the book's limits.
    for ((_, row_ids, col_ids), extra) in sheets.iter_mut().zip(&extras) {
        let mut need_rows = MIN_ROWS.max(extra.frozen.0);
        let mut need_cols = MIN_COLS.max(extra.frozen.1);
        for m in &extra.merges {
            need_rows = need_rows.max(m.row + m.height - 1);
            need_cols = need_cols.max(m.column + m.width - 1);
        }
        need_rows = extra.rows.iter().map(|r| r.0).fold(need_rows, i32::max);
        need_cols = extra
            .cols
            .iter()
            .filter(|c| c.2.is_some() || c.3)
            .map(|c| c.0)
            .fold(need_cols, i32::max);
        while row_ids.len() < (need_rows.max(0) as usize).min(MAX_ROWS) {
            n += 1;
            row_ids.push(format!("rx{n:x}"));
        }
        while col_ids.len() < (need_cols.max(0) as usize).min(MAX_COLS) {
            n += 1;
            col_ids.push(format!("cx{n:x}"));
        }
    }

    // The new book, as its creator's first change.
    let doc = LoroDoc::new();
    doc.set_peer_id(peer).map_err(|_| XlsxError::Damaged)?;
    let lerr = |e: loro::LoroError| XlsxError::Model(e.to_string());
    let style_dict = doc.get_map(STYLES);
    let list = doc.get_movable_list(SHEETS);
    let mut used_names: Vec<String> = Vec::new();
    for (index, ((sid, row_ids, col_ids), extra)) in sheets.iter().zip(&extras).enumerate() {
        let map = doc
            .get_map(SHEET)
            .insert_container(sid, LoroMap::new())
            .map_err(lerr)?;
        let mut name = crate::calc::excel_name(&extra.name, 1);
        let mut k = 1;
        // Alike as the engine finds names alike: in upper case (`SheetBook::sheets`).
        while used_names
            .iter()
            .any(|u| u.to_uppercase() == name.to_uppercase())
        {
            k += 1;
            name = crate::calc::excel_name(&extra.name, k);
        }
        used_names.push(name.clone());
        map.insert("name", name.as_str()).map_err(lerr)?;
        if extra.hidden {
            map.insert("hidden", true).map_err(lerr)?;
        }
        if let Some(c) = &extra.color {
            map.insert("color", c.as_str()).map_err(lerr)?;
        }
        let r = map
            .insert_container("rows", LoroMovableList::new())
            .map_err(lerr)?;
        let c = map
            .insert_container("cols", LoroMovableList::new())
            .map_err(lerr)?;
        let mut parts = HashMap::new();
        for key in ["cells", "style", "row", "col", "merges", "frozen", "tombs"] {
            parts.insert(
                key,
                map.insert_container(key, LoroMap::new()).map_err(lerr)?,
            );
        }
        for id in row_ids {
            r.push(id.as_str()).map_err(lerr)?;
        }
        for id in col_ids {
            c.push(id.as_str()).map_err(lerr)?;
        }
        let at = |axis: &[String], i: i32| {
            usize::try_from(i - 1)
                .ok()
                .and_then(|i| axis.get(i))
                .cloned()
        };
        // Inputs by ids, as the IdBook keeps them.
        for cell in all.iter().filter(|x| x.index as usize == index) {
            let (Some(rid), Some(cid)) = (at(row_ids, cell.row), at(col_ids, cell.column)) else {
                continue;
            };
            if let Some(input) = book.input(&CellId::new(sid, &rid, &cid))
                && !input.is_empty()
            {
                if input.chars().count() > crate::MAX_INPUT {
                    return Err(XlsxError::Limit("cell input"));
                }
                parts["cells"]
                    .insert(&cell_key(&rid, &cid), input)
                    .map_err(lerr)?;
            }
        }
        for (_, row, col, st) in styles.iter().filter(|x| x.0 as usize == index) {
            let (Some(rid), Some(cid)) = (at(row_ids, *row), at(col_ids, *col)) else {
                continue;
            };
            let key = st.key();
            if get_string(&style_dict, &key).is_none() {
                if style_dict.len() >= crate::MAX_STYLES {
                    return Err(XlsxError::Limit("styles"));
                }
                style_dict
                    .insert(&key, st.canonical().as_str())
                    .map_err(lerr)?;
            }
            parts["style"]
                .insert(&cell_key(&rid, &cid), key.as_str())
                .map_err(lerr)?;
        }
        for &(row, height, hidden) in &extra.rows {
            let Some(rid) = at(row_ids, row) else {
                continue;
            };
            if let Some(h) = height.filter(|h| *h > 0) {
                parts["row"]
                    .insert(&format!("h:{rid}"), LoroValue::I64(i64::from(h)))
                    .map_err(lerr)?;
            }
            if hidden {
                parts["row"]
                    .insert(&format!("x:{rid}"), true)
                    .map_err(lerr)?;
            }
        }
        // What the spans say of each column, a later span over an earlier one, before anything is written: spans
        // may overlap, and each column is then written once, not once for every span that covers it.
        let mut col_props: Vec<(Option<u32>, bool)> = vec![(None, false); col_ids.len()];
        for &(min, max, width, hidden) in &extra.cols {
            let last = usize::try_from(max).unwrap_or(0).min(col_props.len());
            let first = usize::try_from(min.max(1) - 1).unwrap_or(0).min(last);
            for (w, x) in &mut col_props[first..last] {
                if let Some(width) = width.filter(|w| *w > 0) {
                    *w = Some(width);
                }
                *x |= hidden;
            }
        }
        for (cid, &(width, hidden)) in col_ids.iter().zip(&col_props) {
            if let Some(w) = width {
                parts["col"]
                    .insert(&format!("h:{cid}"), LoroValue::I64(i64::from(w)))
                    .map_err(lerr)?;
            }
            if hidden {
                parts["col"]
                    .insert(&format!("x:{cid}"), true)
                    .map_err(lerr)?;
            }
        }
        for (k, m) in extra.merges.iter().enumerate() {
            let ends = (
                at(row_ids, m.row),
                at(col_ids, m.column),
                at(row_ids, m.row + m.height - 1),
                at(col_ids, m.column + m.width - 1),
            );
            if let (Some(r0), Some(c0), Some(r1), Some(c1)) = ends {
                parts["merges"]
                    .insert(
                        &format!("mx{index:x}.{k:x}"),
                        format!("{r0}|{c0}|{r1}|{c1}").as_str(),
                    )
                    .map_err(lerr)?;
            }
        }
        if let Some(rid) = at(row_ids, extra.frozen.0) {
            parts["frozen"].insert("rows", rid.as_str()).map_err(lerr)?;
        }
        if let Some(cid) = at(col_ids, extra.frozen.1) {
            parts["frozen"].insert("cols", cid.as_str()).map_err(lerr)?;
        }
        list.push(sid.as_str()).map_err(lerr)?;
    }
    doc.commit();
    let state = doc
        .export(loro::ExportMode::Snapshot)
        .map_err(|e| XlsxError::Model(e.to_string()))?;
    // The same checks as any book that is opened.
    let opened = SheetBook::open(&state, peer)?;
    drop(opened);
    Ok(SheetImport {
        state,
        simplified: lost.into_iter().collect(),
    })
}

impl SheetBook {
    /// The book as an `.xlsx`. Not on the main thread.
    pub fn xlsx_export(&self) -> Result<SheetExport, XlsxError> {
        // The export model parses every formula again: on the engine's stack.
        zeyt_sheet_calc::ids::on_engine_stack(|| {
            catch_unwind(AssertUnwindSafe(|| self.export_here())).unwrap_or(Err(XlsxError::Damaged))
        })
        .map_err(|_| XlsxError::Damaged)?
    }

    fn export_here(&self) -> Result<SheetExport, XlsxError> {
        let mut lost = BTreeSet::new();
        let mut model = Model::new_empty("book", "en", "UTC", "en").map_err(XlsxError::Model)?;
        model.zeyt_set_work_budget(Some(zeyt_sheet_calc::guard::WORK_MOST));
        self.sync_calc();
        let calc = crate::book::lock(&self.calc);
        let infos = self.sheets();
        let mut formulas: Vec<(u32, i32, i32)> = Vec::new();
        for (index, info) in infos.iter().enumerate() {
            let index = index as u32;
            if index == 0 {
                model
                    .rename_sheet_by_index(0, &info.name)
                    .map_err(XlsxError::Model)?;
            } else {
                model
                    .insert_sheet(&info.name, index, None)
                    .map_err(XlsxError::Model)?;
            }
            let s = self.sheet(&info.id)?;
            let rows = ids(&s.rows);
            let cols = ids(&s.cols);
            let ri: HashMap<&str, i32> = rows
                .iter()
                .enumerate()
                .map(|(i, x)| (x.as_str(), i as i32 + 1))
                .collect();
            let ci: HashMap<&str, i32> = cols
                .iter()
                .enumerate()
                .map(|(i, x)| (x.as_str(), i as i32 + 1))
                .collect();
            let mut inputs: Vec<(String, String)> = Vec::new();
            s.cells.for_each(|k, v| {
                if let loro::ValueOrContainer::Value(LoroValue::String(t)) = v {
                    inputs.push((k.to_string(), t.to_string()));
                }
            });
            for (k, input) in inputs {
                let Some((r, c)) = k.split_once('|') else {
                    continue;
                };
                let (Some(&row), Some(&col)) = (ri.get(r), ci.get(c)) else {
                    continue;
                };
                let text = if input.starts_with('=') {
                    formulas.push((index, row, col));
                    calc.as_ref()
                        .and_then(|b| b.0.engine_input(&CellId::new(&info.id, r, c)).ok())
                        .unwrap_or_else(|| "#REF!".to_string())
                } else {
                    input
                };
                model
                    .set_user_input(index, row, col, text)
                    .map_err(XlsxError::Model)?;
            }
            // Formulas without a style of the book's: no format of IronCalc's own either.
            for &(_, row, col) in formulas.iter().filter(|f| f.0 == index) {
                let mut st = model
                    .get_style_for_cell(index, row, col)
                    .map_err(XlsxError::Model)?;
                if st.num_fmt != "general" {
                    st.num_fmt = "general".to_string();
                    model
                        .set_cell_style(index, row, col, &st)
                        .map_err(XlsxError::Model)?;
                }
            }
            let mut styled: Vec<(String, String)> = Vec::new();
            s.style.for_each(|k, v| {
                if let loro::ValueOrContainer::Value(LoroValue::String(t)) = v {
                    styled.push((k.to_string(), t.to_string()));
                }
            });
            for (k, key) in styled {
                let Some((r, c)) = k.split_once('|') else {
                    continue;
                };
                let (Some(&row), Some(&col)) = (ri.get(r), ci.get(c)) else {
                    continue;
                };
                let mine = self.style(&key);
                let mut st = model
                    .get_style_for_cell(index, row, col)
                    .map_err(XlsxError::Model)?;
                st.font.b = mine.bold;
                st.font.i = mine.italic;
                st.font.color = mine.color.map_or(Color::None, Color::Rgb);
                st.fill.color = mine.fill.map_or(Color::None, Color::Rgb);
                if mine.align != Align::General || mine.wrap {
                    let mut a = st.alignment.unwrap_or_default();
                    a.horizontal = match mine.align {
                        Align::General => HorizontalAlignment::General,
                        Align::Left => HorizontalAlignment::Left,
                        Align::Center => HorizontalAlignment::Center,
                        Align::Right => HorizontalAlignment::Right,
                    };
                    a.wrap_text = mine.wrap;
                    st.alignment = Some(a);
                }
                // Only the book's own format: IronCalc gives a formula one of its own from what it refers to.
                st.num_fmt = mine.number_format.unwrap_or_else(|| "general".to_string());
                model
                    .set_cell_style(index, row, col, &st)
                    .map_err(XlsxError::Model)?;
            }
            for (i, id) in rows.iter().enumerate() {
                if let Some(h) = get_i64(&s.row, &format!("h:{id}")).filter(|h| *h > 0) {
                    // The setter takes pixels; the file keeps points (`ROW_HEIGHT_FACTOR` px a point).
                    model
                        .set_row_height(index, i as i32 + 1, h as f64 * ROW_HEIGHT_FACTOR)
                        .map_err(XlsxError::Model)?;
                }
                if get_bool(&s.row, &format!("x:{id}")) {
                    model
                        .set_row_hidden(index, i as i32 + 1, true)
                        .map_err(XlsxError::Model)?;
                }
            }
            for (i, id) in cols.iter().enumerate() {
                if let Some(w) = get_i64(&s.col, &format!("h:{id}")).filter(|w| *w > 0) {
                    // Pixels again; the file keeps characters (`COLUMN_WIDTH_FACTOR` px a character).
                    let chars = w as f64 / POINTS_PER_CHAR;
                    model
                        .set_column_width(index, i as i32 + 1, chars * COLUMN_WIDTH_FACTOR)
                        .map_err(XlsxError::Model)?;
                }
                if get_bool(&s.col, &format!("x:{id}")) {
                    model
                        .set_column_hidden(index, i as i32 + 1, true)
                        .map_err(XlsxError::Model)?;
                }
            }
            let merges = self.merges_of(&s, &rows, &cols);
            let ws = &mut model.workbook.worksheets[index as usize];
            for a in merges {
                ws.merged_cells.push(MergedCell {
                    row: a.row0 as i32 + 1,
                    column: a.col0 as i32 + 1,
                    width: (a.col1 - a.col0) as i32 + 1,
                    height: (a.row1 - a.row0) as i32 + 1,
                });
            }
            if info.frozen_rows > 0 {
                model
                    .set_frozen_rows(index, info.frozen_rows as i32)
                    .map_err(XlsxError::Model)?;
            }
            if info.frozen_cols > 0 {
                model
                    .set_frozen_columns(index, info.frozen_cols as i32)
                    .map_err(XlsxError::Model)?;
            }
            if let Some(c) = &info.color {
                // IronCalc 0.9.1 reads a tab colour but does not write one.
                lost.insert(SheetSimplified::Formatting);
                model
                    .set_sheet_color(index, &Color::Rgb(c.clone()))
                    .map_err(XlsxError::Model)?;
            }
            if info.hidden {
                model
                    .set_sheet_state(index, SheetState::Hidden)
                    .map_err(XlsxError::Model)?;
            }
        }
        drop(calc);
        model.evaluate();
        for (index, row, col) in formulas {
            if model
                .get_formatted_cell_value(index, row, col)
                .is_ok_and(|v| v == "#NAME?")
            {
                lost.insert(SheetSimplified::UnknownFunctions);
            }
        }
        let cursor =
            ironcalc::export::save_xlsx_to_writer(&model, std::io::Cursor::new(Vec::new()))
                .map_err(|e| XlsxError::Model(e.to_string()))?;
        Ok(SheetExport {
            bytes: cursor.into_inner(),
            simplified: lost.into_iter().collect(),
        })
    }
}
