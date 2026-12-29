// SPDX-License-Identifier: Apache-2.0
//! `.csv` in and out (the design notes T6.1): the separator, encoding and decimal mark by the device's region, formulas out as
//! their values, untrusted files bounded while they are read.

use crate::book::{ids, lock};
use crate::xlsx::{SheetExport, SheetImport, SheetSimplified, XlsxError};
use crate::{MAX_COLS, MAX_INPUT, MAX_ROWS, SheetBook, SheetError, ValueKind};
use loro::{LoroValue, ValueOrContainer};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use zeyt_sheet_calc::ids::CellId;
use std::panic::{AssertUnwindSafe, catch_unwind};

/// The largest `.csv` the import reads.
pub const MAX_CSV: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CsvSeparator {
    Comma,
    Semicolon,
    Tab,
    /// On import: the one that splits the first lines into the same number of fields.
    Auto,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CsvEncoding {
    /// UTF-8; on export with a byte order mark, so that Excel reads Cyrillic.
    Utf8,
    Windows1251,
    /// On import: a byte order mark or valid UTF-8 is UTF-8, anything else Windows-1251.
    Auto,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CsvDecimal {
    Point,
    Comma,
}

/// By the device's region (the design notes T6.1): Russia and Kazakhstan `;` and a decimal comma, elsewhere `,` and a point.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CsvOptions {
    pub separator: CsvSeparator,
    pub encoding: CsvEncoding,
    pub decimal: CsvDecimal,
}

fn byte(sep: CsvSeparator) -> u8 {
    match sep {
        CsvSeparator::Semicolon => b';',
        CsvSeparator::Tab => b'\t',
        CsvSeparator::Comma | CsvSeparator::Auto => b',',
    }
}

fn decode(bytes: &[u8], encoding: CsvEncoding) -> String {
    let utf8 = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    match encoding {
        CsvEncoding::Utf8 => utf8(bytes.strip_prefix(&[0xEF, 0xBB, 0xBF][..]).unwrap_or(bytes)),
        CsvEncoding::Windows1251 => encoding_rs::WINDOWS_1251
            .decode_without_bom_handling(bytes)
            .0
            .into_owned(),
        CsvEncoding::Auto => match bytes.strip_prefix(&[0xEF, 0xBB, 0xBF][..]) {
            Some(rest) => utf8(rest),
            None => match std::str::from_utf8(bytes) {
                Ok(t) => t.to_string(),
                Err(_) => encoding_rs::WINDOWS_1251
                    .decode_without_bom_handling(bytes)
                    .0
                    .into_owned(),
            },
        },
    }
}

/// The separator that splits the first lines into the same number (more than one) of fields.
fn guess(text: &str, fallback: CsvSeparator) -> CsvSeparator {
    let head: String = text.lines().take(20).collect::<Vec<_>>().join("\n");
    let mut best = (fallback, 0usize);
    for sep in [
        CsvSeparator::Semicolon,
        CsvSeparator::Comma,
        CsvSeparator::Tab,
    ] {
        let mut r = csv::ReaderBuilder::new()
            .has_headers(false)
            .flexible(true)
            .delimiter(byte(sep))
            .from_reader(head.as_bytes());
        let counts: Vec<usize> = r
            .records()
            .filter_map(Result::ok)
            .map(|rec| rec.len())
            .collect();
        let Some(&first) = counts.first() else {
            continue;
        };
        if first > 1 && counts.iter().all(|&c| c == first) && first > best.1 {
            best = (sep, first);
        }
    }
    best.0
}

/// A field with a decimal comma (`1 234,5`) as the book reads numbers (`1234.5`); anything else as it is.
fn with_point(field: &str) -> String {
    let t = field.trim();
    let digits: String = t
        .chars()
        .filter(|c| !matches!(c, ' ' | '\u{a0}' | '\u{202f}'))
        .collect();
    let numeric = !digits.is_empty()
        && digits
            .chars()
            .enumerate()
            .all(|(i, c)| c.is_ascii_digit() || c == ',' || (i == 0 && c == '-'))
        && digits.matches(',').count() <= 1
        && digits.chars().any(|c| c.is_ascii_digit());
    if numeric {
        digits.replace(',', ".")
    } else {
        field.to_string()
    }
}

/// Reads a `.csv` into a new book of one sheet named `sheet_name` (the platform's string). Not on the main thread.
pub fn csv_import(
    bytes: Vec<u8>,
    peer: u64,
    options: CsvOptions,
    sheet_name: String,
) -> Result<SheetImport, XlsxError> {
    if bytes.len() > MAX_CSV {
        return Err(XlsxError::TooLarge);
    }
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name("zeyt-csv-import".into())
        .stack_size(8 * 1024 * 1024)
        .spawn(move || {
            let result = catch_unwind(AssertUnwindSafe(|| {
                import_here(&bytes, peer, options, &sheet_name)
            }))
            .unwrap_or(Err(XlsxError::Damaged));
            let _ = tx.send(result);
        })
        .map_err(|_| XlsxError::Damaged)?;
    match rx.recv_timeout(crate::xlsx::XLSX_TIMEOUT) {
        Ok(result) => result,
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Err(XlsxError::TimedOut),
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => Err(XlsxError::Damaged),
    }
}

fn import_here(
    bytes: &[u8],
    peer: u64,
    options: CsvOptions,
    sheet_name: &str,
) -> Result<SheetImport, XlsxError> {
    let text = decode(bytes, options.encoding);
    let sep = match options.separator {
        CsvSeparator::Auto => guess(&text, CsvSeparator::Comma),
        other => other,
    };
    let mut reader = csv::ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .delimiter(byte(sep))
        .from_reader(text.as_bytes());
    // Only the fields that hold something are kept, with their places: a file may be all separators, and its empty
    // fields, as many as its bytes, are neither held nor written one by one.
    let mut filled: Vec<(u32, u32, String)> = Vec::new();
    let mut rows = 0usize;
    let mut cols = 0usize;
    // The limits while reading, before the whole file is held.
    for (index, record) in reader.records().enumerate() {
        let record = record.map_err(|_| XlsxError::Damaged)?;
        if index >= MAX_ROWS {
            return Err(XlsxError::Limit("rows"));
        }
        if record.len() > MAX_COLS {
            return Err(XlsxError::Limit("columns"));
        }
        for (col, field) in record.iter().enumerate() {
            if field.is_empty() {
                continue;
            }
            if field.chars().count() > MAX_INPUT {
                return Err(XlsxError::Limit("cell input"));
            }
            let text = if options.decimal == CsvDecimal::Comma {
                with_point(field)
            } else {
                field.to_string()
            };
            filled.push((index as u32, col as u32, text));
            // Rows after the last one that holds something are only the file's final line ends.
            rows = index + 1;
        }
        if filled.len() > zeyt_sheet_calc::guard::CELLS_MOST {
            return Err(XlsxError::Limit("cells"));
        }
        cols = cols.max(record.len());
    }
    let rows = rows.clamp(100, MAX_ROWS) as u32;
    let cols = cols.clamp(26, MAX_COLS) as u32;
    let book = SheetBook::create(peer, sheet_name, rows, cols)?;
    let sheet = book.sheets()[0].id.clone();
    // Each field as typed by a person: a formula goes through the engine's guard, as typed input does.
    book.import_cells(&sheet, &filled).map_err(|e| match e {
        SheetError::Formula(_) => XlsxError::Formula,
        other => XlsxError::from(other),
    })?;
    Ok(SheetImport {
        state: book.state()?,
        simplified: Vec::new(),
    })
}

impl SheetBook {
    /// A sheet as `.csv`: what its cells show, formulas as their values; trailing empty rows and columns left out.
    pub fn csv_export(&self, sheet: &str, options: CsvOptions) -> Result<SheetExport, XlsxError> {
        let mut lost = BTreeSet::new();
        let sheets = self.sheets();
        if !sheets.iter().any(|s| s.id == sheet) {
            return Err(XlsxError::Model("no such sheet".into()));
        }
        if sheets.len() > 1 {
            lost.insert(SheetSimplified::OtherSheets);
        }
        // The cells that hold something are walked, not the sheet: a sheet is a hundred million places, and two cells
        // at its corners are still two cells. Each is found by the ids of its row and column, wherever those are now.
        self.alive()?;
        let s = self.sheet(sheet)?;
        let (row_ids, col_ids) = (ids(&s.rows), ids(&s.cols));
        let place = |axis: &[String]| -> HashMap<String, u32> {
            axis.iter()
                .enumerate()
                .map(|(i, id)| (id.clone(), i as u32))
                .collect()
        };
        let (row_at, col_at) = (place(&row_ids), place(&col_ids));
        let at = |key: &str| {
            let (r, c) = key.split_once('|')?;
            Some((*row_at.get(r)?, *col_at.get(c)?))
        };
        let mut styled = false;
        s.style.for_each(|k, _| styled |= at(k).is_some());
        if styled || !self.merges_of(&s, &row_ids, &col_ids).is_empty() {
            lost.insert(SheetSimplified::Formatting);
        }
        self.sync_calc();
        let calc = lock(&self.calc);
        let mut filled: BTreeMap<(u32, u32), String> = BTreeMap::new();
        s.cells.for_each(|k, v| {
            let ValueOrContainer::Value(LoroValue::String(input)) = v else {
                return;
            };
            let (Some((row, col)), Some((r, c))) = (at(k), k.split_once('|')) else {
                return;
            };
            let shown = crate::calc::shown(
                calc.as_ref().map(|c| &c.0),
                &CellId::new(sheet, r, c),
                input.as_str(),
            );
            if shown.kind == ValueKind::Empty {
                return;
            }
            if input.as_str().starts_with('=') {
                lost.insert(SheetSimplified::FormulasAsValues);
            }
            let value = match shown.kind {
                // The number itself, not as formatted, with the region's decimal mark.
                ValueKind::Number => {
                    let raw = shown
                        .number
                        .map_or_else(|| shown.display.clone(), format_number);
                    if options.decimal == CsvDecimal::Comma {
                        raw.replace('.', ",")
                    } else {
                        raw
                    }
                }
                // A text a spreadsheet would read as a formula is written as text (CSV injection).
                ValueKind::Text
                    if shown
                        .display
                        .starts_with(['=', '+', '-', '@', '\t', '\r']) =>
                {
                    format!("'{}", shown.display)
                }
                _ => shown.display,
            };
            filled.insert((row, col), value);
        });
        drop(calc);
        let (rows, cols) = filled
            .keys()
            .fold((0u32, 0u32), |(r, c), &(row, col)| {
                (r.max(row + 1), c.max(col + 1))
            });
        let sep = match options.separator {
            CsvSeparator::Auto => CsvSeparator::Comma,
            other => other,
        };
        let mut writer = csv::WriterBuilder::new()
            .delimiter(byte(sep))
            .from_writer(Vec::new());
        // A row at a time: the fields of a row that hold nothing are written, as a `.csv` has them, but never held
        // for the whole sheet at once.
        let mut cells = filled.iter().peekable();
        for row in 0..rows {
            let mut record = vec![""; cols as usize];
            while let Some((&(_, col), value)) = cells.next_if(|((r, _), _)| *r == row) {
                record[col as usize] = value.as_str();
            }
            writer
                .write_record(&record)
                .map_err(|e| XlsxError::Model(e.to_string()))?;
        }
        let text = String::from_utf8(
            writer
                .into_inner()
                .map_err(|e| XlsxError::Model(e.to_string()))?,
        )
        .unwrap_or_default();
        let bytes = match options.encoding {
            CsvEncoding::Windows1251 => {
                // A character Windows-1251 has no place for becomes «?».
                let mut out = Vec::with_capacity(text.len());
                for ch in text.chars() {
                    let mut buf = [0u8; 4];
                    let (enc, _, bad) = encoding_rs::WINDOWS_1251.encode(ch.encode_utf8(&mut buf));
                    if bad {
                        out.push(b'?');
                        lost.insert(SheetSimplified::Formatting);
                    } else {
                        out.extend_from_slice(&enc);
                    }
                }
                out
            }
            _ => {
                let mut out = vec![0xEF, 0xBB, 0xBF];
                out.extend_from_slice(text.as_bytes());
                out
            }
        };
        Ok(SheetExport {
            bytes,
            simplified: lost.into_iter().collect(),
        })
    }
}

/// A number as a CSV writes it: no grouping, no trailing zeros, no exponent for ordinary sizes.
fn format_number(n: f64) -> String {
    if n.fract() == 0.0 && n.abs() < 1e15 {
        format!("{}", n as i64)
    } else {
        format!("{n}")
    }
}
