// SPDX-License-Identifier: Apache-2.0
//! The personal view: this person's filters, kept on the device by (`doc_id`, view id), never in the book (the design notes T5). A small object of its own, so it can later move to the person's `appdata/tables` without a migration.
//!
//! ```text
//! view = 1 (version) | doc_id (16) | view id (16) | count (u16, ≤ 200) | sheet*
//! sheet = id (short) | count (u16, ≤ 1024) | filter*
//! filter = column id (short) | 1 | count (u16, ≤ 4096) | value (short)* — show only these values
//!        | column id (short) | 2 | op (u8) | operand (short) — a condition
//! short = length (u16) | UTF-8
//! ```
//! Numbers are big-endian. Only ids, no screen indices, so the bytes can later sync between the person's devices.

use crate::SheetError;
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq)]
pub enum Filter {
    /// Show only rows whose cell shows one of these.
    Values(Vec<String>),
    Greater(f64),
    Less(f64),
    Contains(String),
    Empty,
    NotEmpty,
}

impl Filter {
    /// Whether a row stays: by the text a cell shows, and by the number behind it when it is one.
    pub fn keeps(&self, display: &str, number: Option<f64>) -> bool {
        let number = number.or_else(|| display.trim().parse::<f64>().ok());
        match self {
            Filter::Values(v) => v.iter().any(|x| x == display),
            Filter::Greater(n) => number.is_some_and(|x| x > *n),
            Filter::Less(n) => number.is_some_and(|x| x < *n),
            Filter::Contains(t) => display.to_lowercase().contains(&t.to_lowercase()),
            Filter::Empty => display.is_empty(),
            Filter::NotEmpty => !display.is_empty(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct PersonalView {
    pub doc_id: [u8; 16],
    /// Which of this person's views of the document (one for now).
    pub view_id: [u8; 16],
    /// sheet id → column id → filter.
    pub sheets: BTreeMap<String, BTreeMap<String, Filter>>,
}

const MAX_SHORT: usize = 32 * 1024;

fn short(out: &mut Vec<u8>, s: &str) {
    // Cut on a character's boundary, so the bytes stay UTF-8 and read back (review finding 7).
    let mut end = s.len().min(MAX_SHORT);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    let b = &s.as_bytes()[..end];
    out.extend_from_slice(&(b.len() as u16).to_be_bytes());
    out.extend_from_slice(b);
}

struct Reader<'a> {
    b: &'a [u8],
}

impl Reader<'_> {
    fn take(&mut self, n: usize) -> Option<&[u8]> {
        if self.b.len() < n {
            return None;
        }
        let (a, rest) = self.b.split_at(n);
        self.b = rest;
        Some(a)
    }
    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|x| x[0])
    }
    fn u16(&mut self) -> Option<usize> {
        self.take(2)
            .map(|x| u16::from_be_bytes([x[0], x[1]]) as usize)
    }
    fn short(&mut self) -> Option<String> {
        let n = self.u16()?;
        if n > MAX_SHORT {
            return None;
        }
        String::from_utf8(self.take(n)?.to_vec()).ok()
    }
}

impl PersonalView {
    pub fn sheet(&self, sheet: &str) -> Option<&BTreeMap<String, Filter>> {
        self.sheets.get(sheet).filter(|f| !f.is_empty())
    }

    pub fn set(
        &mut self,
        sheet: &str,
        col: &str,
        filter: Option<Filter>,
    ) -> Result<(), SheetError> {
        match filter {
            Some(Filter::Values(v)) if v.len() > 4096 => {
                return Err(SheetError::Limit("filter values"));
            }
            Some(f) => {
                if self.sheets.len() >= crate::MAX_SHEETS && !self.sheets.contains_key(sheet) {
                    return Err(SheetError::Limit("sheets"));
                }
                self.sheets
                    .entry(sheet.to_string())
                    .or_default()
                    .insert(col.to_string(), f);
            }
            None => {
                if let Some(s) = self.sheets.get_mut(sheet) {
                    s.remove(col);
                }
            }
        }
        Ok(())
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![1];
        out.extend_from_slice(&self.doc_id);
        out.extend_from_slice(&self.view_id);
        out.extend_from_slice(&(self.sheets.len() as u16).to_be_bytes());
        for (sheet, filters) in &self.sheets {
            short(&mut out, sheet);
            out.extend_from_slice(&(filters.len() as u16).to_be_bytes());
            for (col, f) in filters {
                short(&mut out, col);
                match f {
                    Filter::Values(v) => {
                        out.push(1);
                        out.extend_from_slice(&(v.len() as u16).to_be_bytes());
                        for x in v {
                            short(&mut out, x);
                        }
                    }
                    other => {
                        out.push(2);
                        let (op, operand) = match other {
                            Filter::Greater(n) => (1, n.to_string()),
                            Filter::Less(n) => (2, n.to_string()),
                            Filter::Contains(t) => (3, t.clone()),
                            Filter::Empty => (4, String::new()),
                            _ => (5, String::new()),
                        };
                        out.push(op);
                        short(&mut out, &operand);
                    }
                }
            }
        }
        out
    }

    /// Reads the bytes strictly: an unknown version, kind or operator, a limit passed or bytes left over — `None`.
    pub fn decode(bytes: &[u8]) -> Option<PersonalView> {
        let mut r = Reader { b: bytes };
        if r.u8()? != 1 {
            return None;
        }
        let doc_id: [u8; 16] = r.take(16)?.try_into().ok()?;
        let view_id: [u8; 16] = r.take(16)?.try_into().ok()?;
        let n = r.u16()?;
        if n > crate::MAX_SHEETS {
            return None;
        }
        let mut sheets = BTreeMap::new();
        for _ in 0..n {
            let sheet = r.short()?;
            let m = r.u16()?;
            if m > crate::MAX_COLS {
                return None;
            }
            let mut filters = BTreeMap::new();
            for _ in 0..m {
                let col = r.short()?;
                let f = match r.u8()? {
                    1 => {
                        let k = r.u16()?;
                        if k > 4096 {
                            return None;
                        }
                        Filter::Values((0..k).map(|_| r.short()).collect::<Option<Vec<_>>>()?)
                    }
                    2 => {
                        let op = r.u8()?;
                        let operand = r.short()?;
                        let number = || operand.parse::<f64>().ok().filter(|x| x.is_finite());
                        match op {
                            1 => Filter::Greater(number()?),
                            2 => Filter::Less(number()?),
                            3 => Filter::Contains(operand),
                            4 => Filter::Empty,
                            5 => Filter::NotEmpty,
                            _ => return None,
                        }
                    }
                    _ => return None,
                };
                filters.insert(col, f);
            }
            sheets.insert(sheet, filters);
        }
        if !r.b.is_empty() {
            return None;
        }
        Some(PersonalView {
            doc_id,
            view_id,
            sheets,
        })
    }
}
