// SPDX-License-Identifier: Apache-2.0
//! Formulas and values: the book keeps one `IdBook` (`zeyt-sheet-calc`) as a view of its Loro state (the design notes T8).
//!
//! Edits of cells reach it as `IdBook::set` (only the formulas they touch run again); anything structural — rows,
//! columns, sheets, a sort, an undo of structure, a rollback, a co-author's structural record — builds it again from
//! the book. It is brought up to date lazily, when values are read or changes taken, never from Loro's event handler.

use crate::ValueKind;
use crate::sort::Key;
use zeyt_sheet_calc::ids::{CellId, IdBook, Raw};

/// The formulas' view, kept by the book under its mutex. `IdBook` is `Send + Sync` (the fork's range cache shares
/// through `Arc`, sheet-calc 86fe8f15), so no `unsafe` is needed here.
pub(crate) struct Calc(pub(crate) IdBook);

/// How a cell shows: the text, its kind, and what it sorts by.
pub(crate) struct Shown {
    pub(crate) display: String,
    pub(crate) kind: ValueKind,
    pub(crate) key: Key,
    /// The number behind the text, for filters by value.
    pub(crate) number: Option<f64>,
}

/// A cell's value: computed when the book calculates, the input itself when it cannot.
pub(crate) fn shown(calc: Option<&IdBook>, cell: &CellId, input: &str) -> Shown {
    if input.is_empty() {
        return Shown {
            display: String::new(),
            kind: ValueKind::Empty,
            key: Key::Empty,
            number: None,
        };
    }
    if let Some(book) = calc
        && let (Ok(display), Ok(raw)) = (book.value(cell), book.raw_value(cell))
    {
        return match raw {
            Raw::Empty => Shown {
                display,
                kind: ValueKind::Empty,
                key: Key::Empty,
                number: None,
            },
            Raw::Number(n) => Shown {
                display,
                kind: ValueKind::Number,
                key: Key::Number(n),
                number: Some(n),
            },
            Raw::Text(t) => Shown {
                display,
                kind: ValueKind::Text,
                key: Key::Text(t.to_lowercase()),
                number: None,
            },
            Raw::Boolean(b) => Shown {
                display,
                kind: ValueKind::Boolean,
                key: Key::Boolean(b),
                number: None,
            },
            Raw::Error(_) => Shown {
                display,
                kind: ValueKind::Error,
                key: Key::Error,
                number: None,
            },
        };
    }
    let (display, kind) = crate::book::plain_value(input);
    let key = Key::of(input);
    let number = match key {
        Key::Number(n) => Some(n),
        _ => None,
    };
    Shown {
        display,
        kind,
        key,
        number,
    }
}

/// A sheet name IronCalc and Excel accept, from any stored one: forbidden characters become `_`, at most 31
/// characters with the « (n)» that tells alike names apart.
pub(crate) fn excel_name(base: &str, n: u32) -> String {
    let clean: String = base
        .chars()
        .map(|c| {
            if "\\/*?:[]".contains(c) || c.is_control() {
                '_'
            } else {
                c
            }
        })
        .collect();
    let clean = clean.trim().trim_matches('\'').trim();
    let clean = if clean.is_empty() { "_" } else { clean };
    let suffix = if n <= 1 {
        String::new()
    } else {
        format!(" ({n})")
    };
    let keep = crate::MAX_NAME - suffix.chars().count();
    let mut out: String = clean.chars().take(keep).collect();
    out = out.trim_end().to_string();
    out.push_str(&suffix);
    out
}
