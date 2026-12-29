// SPDX-License-Identifier: Apache-2.0
//! Changes for the grid (the design notes T4), from Loro's diff events: which cells to read again, or the whole window.

use crate::book::{SHEET, SHEETS, STYLES, lock};
use loro::event::{Diff, DiffEvent};
use loro::{ContainerID, EventTriggerKind, Index, LoroDoc, Subscription};
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SheetOrigin {
    #[default]
    Local,
    Remote,
    Undo,
}

/// One change of the book.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SheetChange {
    /// These cells (row id, column id) show something new: read them again.
    Values {
        origin: SheetOrigin,
        sheet: String,
        cells: Vec<(String, String)>,
    },
    /// These cells have another style.
    Styles {
        origin: SheetOrigin,
        sheet: String,
        cells: Vec<(String, String)>,
    },
    /// Rows or columns inserted, deleted, moved, hidden or resized; merges or freezing; the personal filter: read the
    /// window again. An empty sheet id — every sheet.
    Structure { origin: SheetOrigin, sheet: String },
    /// The list of sheets, a name, a colour or hiding.
    Sheets { origin: SheetOrigin },
    /// The book went back to its last checked version: read everything again.
    Reset,
}

#[derive(Debug, Default)]
pub(crate) struct EventState {
    pub(crate) changes: Vec<SheetChange>,
    pub(crate) origin: SheetOrigin,
    /// The formulas' view (`calc.rs`) matches the book's structure; false — build it again.
    pub(crate) calc_built: bool,
    /// Cells (sheet, row id, column id) whose input changed since the view last caught up.
    pub(crate) calc_cells: Vec<(String, String, String)>,
    /// Cells whose style (and so number format) changed since then.
    pub(crate) calc_styles: Vec<(String, String, String)>,
    /// The limits were checked on the whole book since the last change of the sheet list; false — check it all.
    pub(crate) limits_known: bool,
    /// Cells whose input changed since the last check of the limits (review finding 3: only what a record touched).
    pub(crate) limit_cells: Vec<(String, String, String)>,
}

/// Past this many unchecked cells the next check reads the whole book instead.
const LIMIT_CELLS_MOST: usize = 100_000;

fn push(state: &mut EventState, change: SheetChange) {
    // Join cells of the same kind and sheet that come in one event.
    if let Some(last) = state.changes.last_mut() {
        match (last, &change) {
            (
                SheetChange::Values {
                    origin,
                    sheet,
                    cells,
                },
                SheetChange::Values {
                    origin: o,
                    sheet: s,
                    cells: c,
                },
            )
            | (
                SheetChange::Styles {
                    origin,
                    sheet,
                    cells,
                },
                SheetChange::Styles {
                    origin: o,
                    sheet: s,
                    cells: c,
                },
            ) if o == origin && s == sheet => {
                cells.extend(c.iter().cloned());
                return;
            }
            _ => {}
        }
    }
    if !state.changes.contains(&change) {
        state.changes.push(change);
    }
}

pub(crate) fn subscribe(doc: &LoroDoc, state: Arc<Mutex<EventState>>) -> Subscription {
    doc.subscribe_root(Arc::new(move |event: DiffEvent<'_>| {
        let mut state = lock(&state);
        let origin = match event.triggered_by {
            EventTriggerKind::Import => SheetOrigin::Remote,
            EventTriggerKind::Local => state.origin,
            EventTriggerKind::Checkout => return,
        };
        for diff in &event.events {
            let root = |name: &str| matches!(diff.target, ContainerID::Root { name: n, .. } if n.as_str() == name);
            if root(SHEETS) || root(SHEET) {
                state.calc_built = false;
                state.limits_known = false;
                push(&mut state, SheetChange::Sheets { origin });
                continue;
            }
            if root(STYLES) {
                continue;
            }
            // Inside sheet/<id>/<part>: each path step is a container and its key in its parent.
            let sheet = match (diff.path.first(), diff.path.get(1)) {
                (Some((ContainerID::Root { name, .. }, _)), Some((_, Index::Key(key)))) if name.as_str() == SHEET => {
                    key.to_string()
                }
                _ => continue,
            };
            let part = match diff.path.get(2) {
                Some((_, Index::Key(k))) => k.to_string(),
                _ => {
                    // The sheet map itself: name, colour, hidden. A name is in formulas.
                    state.calc_built = false;
                    push(&mut state, SheetChange::Sheets { origin });
                    continue;
                }
            };
            let cells = |d: &Diff<'_>| -> Vec<(String, String)> {
                match d {
                    Diff::Map(m) => m
                        .updated
                        .keys()
                        .filter_map(|k| k.split_once('|').map(|(r, c)| (r.to_string(), c.to_string())))
                        .collect(),
                    _ => Vec::new(),
                }
            };
            let with_sheet = |cells: &[(String, String)]| -> Vec<(String, String, String)> {
                cells.iter().map(|(r, c)| (sheet.clone(), r.clone(), c.clone())).collect()
            };
            match part.as_str() {
                "cells" => {
                    let cells = cells(&diff.diff);
                    let more = with_sheet(&cells);
                    if state.limit_cells.len() + more.len() > LIMIT_CELLS_MOST {
                        state.limits_known = false;
                        state.limit_cells.clear();
                    } else {
                        state.limit_cells.extend(more.iter().cloned());
                    }
                    state.calc_cells.extend(more);
                    push(&mut state, SheetChange::Values { origin, sheet, cells })
                }
                "style" => {
                    let cells = cells(&diff.diff);
                    let more = with_sheet(&cells);
                    state.calc_styles.extend(more);
                    push(&mut state, SheetChange::Styles { origin, sheet, cells })
                }
                // Rows and columns: positions in every formula.
                "rows" | "cols" => {
                    state.calc_built = false;
                    push(&mut state, SheetChange::Structure { origin, sheet })
                }
                // Tombstones only serve formulas.
                "tombs" => {}
                _ => push(&mut state, SheetChange::Structure { origin, sheet }),
            }
        }
    }))
}
