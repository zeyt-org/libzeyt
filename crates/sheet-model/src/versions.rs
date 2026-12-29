// SPDX-License-Identifier: Apache-2.0
//! Earlier versions of a book: open read only, the cells that differ, restore by a new edit, a copy
//! without history.

use crate::book::{SheetBook, ids};
use crate::{SheetError, SheetInfo, Style, Window};
use loro::{ExportMode, Frontiers, LoroDoc, LoroValue, ValueOrContainer, VersionVector};
use std::collections::{BTreeMap, BTreeSet};

type R<T> = Result<T, SheetError>;

/// A cell whose input differs between two versions, by ids; empty — no input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SheetCellChange {
    pub sheet: String,
    pub row: String,
    pub col: String,
    pub before: String,
    pub after: String,
}

/// The changes between two versions of a book.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SheetChanges {
    pub cells: Vec<SheetCellChange>,
    /// (sheet, row id) of rows the later version has and the earlier does not; and the other way.
    pub rows_added: Vec<(String, String)>,
    pub rows_removed: Vec<(String, String)>,
    pub cols_added: Vec<(String, String)>,
    pub cols_removed: Vec<(String, String)>,
}

fn frontiers(doc: &LoroDoc, version: &[(u64, u64)]) -> R<Frontiers> {
    let mut vv = VersionVector::default();
    for &(peer, next) in version {
        if next > 0 {
            vv.insert(peer, next.min(i32::MAX as u64) as i32);
        }
    }
    let have = doc.oplog_vv();
    // Held: within what the book has, and not before the point its history was cut at (a shallow state).
    let cut = doc.shallow_since_vv();
    let before_cut = doc.is_shallow()
        && cut
            .iter()
            .any(|(p, c)| vv.get(p).copied().unwrap_or(0) < *c);
    if before_cut
        || vv
            .iter()
            .any(|(p, c)| have.get(p).copied().unwrap_or(0) < *c)
    {
        return Err(SheetError::Invalid(
            "a version this book's history does not hold",
        ));
    }
    Ok(doc.vv_to_frontiers(&vv))
}

impl SheetBook {
    /// The version now: for each node, how many of its ops the book holds.
    pub fn version_now(&self) -> Vec<(u64, u64)> {
        let mut v: Vec<(u64, u64)> = self
            .doc()
            .oplog_vv()
            .iter()
            .map(|(p, c)| (*p, *c as u64))
            .filter(|(_, c)| *c > 0)
            .collect();
        v.sort_unstable();
        v
    }

    /// An earlier version, read only.
    pub fn open_version(&self, version: &[(u64, u64)]) -> R<SheetVersionView> {
        let doc = self.doc();
        let fork = doc.fork_at(&frontiers(&doc, version)?)?;
        Ok(SheetVersionView {
            book: SheetBook::wrap(fork, u64::MAX - 1, 0)?,
        })
    }

    /// A version given as its snapshot's state (checked like any state), read only.
    pub fn open_snapshot_version(&self, state: &[u8]) -> R<SheetVersionView> {
        Ok(SheetVersionView {
            book: SheetBook::open(state, u64::MAX - 1)?,
        })
    }

    /// «Восстановить эту версию» from its snapshot: revert_to while the history holds its heads; else the snapshot's
    /// content written again by this edit.
    pub fn restore_snapshot_version(&self, state: &[u8]) -> R<()> {
        zeyt_doc_model::check_state_within(state, zeyt_doc_model::MAX_STATE_UNPACKED)?;
        // The snapshot is held to the book's limits as any state that is opened, before any of it is written here: a
        // refusal after the edit is committed would leave the edit in the book.
        drop(SheetBook::open(state, u64::MAX - 1)?);
        let snap = LoroDoc::from_snapshot(state)?;
        let heads: Vec<(u64, u64)> = snap
            .oplog_vv()
            .iter()
            .map(|(p, c)| (*p, *c as u64))
            .filter(|(_, c)| *c > 0)
            .collect();
        let doc = self.doc();
        if frontiers(&doc, &heads).is_ok() {
            return self.restore_version(&heads);
        }
        let content = snap.diff(&Frontiers::default(), &snap.oplog_frontiers())?;
        // Everything out by plain ops (a cut history cannot go back to the start), then the snapshot's content in.
        let list = doc.get_movable_list(crate::book::SHEETS);
        list.delete(0, list.len())?;
        for root in [crate::book::SHEET, crate::book::STYLES] {
            let m = doc.get_map(root);
            for k in m.keys().map(|k| k.to_string()).collect::<Vec<_>>() {
                m.delete(&k)?;
            }
        }
        doc.apply_diff(content)?;
        doc.commit();
        if !self.within_limits() {
            return Err(SheetError::Limit("book"));
        }
        Ok(())
    }

    /// «Восстановить эту версию»: new ops on top; the version before stays among the earlier ones.
    pub fn restore_version(&self, version: &[(u64, u64)]) -> R<()> {
        let doc = self.doc();
        let to = frontiers(&doc, version)?;
        doc.revert_to(&to)?;
        doc.commit();
        Ok(())
    }
}

/// An earlier version of a book: what it showed, nothing to edit.
#[derive(Debug)]
pub struct SheetVersionView {
    book: SheetBook,
}

/// Every cell input of a book by (sheet, row id, col id), and its sheets' rows and columns.
#[allow(clippy::type_complexity)]
fn contents(
    book: &SheetBook,
) -> (
    BTreeMap<(String, String, String), String>,
    BTreeSet<(String, String)>,
    BTreeSet<(String, String)>,
) {
    let mut cells = BTreeMap::new();
    let (mut rows, mut cols) = (BTreeSet::new(), BTreeSet::new());
    for info in book.sheets() {
        let Ok(s) = book.sheet(&info.id) else {
            continue;
        };
        rows.extend(ids(&s.rows).into_iter().map(|r| (info.id.clone(), r)));
        cols.extend(ids(&s.cols).into_iter().map(|c| (info.id.clone(), c)));
        s.cells.for_each(|k, v| {
            if let (Some((r, c)), ValueOrContainer::Value(LoroValue::String(t))) =
                (k.split_once('|'), v)
            {
                cells.insert(
                    (info.id.clone(), r.to_string(), c.to_string()),
                    t.to_string(),
                );
            }
        });
    }
    (cells, rows, cols)
}

impl SheetVersionView {
    pub fn version(&self) -> Vec<(u64, u64)> {
        self.book.version_now()
    }
    pub fn sheets(&self) -> Vec<SheetInfo> {
        self.book.sheets()
    }
    pub fn window(&self, sheet: &str, row0: u32, rows: u32, col0: u32, cols: u32) -> R<Window> {
        self.book.window(sheet, row0, rows, col0, cols)
    }
    pub fn style(&self, key: &str) -> Style {
        self.book.style(key)
    }
    pub fn input(&self, sheet: &str, row: u32, col: u32) -> R<String> {
        self.book.input(sheet, row, col)
    }

    /// The cells, rows and columns that differ from `since` (an earlier version) to this one.
    pub fn changes(&self, since: &[(u64, u64)]) -> R<SheetChanges> {
        let doc = self.book.doc();
        let older = SheetBook::wrap(doc.fork_at(&frontiers(&doc, since)?)?, u64::MAX - 2, 0)?;
        let (was, rows_a, cols_a) = contents(&older);
        let (now, rows_b, cols_b) = contents(&self.book);
        let keys: BTreeSet<&(String, String, String)> = was.keys().chain(now.keys()).collect();
        let mut out = SheetChanges::default();
        for k in keys {
            let (before, after) = (
                was.get(k).cloned().unwrap_or_default(),
                now.get(k).cloned().unwrap_or_default(),
            );
            if before != after {
                out.cells.push(SheetCellChange {
                    sheet: k.0.clone(),
                    row: k.1.clone(),
                    col: k.2.clone(),
                    before,
                    after,
                });
            }
        }
        out.rows_added = rows_b.difference(&rows_a).cloned().collect();
        out.rows_removed = rows_a.difference(&rows_b).cloned().collect();
        out.cols_added = cols_b.difference(&cols_a).cloned().collect();
        out.cols_removed = cols_a.difference(&cols_b).cloned().collect();
        Ok(out)
    }

    /// «Сохранить копию»: the state of a new book with this content and none of its history, written by `peer`.
    pub fn save_copy(&self, peer: u64) -> R<Vec<u8>> {
        let doc = self.book.doc();
        let copy = LoroDoc::new();
        copy.set_peer_id(peer)?;
        copy.apply_diff(doc.diff(&Frontiers::default(), &doc.oplog_frontiers())?)?;
        copy.commit();
        Ok(copy.export(ExportMode::Snapshot)?)
    }
}
