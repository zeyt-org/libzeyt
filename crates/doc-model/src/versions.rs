// SPDX-License-Identifier: Apache-2.0
//! Earlier versions: a version is the state after some record of the stream — for each node,
//! how many of its ops it holds. Opened read only, compared with another for «Показать изменения», restored by a new
//! edit on top, copied into a new document without its history.

use crate::model::{BODY, DocModel, configure};
use crate::view::{Anchor, Heading, ImageInfo, Run};
use crate::{ModelError, TableView};
use loro::{ContainerTrait, ExportMode, Frontiers, LoroDoc, TextDelta, VersionVector, cursor::Side};
use std::collections::BTreeMap;

type R<T> = Result<T, ModelError>;

/// A version: (node, its next counter) for each node with ops in it.
pub type Version = Vec<(u64, u64)>;

/// A piece of «Показать изменения»: text both versions have, text the later one added (by node), or text it took out
/// (by node when one node made every change between the two; else none).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Redline {
    Kept(String),
    Inserted { text: String, peer: u64 },
    Deleted { text: String, peer: Option<u64> },
}

/// The changes between two versions: the text, and the cells of tables that differ (a table one version lacks: all
/// its cells).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Changes {
    pub text: Vec<Redline>,
    pub tables: Vec<(String, Vec<(u32, u32)>)>,
}

fn vv_of(version: &[(u64, u64)]) -> VersionVector {
    let mut vv = VersionVector::default();
    for &(peer, next) in version {
        if next > 0 {
            vv.insert(peer, next.min(i32::MAX as u64) as i32);
        }
    }
    vv
}

fn version_of(doc: &LoroDoc) -> Version {
    let mut v: Version = doc.oplog_vv().iter().map(|(p, c)| (*p, *c as u64)).filter(|(_, c)| *c > 0).collect();
    v.sort_unstable();
    v
}

/// The frontiers of `version` in `doc`, if the document's history holds it.
fn frontiers(doc: &LoroDoc, version: &[(u64, u64)]) -> R<Frontiers> {
    let vv = vv_of(version);
    let have = doc.oplog_vv();
    // Held: within what the document has, and not before the point its history was cut at (a shallow state).
    let cut = doc.shallow_since_vv();
    let before_cut = doc.is_shallow() && cut.iter().any(|(p, c)| vv.get(p).copied().unwrap_or(0) < *c);
    if before_cut || vv.iter().any(|(p, c)| have.get(p).copied().unwrap_or(0) < *c) {
        return Err(ModelError::Invalid("a version this document's history does not hold"));
    }
    Ok(doc.vv_to_frontiers(&vv))
}

impl DocModel {
    /// The state with its history exactly at `version` — each peer's edits up to its counter — for a snapshot of what
    /// the stream holds: this device's edits not yet accepted stay out.
    pub fn state_at(&self, version: &[(u64, u64)]) -> R<Vec<u8>> {
        let doc = self.doc();
        let at = frontiers(&doc, version)?;
        Ok(doc.export(loro::ExportMode::SnapshotAt { version: std::borrow::Cow::Owned(at) })?)
    }

    /// The version now.
    pub fn version_now(&self) -> Version {
        version_of(&self.doc())
    }

    /// An earlier version, read only.
    pub fn open_version(&self, version: &[(u64, u64)]) -> R<DocVersionView> {
        let doc = self.doc();
        let fork = doc.fork_at(&frontiers(&doc, version)?)?;
        configure(&fork);
        // Never written: the node only keeps Loro from choosing one.
        Ok(DocVersionView { model: DocModel::wrap(fork, u64::MAX - 1, 0)? })
    }

    /// A version given as its snapshot's state (checked like any state), read only.
    pub fn open_snapshot_version(&self, state: &[u8]) -> R<DocVersionView> {
        Ok(DocVersionView { model: DocModel::open(state, u64::MAX - 1)? })
    }

    /// «Восстановить эту версию» from its snapshot: by Loro's revert_to while the history holds the snapshot's heads;
    /// once the covered edits are gone, the snapshot's content written again by this edit. One undo step either way.
    pub fn restore_snapshot_version(&self, state: &[u8]) -> R<()> {
        crate::model::check_state(state)?;
        let snap = LoroDoc::from_snapshot(state)?;
        let heads: Version = snap.oplog_vv().iter().map(|(p, c)| (*p, *c as u64)).filter(|(_, c)| *c > 0).collect();
        let doc = self.doc();
        if frontiers(&doc, &heads).is_ok() {
            return self.restore_version(&heads);
        }
        let content = snap.diff(&Frontiers::default(), &snap.oplog_frontiers())?;
        self.alone(|| {
            // Everything out by plain ops (a cut history cannot go back to the start), then the snapshot's content in.
            let body = doc.get_text(BODY);
            body.delete(0, body.len_unicode())?;
            for root in [crate::model::TABLES, crate::model::IMAGES] {
                let m = doc.get_map(root);
                for k in m.keys().map(|k| k.to_string()).collect::<Vec<_>>() {
                    m.delete(&k)?;
                }
            }
            doc.apply_diff(content)?;
            self.commit();
            Ok(())
        })
    }

    /// «Восстановить эту версию»: new ops on top make the document what it was then; one undo step; the edit goes out
    /// as any other, and the version before it stays among the earlier ones.
    pub fn restore_version(&self, version: &[(u64, u64)]) -> R<()> {
        let doc = self.doc();
        let to = frontiers(&doc, version)?;
        // A step of its own, whatever was typed just before.
        self.alone(|| {
            doc.revert_to(&to)?;
            self.commit();
            Ok(())
        })
    }
}

/// Who deleted each character of the body between versions `a` and `b`: (node, counter) of the character → the node
/// whose change deleted it (the lowest node when several did at once).
fn deleters(doc: &LoroDoc, a: &VersionVector, b: &VersionVector) -> std::collections::HashMap<(u64, u64), u64> {
    let mut out = std::collections::HashMap::new();
    let Ok(json) = doc.export_json_updates(a, b) else { return out };
    let Ok(v) = serde_json::to_value(&json) else { return out };
    let peers: Vec<u64> = v["peers"].as_array().map(|p| p.iter().filter_map(|x| x.as_str()?.parse().ok()).collect()).unwrap_or_default();
    let real = |id: &str| -> Option<(u64, u64)> {
        let (c, i) = id.split_once('@')?;
        Some((*peers.get(i.parse::<usize>().ok()?)?, c.parse().ok()?))
    };
    for change in v["changes"].as_array().into_iter().flatten() {
        let Some((by, _)) = change["id"].as_str().and_then(real) else { continue };
        for op in change["ops"].as_array().into_iter().flatten() {
            if op["container"].as_str() != Some("cid:root-body:Text") || op["content"]["type"].as_str() != Some("delete") {
                continue;
            }
            let (Some((peer, start)), Some(len)) = (op["content"]["start_id"].as_str().and_then(real), op["content"]["len"].as_i64())
            else {
                continue;
            };
            for k in 0..len.unsigned_abs() {
                let e = out.entry((peer, start + k)).or_insert(by);
                *e = (*e).min(by);
            }
        }
    }
    out
}

/// An earlier version of a document: what it showed, nothing to edit.
#[derive(Debug)]
pub struct DocVersionView {
    model: DocModel,
}

impl DocVersionView {
    pub fn version_now(&self) -> Version {
        self.model.version_now()
    }
    pub fn runs(&self) -> Vec<Run> {
        self.model.runs()
    }
    pub fn plain_text(&self) -> String {
        self.model.plain_text()
    }
    pub fn table(&self, id: &str) -> Option<TableView> {
        self.model.table(id)
    }
    pub fn image(&self, id: &str) -> Option<ImageInfo> {
        self.model.image(id)
    }
    pub fn anchors(&self) -> Vec<Anchor> {
        self.model.anchors()
    }
    pub fn outline(&self) -> Vec<Heading> {
        self.model.outline()
    }

    /// «Показать изменения»: from `since` (an earlier version) to this one.
    pub fn changes(&self, since: &[(u64, u64)]) -> R<Changes> {
        let doc = self.model.doc();
        let a = frontiers(&doc, since)?;
        let b = doc.oplog_frontiers();
        let diff = doc.diff(&a, &b)?;
        let old = doc.fork_at(&a)?;
        let (body_a, body_b) = (old.get_text(BODY), doc.get_text(BODY));
        // Who took each character out: the deletions between the two versions, read from the history (their cost is
        // the edits between the versions, not the document).
        let (vv_a, vv_b) = (doc.frontiers_to_vv(&a).unwrap_or_default(), doc.oplog_vv());
        let deleters = deleters(&doc, &vv_a, &vv_b);
        let mut text = Vec::new();
        let body_id = body_b.id();
        let delta = diff.iter().find_map(|(cid, d)| match d {
            loro::event::Diff::Text(t) if *cid == body_id => Some(t.clone()),
            _ => None,
        });
        let slice = |t: &loro::LoroText, from: usize, n: usize| t.slice(from, from + n).unwrap_or_default();
        match delta {
            None => text.push(Redline::Kept(body_b.to_string())),
            Some(delta) => {
                let (mut pa, mut pb) = (0usize, 0usize);
                for x in delta {
                    match x {
                        TextDelta::Retain { retain, .. } => {
                            text.push(Redline::Kept(slice(&body_b, pb, retain)));
                            pa += retain;
                            pb += retain;
                        }
                        TextDelta::Insert { insert, .. } => {
                            let n = insert.chars().count();
                            // In pieces by the node that wrote each character.
                            let mut piece = String::new();
                            let mut peer = None;
                            for (k, ch) in insert.chars().enumerate() {
                                let p = body_b.get_cursor(pb + k, Side::Middle).and_then(|c| c.id).map(|id| id.peer).unwrap_or(0);
                                if peer.is_some_and(|q| q != p) {
                                    text.push(Redline::Inserted { text: std::mem::take(&mut piece), peer: peer.unwrap_or(0) });
                                }
                                peer = Some(p);
                                piece.push(ch);
                            }
                            if !piece.is_empty() {
                                text.push(Redline::Inserted { text: piece, peer: peer.unwrap_or(0) });
                            }
                            pb += n;
                        }
                        TextDelta::Delete { delete } => {
                            // In pieces by who deleted each character.
                            let mut piece = String::new();
                            let mut by: Option<Option<u64>> = None;
                            for (k, ch) in slice(&body_a, pa, delete).chars().enumerate() {
                                let id = body_a.get_cursor(pa + k, Side::Middle).and_then(|c| c.id);
                                let who = id.and_then(|id| deleters.get(&(id.peer, id.counter as u64)).copied());
                                if by.is_some_and(|b| b != who) {
                                    text.push(Redline::Deleted { text: std::mem::take(&mut piece), peer: by.flatten() });
                                }
                                by = Some(who);
                                piece.push(ch);
                            }
                            if !piece.is_empty() {
                                text.push(Redline::Deleted { text: piece, peer: by.flatten() });
                            }
                            pa += delete;
                        }
                    }
                }
                // What the delta leaves after its last retain is kept too.
                let rest = body_b.len_unicode().saturating_sub(pb);
                if rest > 0 {
                    text.push(Redline::Kept(slice(&body_b, pb, rest)));
                }
            }
        }
        // Tables: cell by cell, at their places in each version.
        let older = DocModel::wrap(old, u64::MAX - 2, 0)?;
        let mut ids: Vec<String> = Vec::new();
        for r in self.model.runs().into_iter().chain(older.runs()) {
            if let Some(crate::Object::Table(id)) = r.attrs.object
                && !ids.contains(&id)
            {
                ids.push(id);
            }
        }
        let cells = |t: Option<TableView>| -> BTreeMap<(u32, u32), String> {
            t.map(|t| t.cells.into_iter().map(|c| ((c.row, c.col), c.runs.into_iter().map(|r| r.text).collect())).collect())
                .unwrap_or_default()
        };
        let mut tables = Vec::new();
        for id in ids {
            let (was, now) = (cells(older.table(&id)), cells(self.model.table(&id)));
            let mut changed: Vec<(u32, u32)> = now.keys().chain(was.keys()).copied().filter(|k| was.get(k) != now.get(k)).collect();
            changed.sort_unstable();
            changed.dedup();
            if !changed.is_empty() {
                tables.push((id, changed));
            }
        }
        Ok(Changes { text, tables })
    }

    /// «Сохранить копию»: a new document with this version's content and none of its history, written by `peer`.
    pub fn save_copy(&self, peer: u64) -> R<Vec<u8>> {
        let doc = self.model.doc();
        let copy = LoroDoc::new();
        copy.set_peer_id(peer)?;
        configure(&copy);
        copy.apply_diff(doc.diff(&Frontiers::default(), &doc.oplog_frontiers())?)?;
        copy.commit();
        Ok(copy.export(ExportMode::Snapshot)?)
    }
}
