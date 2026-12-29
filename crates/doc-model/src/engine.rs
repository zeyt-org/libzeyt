// SPDX-License-Identifier: Apache-2.0
//! The Loro wrapper the records' checks need (the design notes–6): engine 1.
//!
//! An edit's engine bytes are `1 | Loro JSON schema version (u16) | Loro JSON updates` of one node's counters
//! `[n, n + len)`. Unlike Loro's binary updates, the JSON lists every change with its id and dependencies, so
//! [`describe`] says before anything is applied exactly which counters each change uses and what it depends on.
//! The JSON is checked strictly first ([`crate::strict`]), then read into our own mirror of Loro 1.19's schema with
//! unknown fields refused; only bytes that passed every check reach `import_json_updates`. Snapshots stay binary.

use crate::model::{DocModel, lock};
use crate::{MAX_STATE, ModelError};
use loro::{ID, LoroDoc, VersionVector};
use serde::Deserialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use zeyt_doc::EngineId;
use zeyt_doc::engine::{ChangeInfo, DocEngine, EngineError, OpId};

/// The wrapper's version: the first byte of the engine bytes.
pub const WRAPPER_VERSION: u8 = 1;

/// The JSON schema of Loro 1.19 (pinned in Cargo.toml): the only one the wrapper reads or writes.
pub const SCHEMA_VERSION: u16 = 1;

/// The most nodes a record's peer table may name.
pub const MAX_PEERS: usize = 1024;

/// The most `move` and `set` ops of a movable list in one record.
pub const MAX_LIST_MOVES: usize = 4096;

/// Lamports and list positions stay below 2^31.
const MAX_LAMPORT: u64 = i32::MAX as u64;

/// The largest engine bytes of one edit: the open content (1 | kind | engine | blob32 | padding) fits 256 KiB.
pub const MAX_CHANGES: usize = 256 * 1024 - 512;

// --- The mirror of Loro 1.19's JSON updates ---------------------------------------------------------------------------
// Every field is read by serde to refuse what does not fit; not all are used after that.

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
#[serde(deny_unknown_fields)]
struct Schema {
    schema_version: u16,
    start_version: BTreeMap<String, i64>,
    peers: Option<Vec<String>>,
    changes: Vec<Change>,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
#[serde(deny_unknown_fields)]
struct Change {
    id: String,
    timestamp: i64,
    deps: Vec<String>,
    lamport: i64,
    msg: Option<String>,
    ops: Vec<Op>,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
#[serde(deny_unknown_fields)]
struct Op {
    container: String,
    content: Value,
    counter: i64,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum TextOp {
    Insert { pos: u32, text: String },
    Delete { pos: i32, len: i32, start_id: String },
    Mark { start: u32, end: u32, style_key: String, style_value: Value, info: u8 },
    MarkEnd,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum MapOp {
    Insert { key: String, value: Value },
    Delete { key: String },
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum ListOp {
    Insert { pos: u32, value: Vec<Value> },
    Delete { pos: i32, len: i32, start_id: String },
    Move { from: u32, to: u32, elem_id: String },
    Set { elem_id: String, value: Value },
}

fn refuse(why: &'static str) -> EngineError {
    EngineError(why)
}

/// `counter@peer-index` → (counter, index).
fn split_id(id: &str) -> Result<(u64, usize), EngineError> {
    let (counter, peer) = id.split_once('@').ok_or(refuse("id"))?;
    let counter: u64 = counter.parse().map_err(|_| refuse("id counter"))?;
    let peer: usize = peer.parse().map_err(|_| refuse("id peer"))?;
    if counter >= i32::MAX as u64 {
        return Err(refuse("id counter"));
    }
    Ok((counter, peer))
}

/// `L<lamport>@<peer-index>` → (index, lamport): an element of a movable list, named by the lamport of its insert.
fn split_idlp(id: &str) -> Result<(usize, u64), EngineError> {
    let (lamport, peer) = id.strip_prefix('L').and_then(|x| x.split_once('@')).ok_or(refuse("element id"))?;
    let lamport: u64 = lamport.parse().map_err(|_| refuse("element id"))?;
    let peer: usize = peer.parse().map_err(|_| refuse("element id"))?;
    if lamport >= MAX_LAMPORT {
        return Err(refuse("element id"));
    }
    Ok((peer, lamport))
}

/// What one op refers to, by peer index: ids that must already exist, and containers it creates.
#[derive(Debug, Default)]
struct Refs {
    /// (peer index, lamport) of list elements a `move` or `set` names.
    elements: Vec<(usize, u64)>,
    /// A movable-list op: whether there is one, and how many elements it makes (an insert).
    list_op: Option<u64>,
    /// (peer index, lowest, highest counter) of the elements a deletion names by `start_id`.
    deletes: Vec<(usize, u64, u64)>,
    /// (peer index, counter) that must be in the document, or earlier in this record.
    existing: Vec<(usize, u64)>,
    /// (peer index, counter) of containers created by the op: exactly the op's own ids.
    created: Vec<(usize, u64)>,
}

/// A container id string → Loro's, with the node from the record's peer table.
fn real_container(cid: &str, peers: &[u64]) -> Result<loro::ContainerID, EngineError> {
    let rest = cid.strip_prefix("cid:").ok_or(refuse("container"))?;
    let (head, kind) = rest.rsplit_once(':').ok_or(refuse("container"))?;
    let kind = match kind {
        "MovableList" => loro::ContainerType::MovableList,
        "Text" => loro::ContainerType::Text,
        _ => return Err(refuse("container kind")),
    };
    match head.strip_prefix("root-") {
        Some(name) => Ok(loro::ContainerID::new_root(name, kind)),
        None => {
            let (counter, index) = split_id(head)?;
            let peer = *peers.get(index).ok_or(refuse("peer index"))?;
            Ok(loro::ContainerID::new_normal(ID { peer, counter: counter as i32 }, kind))
        }
    }
}

/// A container id `cid:<counter>@<index>:<Kind>`; root containers (`cid:root-…`) name no node.
fn container_id(cid: &str) -> Result<Option<(usize, u64)>, EngineError> {
    let rest = cid.strip_prefix("cid:").ok_or(refuse("container"))?;
    if rest.starts_with("root-") {
        return Ok(None);
    }
    let (id, _kind) = rest.rsplit_once(':').ok_or(refuse("container"))?;
    let (counter, index) = split_id(id)?;
    Ok(Some((index, counter)))
}

/// A value an op writes. A container in it (`🦜:cid:…`) is one the op creates; nowhere deeper.
fn value_container(v: &Value) -> Result<Option<(usize, u64)>, EngineError> {
    match v {
        Value::String(s) => match s.strip_prefix("🦜:") {
            Some(cid) if cid.starts_with("cid:") => container_id(cid)?.ok_or(refuse("root container in a value")).map(Some),
            _ => Ok(None),
        },
        Value::Array(a) => {
            if a.iter().any(|x| value_container(x).map(|c| c.is_some()).unwrap_or(true)) {
                return Err(refuse("container inside a value"));
            }
            Ok(None)
        }
        Value::Object(o) => {
            if o.values().any(|x| value_container(x).map(|c| c.is_some()).unwrap_or(true)) {
                return Err(refuse("container inside a value"));
            }
            Ok(None)
        }
        _ => Ok(None),
    }
}

/// The ids a deletion of `len` elements from `start_id` touches: its first and last element.
fn deleted(start_id: &str, len: i32, refs: &mut Refs) -> Result<u64, EngineError> {
    let (counter, index) = split_id(start_id)?;
    let n = u64::from(len.unsigned_abs());
    if n == 0 {
        return Err(refuse("empty op"));
    }
    // The ids go up from `start_id` either way; a negative length only says the positions go backwards from `pos`
    // (Backspace: `pos 9, len -3, start_id 8@0` takes ids 8, 9, 10 at positions 9, 8, 7).
    let last = counter + (n - 1);
    refs.existing.push((index, counter));
    refs.existing.push((index, last));
    refs.deletes.push((index, counter, last));
    Ok(n)
}

/// The number of counters an op uses, as Loro counts them; the op's fields checked by container kind; what it refers
/// to in `refs`.
fn op_len(op: &Op, refs: &mut Refs) -> Result<u64, EngineError> {
    if let Some(id) = container_id(&op.container)? {
        refs.existing.push(id);
    }
    let kind = op.container.rsplit(':').next().ok_or(refuse("container"))?;
    let content = op.content.clone();
    let len = match kind {
        "Text" => match serde_json::from_value::<TextOp>(content).map_err(|_| refuse("text op"))? {
            TextOp::Insert { text, .. } => text.chars().count() as u64,
            TextOp::Delete { len, start_id, .. } => deleted(&start_id, len, refs)?,
            TextOp::Mark { start, end, style_key, style_value, .. } => {
                // An empty mark is what Loro 1.19 makes of a position inside a character: other replicas then cannot
                // import the document (loro-dev/loro#1370). Positions in Loro's JSON are in characters.
                if end <= start {
                    return Err(refuse("empty mark"));
                }
                // A link from any co-author passes the same rule as one's own (review finding 7).
                if style_key == crate::view::LINK && !matches!(&style_value, Value::Null) {
                    match &style_value {
                        Value::String(url) if crate::view::safe_link(url) => {}
                        _ => return Err(refuse("link")),
                    }
                }
                if value_container(&style_value)?.is_some() {
                    return Err(refuse("container in a mark"));
                }
                1
            }
            TextOp::MarkEnd => 1,
        },
        "Map" => {
            if let MapOp::Insert { value, .. } = serde_json::from_value::<MapOp>(content).map_err(|_| refuse("map op"))?
                && let Some(id) = value_container(&value)?
            {
                refs.created.push(id);
            }
            1
        }
        "MovableList" => match serde_json::from_value::<ListOp>(content).map_err(|_| refuse("list op"))? {
            ListOp::Insert { value, pos } => {
                for v in &value {
                    if value_container(v)?.is_some() {
                        // The model never puts containers in lists.
                        return Err(refuse("container in a list"));
                    }
                }
                let _ = pos;
                refs.list_op = Some(value.len() as u64);
                value.len() as u64
            }
            ListOp::Delete { len, start_id, pos } => {
                let _ = pos;
                refs.list_op = Some(0);
                deleted(&start_id, len, refs)?
            }
            // Sorting: the element by the lamport of its insert. The positions are Loro's own list
            // indices (dead items counted), not what a reader sees: checked by their effect after the import.
            ListOp::Move { from, to, elem_id } => {
                if u64::from(from) >= MAX_LAMPORT || u64::from(to) >= MAX_LAMPORT {
                    return Err(refuse("move position"));
                }
                let (index, lamport) = split_idlp(&elem_id)?;
                refs.elements.push((index, lamport));
                refs.list_op = Some(0);
                1
            }
            ListOp::Set { elem_id, value } => {
                let (index, lamport) = split_idlp(&elem_id)?;
                refs.elements.push((index, lamport));
                let _ = (index, lamport);
                refs.list_op = Some(0);
                // A scalar, or a container the op makes itself; never someone's existing container.
                if let Some(id) = value_container(&value)? {
                    refs.created.push(id);
                }
                1
            }
        },
        // The model uses only texts, maps and movable lists.
        _ => return Err(refuse("container kind")),
    };
    if len == 0 {
        return Err(refuse("empty op"));
    }
    Ok(len)
}

/// What [`read`] finds: the checked Loro JSON, the changes it holds, each change's lamport as the record states it, and
/// the movable-list ops of each change that moves or sets (empty for the others).
type Read<'a> = (&'a [u8], Vec<ChangeInfo>, Vec<u64>, Lists, Vec<DeleteSpan>, Texts);

/// Each change's own dependencies as the record states them (not the references the checks add): whether the record
/// follows the document exactly.
#[derive(Debug, Clone, Default)]
struct Texts {
    causal: Vec<Vec<OpId>>,
}

/// What the record does to movable lists: whether it touches any, and the elements its inserts make — node and
/// lamports `[lo, hi]` (each new element is named by its insert's lamport).
#[derive(Debug, Clone, Default)]
struct Lists {
    touched: bool,
    /// The movable lists the record's ops name.
    containers: std::collections::HashSet<loro::ContainerID>,
    made: Vec<(u64, u64, u64)>,
    /// Elements the record moves or sets: one a co-author deleted at the same time comes back with a move (Loro keeps
    /// a moved element alive).
    named: std::collections::HashSet<(u64, u32)>,
}

/// The elements one deletion names: its container and the counters `[lo, hi]` of node `peer` from its `start_id`.
#[derive(Debug, Clone)]
struct DeleteSpan {
    container: loro::ContainerID,
    peer: u64,
    lo: u64,
    hi: u64,
}

/// Engine bytes → the checked Loro JSON, the changes it holds, and each change's lamport as the record states it.
fn read(bytes: &[u8]) -> Result<Read<'_>, EngineError> {
    if bytes.len() > MAX_CHANGES {
        return Err(refuse("too large"));
    }
    let (&wrapper, rest) = bytes.split_first().ok_or(refuse("empty"))?;
    // A version past ours is a newer app's edit, not damage: the screen asks to update (zeyt_doc::engine::NEWER).
    if wrapper > WRAPPER_VERSION {
        return Err(EngineError(zeyt_doc::engine::NEWER));
    }
    if wrapper != WRAPPER_VERSION || rest.len() < 2 {
        return Err(refuse("wrapper version"));
    }
    let schema_version = u16::from_be_bytes([rest[0], rest[1]]);
    let json = &rest[2..];
    if schema_version > SCHEMA_VERSION {
        return Err(EngineError(zeyt_doc::engine::NEWER));
    }
    if schema_version != SCHEMA_VERSION {
        return Err(refuse("schema version"));
    }
    crate::strict::check(json).map_err(|e| EngineError(e.0))?;
    let schema: Schema = serde_json::from_slice(json).map_err(|_| refuse("not Loro JSON updates"))?;
    if schema.schema_version != schema_version {
        return Err(refuse("schema version inside"));
    }
    let peers: Vec<u64> = schema
        .peers
        .as_ref()
        .ok_or(refuse("peer table"))?
        .iter()
        .map(|p| p.parse::<u64>().map_err(|_| refuse("peer")))
        .collect::<Result<_, _>>()?;
    if peers.iter().collect::<BTreeSet<_>>().len() != peers.len() {
        return Err(refuse("peer twice"));
    }
    for (peer, counter) in &schema.start_version {
        peer.parse::<u64>().map_err(|_| refuse("start version"))?;
        if *counter < 0 {
            return Err(refuse("start version"));
        }
    }
    if peers.len() > MAX_PEERS {
        return Err(refuse("peer table too long"));
    }
    let real = |index: usize| peers.get(index).copied().ok_or(refuse("peer index"));
    let mut used = BTreeSet::new();
    // Every reference to a node in the record: change ids, dependencies, container and element ids.
    let mut references: usize = 0;
    let mut out = Vec::with_capacity(schema.changes.len());
    let mut lamports = Vec::with_capacity(schema.changes.len());
    let mut lists = Lists::default();
    let mut texts = Texts::default();
    let mut deletes: Vec<DeleteSpan> = Vec::new();
    let mut moves: usize = 0;
    for change in &schema.changes {
        if change.timestamp != 0 || change.msg.is_some() {
            return Err(refuse("timestamp or message"));
        }
        if change.lamport < 0 {
            return Err(refuse("lamport"));
        }
        let (start, own) = split_id(&change.id)?;
        let peer = real(own)?;
        used.insert(own);
        references += 1;
        if change.ops.is_empty() {
            return Err(refuse("empty change"));
        }
        let mut deps: Vec<OpId> = Vec::with_capacity(change.deps.len());
        for dep in &change.deps {
            let (counter, index) = split_id(dep)?;
            used.insert(index);
            references += 1;
            deps.push(OpId { peer: real(index)?, counter });
        }
        texts.causal.push(deps.clone());
        // Ops one after another from the change's first counter; what each refers to must exist already: in the
        // document (a dependency the checks ask the engine about) or earlier in this change.
        let mut at = start;
        for op in &change.ops {
            if op.counter < 0 || op.counter as u64 != at {
                return Err(refuse("ops not contiguous"));
            }
            let mut refs = Refs::default();
            let len = op_len(op, &mut refs)?;
            // The op's own lamport: the change's plus how far into the change it starts.
            let op_lamport = change.lamport as u64 + (at - start);
            if let Some(n) = refs.list_op {
                lists.touched = true;
                lists.containers.insert(real_container(&op.container, &peers)?);
                if n > 0 {
                    lists.made.push((peer, op_lamport, op_lamport + n - 1));
                }
            }
            for &(index, lo, hi) in &refs.deletes {
                deletes.push(DeleteSpan { container: real_container(&op.container, &peers)?, peer: real(index)?, lo, hi });
            }
            for &(index, lamport) in &refs.elements {
                used.insert(index);
                references += 1;
                lists.named.insert((real(index)?, lamport as u32));
                moves += 1;
                if moves > MAX_LIST_MOVES {
                    return Err(refuse("too many moves"));
                }
                // Not into the future: the element was inserted before this op (Loro refuses the same).
                if lamport >= op_lamport {
                    return Err(refuse("an element from the future"));
                }
            }
            for (k, &(index, counter)) in refs.created.iter().enumerate() {
                used.insert(index);
                references += 1;
                if index != own || counter != at + k as u64 {
                    return Err(refuse("a value creates a container that is not the op's own"));
                }
            }
            for &(index, counter) in &refs.existing {
                used.insert(index);
                references += 1;
                let target = OpId { peer: real(index)?, counter };
                if target.peer == peer && counter >= start {
                    // Inside this change: only something an earlier op made.
                    if counter >= at {
                        return Err(refuse("a reference to the node's future"));
                    }
                } else if !deps.contains(&target) {
                    deps.push(target);
                }
            }
            at = at.checked_add(len).ok_or(refuse("counter"))?;
        }
        if change.lamport as u64 + (at - start) > MAX_LAMPORT {
            return Err(refuse("lamport"));
        }
        out.push(ChangeInfo { peer, start, len: at - start, deps });
        lamports.push(change.lamport as u64);
    }
    // The table holds exactly the nodes the record names: its changes, their dependencies, and the ids of the
    // containers and elements its ops touch (a cell of someone else's table names their node).
    if used.len() != peers.len() || used.iter().any(|&i| i >= peers.len()) || peers.len() > 1 + references {
        return Err(refuse("peer table"));
    }
    if out.is_empty() {
        return Err(refuse("no changes"));
    }
    Ok((json, out, lamports, lists, deletes, texts))
}

/// After the import: every `move` names, at `from`, the element it moves, and `to` is inside the list, as they were
/// for the author just before the change. Loro finds the moved element in its own list model
/// by `from`, so a wrong one would take another element out of the list.
/// After the import: every element the record took out of a text or a list is one its deletions name by `start_id`. Loro deletes by the position `pos`; a `pos` that does not match `start_id` would take
/// out someone else's text or row on every copy. One copy of the version before the record and one diff of it.
///
/// Movable lists (sorting) are checked by effect too: Loro's `move`, `insert` and `delete` positions are indices of its
/// own list with dead items counted, which no reader can see, and a wrong `from` takes another element out (as a
/// wrong `pos` does). So: an element that left the list is one the record's deletions name; an element that came is
/// one the record's inserts make; none is there twice.
/// What the import's events said of each text: the deltas in positions before the import (one per text, or the
/// check falls back to a diff).
type TextEvents = Vec<(loro::ContainerID, Vec<loro::TextDelta>)>;

fn removals_honest(
    doc: &LoroDoc,
    before: &loro::Frontiers,
    deletes: &[DeleteSpan],
    lists: &Lists,
    was_lists: &HashMap<loro::ContainerID, HashSet<(u64, u32)>>,
    text_events: &TextEvents,
    fast: Option<&HashMap<loro::ContainerID, HashSet<usize>>>,
) -> bool {
    use loro::event::Diff;
    use loro::{TextDelta, cursor::Side};
    // Movable lists: the elements before and after, no copy of the document (review: the check costs the lists the
    // record touches, not the document).
    for (cid, was) in was_lists {
        let now = match doc.get_container(cid.clone()) {
            Some(loro::Container::MovableList(l)) => l.get_elem_ids(),
            _ => Vec::new(),
        };
        let mut seen = HashSet::with_capacity(now.len());
        for e in &now {
            let e = (e.peer, e.lamport);
            if !seen.insert(e) {
                return false;
            }
            let lamport = u64::from(e.1);
            let made = lists.made.iter().any(|&(p, lo, hi)| p == e.0 && lamport >= lo && lamport <= hi);
            if !was.contains(&e) && !made && !lists.named.contains(&e) {
                return false;
            }
        }
        // What left must be what the record's deletions take out: read from the history once per list and record.
        let mut taken: Option<HashSet<(u64, u32)>> = None;
        for e in was {
            if !seen.contains(e) && !taken.get_or_insert_with(|| deleted_elements(doc, cid, deletes)).contains(e) {
                return false;
            }
        }
    }
    // Text: a deletion names characters by `start_id` but Loro deletes by `pos`. One copy of the version before and
    // one diff, only for a record that deletes text.
    if !deletes.iter().any(|d| d.container.container_type() == loro::ContainerType::Text) {
        return true;
    }
    // A record that follows the document: the positions the import took out (its events, one per text) are exactly
    // those of the characters the deletions name (found before the import).
    let mut once_seen = HashSet::new();
    let once = text_events.iter().all(|(cid, _)| once_seen.insert(cid.clone()));
    if let Some(expected) = fast
        && once
        && (expected.values().all(HashSet::is_empty) || !text_events.is_empty())
    {
        let mut taken: HashMap<loro::ContainerID, HashSet<usize>> = HashMap::new();
        for (cid, delta) in text_events {
            let mut pos = 0usize;
            for x in delta {
                match x {
                    TextDelta::Retain { retain, .. } => pos += retain,
                    TextDelta::Insert { .. } => {}
                    TextDelta::Delete { delete } => {
                        taken.entry(cid.clone()).or_default().extend(pos..pos + delete);
                        pos += delete;
                    }
                }
            }
        }
        let all: HashSet<&loro::ContainerID> = taken.keys().chain(expected.keys()).collect();
        return all.into_iter().all(|cid| {
            let empty = HashSet::new();
            taken.get(cid).unwrap_or(&empty) == expected.get(cid).unwrap_or(&empty)
        });
    }
    let named = |cid: &loro::ContainerID, id: Option<ID>| {
        id.is_some_and(|id| {
            let c = id.counter as u64;
            deletes.iter().any(|d| d.container == *cid && d.peer == id.peer && c >= d.lo && c <= d.hi)
        })
    };
    // The deltas: as the import's events gave them, one per text; otherwise a diff of the versions.
    let mut seen = HashSet::new();
    // No event at all is read from a diff too: a missing event must never look like «nothing left».
    let once = !text_events.is_empty() && text_events.iter().all(|(cid, _)| seen.insert(cid.clone()));
    let deltas: Vec<(loro::ContainerID, Vec<TextDelta>)> = if once {
        text_events.clone()
    } else {
        let Ok(diff) = doc.diff(before, &doc.oplog_frontiers()) else { return false };
        diff.iter()
            .filter_map(|(cid, d)| match d {
                Diff::Text(t) => Some((cid.clone(), t.clone())),
                _ => None,
            })
            .collect()
    };
    if !deltas.iter().any(|(_, t)| t.iter().any(|x| matches!(x, TextDelta::Delete { .. }))) {
        // Nothing left the text: every deletion named characters already gone.
        return true;
    }
    // The positions are of the version before the record: one copy of it gives the character at each.
    let Ok(fork) = doc.fork_at(before) else { return false };
    for (cid, delta) in &deltas {
        {
            // Made by this record: nothing of it was there to take out.
            let Some(loro::Container::Text(text)) = fork.get_container(cid.clone()) else {
                if delta.iter().any(|x| matches!(x, TextDelta::Delete { .. })) {
                    return false;
                }
                continue;
            };
            let mut pos = 0usize;
            for x in delta {
                match x {
                    TextDelta::Retain { retain, .. } => pos += retain,
                    TextDelta::Insert { .. } => {}
                    TextDelta::Delete { delete } => {
                        for k in 0..*delete {
                            if !named(cid, text.get_cursor(pos + k, Side::Middle).and_then(|c| c.id)) {
                                return false;
                            }
                        }
                        pos += delete;
                    }
                }
            }
        }
    }
    true
}

/// Where the record's text deletions are, before it is imported, when it follows the document exactly (no edit of
/// anyone else in between: live editing). Each character a deletion names by `start_id` is either one the record
/// inserts itself or one visible now, found by its id; the import must then take out exactly those positions (its
/// events say which). Costs what the record names, not the document.
/// `None`: not a fast-forward record (checked after the import by a copy); `Some(Err(()))`: refused.
#[allow(clippy::type_complexity)]
fn texts_before(
    doc: &LoroDoc,
    list: &[ChangeInfo],
    texts: &Texts,
    deletes: &[DeleteSpan],
) -> Option<Result<HashMap<loro::ContainerID, HashSet<usize>>, ()>> {
    use loro::cursor::{Cursor, Side};
    let text_deletes: Vec<&DeleteSpan> =
        deletes.iter().filter(|d| d.container.container_type() == loro::ContainerType::Text).collect();
    if text_deletes.is_empty() || list.is_empty() {
        return Some(Ok(HashMap::new()));
    }
    // The first change follows the document as it is; every other one follows the change before it.
    let first = &list[0];
    let previous = first.start.checked_sub(1).map(|counter| OpId { peer: first.peer, counter });
    let at: loro::Frontiers =
        texts.causal[0].iter().chain(previous.iter()).map(|d| ID { peer: d.peer, counter: d.counter as i32 }).collect();
    if doc.frontiers_to_vv(&at)? != doc.oplog_vv() {
        return None;
    }
    for i in 1..list.len() {
        let prev = OpId { peer: list[i].peer, counter: list[i].start.checked_sub(1)? };
        let follows = list[i - 1].peer == list[i].peer && list[i - 1].start + list[i - 1].len == list[i].start;
        if !follows || texts.causal[i].iter().any(|d| *d != prev) {
            return None;
        }
    }
    let known = doc.oplog_vv();
    let mut out: HashMap<loro::ContainerID, HashSet<usize>> = HashMap::new();
    for d in text_deletes {
        let positions = out.entry(d.container.clone()).or_default();
        for c in d.lo..=d.hi {
            let id = ID { peer: d.peer, counter: c as i32 };
            if !known.includes_id(id) {
                // The record's own new character: it must be one of the record's ids.
                let own = list.iter().any(|ch| ch.peer == d.peer && c >= ch.start && c < ch.start + ch.len);
                if !own {
                    return Some(Err(()));
                }
                continue;
            }
            // Fast for a visible character. In a record that follows the document every named character is visible;
            // one that is not refuses the record at once, so the slow search of the history runs once at most.
            let cursor = Cursor::new(Some(id), d.container.clone(), Side::Middle, 0);
            match doc.get_cursor_pos(&cursor) {
                Ok(q) if q.update.is_none() => {
                    if !positions.insert(q.current.pos) {
                        return Some(Err(()));
                    }
                }
                _ => return Some(Err(())),
            }
        }
    }
    Some(Ok(out))
}

/// The elements of the movable lists a record touches, before it is imported.
fn lists_before(doc: &LoroDoc, lists: &Lists) -> HashMap<loro::ContainerID, HashSet<(u64, u32)>> {
    lists
        .containers
        .iter()
        .map(|cid| {
            let ids = match doc.get_container(cid.clone()) {
                Some(loro::Container::MovableList(l)) => l.get_elem_ids().iter().map(|e| (e.peer, e.lamport)).collect(),
                _ => HashSet::new(),
            };
            (cid.clone(), ids)
        })
        .collect()
}

/// The elements the record's deletions of a movable list take out. A deletion names list positions (items) by id,
/// not elements: an item an insert made holds that insert's element; one a move made holds the moved element.
/// Another co-author's concurrent move may have given the element another item since, so the item is looked up in
/// the history, not in the list.
fn deleted_elements(doc: &LoroDoc, cid: &loro::ContainerID, deletes: &[DeleteSpan]) -> std::collections::HashSet<(u64, u32)> {
    let mut out = std::collections::HashSet::new();
    for d in deletes.iter().filter(|d| d.container == *cid) {
        let span = loro::IdSpan::new(d.peer, d.lo as i32, d.hi as i32 + 1);
        for change in doc.export_json_in_id_span(span) {
            let (start, lamport) = (change.id.counter as u64, u64::from(change.lamport));
            let Ok(v) = serde_json::to_value(&change.ops) else { continue };
            for op in v.as_array().into_iter().flatten() {
                let at = op["counter"].as_u64().unwrap_or(u64::MAX);
                let content = &op["content"];
                match content["type"].as_str() {
                    Some("insert") => {
                        let n = content["value"].as_array().map_or(0, Vec::len) as u64;
                        for c in at..at.saturating_add(n) {
                            if c >= d.lo && c <= d.hi {
                                out.insert((d.peer, (lamport + (c - start)) as u32));
                            }
                        }
                    }
                    Some("move") if at >= d.lo && at <= d.hi => {
                        if let Some((l, p)) = content["elem_id"].as_str().and_then(|e| e.strip_prefix('L')).and_then(|e| e.split_once('@'))
                            && let (Ok(l), Ok(p)) = (l.parse::<u32>(), p.parse::<u64>())
                        {
                            out.insert((p, l));
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    out
}

/// Own changes of `peer` in counters `[from, to)` as engine bytes.
pub(crate) fn encode(doc: &LoroDoc, peer: u64, from: u64, to: u64) -> Result<Vec<u8>, ModelError> {
    let mut start: VersionVector = doc.oplog_vv();
    let mut end = start.clone();
    start.insert(peer, from as i32);
    end.insert(peer, to as i32);
    let schema = doc.export_json_updates(&start, &end)?;
    let mut out = vec![WRAPPER_VERSION];
    out.extend_from_slice(&SCHEMA_VERSION.to_be_bytes());
    serde_json::to_writer(&mut out, &schema).map_err(|e| ModelError::Engine(e.to_string()))?;
    Ok(out)
}

/// The counter after the last change of `peer` in engine bytes.
pub(crate) fn end_of(bytes: &[u8], peer: u64) -> Option<u64> {
    describe(bytes).ok()?.iter().filter(|c| c.peer == peer).map(|c| c.start + c.len).max()
}

/// The changes in engine bytes, read without applying them.
pub fn describe(bytes: &[u8]) -> Result<Vec<ChangeInfo>, EngineError> {
    read(bytes).map(|(_, changes, _, _, _, _)| changes)
}

/// The version of a snapshot's state without loading it: each peer and its next counter.
pub fn state_version(state: &[u8]) -> Result<Vec<(u64, u64)>, EngineError> {
    if state.len() > MAX_STATE {
        return Err(EngineError("state too large"));
    }
    crate::model::check_state(state).map_err(|_| EngineError("state too large"))?;
    let meta = LoroDoc::decode_import_blob_meta(state, true).map_err(|_| EngineError("not a Loro snapshot"))?;
    if !matches!(meta.mode, loro::EncodedBlobMode::Snapshot) {
        return Err(EngineError("not a Loro snapshot"));
    }
    let mut out: Vec<(u64, u64)> = meta.partial_end_vv.iter().map(|(p, c)| (*p, *c as u64)).filter(|(_, c)| *c > 0).collect();
    out.sort_unstable();
    Ok(out)
}

/// What the engine needs of a replica — a document or a book (`zeyt-sheet-model`): its Loro document, a mark that
/// the next changes are remote, and a rollback to a version. Rust only; the platforms never see it.
#[doc(hidden)]
pub trait Replica: Send + Sync {
    fn loro(&self) -> LoroDoc;
    fn remote_next(&self);
    fn rollback_to(&self, before: &loro::Frontiers) -> Result<(), ModelError>;
    /// Whether a snapshot state has this replica's content at `version`.
    fn same_state_at(&self, state: &[u8], version: &[(u64, u64)]) -> Result<bool, ModelError>;
    /// Whether the replica is within its limits after an import (a book: sheets, rows, columns, input length).
    /// An import that breaks them is rolled back like a failed one.
    fn within_limits(&self) -> bool {
        true
    }
    /// Whether the movable lists an import made longer, each with its length now, are within the replica's limits
    /// (a document: the rows and columns of a table). Checked as [`Replica::within_limits`] is; costs what the
    /// record touched, and a list that was too long before is not held against a record that did not add to it.
    fn lists_within_limits(&self, grown: &[(loro::ContainerID, usize)]) -> bool {
        let _ = grown;
        true
    }
}

impl Replica for DocModel {
    fn loro(&self) -> LoroDoc {
        self.doc()
    }

    fn remote_next(&self) {
        lock(&self.events).origin = crate::Origin::Remote;
    }

    fn rollback_to(&self, before: &loro::Frontiers) -> Result<(), ModelError> {
        self.rollback(before)
    }

    fn same_state_at(&self, state: &[u8], version: &[(u64, u64)]) -> Result<bool, ModelError> {
        self.same_state(state, version)
    }

    fn lists_within_limits(&self, grown: &[(loro::ContainerID, usize)]) -> bool {
        self.table_lists_within_limits(grown)
    }
}

/// The movable lists a record made longer (of those it touched, with their elements before it), each with its
/// length now.
fn grown_lists(doc: &LoroDoc, was_lists: &HashMap<loro::ContainerID, HashSet<(u64, u32)>>) -> Vec<(loro::ContainerID, usize)> {
    was_lists
        .iter()
        .filter_map(|(cid, was)| match doc.get_container(cid.clone()) {
            Some(loro::Container::MovableList(l)) if l.len() > was.len() => Some((cid.clone(), l.len())),
            _ => None,
        })
        .collect()
}

/// Own changes of `peer` not yet handed out, from counter `*sent`, as records of at most `max_bytes` of engine bytes
/// each. Halves the range until it fits; Loro slices large changes by counter.
#[doc(hidden)]
pub fn take_outgoing(doc: &LoroDoc, peer: u64, sent: &mut u64, max_bytes: usize) -> Result<Vec<crate::Outgoing>, ModelError> {
    let end = doc.oplog_vv().get(&peer).copied().unwrap_or(0) as u64;
    let mut out = Vec::new();
    while *sent < end {
        let mut stop = end;
        let mut bytes = encode(doc, peer, *sent, stop)?;
        // Bytes and the moves of a sort both bound a record.
        let too_many = |bytes: &[u8]| matches!(read(bytes), Err(EngineError("too many moves")));
        while (bytes.len() > max_bytes || too_many(&bytes)) && stop - *sent > 1 {
            stop = *sent + (stop - *sent) / 2;
            bytes = encode(doc, peer, *sent, stop)?;
        }
        let real_end = end_of(&bytes, peer).unwrap_or(stop).max(*sent + 1);
        out.push(crate::Outgoing { peer, n: *sent, len: (real_end - *sent) as u32, changes: bytes });
        *sent = real_end;
    }
    Ok(out)
}

/// Engine 1 over one open document or book: what `zeyt_doc`'s checks call.
pub struct LoroEngine<T: Replica + ?Sized = DocModel> {
    model: Arc<T>,
}

impl<T: Replica + ?Sized> std::fmt::Debug for LoroEngine<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LoroEngine")
    }
}

impl<T: Replica + ?Sized> LoroEngine<T> {
    pub fn new(model: Arc<T>) -> Self {
        LoroEngine { model }
    }
}

impl<T: Replica + ?Sized> DocEngine for LoroEngine<T> {
    fn engine(&self) -> EngineId {
        EngineId::Loro
    }

    fn describe(&self, changes: &[u8]) -> Result<Vec<ChangeInfo>, EngineError> {
        describe(changes)
    }

    fn contains(&self, op: OpId) -> bool {
        let Ok(counter) = i32::try_from(op.counter) else { return false };
        self.model.loro().oplog_vv().includes_id(ID { peer: op.peer, counter })
    }

    /// Applies checked engine bytes: exactly the changes [`describe`] lists. A dependency this document does not have
    /// (and the edit does not bring itself) refuses the bytes before anything is imported, so nothing can wait in
    /// Loro's pending queue; if Loro still leaves something pending, that is an error.
    fn apply(&mut self, changes: &[u8]) -> Result<(), EngineError> {
        let (json, list, lamports, lists, deletes, texts) = read(changes)?;
        let doc = self.model.loro();
        let known = doc.oplog_vv();
        for (i, change) in list.iter().enumerate() {
            // Loro also makes a change depend on the previous counter of its own peer.
            let previous = change.start.checked_sub(1).map(|counter| OpId { peer: change.peer, counter });
            // An honest lamport is 1 + the greatest lamport among what the change follows:
            // a lower one makes element ids ambiguous, a higher one breaks the limit.
            let mut expected: u64 = 0;
            for dep in change.deps.iter().chain(previous.iter()) {
                let inside = list.iter().zip(&lamports).take(i).find(|(c, _)| {
                    c.peer == dep.peer && dep.counter >= c.start && dep.counter < c.start + c.len
                });
                let counter = i32::try_from(dep.counter).map_err(|_| refuse("counter"))?;
                let lamport = match inside {
                    Some((c, &l)) => l + (dep.counter - c.start),
                    None => {
                        if !known.includes_id(ID { peer: dep.peer, counter }) {
                            return Err(refuse("unknown dependency"));
                        }
                        let meta = doc.get_change(ID { peer: dep.peer, counter }).ok_or(refuse("unknown dependency"))?;
                        u64::from(meta.lamport) + (counter - meta.id.counter) as u64
                    }
                };
                expected = expected.max(lamport + 1);
            }
            if lamports[i] != expected {
                return Err(refuse("dishonest lamport"));
            }
        }
        let schema: loro::JsonSchema = serde_json::from_slice(json).map_err(|_| refuse("not Loro JSON updates"))?;
        self.model.remote_next();
        // A failed or partly waiting import must leave nothing behind: back to the version before it.
        let before = doc.oplog_frontiers();
        // Live editing: a record that follows this document exactly has its text deletions checked before the import,
        // at the cost of what it does; any other is checked after it.
        let fast = match texts_before(&doc, &list, &texts, &deletes) {
            Some(Err(())) => return Err(refuse("position")),
            Some(Ok(p)) => Some(p),
            None => None,
        };
        let was_lists = lists_before(&doc, &lists);
        // What the import does to texts, as its events say: positions before it, no diff of the document after.
        let text_events: Arc<std::sync::Mutex<TextEvents>> = Arc::default();
        let sink = text_events.clone();
        let watch = deletes.iter().any(|d| d.container.container_type() == loro::ContainerType::Text).then(|| {
            doc.subscribe_root(Arc::new(move |e: loro::event::DiffEvent<'_>| {
                if matches!(e.triggered_by, loro::EventTriggerKind::Import) {
                    let mut out = sink.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                    for d in &e.events {
                        if let loro::event::Diff::Text(t) = &d.diff {
                            out.push((d.target.clone(), t.clone()));
                        }
                    }
                }
            }))
        });
        let imported = doc.import_json_updates(schema);
        drop(watch);
        let text_events = std::mem::take(&mut *text_events.lock().unwrap_or_else(std::sync::PoisonError::into_inner));
        match imported {
            Ok(status) if status.pending.is_none() => {
                if !removals_honest(&doc, &before, &deletes, &lists, &was_lists, &text_events, fast.as_ref()) {
                    self.model.rollback_to(&before).map_err(|_| refuse("rollback"))?;
                    Err(refuse("position"))
                } else if self.model.within_limits() && self.model.lists_within_limits(&grown_lists(&doc, &was_lists)) {
                    Ok(())
                } else {
                    self.model.rollback_to(&before).map_err(|_| refuse("rollback"))?;
                    Err(refuse("limits"))
                }
            }
            Ok(_) => {
                self.model.rollback_to(&before).map_err(|_| refuse("rollback"))?;
                Err(refuse("pending"))
            }
            Err(_) => {
                self.model.rollback_to(&before).map_err(|_| refuse("rollback"))?;
                Err(refuse("import"))
            }
        }
    }

    fn state_version(&self, state: &[u8]) -> Result<Vec<(u64, u64)>, EngineError> {
        state_version(state)
    }

    fn same_state(&self, state: &[u8], version: &[(u64, u64)]) -> Result<bool, EngineError> {
        self.model.same_state_at(state, version).map_err(|_| EngineError("state"))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// Review finding 4, the defence in depth: a record Loro applies only in part (its second change waits for a
    /// dependency) leaves none of its changes after the rollback, and nothing from the queue applies later.
    #[test]
    fn rollback_drops_every_change_of_a_partly_applied_record() {
        let anna = DocModel::create(1).unwrap();
        let base = anna.take_outgoing(MAX_CHANGES).unwrap().remove(0);
        let carol = DocModel::open(&anna.state().unwrap(), 3).unwrap();
        // Anna writes, then sees Carol's edit and writes on it: one record, two changes, the second depends on Carol.
        anna.replace(0, 0, "первое ").unwrap();
        carol.replace(0, 0, "Карол ").unwrap();
        let carols = carol.take_outgoing(MAX_CHANGES).unwrap().remove(0);
        LoroEngine::new(Arc::new(DocModel::open(&anna.state().unwrap(), 9).unwrap())).apply(&carols.changes).unwrap();
        let (json, _, _, _, _, _) = read(&carols.changes).unwrap();
        anna.doc().import_json_updates(serde_json::from_slice::<loro::JsonSchema>(json).unwrap()).unwrap();
        anna.replace(0, 0, "второе ").unwrap();
        let record = anna.take_outgoing(MAX_CHANGES).unwrap().remove(0);
        assert!(describe(&record.changes).unwrap().len() >= 2, "two changes in the record");

        let b = Arc::new(DocModel::join(2).unwrap());
        let mut engine = LoroEngine::new(b.clone());
        engine.apply(&base.changes).unwrap();
        // Past every check, straight into Loro, the way the engine imports: the first change applies, the second waits.
        let before = b.doc().oplog_frontiers();
        let (json, _, _, _, _, _) = read(&record.changes).unwrap();
        let status = b.doc().import_json_updates(serde_json::from_slice::<loro::JsonSchema>(json).unwrap()).unwrap();
        assert!(status.pending.is_some());
        assert!(b.plain_text().contains("первое"), "Loro applied part of the record: {:?}", b.plain_text());
        b.rollback(&before).unwrap();
        assert!(b.take_changes().contains(&crate::Change::Reset));
        assert_eq!(b.plain_text(), "\n", "nothing of the refused record stays");
        // Carol's edit arrives: the waiting change must not come back with it.
        engine.apply(&carols.changes).unwrap();
        assert_eq!(b.plain_text(), "Карол \n");
        // And the whole record, through the checks, now applies.
        engine.apply(&record.changes).unwrap();
        assert_eq!(b.plain_text(), anna.plain_text());
    }
}
