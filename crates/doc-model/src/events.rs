// SPDX-License-Identifier: Apache-2.0
//! Changes for partial redraw: Loro's diff events, with Unicode lengths turned into UTF-16 ones.
//!
//! A text change is a delta over the text **before** it, in order: `Retain` moves along (and, when `restyled`, the
//! platform re-reads that range's runs after applying the whole delta), `Insert` adds text with its attributes,
//! `Delete` removes. Applied in order to the platform's text storage, it gives exactly [`crate::DocModel::runs`].

use crate::model::{BODY, IMAGES, TABLES, lock};
use crate::utf16::Astral;
use crate::view::{self, Attrs};
use loro::event::{Diff, DiffEvent};
use loro::{ContainerID, ContainerType, EventTriggerKind, Index, LoroDoc, Subscription, TextDelta};
use std::sync::{Arc, Mutex};

/// Who made a change: the platform moves the caret only for remote ones and keeps its own for local ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    Local,
    Remote,
    Undo,
}

/// One step of a text delta, in UTF-16 units of the text before the change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeltaOp {
    /// Keep `len` units; `restyled`: their attributes changed (re-read the runs of that range).
    Retain { len: u32, restyled: bool },
    /// New text with its attributes. An object's id is given even if the object is gone: `table`/`image` say.
    Insert { text: String, attrs: Attrs },
    Delete { len: u32 },
}

/// One change of the document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    Text { origin: Origin, ops: Vec<DeltaOp> },
    /// A table's rows, columns, merges or cells changed: re-read it.
    Table { origin: Origin, id: String },
    /// A picture's reference or alternative text changed: re-read it.
    Image { origin: Origin, id: String },
    /// The document was put back to its last checked state (an edit failed while being applied): read it all again.
    Reset,
}

#[derive(Debug)]
pub(crate) struct EventState {
    pub(crate) changes: Vec<Change>,
    astral: Astral,
    /// What the next local commit is: set by the model before it commits.
    pub(crate) origin: Origin,
}

impl EventState {
    pub(crate) fn new(astral: Astral) -> Self {
        EventState { changes: Vec::new(), astral, origin: Origin::Local }
    }
}

pub(crate) fn subscribe(doc: &LoroDoc, state: Arc<Mutex<EventState>>) -> Subscription {
    let body = ContainerID::new_root(BODY, ContainerType::Text);
    doc.subscribe_root(Arc::new(move |event: DiffEvent<'_>| {
        let mut state = lock(&state);
        let origin = match event.triggered_by {
            EventTriggerKind::Import => Origin::Remote,
            EventTriggerKind::Local => state.origin,
            // The model never checks out an old version.
            EventTriggerKind::Checkout => return,
        };
        for diff in &event.events {
            if diff.target == &body {
                if let Diff::Text(delta) = &diff.diff {
                    let ops = convert(&mut state.astral, delta);
                    if !ops.is_empty() {
                        state.changes.push(Change::Text { origin, ops });
                    }
                }
                continue;
            }
            // Something under tables/<id> or images/<id>, or the root maps themselves.
            let under = |root: &str| -> Vec<String> {
                match diff.path.first() {
                    Some((ContainerID::Root { name, .. }, Index::Key(key))) if name.as_str() == root => {
                        vec![key.to_string()]
                    }
                    _ => match (&diff.target, &diff.diff) {
                        (ContainerID::Root { name, .. }, Diff::Map(map)) if name.as_str() == root => {
                            map.updated.keys().map(|k| k.to_string()).collect()
                        }
                        _ => Vec::new(),
                    },
                }
            };
            for id in under(TABLES) {
                let change = Change::Table { origin, id };
                if !state.changes.contains(&change) {
                    state.changes.push(change);
                }
            }
            for id in under(IMAGES) {
                let change = Change::Image { origin, id };
                if !state.changes.contains(&change) {
                    state.changes.push(change);
                }
            }
        }
    }))
}

fn convert(astral: &mut Astral, delta: &[TextDelta]) -> Vec<DeltaOp> {
    let mut walk = astral.walk();
    let mut ops: Vec<DeltaOp> = Vec::new();
    let never = |_: &view::Object| true;
    for item in delta {
        match item {
            TextDelta::Retain { retain, attributes } => {
                let len = walk.retain(*retain) as u32;
                let restyled = attributes.as_ref().is_some_and(|a| !a.is_empty());
                match ops.last_mut() {
                    Some(DeltaOp::Retain { len: l, restyled: r }) if *r == restyled => *l += len,
                    _ => ops.push(DeltaOp::Retain { len, restyled }),
                }
            }
            TextDelta::Insert { insert, attributes } => {
                walk.insert(insert);
                let map = attributes.clone().unwrap_or_default();
                // Split at `\n`: a paragraph mark carries its block, text does not.
                let mut piece = String::new();
                let push = |text: &str, newline: bool, ops: &mut Vec<DeltaOp>| {
                    if text.is_empty() {
                        return;
                    }
                    let attrs = view::attrs_from(&map, newline, &never);
                    match ops.last_mut() {
                        Some(DeltaOp::Insert { text: t, attrs: a }) if *a == attrs && !newline && attrs.object.is_none() => {
                            t.push_str(text)
                        }
                        _ => ops.push(DeltaOp::Insert { text: text.to_string(), attrs }),
                    }
                };
                for c in insert.chars() {
                    if c == '\n' {
                        push(&piece, false, &mut ops);
                        piece.clear();
                        push("\n", true, &mut ops);
                    } else {
                        piece.push(c);
                    }
                }
                push(&piece, false, &mut ops);
            }
            TextDelta::Delete { delete } => {
                let len = walk.delete(*delete) as u32;
                match ops.last_mut() {
                    Some(DeltaOp::Delete { len: l }) => *l += len,
                    _ => ops.push(DeltaOp::Delete { len }),
                }
            }
        }
    }
    walk.finish();
    // A trailing plain retain says nothing.
    while matches!(ops.last(), Some(DeltaOp::Retain { restyled: false, .. })) {
        ops.pop();
    }
    ops
}
