// SPDX-License-Identifier: Apache-2.0
//! A stand-in CRDT engine for the checks: changes say their peer, counters and dependencies in plain bytes, and the
//! document is the text the changes append. Enough to lie with, which is what the tests need.
//!
//! ```text
//! changes = count (u32) | (peer u64 | start u64 | len u64 | deps u32 | (peer u64 | counter u64)*)* | text
//! state   = count (u32) | (peer u64 | next u64)* | text
//! ```

use std::collections::{BTreeMap, BTreeSet};

use crate::EngineId;
use crate::engine::{ChangeInfo, DocEngine, EngineError, OpId};
use crate::wire::{Reader, Writer};

#[derive(Debug, Default)]
pub(crate) struct FakeEngine {
    ops: BTreeSet<OpId>,
    pub(crate) text: String,
    /// Each applied change's peer, end counter and text, in order: the text at any version.
    history: Vec<(u64, u64, String)>,
}

pub(crate) fn changes(list: &[ChangeInfo], text: &str) -> Vec<u8> {
    let mut writer = Writer::new();
    writer.u32(u32::try_from(list.len()).unwrap());
    for change in list {
        writer.u64(change.peer).u64(change.start).u64(change.len).u32(u32::try_from(change.deps.len()).unwrap());
        for dep in &change.deps {
            writer.u64(dep.peer).u64(dep.counter);
        }
    }
    writer.bytes(text.as_bytes()).finish()
}

/// One change of `peer`, counters `[start, start + len)`, after `deps`.
pub(crate) fn change(peer: u64, start: u64, len: u64, deps: &[(u64, u64)]) -> ChangeInfo {
    ChangeInfo { peer, start, len, deps: deps.iter().map(|&(peer, counter)| OpId { peer, counter }).collect() }
}

pub(crate) fn state(version: &[(u64, u64)], text: &str) -> Vec<u8> {
    let mut writer = Writer::new();
    writer.u32(u32::try_from(version.len()).unwrap());
    for &(peer, next) in version {
        writer.u64(peer).u64(next);
    }
    writer.bytes(text.as_bytes()).finish()
}

fn parse(bytes: &[u8]) -> Result<(Vec<ChangeInfo>, String), EngineError> {
    let bad = |_| EngineError("bad changes");
    let mut reader = Reader::new(bytes, "fake changes");
    let count = reader.count(1000, 28).map_err(bad)?;
    let mut list = Vec::new();
    for _ in 0..count {
        let peer = reader.u64().map_err(bad)?;
        let start = reader.u64().map_err(bad)?;
        let len = reader.u64().map_err(bad)?;
        let deps = reader.count(1000, 16).map_err(bad)?;
        let mut out = Vec::new();
        for _ in 0..deps {
            out.push(OpId { peer: reader.u64().map_err(bad)?, counter: reader.u64().map_err(bad)? });
        }
        list.push(ChangeInfo { peer, start, len, deps: out });
    }
    let text = String::from_utf8(reader.rest().to_vec()).map_err(|_| EngineError("bad text"))?;
    Ok((list, text))
}

impl FakeEngine {
    /// The version vector of what it has: each peer's next counter.
    pub(crate) fn version(&self) -> Vec<(u64, u64)> {
        let mut out: BTreeMap<u64, u64> = BTreeMap::new();
        for op in &self.ops {
            let next = out.entry(op.peer).or_default();
            *next = (*next).max(op.counter + 1);
        }
        out.into_iter().collect()
    }
}

impl DocEngine for FakeEngine {
    fn engine(&self) -> EngineId {
        EngineId::Loro
    }

    fn describe(&self, changes: &[u8]) -> Result<Vec<ChangeInfo>, EngineError> {
        Ok(parse(changes)?.0)
    }

    fn contains(&self, op: OpId) -> bool {
        self.ops.contains(&op)
    }

    fn apply(&mut self, changes: &[u8]) -> Result<(), EngineError> {
        let (list, text) = parse(changes)?;
        let end = list.iter().map(|c| (c.peer, c.start + c.len)).max_by_key(|&(_, end)| end);
        if let Some((peer, end)) = end {
            self.history.push((peer, end, text.clone()));
        }
        for change in list {
            for counter in change.start..change.start + change.len {
                self.ops.insert(OpId { peer: change.peer, counter });
            }
        }
        self.text.push_str(&text);
        Ok(())
    }

    fn state_version(&self, state: &[u8]) -> Result<Vec<(u64, u64)>, EngineError> {
        let bad = |_| EngineError("bad state");
        let mut reader = Reader::new(state, "fake state");
        let count = reader.count(1000, 16).map_err(bad)?;
        let mut out = Vec::new();
        for _ in 0..count {
            out.push((reader.u64().map_err(bad)?, reader.u64().map_err(bad)?));
        }
        Ok(out)
    }

    fn same_state(&self, state: &[u8], version: &[(u64, u64)]) -> Result<bool, EngineError> {
        let mut reader = Reader::new(state, "fake state");
        let count = reader.count(1000, 16).map_err(|_| EngineError("bad state"))?;
        reader.take(count * 16).map_err(|_| EngineError("bad state"))?;
        let theirs = String::from_utf8(reader.rest().to_vec()).map_err(|_| EngineError("bad text"))?;
        let next = |peer| version.iter().find(|(p, _)| *p == peer).map_or(0, |&(_, n)| n);
        let ours: String = self.history.iter().filter(|(peer, end, _)| *end <= next(*peer)).map(|(_, _, t)| t.as_str()).collect();
        Ok(ours == theirs)
    }
}
