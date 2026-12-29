// SPDX-License-Identifier: Apache-2.0
//! The thin wrapper over the CRDT engine. The records carry the engine's bytes without reading them;
//! the wrapper must say, **before** anything is applied, which peer and counters each change has and what it depends
//! on, so the client can check them against the signed header (the design notes–6). An engine that cannot is not
//! fit. Loro and yrs wrappers are written after the prototype picks one.

use crate::EngineId;

/// One operation of the CRDT: its peer and counter (Loro's `ID`, yrs' `ID { client, clock }`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OpId {
    /// The peer.
    pub peer: u64,
    /// The counter.
    pub counter: u64,
}

/// What the engine says of one change in an edit, read without applying it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangeInfo {
    /// The peer whose counters the change uses.
    pub peer: u64,
    /// Its first counter.
    pub start: u64,
    /// How many counters, from 1.
    pub len: u64,
    /// The operations it depends on (Loro's frontiers, yrs' origins and delete set).
    pub deps: Vec<OpId>,
}

/// Why the engine refused bytes.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("engine: {0}")]
pub struct EngineError(pub &'static str);

/// The reason an engine gives for bytes a newer app wrote (a wrapper or schema version past its own): the screen asks
/// to update the app instead of calling the edit damaged.
pub const NEWER: &str = "written by a newer app";

/// The CRDT engine as the client's checks see it.
pub trait DocEngine {
    /// Which engine it is: an edit or snapshot of another engine is refused.
    fn engine(&self) -> EngineId;

    /// The changes in an edit's bytes, read without applying them.
    fn describe(&self, changes: &[u8]) -> Result<Vec<ChangeInfo>, EngineError>;

    /// Whether the document already has the operation.
    fn contains(&self, op: OpId) -> bool;

    /// Applies an edit's bytes, after the checks.
    fn apply(&mut self, changes: &[u8]) -> Result<(), EngineError>;

    /// The version a snapshot's state has, read without loading it: each peer and its next counter (Loro's version
    /// vector, yrs' state vector). The client compares it with the manifest's heads.
    fn state_version(&self, state: &[u8]) -> Result<Vec<(u64, u64)>, EngineError>;

    /// Whether a snapshot's state has the content the engine itself has at `version` (each peer and its next
    /// counter): the deep value compared, not the export's bytes. Asked only of a client with the history, whose own
    /// state at that version comes from checked edits; how cheaply depends on the engine.
    fn same_state(&self, state: &[u8], version: &[(u64, u64)]) -> Result<bool, EngineError>;
}
