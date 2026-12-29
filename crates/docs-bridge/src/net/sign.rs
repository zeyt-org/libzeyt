// SPDX-License-Identifier: Apache-2.0
//! Signing through the storage extension: the app never holds the device's key.

use super::{DocNetCode, DocNetError};
use crate::DocToSign;

/// Signs for this device: the platform's side of the storage extension's `signDoc` (XPC on Mac and iPhone, the bridge
/// on Android). One call signs a batch, one signature each, in order. The app never holds the device's key; when the
/// extension cannot be reached, the records wait in the queue (and presence is not sent).
#[uniffi::export(with_foreign)]
pub trait DocSigner: Send + Sync {
    fn sign(&self, batch: Vec<DocToSign>) -> Result<Vec<Vec<u8>>, DocNetError>;
}

/// Signs a batch through `signer`, checking it gave one 64-byte signature for each.
pub(crate) fn sign_batch(signer: &dyn DocSigner, batch: Vec<DocToSign>) -> Result<Vec<Vec<u8>>, DocNetError> {
    let count = batch.len();
    let signatures = signer.sign(batch)?;
    if signatures.len() != count || signatures.iter().any(|s| s.len() != 64) {
        return Err(DocNetError::failed(DocNetCode::Signer, "the signer answered something else"));
    }
    Ok(signatures)
}

/// The extension's budgets for the whole app, a minute each, kept apart (the storage's values): edits, comments,
/// bindings and snapshots…
pub const RECORDS_PER_MINUTE: usize = 1200;
/// …and presence, which never takes from the records' budget.
pub const PRESENCE_PER_MINUTE: usize = 600;
/// The most bytes of one signed message (`header | body`): an edit at its largest, with room for its header.
pub const SIGNED_MOST: usize = 256 * 1024 + 28 + 512;

/// One budget: when each signature of the last minute was made.
#[derive(Debug, Default)]
struct Window(std::sync::Mutex<std::collections::VecDeque<std::time::Instant>>);

impl Window {
    fn used(&self) -> usize {
        let mut recent = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let minute = std::time::Duration::from_secs(60);
        while recent.front().is_some_and(|at| at.elapsed() >= minute) {
            recent.pop_front();
        }
        recent.len()
    }

    fn note(&self, count: usize) {
        let now = std::time::Instant::now();
        self.0.lock().unwrap_or_else(|e| e.into_inner()).extend(std::iter::repeat_n(now, count));
    }
}

/// The app's signing budgets, a mirror of the extension's, so that the client does not ask for what the extension
/// would refuse (`Again`): records and presence each in their own minute.
#[derive(Debug, Default)]
pub(crate) struct Budget {
    records: Window,
    presence: Window,
}

/// The one budget of the process.
pub(crate) static BUDGET: std::sync::LazyLock<Budget> = std::sync::LazyLock::new(Budget::default);

impl Budget {
    /// Records signed in the last minute.
    #[cfg(test)]
    pub(crate) fn records_used(&self) -> usize {
        self.records.used()
    }

    /// Presence signed in the last minute.
    #[cfg(test)]
    pub(crate) fn presence_used(&self) -> usize {
        self.presence.used()
    }

    /// Whether a presence may be signed now.
    pub(crate) fn presence_allowed(&self) -> bool {
        self.presence.used() < PRESENCE_PER_MINUTE
    }

    #[cfg(test)]
    pub(crate) fn note_records(&self, count: usize) {
        self.records.note(count);
    }

    #[cfg(test)]
    pub(crate) fn note_presence(&self, count: usize) {
        self.presence.note(count);
    }

    /// Signs a batch of records (edits, comments): as many of them as the minute has room for, in order. A batch that
    /// finds no room is `Signer` (the records wait in the queue), as the extension's `Again` would be.
    pub(crate) fn sign_records(&self, signer: &dyn DocSigner, batch: Vec<DocToSign>) -> Result<Vec<Vec<u8>>, DocNetError> {
        if batch.iter().any(|r| r.header.len() + r.body.len() > SIGNED_MOST) {
            return Err(DocNetError::invalid("a record too long to sign"));
        }
        let room = RECORDS_PER_MINUTE.saturating_sub(self.records.used());
        if room == 0 {
            return Err(DocNetError::failed(DocNetCode::Signer, "the minute's signatures are used: the records wait"));
        }
        let batch: Vec<DocToSign> = batch.into_iter().take(room).collect();
        let count = batch.len();
        let signed = sign_batch(signer, batch)?;
        self.records.note(count);
        Ok(signed)
    }

    /// Signs a presence if its own minute has room; none otherwise (skipped, never waited for, never an error).
    pub(crate) fn sign_presence(&self, signer: &dyn DocSigner, to_sign: DocToSign) -> Option<Vec<u8>> {
        if !self.presence_allowed() {
            return None;
        }
        let signature = sign_batch(signer, vec![to_sign]).ok()?.pop()?;
        self.presence.note(1);
        Some(signature)
    }
}

/// The document's devices now, as `DocSession.open` takes them: the platform's `docDevices` of the storage, asked
/// again when a record names a device the session does not know (a member who joined while it was open).
#[uniffi::export(with_foreign)]
pub trait DocDevicesSource: Send + Sync {
    fn devices(&self) -> Result<Vec<crate::DocDevice>, DocNetError>;
}
