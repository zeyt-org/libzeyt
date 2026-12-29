// SPDX-License-Identifier: Apache-2.0
//! The epoch change in one call ([`DocStream::change_epoch`]), for `EpochChanged`: the key of the volume moved to a new
//! generation, so the document needs a new epoch before its next write. The volume's key never reaches the app: the
//! storage extension of this device seals and opens the epoch record ([`DocEpochKeys`], over XPC on Apple's systems,
//! the bridge on Android, files-protocol on Windows) and hands back only k_e.

use std::sync::Arc;

use super::{DocNetCode, DocNetError, DocOutbox, DocResealed, DocStream, NetOut};
use crate::{DocAuthor, DocNumbered, DocSession};

/// An epoch record the storage extension sealed and signed, with its k_e.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DocSealedEpoch {
    pub record: Vec<u8>,
    pub signature: Vec<u8>,
    pub epoch_key: Vec<u8>,
}

/// What the storage extension of this device does with the volume's key, so the app never holds it.
#[uniffi::export(with_foreign)]
pub trait DocEpochKeys: Send + Sync {
    /// Epoch `epoch` of the document under the volume key's current generation: a new k_e, sealed and signed. The
    /// author is the extension's own account and device, never one the app names.
    fn seal_doc_epoch(&self, volume: Vec<u8>, doc_id: Vec<u8>, epoch: u32) -> Result<DocSealedEpoch, DocNetError>;
    /// The k_e of an epoch record of the document (another device's), after the extension's own checks.
    fn open_doc_epoch(&self, volume: Vec<u8>, record: Vec<u8>, signature: Vec<u8>) -> Result<Vec<u8>, DocNetError>;
}

impl From<uniffi::UnexpectedUniFFICallbackError> for DocNetError {
    fn from(error: uniffi::UnexpectedUniFFICallbackError) -> Self {
        DocNetError::invalid(format!("storage extension: {}", error.reason))
    }
}

/// What [`DocStream::change_epoch`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct DocEpochChanged {
    /// The epoch writes go under now.
    pub epoch: u32,
    /// This device wrote it (false: another device's, written first).
    pub ours: bool,
    pub resealed: DocResealed,
    /// Queued records sent after it.
    pub sent: u32,
}

#[uniffi::export]
impl DocStream {
    /// After `EpochChanged`: a new epoch through the storage extension, the queue checked against the stream and
    /// sealed again under it (see [`DocStream::reseal`]; `after` as there), then sent. If another device wrote the
    /// epoch first, its record is taken instead (opened by the extension). An error leaves the queue as it was, or with
    /// the taken records removed; the call can be made again.
    pub fn change_epoch(
        &self,
        session: Arc<DocSession>,
        outbox: Arc<DocOutbox>,
        keys: Arc<dyn DocEpochKeys>,
        signer: Arc<dyn crate::DocSigner>,
        after: u64,
        author: DocAuthor,
    ) -> NetOut<DocEpochChanged> {
        // A new document whose epoch 1, sealed without a network, the server refused: no epoch is there yet. That queued
        // one goes and a fresh epoch 1 takes its place; the edits are sealed again under it below.
        if outbox.has_new_epoch(&self.volume, &self.doc)? && self.describe()?.epochs.is_empty() {
            outbox.drop_new_epoch(&self.volume, &self.doc)?;
            session.forget_unsent_epochs()?;
        }
        let current = session.current_epoch().map_or(0, |e| e.number);
        let next = current + 1;
        let sealed = keys.seal_doc_epoch(self.volume.clone(), self.doc.clone(), next)?;
        let ours = match self.post_epoch(sealed.record.clone(), sealed.signature.clone()) {
            Ok(posted) => {
                let epoch = DocNumbered { seq: posted.seq, bytes: sealed.record, signature: sealed.signature };
                session.add_epoch_key(epoch, sealed.epoch_key)?;
                true
            }
            // Another device wrote this epoch first: take the server's, every one past ours, in order.
            Err(e) if e.code() == Some(DocNetCode::Conflict) => {
                let described = self.describe()?;
                let mut later: Vec<_> = described.epochs.into_iter().filter(|e| e.number > current).collect();
                later.sort_by_key(|e| e.number);
                if later.is_empty() {
                    return Err(e);
                }
                for listed in later {
                    let key = keys.open_doc_epoch(self.volume.clone(), listed.record.clone(), listed.signature.clone())?;
                    session.add_epoch_key(DocNumbered { seq: listed.seq, bytes: listed.record, signature: listed.signature }, key)?;
                }
                false
            }
            Err(e) => return Err(e),
        };
        let epoch = session.current_epoch().map_or(next, |e| e.number);
        let resealed = self.reseal(outbox.clone(), session, after, author)?;
        let sent = self.flush(outbox, signer)?.sent;
        Ok(DocEpochChanged { epoch, ours, resealed, sent })
    }
}
