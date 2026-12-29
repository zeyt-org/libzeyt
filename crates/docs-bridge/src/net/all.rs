// SPDX-License-Identifier: Apache-2.0
//! Every queue of the device, sent without opening the documents: an edit made without a network reaches the
//! co-authors even if the person never opens that document here again. The records are already sealed and in order in
//! the queue; signing and sending are [`DocStream::flush`]'s, one document after another, each with its own outcome.

use std::sync::Arc;

use super::{DocNetCode, DocNetError, DocOutbox, DocStream, NetOut};

/// What the platform knows of a document's node in the storage. While the storage has not sent the node itself
/// (`createDocNode` in its own queue, a mark «отправляется» / «ждёт ответа»), the document's records wait.
#[uniffi::export(with_foreign)]
pub trait DocNodes: Send + Sync {
    /// Whether the node of this document is still waiting to reach the server.
    fn node_pending(&self, volume: Vec<u8>, doc_id: Vec<u8>) -> bool;
}

/// One document's outcome in [`doc_flush_all`].
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DocFlushedOne {
    pub volume: Vec<u8>,
    pub doc_id: Vec<u8>,
    /// Records the server took.
    pub sent: u32,
    /// None: everything went. Otherwise why the rest waits: `offline` and `signer` — later; `epochChanged`,
    /// `forbidden`, `gone`, `notFound` and a newer format — the document has to be opened (the screen shows it then).
    pub code: Option<DocNetCode>,
    /// The node is not on the server yet: nothing was tried.
    pub node_pending: bool,
}

/// Sends every queue of this device (`DocOutbox.documentsWithPending`), the longest waiting first, with the same checks
/// and codes as `flush`: a document refused does not stop the others. Without a network, or with the token refused, the
/// rest is not tried (each says `offline` / `auth`). Nothing is repeated by itself.
#[uniffi::export]
pub fn doc_flush_all(
    base: String,
    token: String,
    outbox: Arc<DocOutbox>,
    signer: Arc<dyn crate::DocSigner>,
    nodes: Arc<dyn DocNodes>,
) -> NetOut<Vec<DocFlushedOne>> {
    let mut out = Vec::new();
    let mut stop: Option<DocNetCode> = None;
    for place in outbox.documents_with_pending()? {
        let one = |code: Option<DocNetCode>, sent: u32, node_pending: bool| DocFlushedOne {
            volume: place.volume.clone(),
            doc_id: place.doc_id.clone(),
            sent,
            code,
            node_pending,
        };
        if let Some(code) = stop {
            out.push(one(Some(code), 0, false));
            continue;
        }
        if nodes.node_pending(place.volume.clone(), place.doc_id.clone()) {
            out.push(one(None, 0, true));
            continue;
        }
        let before = outbox.pending(place.volume.clone(), place.doc_id.clone())?.len() as u32;
        let stream = DocStream::new(base.clone(), token.clone(), place.volume.clone(), place.doc_id.clone())?;
        match stream.flush(outbox.clone(), signer.clone()) {
            Ok(flushed) => out.push(one(None, flushed.sent, false)),
            Err(DocNetError::Failed { code, .. }) => {
                let left = outbox.pending(place.volume.clone(), place.doc_id.clone())?.len() as u32;
                if matches!(code, DocNetCode::Offline | DocNetCode::Auth | DocNetCode::DeviceRemoved) {
                    stop = Some(code);
                }
                out.push(one(Some(code), before.saturating_sub(left), false));
            }
            Err(other) => return Err(other),
        }
    }
    Ok(out)
}
