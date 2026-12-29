// SPDX-License-Identifier: Apache-2.0
//! The node's attribute `zeyt.doc-id`: the document's stable id, sealed like any attribute of libzeyt
//! drive. In a share the value is sealed with K_g and the name hashed with the share's names key of generation 1; in a
//! personal volume both are the node key. A copy of the node does not copy it.
//!
//! ```text
//! value = 1 | doc_id (16) — exactly 17 bytes
//! ```

use zeyt_drive::Key;
use zeyt_drive::file::{attribute_hash, open_attribute_in, seal_attribute_in};

use crate::{DocError, FORMAT, Hash, Id, Result};

/// The attribute's name.
pub const NAME: &str = "zeyt.doc-id";
/// The value's length.
pub const VALUE_BYTES: usize = 17;

/// The attribute's value.
pub fn value(doc_id: &Id) -> [u8; VALUE_BYTES] {
    let mut out = [0u8; VALUE_BYTES];
    out[0] = FORMAT;
    out[1..].copy_from_slice(doc_id);
    out
}

/// The doc_id from the attribute's value.
pub fn parse_value(value: &[u8]) -> Result<Id> {
    if value.len() != VALUE_BYTES || value[0] != FORMAT {
        return Err(DocError::Malformed("doc-id attribute"));
    }
    let mut doc_id = [0u8; 16];
    doc_id.copy_from_slice(&value[1..]);
    Ok(doc_id)
}

/// The keyed hash the server keeps the attribute under.
pub fn name_hash(names: &Key) -> Result<Hash> {
    Ok(attribute_hash(names, NAME)?)
}

/// Seals the attribute of `node`: its name hash and the sealed value.
pub fn seal(node_key: &Key, names: &Key, node: &Id, doc_id: &Id) -> Result<(Hash, Vec<u8>)> {
    Ok(seal_attribute_in(node_key, names, node, NAME, &value(doc_id))?)
}

/// Opens the attribute of `node` and returns the doc_id it names.
pub fn open(node_key: &Key, names: &Key, node: &Id, hash: &Hash, sealed: &[u8]) -> Result<Id> {
    let (name, value) = open_attribute_in(node_key, names, node, hash, sealed)?;
    if name != NAME {
        return Err(DocError::Mismatch("doc-id attribute"));
    }
    parse_value(&value)
}
