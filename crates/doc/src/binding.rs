// SPDX-License-Identifier: Apache-2.0
//! The binding: which node the document lives in now. A chain from `b = 0`; the last link names the node
//! the client opened.
//!
//! ```text
//! binding = 1 | volume (16) | doc_id (16) | node (16) | kind (short: "doc" | "sheet") | account (short) | device (16)
//!         | b (u32) | prev (32)
//! prev = SHA(binding b − 1), zeros at b = 0; signed "zeyt-doc-bind-v1"
//! ```

use zeyt_drive::{DeviceKeys, DevicePublic};

use crate::wire::{Reader, Writer};
use crate::{Author, DocError, Hash, Id, Place, Result, Signature, crypto, labels};

/// The highest `b`.
pub const B_MOST: u32 = i32::MAX as u32;

/// The kind of a document's node, as the storage's `node_kind` names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DocKind {
    /// A text document (Zeyt Docs).
    Doc,
    /// A spreadsheet (Zeyt Tables).
    Sheet,
}

impl DocKind {
    /// The storage's name of the kind.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Doc => "doc",
            Self::Sheet => "sheet",
        }
    }

    /// From the storage's name; any other is an error.
    pub fn from_name(name: &[u8]) -> Result<Self> {
        match name {
            b"doc" => Ok(Self::Doc),
            b"sheet" => Ok(Self::Sheet),
            _ => Err(DocError::Malformed("kind")),
        }
    }
}

/// A binding of the document to a node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Binding {
    /// The volume and document.
    pub place: Place,
    /// The node the document lives in from this link on.
    pub node: Id,
    /// The node's kind.
    pub kind: DocKind,
    /// The signing author.
    pub author: Author,
    /// The link's number, from 0.
    pub b: u32,
    /// The hash of link `b − 1`; zeros at `b = 0`.
    pub prev: Hash,
}

impl Binding {
    /// Its bytes: 106 + the account's length for a document, 108 + it for a sheet.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        if self.b > B_MOST || (self.b == 0 && self.prev != [0; 32]) {
            return Err(DocError::Invalid("binding"));
        }
        self.author.check()?;
        let mut writer = Writer::new();
        writer.u8(crate::FORMAT).bytes(&self.place.volume).bytes(&self.place.doc_id).bytes(&self.node);
        writer.short(self.kind.as_str().as_bytes(), "kind")?;
        Ok(writer.author(&self.author).u32(self.b).bytes(&self.prev).finish())
    }

    /// Reads a binding.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(bytes, "binding");
        reader.format()?;
        let volume = reader.array()?;
        let doc_id = reader.array()?;
        let node = reader.array()?;
        let kind = DocKind::from_name(reader.short()?)?;
        let author = reader.author()?;
        let b = reader.u32()?;
        let prev = reader.array()?;
        reader.end()?;
        if b > B_MOST || (b == 0 && prev != [0; 32]) {
            return Err(DocError::Malformed("binding"));
        }
        Ok(Self { place: Place { volume, doc_id }, node, kind, author, b, prev })
    }

    /// `SHA(binding)`: what link `b + 1` names.
    pub fn hash(&self) -> Result<Hash> {
        Ok(crypto::sha256(&[&self.to_bytes()?]))
    }

    /// Signed by the device.
    pub fn sign(&self, device: &DeviceKeys) -> Result<Signature> {
        crypto::sign(device, labels::BIND, &[&self.to_bytes()?])
    }

    /// What the device signs, for a signature made elsewhere (the storage extension): the label and the record.
    pub fn to_sign(&self) -> Result<crate::ToSign> {
        Ok(crate::ToSign { label: labels::BIND, header: self.to_bytes()?, body: Vec::new() })
    }

    /// Checks the device's signature.
    pub fn verify(&self, device: &DevicePublic, signature: &[u8]) -> Result<()> {
        crypto::verify(device, labels::BIND, &[&self.to_bytes()?], signature)
    }
}
