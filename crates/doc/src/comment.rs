// SPDX-License-Identifier: Apache-2.0
//! A comment event: one event of a thread, sealed under k_cmt, in a chain per device. The server sees
//! only that a comment record came; a thread's state is the fold of signed events ([`crate::check::Threads`]).
//!
//! ```text
//! header = 1 | volume | doc_id | H(epoch) | account (short) | device | n (u64, < 2^63 − 1) | prev — 122 + account
//! body = AEAD(k_cmt, aad = header, 1 | thread (id) | event (u8) | target (hash) | long(text) | list(mention, 50)
//!               [| carried — events 12 and 13 only] | padding) — ≤ 64 KiB
//! carried = short(account) | at (u64) | flags (u8: 1 resolved, 2 edited) | blob (id) | key (32) | superseded_at (u64)
//! mention = short(account, 1–64 bytes of UTF-8); signed "zeyt-doc-comment-v1" over header | body
//! ```

use zeyt_drive::{DeviceKeys, DevicePublic};

use crate::crypto::SEAL_OVERHEAD;
use crate::epoch::EpochKeys;
use crate::update::body_length_ok;
use crate::wire::{Reader, Writer};
use crate::{Author, COUNTER_MOST, DocError, Hash, Id, Place, Result, Signature, crypto, labels};

/// The most bytes of a comment's body.
pub const BODY_MOST: usize = 64 * 1024;
/// The most bytes of a comment's text.
pub const TEXT_MOST: usize = 16 * 1024;
/// The most mentions.
pub const MENTIONS_MOST: usize = 50;
/// The most bytes of a mentioned account.
pub const ACCOUNT_MOST: usize = 64;
/// The most characters of a version's name.
pub const VERSION_NAME_MOST: usize = 128;

/// What a comment event does to its thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Event {
    /// Opens a thread; its anchor is a CRDT mark with the thread's id.
    Create,
    /// Replies in the thread.
    Reply,
    /// Changes the text of an entry of the same author (the target).
    Edit,
    /// Marks the thread resolved.
    Resolve,
    /// Opens it again.
    Reopen,
    /// Accepts the thread's suggestion.
    Accept,
    /// Rejects it.
    Reject,
    /// Deletes an entry of the same author (the target).
    Delete,
    /// Opens a suggestion thread: the only kind that can be accepted or rejected.
    Suggest,
    /// Names a version: the thread is a snapshot's id, the target `H(manifest)` of that snapshot,
    /// the text the name. A later one renames it.
    NameVersion,
    /// Takes the name off a version: the thread and target as for [`Event::NameVersion`], no text.
    UnnameVersion,
    /// A comment entry brought from the document's earlier place by its move to another volume: the
    /// thread, the text, and in [`Carried`] who wrote it there and when — the mover's word, signed by the mover.
    Carried,
    /// A snapshot brought by a move: the text is its name (empty for an unnamed one), the thread the
    /// snapshot's id there (one event per snapshot, whatever its name and second); [`Carried`] holds the new blob, its
    /// key, the original time and the original `superseded_at`.
    CarriedVersion,
    /// A comment of an imported file: written by the person who imported it, as an entry of the thread
    /// (the first one opens it, its anchor a CRDT mark with the thread's id). [`Carried`] holds the name the file gives
    /// (`author`, any text up to 255 bytes, not an account — shown as «Автор в файле: …») and the file's date (`at`,
    /// seconds; 0 — none); the blob, key, `superseded_at` and «edited» are zeros.
    FromFile,
}

/// What a move brought of the earlier place (events 12 and 13).
#[derive(Clone, PartialEq, Eq)]
pub struct Carried {
    /// Who wrote the entry or made the snapshot there.
    pub author: String,
    /// When the server took it there, seconds.
    pub at: u64,
    /// The thread was resolved there (12).
    pub resolved: bool,
    /// The entry was edited there (12).
    pub edited: bool,
    /// The snapshot's new blob (13); zeros for 12.
    pub blob: Id,
    /// Its key (13); zeros for 12.
    pub key: [u8; 32],
    /// When a later snapshot replaced it there, seconds; 0 — it was the last (13).
    pub superseded_at: u64,
}

impl std::fmt::Debug for Carried {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Carried")
            .field("author", &self.author)
            .field("at", &self.at)
            .field("resolved", &self.resolved)
            .field("edited", &self.edited)
            .field("blob", &self.blob)
            .field("superseded_at", &self.superseded_at)
            .finish_non_exhaustive()
    }
}

impl Event {
    /// Its number in the records.
    pub fn number(self) -> u8 {
        match self {
            Self::Create => 1,
            Self::Reply => 2,
            Self::Edit => 3,
            Self::Resolve => 4,
            Self::Reopen => 5,
            Self::Accept => 6,
            Self::Reject => 7,
            Self::Delete => 8,
            Self::Suggest => 9,
            Self::NameVersion => 10,
            Self::UnnameVersion => 11,
            Self::Carried => 12,
            Self::CarriedVersion => 13,
            Self::FromFile => 14,
        }
    }

    /// From its number; any other is an error.
    pub fn from_number(number: u8) -> Result<Self> {
        Ok(match number {
            1 => Self::Create,
            2 => Self::Reply,
            3 => Self::Edit,
            4 => Self::Resolve,
            5 => Self::Reopen,
            6 => Self::Accept,
            7 => Self::Reject,
            8 => Self::Delete,
            9 => Self::Suggest,
            10 => Self::NameVersion,
            11 => Self::UnnameVersion,
            12 => Self::Carried,
            13 => Self::CarriedVersion,
            14 => Self::FromFile,
            0 => return Err(DocError::Malformed("comment event")),
            _ => return Err(DocError::Newer("comment event")),
        })
    }

    /// Whether the event names an entry as its target.
    pub fn has_target(self) -> bool {
        matches!(self, Self::Edit | Self::Delete | Self::NameVersion | Self::UnnameVersion)
    }

    /// Whether the event is about a named version, not a thread: folded apart (`check::Versions`).
    pub fn is_version(self) -> bool {
        matches!(self, Self::NameVersion | Self::UnnameVersion | Self::CarriedVersion)
    }

    /// Whether the event carries text (an unnamed carried snapshot's name may be empty: not checked here).
    pub fn has_text(self) -> bool {
        matches!(self, Self::Create | Self::Reply | Self::Edit | Self::Suggest | Self::NameVersion | Self::Carried | Self::FromFile)
    }

    /// Whether the event brings something of an earlier place (a move) and holds [`Carried`].
    pub fn is_carried(self) -> bool {
        matches!(self, Self::Carried | Self::CarriedVersion)
    }

    /// Whether the record holds the [`Carried`] part: a move's events and a comment of an imported file.
    pub fn has_carried_part(self) -> bool {
        self.is_carried() || self == Self::FromFile
    }
}

/// A comment record's header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommentHeader {
    /// The volume and document.
    pub place: Place,
    /// `H(epoch)` whose k_cmt seals the body.
    pub epoch: Hash,
    /// The signing author.
    pub author: Author,
    /// The number in the device's chain of comments, from 0.
    pub n: u64,
    /// `SHA(header | body)` of the device's previous comment record; zeros at `n = 0`.
    pub prev: Hash,
}

impl CommentHeader {
    fn valid(&self) -> bool {
        self.n < COUNTER_MOST && (self.n != 0 || self.prev == [0; 32])
    }

    /// Its bytes: 122 + the account's length.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        if !self.valid() {
            return Err(DocError::Invalid("comment header"));
        }
        self.author.check()?;
        Ok(Writer::new()
            .u8(crate::FORMAT)
            .bytes(&self.place.volume)
            .bytes(&self.place.doc_id)
            .bytes(&self.epoch)
            .author(&self.author)
            .u64(self.n)
            .bytes(&self.prev)
            .finish())
    }

    /// Reads a header.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(bytes, "comment header");
        reader.format()?;
        let header = Self {
            place: Place { volume: reader.array()?, doc_id: reader.array()? },
            epoch: reader.array()?,
            author: reader.author()?,
            n: reader.u64()?,
            prev: reader.array()?,
        };
        reader.end()?;
        if !header.valid() {
            return Err(DocError::Malformed("comment header"));
        }
        Ok(header)
    }
}

/// What a comment record's body holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommentContent {
    /// The thread.
    pub thread: Id,
    /// The event.
    pub event: Event,
    /// The entry an edit or a delete is about, `H(manifest)` of the snapshot a version event names; zeros otherwise.
    pub target: Hash,
    /// The text: not empty for create, reply and edit, empty otherwise.
    pub text: String,
    /// Accounts mentioned, by bytes ascending, no repeats.
    pub mentions: Vec<String>,
    /// Events 12 and 13 only: what the move brought.
    pub carried: Option<Carried>,
}

impl CommentContent {
    fn valid(&self) -> bool {
        let text_ok = self.text.len() <= TEXT_MOST
            && !self.text.contains('\0')
            && (self.event == Event::CarriedVersion || self.event.has_text() != self.text.is_empty());
        let carried_ok = match (&self.carried, self.event) {
            (None, e) => !e.has_carried_part(),
            (Some(c), Event::Carried) => {
                c.blob == [0; 16] && c.key == [0; 32] && c.superseded_at == 0 && crate::account_ok(&c.author) && self.mentions.is_empty()
            }
            // The file's name for its author: any text but U+0000, up to 255 bytes, may be empty (Word allows it).
            (Some(c), Event::FromFile) => {
                c.blob == [0; 16] && c.key == [0; 32] && c.superseded_at == 0 && !c.edited && !c.author.contains('\0') && self.mentions.is_empty()
            }
            (Some(c), Event::CarriedVersion) => c.blob != [0; 16] && c.key != [0; 32] && !c.resolved && !c.edited && crate::account_ok(&c.author),
            (Some(_), _) => false,
        };
        let target_ok = self.event.has_target() != (self.target == [0; 32]);
        let mentions_ok = self.mentions.len() <= MENTIONS_MOST
            && self.mentions.iter().all(|m| !m.is_empty() && m.len() <= ACCOUNT_MOST)
            && self.mentions.windows(2).all(|pair| pair[0].as_bytes() < pair[1].as_bytes());
        // A version's name: 1–128 characters on one line, no mentions; the thread is the snapshot's id.
        let version_ok = !self.event.is_version()
            || (self.mentions.is_empty()
                && self.thread != [0; 16]
                && self.text.chars().count() <= VERSION_NAME_MOST
                && !self.text.contains(['\n', '\r', '\u{0b}', '\u{0c}', '\u{85}', '\u{2028}', '\u{2029}']));
        text_ok && target_ok && mentions_ok && version_ok && carried_ok
    }

    pub(crate) fn to_plain(&self) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        if !self.valid() {
            return Err(DocError::Invalid("comment"));
        }
        let mut writer = Writer::new();
        writer.u8(crate::FORMAT).bytes(&self.thread).u8(self.event.number()).bytes(&self.target);
        writer.long(self.text.as_bytes(), TEXT_MOST, "comment text")?;
        writer.count(self.mentions.len(), MENTIONS_MOST, "mentions")?;
        for mention in &self.mentions {
            writer.short(mention.as_bytes(), "mention")?;
        }
        if let Some(c) = &self.carried {
            writer.short(c.author.as_bytes(), "carried author")?;
            writer.u64(c.at).u8(u8::from(c.resolved) | (u8::from(c.edited) << 1)).bytes(&c.blob).bytes(&c.key).u64(c.superseded_at);
        }
        let plain = crypto::pad(writer.finish());
        if plain.len() + SEAL_OVERHEAD > BODY_MOST {
            return Err(DocError::Invalid("comment"));
        }
        Ok(plain)
    }

    pub(crate) fn from_plain(plain: &[u8]) -> Result<Self> {
        const WHAT: &str = "comment content";
        if plain.len() + SEAL_OVERHEAD > BODY_MOST {
            return Err(DocError::Malformed(WHAT));
        }
        let mut reader = Reader::new(plain, WHAT);
        reader.format()?;
        let thread = reader.array()?;
        let event = Event::from_number(reader.u8()?)?;
        let target = reader.array()?;
        let text = String::from_utf8(reader.long(TEXT_MOST)?.to_vec()).map_err(|_| DocError::Malformed(WHAT))?;
        let count = reader.count(MENTIONS_MOST, 2)?;
        let mut mentions = Vec::with_capacity(count);
        for _ in 0..count {
            mentions.push(String::from_utf8(reader.short()?.to_vec()).map_err(|_| DocError::Malformed(WHAT))?);
        }
        let carried = if event.has_carried_part() {
            let author = String::from_utf8(reader.short()?.to_vec()).map_err(|_| DocError::Malformed(WHAT))?;
            let at = reader.u64()?;
            let flags = reader.u8()?;
            if flags > 3 {
                return Err(DocError::Malformed(WHAT));
            }
            Some(Carried {
                author,
                at,
                resolved: flags & 1 != 0,
                edited: flags & 2 != 0,
                blob: reader.array()?,
                key: reader.array()?,
                superseded_at: reader.u64()?,
            })
        } else {
            None
        };
        crypto::padding(plain, reader.rest(), WHAT)?;
        let content = Self { thread, event, target, text, mentions, carried };
        if !content.valid() {
            return Err(DocError::Malformed(WHAT));
        }
        Ok(content)
    }
}

/// A comment record: header, sealed body and the device's signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Comment {
    /// The header.
    pub header: CommentHeader,
    /// `nonce | ciphertext | tag`.
    pub body: Vec<u8>,
    /// The device's signature over header | body.
    pub signature: Signature,
}

impl Comment {
    /// Seals and signs a new comment record.
    pub fn seal(device: &DeviceKeys, keys: &EpochKeys, header: CommentHeader, content: &CommentContent) -> Result<Self> {
        Self::seal_with(device, keys, header, content, None)
    }

    /// Seals a new record without signing it: the signature is zeros until the device signs [`Comment::to_sign`] (through
    /// the storage extension, which holds the device's key) and it is set. Its hash does not depend on the signature.
    pub fn seal_unsigned(keys: &EpochKeys, header: CommentHeader, content: &CommentContent) -> Result<Self> {
        let head = header.to_bytes()?;
        let body = crypto::seal_with(&keys.comments, None, &head, &content.to_plain()?)?;
        Ok(Self { header, body, signature: [0; 64] })
    }

    /// What the device signs: the label `comment` and `header | body`.
    pub fn to_sign(&self) -> Result<crate::ToSign> {
        Ok(crate::ToSign { label: labels::COMMENT, header: self.header.to_bytes()?, body: self.body.clone() })
    }

    pub(crate) fn seal_with(
        device: &DeviceKeys,
        keys: &EpochKeys,
        header: CommentHeader,
        content: &CommentContent,
        nonce: Option<[u8; 12]>,
    ) -> Result<Self> {
        let head = header.to_bytes()?;
        let body = crypto::seal_with(&keys.comments, nonce, &head, &content.to_plain()?)?;
        let signature = crypto::sign(device, labels::COMMENT, &[&head, &body])?;
        Ok(Self { header, body, signature })
    }

    /// Reads a record as the server hands it. Checks the layout only.
    pub fn from_parts(header: &[u8], body: &[u8], signature: &[u8]) -> Result<Self> {
        let header = CommentHeader::from_bytes(header)?;
        if !body_length_ok(body.len(), BODY_MOST) {
            return Err(DocError::Malformed("comment body"));
        }
        let signature = signature.try_into().map_err(|_| DocError::Malformed("signature"))?;
        Ok(Self { header, body: body.to_vec(), signature })
    }

    /// `SHA(header | body)`: what the device's next record names, and what an edit or delete targets.
    pub fn hash(&self) -> Result<Hash> {
        Ok(crypto::sha256(&[&self.header.to_bytes()?, &self.body]))
    }

    /// Checks the signature.
    pub fn verify(&self, device: &DevicePublic) -> Result<()> {
        crypto::verify(device, labels::COMMENT, &[&self.header.to_bytes()?, &self.body], &self.signature)
    }

    /// Opens the body.
    pub fn open(&self, keys: &EpochKeys) -> Result<CommentContent> {
        let plain = crypto::open(&keys.comments, &self.header.to_bytes()?, &self.body, "comment")?;
        CommentContent::from_plain(&plain)
    }
}
