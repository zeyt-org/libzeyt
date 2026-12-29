// SPDX-License-Identifier: Apache-2.0
//! The content model of Zeyt Docs over the Loro CRDT (API plan in).
//!
//! - [`DocModel`] is one open document: the whole text is one Loro text; a paragraph ends with `\n` and its kind is a
//!   mark on that `\n`; inline marks follow Peritext; a table or a picture is one U+FFFC with a mark naming it.
//! - Positions are UTF-16 code units, as `NSString` and `java.lang.String` count them; a position inside a character is
//!   refused ([`ModelError::InsideCharacter`]): Loro 1.19 accepts some such marks and exports ops other replicas cannot
//!   import.
//! - Every change, local, remote or by undo, comes out of [`DocModel::take_changes`] as UTF-16 deltas for the
//!   platform's text storage ([`events`]).
//! - [`engine::LoroEngine`] is the Loro wrapper the records' checks need (`zeyt_doc::engine::DocEngine`).
//! - [`docx`] imports and exports `.docx`, with a list of what was simplified.
//!
//! No Loro type is public: the platforms see strings, numbers and bytes, so swapping the engine keeps their code.
#![forbid(unsafe_code)]

// The imports of untrusted files run under `catch_unwind`, which only works when panics unwind.
#[cfg(panic = "abort")]
compile_error!("zeyt-doc-model needs panic = \"unwind\"");

pub mod docx;
pub mod engine;
pub mod markdown;
pub mod events;
mod model;
mod search;
pub mod ooxml;
pub mod strict;
mod table;
mod utf16;
mod versions;
mod view;

pub use events::{Change, DeltaOp, Origin};
pub use model::{DocModel, Outgoing, StateCheck, anchor_id, check_state_within};
pub use search::{EDITABLE_MOST, FindOptions, Found, MATCHES_MOST, WordCount};
pub use table::{CellView, TableEdit, TableView};
pub use versions::{Changes, DocVersionView, Redline, Version};
pub use view::{Anchor, Attrs, Heading, ImageInfo, ImageRef, Object, Run};

/// The kind of a paragraph.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BlockKind {
    Paragraph,
    /// Heading 1–3.
    Heading(u8),
    Bullet,
    Numbered,
    /// A task list item, done or not.
    Task { done: bool },
    /// A quotation (`> `).
    Quote,
    /// A line of code, drawn in the monospaced typeface (` ``` `).
    Code,
}

/// A paragraph's alignment, on its `\n` beside its kind. Left is no mark.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Align {
    #[default]
    Left,
    Center,
    Right,
    Justify,
}

/// A typeface: one of three, never a font's name. System is no mark.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Font {
    #[default]
    System,
    Serif,
    Mono,
}

/// A colour of Zeyt's palette for text and highlight: a name, not RGB; each platform draws it for its theme, a file
/// gets [`Palette::text_rgb`] or [`Palette::highlight_rgb`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Palette {
    Gray,
    Brown,
    Orange,
    Yellow,
    Green,
    Blue,
    Purple,
    Pink,
    Red,
}

impl Palette {
    pub const ALL: [Palette; 9] = [
        Palette::Gray,
        Palette::Brown,
        Palette::Orange,
        Palette::Yellow,
        Palette::Green,
        Palette::Blue,
        Palette::Purple,
        Palette::Pink,
        Palette::Red,
    ];

    /// Its name in the document.
    pub fn name(self) -> &'static str {
        match self {
            Palette::Gray => "gray",
            Palette::Brown => "brown",
            Palette::Orange => "orange",
            Palette::Yellow => "yellow",
            Palette::Green => "green",
            Palette::Blue => "blue",
            Palette::Purple => "purple",
            Palette::Pink => "pink",
            Palette::Red => "red",
        }
    }

    pub fn from_name(name: &str) -> Option<Palette> {
        Palette::ALL.into_iter().find(|p| p.name() == name)
    }

    /// The text colour a file gets, `RRGGBB` (light theme: contrast at least 4.5:1 on white and on its own colour's
    /// highlight; values of office-ux).
    pub fn text_rgb(self) -> &'static str {
        match self {
            Palette::Gray => "686868",
            Palette::Brown => "8A5A3C",
            Palette::Orange => "A74E00",
            Palette::Yellow => "8B6800",
            Palette::Green => "2C7830",
            Palette::Blue => "1D69A9",
            Palette::Purple => "7B4BA8",
            Palette::Pink => "AB3875",
            Palette::Red => "BA2626",
        }
    }

    /// The highlight a file gets, `RRGGBB`.
    pub fn highlight_rgb(self) -> &'static str {
        match self {
            Palette::Gray => "E8E8E8",
            Palette::Brown => "EFE3DA",
            Palette::Orange => "FDE2C8",
            Palette::Yellow => "FFF2A8",
            Palette::Green => "D7F0D2",
            Palette::Blue => "D3E8F8",
            Palette::Purple => "E6DAF3",
            Palette::Pink => "F8D9E9",
            Palette::Red => "FAD4D4",
        }
    }
}

/// A paragraph's kind and list level (0–8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Block {
    pub kind: BlockKind,
    pub depth: u8,
}

impl Block {
    pub const PARAGRAPH: Block = Block { kind: BlockKind::Paragraph, depth: 0 };
}

/// An inline mark.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Mark {
    Bold,
    Italic,
    Underline,
    Strike,
    Link(String),
    /// `Font(System)` with `on` clears the typeface.
    Font(Font),
    Color(Palette),
    Highlight(Palette),
}

/// Why the model refused a call.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ModelError {
    /// The position is inside a character (between the halves of a surrogate pair).
    #[error("position {0} is inside a character")]
    InsideCharacter(u32),
    /// The position or range is outside the text.
    #[error("position {0} is outside the text")]
    OutOfRange(u32),
    /// No table, cell, picture or anchor with that id.
    #[error("no object {0}")]
    NoSuchObject(String),
    /// The call is not allowed here (e.g. a table outside the start of a paragraph).
    #[error("invalid: {0}")]
    Invalid(&'static str),
    /// One call inserts at most [`MAX_INSERT`] bytes; the platform splits a larger paste.
    #[error("too large")]
    TooLarge,
    /// The engine refused (bytes that do not decode, an unknown format).
    #[error("engine: {0}")]
    Engine(String),
}

impl From<loro::LoroError> for ModelError {
    fn from(e: loro::LoroError) -> Self {
        ModelError::Engine(e.to_string())
    }
}

impl From<loro::LoroEncodeError> for ModelError {
    fn from(e: loro::LoroEncodeError) -> Self {
        ModelError::Engine(e.to_string())
    }
}

/// The largest text one call inserts: a record carries at most 256 KiB, JSON adds about 1.2×.
pub const MAX_INSERT: usize = 128 * 1024;

/// The largest snapshot state the model opens; checked before Loro decodes it.
pub const MAX_STATE: usize = 64 * 1024 * 1024;

/// The most a snapshot state may unpack to (its LZ4 frames together): a 100-page document is about
/// 20 MB in memory; this leaves room for large documents and refuses a bomb before Loro unpacks it.
pub const MAX_STATE_UNPACKED: u64 = 512 * 1024 * 1024;

/// The character that stands for a table or a picture in the text.
pub const OBJECT: char = '\u{FFFC}';
