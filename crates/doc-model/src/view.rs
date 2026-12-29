// SPDX-License-Identifier: Apache-2.0
//! What the platforms read: runs of text with attributes, pictures, anchors, headings.

use crate::{Align, Block, BlockKind, Font, Mark, Palette};
use loro::LoroText;
use loro::LoroValue;
use std::collections::HashMap;
use std::hash::BuildHasher;

/// Mark keys in the body.
pub(crate) const BOLD: &str = "bold";
pub(crate) const ITALIC: &str = "italic";
pub(crate) const UNDERLINE: &str = "underline";
pub(crate) const STRIKE: &str = "strike";
pub(crate) const FONT: &str = "font";
pub(crate) const COLOR: &str = "color";
pub(crate) const HIGHLIGHT: &str = "highlight";
pub(crate) const ALIGN: &str = "align";
pub(crate) const LIST: &str = "list";
pub const LINK: &str = "link";
pub(crate) const BLOCK: &str = "block";
pub(crate) const DEPTH: &str = "depth";
pub(crate) const TABLE: &str = "table";
pub(crate) const IMAGE: &str = "image";
pub(crate) const DIVIDER: &str = "divider";
pub(crate) const COMMENT: &str = "comment:";

/// The object a U+FFFC stands for. A U+FFFC without one (its table or picture is gone after a merge) is drawn as
/// nothing; the text keeps it so positions stay the same on every replica.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Object {
    Table(String),
    Image(String),
    /// A horizontal rule across the text, a paragraph of its own.
    Divider,
}

/// The attributes of a run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Attrs {
    pub bold: bool,
    pub italic: bool,
    pub underline: bool,
    pub strike: bool,
    pub font: Font,
    pub color: Option<Palette>,
    pub highlight: Option<Palette>,
    pub link: Option<String>,
    /// Ids of the comment anchors over this text, sorted.
    pub comments: Vec<String>,
    /// On a U+FFFC: what it stands for, if it still exists.
    pub object: Option<Object>,
    /// On a `\n`: the paragraph it ends.
    pub block: Option<Block>,
    /// On a `\n`: its paragraph's alignment.
    pub align: Option<Align>,
    /// On a `\n`: the list its item or attachment belongs to (32 hex digits), if any.
    pub list: Option<String>,
}

/// A piece of text with one set of attributes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Run {
    pub text: String,
    pub attrs: Attrs,
}

/// A picture as the caller gives it: the bytes are a file of the storage, the document keeps only the reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageRef {
    /// The storage file (or, for an import not yet uploaded, the import's key).
    pub blob: String,
    pub mime: String,
    pub width: u32,
    pub height: u32,
    /// Alternative text for VoiceOver and TalkBack.
    pub alt: String,
}

/// A picture of the document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageInfo {
    pub id: String,
    pub image: ImageRef,
}

/// A comment anchor and the text it covers now (several pieces if the text was split).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Anchor {
    pub id: String,
    /// UTF-16 `[from, to)` of each covered piece.
    pub ranges: Vec<(u32, u32)>,
}

/// A heading, for the outline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Heading {
    pub level: u8,
    pub text: String,
    /// UTF-16 start of the paragraph.
    pub at: u32,
}

/// The longest link address the model keeps.
pub const MAX_LINK: usize = 2048;

/// A link the model keeps and the platforms may open: `http`, `https` or `mailto`, at most [`MAX_LINK`] bytes, no
/// whitespace or control characters. Anything else is text without a link — from a file, from any co-author's edit,
/// and when drawn.
pub fn safe_link(url: &str) -> bool {
    let lower = url.get(..8).unwrap_or(url).to_ascii_lowercase();
    let scheme = lower.starts_with("https://") || lower.starts_with("http://") || lower.starts_with("mailto:");
    scheme && url.len() <= MAX_LINK && !url.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// The largest width or height of a picture the model keeps, in points.
pub const MAX_PICTURE_SIDE: u32 = 16_384;

pub(crate) fn block_tag(block: Block) -> Option<&'static str> {
    match block.kind {
        BlockKind::Paragraph => None,
        BlockKind::Heading(1) => Some("h1"),
        BlockKind::Heading(2) => Some("h2"),
        BlockKind::Heading(_) => Some("h3"),
        BlockKind::Bullet => Some("bullet"),
        BlockKind::Numbered => Some("numbered"),
        BlockKind::Task { done: false } => Some("task"),
        BlockKind::Task { done: true } => Some("task-done"),
        BlockKind::Quote => Some("quote"),
        BlockKind::Code => Some("code"),
    }
}

pub(crate) fn align_tag(align: Align) -> Option<&'static str> {
    match align {
        Align::Left => None,
        Align::Center => Some("center"),
        Align::Right => Some("right"),
        Align::Justify => Some("justify"),
    }
}

fn align_from(tag: Option<&str>) -> Align {
    match tag {
        Some("center") => Align::Center,
        Some("right") => Align::Right,
        Some("justify") => Align::Justify,
        _ => Align::Left,
    }
}

fn font_from(tag: Option<&str>) -> Font {
    match tag {
        Some("serif") => Font::Serif,
        Some("mono") => Font::Mono,
        _ => Font::System,
    }
}

/// Sets or clears an inline mark on Unicode `[from, to)` of a text: the body's or a table cell's.
pub(crate) fn apply_mark(text: &LoroText, from: usize, to: usize, mark: &Mark, on: bool) -> Result<(), loro::LoroError> {
    let key = match mark {
        Mark::Bold => BOLD,
        Mark::Italic => ITALIC,
        Mark::Underline => UNDERLINE,
        Mark::Strike => STRIKE,
        Mark::Link(_) => LINK,
        Mark::Font(_) => FONT,
        Mark::Color(_) => COLOR,
        Mark::Highlight(_) => HIGHLIGHT,
    };
    let value: Option<LoroValue> = match (mark, on) {
        (_, false) | (Mark::Font(Font::System), true) => None,
        (Mark::Link(url), true) => Some(url.as_str().into()),
        (Mark::Font(f), true) => Some(if *f == Font::Serif { "serif" } else { "mono" }.into()),
        (Mark::Color(c) | Mark::Highlight(c), true) => Some(c.name().into()),
        _ => Some(true.into()),
    };
    match value {
        Some(v) => text.mark(from..to, key, v).map(|_| ()),
        None => text.unmark(from..to, key).map(|_| ()),
    }
}

fn block_from(tag: Option<&str>, depth: u8) -> Block {
    let kind = match tag {
        Some("h1") => BlockKind::Heading(1),
        Some("h2") => BlockKind::Heading(2),
        Some("h3") => BlockKind::Heading(3),
        Some("bullet") => BlockKind::Bullet,
        Some("numbered") => BlockKind::Numbered,
        Some("task") => BlockKind::Task { done: false },
        Some("task-done") => BlockKind::Task { done: true },
        Some("quote") => BlockKind::Quote,
        Some("code") => BlockKind::Code,
        _ => BlockKind::Paragraph,
    };
    Block { kind, depth: depth.min(8) }
}

/// Attributes of inserted or existing text from Loro's mark map. `exists` says whether a table or picture id is still
/// in the document; `newline` whether the text is a `\n` (only then the paragraph marks apply).
pub(crate) fn attrs_from<S: BuildHasher>(
    map: &HashMap<String, LoroValue, S>,
    newline: bool,
    exists: &dyn Fn(&Object) -> bool,
) -> Attrs {
    let string = |k: &str| match map.get(k) {
        Some(LoroValue::String(s)) => Some(s.to_string()),
        _ => None,
    };
    let mut comments: Vec<String> = map
        .iter()
        .filter(|(k, v)| k.starts_with(COMMENT) && matches!(v, LoroValue::Bool(true)))
        .map(|(k, _)| k[COMMENT.len()..].to_string())
        .collect();
    comments.sort();
    let divider = matches!(map.get(DIVIDER), Some(LoroValue::Bool(true))).then_some(Object::Divider);
    let object = string(TABLE)
        .map(Object::Table)
        .or_else(|| string(IMAGE).map(Object::Image))
        .or(divider)
        .filter(|o| exists(o));
    let block = newline.then(|| {
        let depth = match map.get(DEPTH) {
            Some(LoroValue::I64(d)) => (*d).clamp(0, 8) as u8,
            _ => 0,
        };
        block_from(string(BLOCK).as_deref(), depth)
    });
    // A value no client writes (an older or a hostile one) shows as no mark.
    let palette = |k: &str| string(k).as_deref().and_then(Palette::from_name);
    Attrs {
        bold: matches!(map.get(BOLD), Some(LoroValue::Bool(true))),
        italic: matches!(map.get(ITALIC), Some(LoroValue::Bool(true))),
        underline: matches!(map.get(UNDERLINE), Some(LoroValue::Bool(true))),
        strike: matches!(map.get(STRIKE), Some(LoroValue::Bool(true))),
        font: font_from(string(FONT).as_deref()),
        color: palette(COLOR),
        highlight: palette(HIGHLIGHT),
        link: string(LINK).filter(|u| safe_link(u)),
        comments,
        object,
        block,
        align: newline.then(|| align_from(string(ALIGN).as_deref())),
        list: newline
            .then(|| string(LIST))
            .flatten()
            .filter(|l| l.len() == 32 && l.bytes().all(|b| b.is_ascii_hexdigit())),
    }
}

/// Appends text to runs, joining it with the last run when the attributes match. A `\n` and an object always start a
/// run of their own so the platform can style a paragraph and place an attachment without splitting runs.
pub(crate) fn push_run(runs: &mut Vec<Run>, text: &str, attrs: Attrs) {
    if text.is_empty() {
        return;
    }
    let single = attrs.block.is_some() || attrs.object.is_some();
    if let Some(last) = runs.last_mut().filter(|last| !single && last.attrs == attrs) {
        last.text.push_str(text);
        return;
    }
    runs.push(Run { text: text.to_string(), attrs });
}
