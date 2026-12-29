// SPDX-License-Identifier: Apache-2.0
//! One open document.

use crate::events::{Change, EventState, Origin};
use crate::utf16::{self, Astral};
use crate::view::{self, Anchor, Heading, ImageInfo, ImageRef, Object, Run};
use crate::{Align, Block, BlockKind, MAX_INSERT, MAX_STATE, Mark, ModelError, OBJECT};
use loro::cursor::{Cursor, PosType, Side};
use loro::{ContainerTrait,
    Container, ExpandType, ExportMode, IdSpan, LoroDoc, LoroMap, LoroText, LoroValue, StyleConfig, StyleConfigMap,
    Subscription, TextDelta, UndoManager, ValueOrContainer,
};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};

type R<T> = Result<T, ModelError>;

/// Root containers.
pub(crate) const BODY: &str = "body";
pub(crate) const TABLES: &str = "tables";
pub(crate) const IMAGES: &str = "images";

/// One record's worth of own edits for `DocSession.write_update`: node `peer`, counters `[n, n + len)`, the engine's
/// bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outgoing {
    pub peer: u64,
    pub n: u64,
    pub len: u32,
    pub changes: Vec<u8>,
}

/// A snapshot state checked against this (verified) document: not by bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StateCheck {
    pub same_version: bool,
    /// Every node's changes are the same.
    pub same_history: bool,
    /// The state carried in the snapshot is the one the history gives (Loro trusts a snapshot's state on load).
    pub same_state: bool,
}

impl StateCheck {
    pub fn ok(self) -> bool {
        self.same_version && self.same_history && self.same_state
    }
}

/// One open document. All calls are cheap (microseconds) except [`DocModel::state`], [`DocModel::verify`] and
/// `.docx`; it is `Send + Sync`, calls are serialised inside.
pub struct DocModel {
    /// Swapped only by [`DocModel::rollback`]; everything else takes a reference clone through [`DocModel::doc`].
    doc: RwLock<LoroDoc>,
    peer: u64,
    undo: Mutex<UndoManager>,
    /// The undo grouping in milliseconds, to put back after a step that must stand alone.
    grouping_ms: std::sync::atomic::AtomicI64,
    /// Own counters already handed out as records.
    sent: Mutex<u64>,
    pub(crate) events: Arc<Mutex<EventState>>,
    subscription: Mutex<Subscription>,
}

impl std::fmt::Debug for DocModel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DocModel").field("peer", &self.peer).finish_non_exhaustive()
    }
}

/// Checks a snapshot state before Loro loads it: its size, and what its LZ4 frames unpack to. Loro unpacks every frame
/// at an offset where a frame begins, so every frame starts with the LZ4 frame magic; each place with the magic is
/// unpacked here under one budget, and a candidate that does not decode is not a frame. Nothing can hide from this.
pub(crate) fn check_state(state: &[u8]) -> R<()> {
    check_state_within(state, crate::MAX_STATE_UNPACKED)
}

/// [`check_state`] with a given budget (tests use a small one).
#[doc(hidden)]
pub fn check_state_within(state: &[u8], budget: u64) -> R<()> {
    use std::io::Read;
    if state.len() > MAX_STATE {
        return Err(ModelError::TooLarge);
    }
    const MAGIC: [u8; 4] = [0x04, 0x22, 0x4D, 0x18];
    let mut unpacked: u64 = state.len() as u64;
    let mut sink = vec![0u8; 64 * 1024];
    let mut at = 0;
    while let Some(i) = state[at..].windows(4).position(|w| w == MAGIC) {
        let start = at + i;
        let mut frame = lz4_flex::frame::FrameDecoder::new(&state[start..]);
        loop {
            match frame.read(&mut sink) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    unpacked += n as u64;
                    if unpacked > budget {
                        return Err(ModelError::TooLarge);
                    }
                }
            }
        }
        at = start + 1;
    }
    Ok(())
}

fn is_list(kind: BlockKind) -> bool {
    matches!(kind, BlockKind::Bullet | BlockKind::Numbered | BlockKind::Task { .. })
}

fn same_kind(a: BlockKind, b: BlockKind) -> bool {
    std::mem::discriminant(&a) == std::mem::discriminant(&b)
}

/// A new list id: 16 random bytes in hex.
fn new_list_id() -> R<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| ModelError::Engine("random".into()))?;
    Ok(anchor_id(&bytes))
}

/// The anchor id of a comment thread: its 16 bytes in lowercase hex.
pub fn anchor_id(thread: &[u8; 16]) -> String {
    thread.iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

pub(crate) fn configure(doc: &LoroDoc) {
    let mut styles = StyleConfigMap::new();
    for (key, expand) in [
        (view::BOLD, ExpandType::After),
        (view::ITALIC, ExpandType::After),
        (view::UNDERLINE, ExpandType::After),
        (view::STRIKE, ExpandType::After),
        (view::FONT, ExpandType::After),
        (view::COLOR, ExpandType::After),
        (view::HIGHLIGHT, ExpandType::After),
        (view::ALIGN, ExpandType::None),
        (view::LIST, ExpandType::None),
        (view::LINK, ExpandType::None),
        (view::BLOCK, ExpandType::None),
        (view::DEPTH, ExpandType::None),
        (view::TABLE, ExpandType::None),
        (view::IMAGE, ExpandType::None),
        (view::DIVIDER, ExpandType::None),
    ] {
        styles.insert(key.into(), StyleConfig { expand });
    }
    doc.config_text_style(styles);
    // `comment:<id>` keys.
    doc.config_default_text_style(Some(StyleConfig { expand: ExpandType::None }));
}

impl DocModel {
    /// A random node for a new local copy. Zero is never returned.
    pub fn new_peer() -> u64 {
        let doc = LoroDoc::new();
        doc.peer_id().max(1)
    }

    /// A new document: one empty paragraph. The paragraph mark is written before the undo manager exists, so no undo
    /// removes it; it is the creator's first op and reaches the others with the creator's first record.
    pub fn create(peer: u64) -> R<Self> {
        let doc = LoroDoc::new();
        doc.set_peer_id(peer)?;
        configure(&doc);
        doc.get_text(BODY).insert(0, "\n")?;
        doc.commit();
        Self::wrap(doc, peer, 0)
    }

    /// A replica that starts from the document's records alone (no snapshot yet): empty until the first records are
    /// applied, which bring the creator's paragraph mark.
    pub fn join(peer: u64) -> R<Self> {
        let doc = LoroDoc::new();
        doc.set_peer_id(peer)?;
        configure(&doc);
        Self::wrap(doc, peer, 0)
    }

    /// Opens a state (a checked snapshot's, or the device's own local copy).
    pub fn open(state: &[u8], peer: u64) -> R<Self> {
        check_state(state)?;
        let doc = LoroDoc::from_snapshot(state)?;
        doc.set_peer_id(peer)?;
        configure(&doc);
        let sent = doc.oplog_vv().get(&peer).copied().unwrap_or(0) as u64;
        Self::wrap(doc, peer, sent)
    }

    /// A new document whose first content is `state` — «Сохранить копию» ([`crate::versions`] `save_copy`) or an
    /// import, both written by `peer` alone: the whole state is this peer's not yet sent, so `take_outgoing` hands it
    /// out as the creator's first edits from counter 0. A state with another peer's edits is refused.
    pub fn create_from(state: &[u8], peer: u64) -> R<Self> {
        check_state(state)?;
        let doc = LoroDoc::from_snapshot(state)?;
        if doc.oplog_vv().iter().any(|(p, n)| *p != peer && *n > 0) {
            return Err(ModelError::Invalid("a new document's state has another peer's edits"));
        }
        doc.set_peer_id(peer)?;
        configure(&doc);
        Self::wrap(doc, peer, 0)
    }

    pub(crate) fn wrap(doc: LoroDoc, peer: u64, sent: u64) -> R<Self> {
        let body = doc.get_text(BODY);
        let events = Arc::new(Mutex::new(EventState::new(Astral::of(&body.to_string()))));
        let subscription = crate::events::subscribe(&doc, events.clone());
        let mut undo = UndoManager::new(&doc);
        undo.set_merge_interval(500);
        undo.set_max_undo_steps(1000);
        Ok(DocModel {
            doc: RwLock::new(doc),
            peer,
            undo: Mutex::new(undo),
            grouping_ms: std::sync::atomic::AtomicI64::new(500),
            sent: Mutex::new(sent),
            events,
            subscription: Mutex::new(subscription),
        })
    }

    /// The document (a reference clone: cheap).
    #[doc(hidden)]
    pub fn doc(&self) -> LoroDoc {
        self.doc.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// Puts the document back to the version it had before a failed import (`before`, its oplog frontiers taken just
    /// before): a fresh document forked at that version, so nothing of the refused edit stays — neither what Loro
    /// applied of it nor what waits in its pending queue (review finding 4). Undo steps are
    /// lost; the platform gets [`Change::Reset`] and reads the document again.
    pub(crate) fn rollback(&self, before: &loro::Frontiers) -> R<()> {
        let old = self.doc();
        let doc = old.fork_at(before)?;
        doc.set_peer_id(self.peer)?;
        configure(&doc);
        let astral = Astral::of(&doc.get_text(BODY).to_string());
        {
            let mut events = lock(&self.events);
            *events = EventState::new(astral);
            events.changes.push(Change::Reset);
        }
        let subscription = crate::events::subscribe(&doc, self.events.clone());
        let mut undo = UndoManager::new(&doc);
        undo.set_merge_interval(500);
        undo.set_max_undo_steps(1000);
        *lock(&self.subscription) = subscription;
        *lock(&self.undo) = undo;
        *self.doc.write().unwrap_or_else(PoisonError::into_inner) = doc;
        Ok(())
    }

    pub fn peer(&self) -> u64 {
        self.peer
    }

    pub(crate) fn body(&self) -> LoroText {
        self.doc().get_text(BODY)
    }

    pub(crate) fn tables(&self) -> LoroMap {
        self.doc().get_map(TABLES)
    }

    fn images_map(&self) -> LoroMap {
        self.doc().get_map(IMAGES)
    }

    /// A new id, unique for ever: the node and the next counter of its ops, plus an index within one call.
    pub(crate) fn new_id(&self, prefix: &str, index: usize) -> String {
        let next = self.doc().oplog_vv().get(&self.peer).copied().unwrap_or(0);
        format!("{prefix}{:x}.{next:x}.{index:x}", self.peer)
    }

    pub(crate) fn commit(&self) {
        lock(&self.events).origin = Origin::Local;
        self.doc().commit();
    }

    // --- Reading ------------------------------------------------------------------------------------------------

    pub fn len_utf16(&self) -> u32 {
        self.body().len_utf16() as u32
    }

    pub fn plain_text(&self) -> String {
        self.body().to_string()
    }

    /// A name for the document from its text, while nobody named it by hand: the first line with anything but spaces,
    /// control characters and objects (tables, pictures) in it, those taken out, cut at a grapheme boundary to at most
    /// [`TITLE_MOST`] graphemes. None for a document without text.
    pub fn title_candidate(&self) -> Option<String> {
        title_from(&self.body().to_string())
    }

    pub(crate) fn exists(&self, object: &Object) -> bool {
        match object {
            // A table without rows or columns (both removed by people at once) is gone, as in Google Docs.
            Object::Table(id) => self.table_shape(id).is_some_and(|(rows, cols)| rows > 0 && cols > 0),
            Object::Image(id) => matches!(self.images_map().get(id), Some(ValueOrContainer::Container(Container::Map(_)))),
            Object::Divider => true,
        }
    }

    pub(crate) fn runs_of(&self, delta: Vec<TextDelta>) -> Vec<Run> {
        let exists = |o: &Object| self.exists(o);
        let mut runs = Vec::new();
        for item in delta {
            let TextDelta::Insert { insert, attributes } = item else { continue };
            let map = attributes.unwrap_or_default();
            let plain = view::attrs_from(&map, false, &exists);
            let mut piece = String::new();
            for c in insert.chars() {
                if c == '\n' {
                    view::push_run(&mut runs, &piece, plain.clone());
                    piece.clear();
                    view::push_run(&mut runs, "\n", view::attrs_from(&map, true, &exists));
                } else {
                    piece.push(c);
                }
            }
            view::push_run(&mut runs, &piece, plain);
        }
        runs
    }

    /// The whole document as runs, for opening it.
    pub fn runs(&self) -> Vec<Run> {
        self.runs_of(self.body().to_delta())
    }

    /// The runs of UTF-16 `[from, to)`.
    pub fn runs_in(&self, from: u32, to: u32) -> R<Vec<Run>> {
        let body = self.body();
        utf16::range(&body, from, to)?;
        Ok(self.runs_of(body.slice_delta(from as usize, to as usize, PosType::Utf16)?))
    }

    /// The paragraph kind at a UTF-16 position (of the paragraph containing it).
    pub fn block_at(&self, pos: u32) -> R<Block> {
        let end = self.paragraph_end(pos)?;
        let runs = self.runs_in(end, end + 1)?;
        Ok(runs.first().and_then(|r| r.attrs.block).unwrap_or(Block::PARAGRAPH))
    }

    /// The list of the paragraph holding `pos`, if it is an item or an attachment of one.
    pub fn list_at(&self, pos: u32) -> R<Option<String>> {
        let end = self.paragraph_end(pos)?;
        Ok(self.runs_in(end, end + 1)?.into_iter().next().and_then(|r| r.attrs.list))
    }

    pub fn images(&self) -> Vec<ImageInfo> {
        let mut out = Vec::new();
        self.images_map().for_each(|id, v| {
            if let ValueOrContainer::Container(Container::Map(m)) = v {
                out.push(ImageInfo { id: id.to_string(), image: image_ref(&m) });
            }
        });
        out.sort_by(|a, b| a.id.cmp(&b.id));
        out
    }

    pub fn image(&self, id: &str) -> Option<ImageInfo> {
        match self.images_map().get(id) {
            Some(ValueOrContainer::Container(Container::Map(m))) => {
                Some(ImageInfo { id: id.to_string(), image: image_ref(&m) })
            }
            _ => None,
        }
    }

    /// Comment anchors and the text they cover.
    pub fn anchors(&self) -> Vec<Anchor> {
        let mut out: Vec<Anchor> = Vec::new();
        let mut at = 0u32;
        for run in self.runs() {
            let len = run.text.encode_utf16().count() as u32;
            for id in &run.attrs.comments {
                match out.iter_mut().find(|a| &a.id == id) {
                    Some(a) => match a.ranges.last_mut() {
                        Some(last) if last.1 == at => last.1 = at + len,
                        _ => a.ranges.push((at, at + len)),
                    },
                    None => out.push(Anchor { id: id.clone(), ranges: vec![(at, at + len)] }),
                }
            }
            at += len;
        }
        out.sort_by(|a, b| a.id.cmp(&b.id));
        out
    }

    /// Headings for the outline.
    pub fn outline(&self) -> Vec<Heading> {
        let mut out = Vec::new();
        let mut start = 0u32;
        let mut at = 0u32;
        let mut text = String::new();
        for run in self.runs() {
            let len = run.text.encode_utf16().count() as u32;
            match run.attrs.block {
                Some(block) => {
                    if let BlockKind::Heading(level) = block.kind {
                        out.push(Heading { level, text: std::mem::take(&mut text), at: start });
                    }
                    text.clear();
                    start = at + len;
                }
                None => text.push_str(&run.text),
            }
            at += len;
        }
        out
    }

    // --- Editing ------------------------------------------------------------------------------------------------

    /// UTF-16 position of the `\n` that ends the paragraph containing `pos`.
    pub(crate) fn paragraph_end(&self, pos: u32) -> R<u32> {
        let body = self.body();
        let total = body.len_unicode();
        let mut from = utf16::to_unicode(&body, pos.min(self.len_utf16().saturating_sub(1)))?;
        loop {
            let to = (from + 1024).min(total);
            let chunk = body.slice(from, to)?;
            if let Some(i) = chunk.chars().position(|c| c == '\n') {
                return Ok(utf16::to_utf16(&body, from + i));
            }
            if to == total {
                return Err(ModelError::Invalid("the text does not end with a paragraph mark"));
            }
            from = to;
        }
    }

    /// UTF-16 position where the paragraph containing `pos` starts.
    fn paragraph_start(&self, pos: u32) -> R<u32> {
        let body = self.body();
        let mut to = utf16::to_unicode(&body, pos)?;
        while to > 0 {
            let from = to.saturating_sub(1024);
            let chunk: Vec<char> = body.slice(from, to)?.chars().collect();
            if let Some(i) = chunk.iter().rposition(|&c| c == '\n') {
                return Ok(utf16::to_utf16(&body, from + i + 1));
            }
            to = from;
        }
        Ok(0)
    }

    fn block_marks_at(&self, newline: u32) -> R<Vec<(String, LoroValue)>> {
        let mut out = Vec::new();
        for d in self.body().slice_delta(newline as usize, newline as usize + 1, PosType::Utf16)? {
            if let TextDelta::Insert { attributes: Some(a), .. } = d {
                for (k, v) in a {
                    // A new paragraph keeps its kind, level and alignment (Enter in a centred heading).
                    if k == view::BLOCK || k == view::DEPTH || k == view::ALIGN || k == view::LIST {
                        out.push((k.to_string(), v));
                    }
                }
            }
        }
        Ok(out)
    }

    fn char_at(&self, pos: u32) -> Option<char> {
        let body = self.body();
        let u = utf16::to_unicode(&body, pos).ok()?;
        body.slice(u, u + 1).ok()?.chars().next()
    }

    pub(crate) fn object_at(&self, pos: u32) -> Option<Object> {
        if self.char_at(pos) != Some(OBJECT) {
            return None;
        }
        let runs = self.runs_in(pos, pos + 1).ok()?;
        runs.first().and_then(|r| r.attrs.object.clone())
    }

    /// Replaces UTF-16 `[from, to)` with `text` as one unit of input (what `UITextInput.replace(_:withText:)` does).
    /// Every `\n` in `text` starts a paragraph of the kind of the one it splits. The last paragraph mark stays.
    pub fn replace(&self, from: u32, to: u32, text: &str) -> R<()> {
        self.replace_uncommitted(from, to, text)?;
        self.commit();
        Ok(())
    }

    /// [`DocModel::replace`] without its commit: several of them become one edit and one undo step
    /// (`replace_all`).
    pub(crate) fn replace_uncommitted(&self, from: u32, to: u32, text: &str) -> R<()> {
        let (start, end) = self.splice(from, to, text)?;
        self.repair_around(start, end)
    }

    /// [`DocModel::replace`] for an import, which writes a new document from its start to its end alone: there is
    /// nothing of a merge to repair, and looking for it reads the whole paragraph again for every run of the file.
    pub(crate) fn insert_plain(&self, at: u32, text: &str) -> R<()> {
        self.splice(at, at, text)?;
        self.commit();
        Ok(())
    }

    /// The text of a replacement: UTF-16 `[from, to)` out, `text` in. Returns where the new text is.
    fn splice(&self, from: u32, to: u32, text: &str) -> R<(u32, u32)> {
        if text.len() > MAX_INSERT {
            return Err(ModelError::TooLarge);
        }
        // Past the editing limit only deleting goes: the screen shows such a document read only (`editable`).
        let grows = text.encode_utf16().count() as u32 > to.saturating_sub(from);
        if grows && self.len_utf16() as usize > crate::search::EDITABLE_MOST {
            return Err(ModelError::TooLarge);
        }
        let body = self.body();
        // Nothing is written into a text without its last paragraph mark (no call here takes it out, a co-author's
        // record can): the repair after the edit would fail, and Loro would keep an edit the caller was told failed.
        let total = body.len_unicode();
        if total == 0 || body.slice(total - 1, total)? != "\n" {
            return Err(ModelError::Invalid("the text does not end with a paragraph mark"));
        }
        let len = self.len_utf16();
        let to = to.min(len.saturating_sub(1));
        let from = from.min(to);
        let (uf, ut) = utf16::range(&body, from, to)?;
        let mut text = text.to_string();
        // A table is a paragraph of its own: text typed right after one goes into a new paragraph, text typed right
        // before one ends its own paragraph (normalisation by the person who edits there).
        if !text.is_empty() && from == to {
            if from > 0 && matches!(self.object_at(from - 1), Some(Object::Table(_))) && !text.starts_with('\n') {
                text.insert(0, '\n');
            }
            if matches!(self.object_at(from), Some(Object::Table(_))) && !text.ends_with('\n') {
                text.push('\n');
            }
        }
        let marks = if text.contains('\n') { self.block_marks_at(self.paragraph_end(from)?)? } else { Vec::new() };
        if ut > uf {
            body.delete(uf, ut - uf)?;
        }
        if !text.is_empty() {
            body.insert(uf, &text)?;
            if !marks.is_empty() {
                for (i, c) in text.chars().enumerate() {
                    if c == '\n' {
                        for (k, v) in &marks {
                            body.mark(uf + i..uf + i + 1, k, v.clone())?;
                        }
                    }
                }
            }
        }
        Ok((from, from + text.encode_utf16().count() as u32))
    }

    /// Fixes what a merge may have left in the paragraphs of `[from, to]`: a table sharing its paragraph with text, a
    /// U+FFFC whose object is gone. Done only by the replica whose person edits there, inside their edit, so two
    /// replicas never race to fix the same place.
    fn repair_around(&self, from: u32, to: u32) -> R<()> {
        let len = self.len_utf16();
        let start = self.paragraph_start(from.min(len.saturating_sub(1)))?;
        let end = self.paragraph_end(to.min(len.saturating_sub(1)))?;
        let body = self.body();
        let (us, ue) = (utf16::to_unicode(&body, start)?, utf16::to_unicode(&body, end)?);
        // One slice of the paragraphs; only the objects in it are looked at.
        let text: Vec<char> = body.slice(us, ue + 1)?.chars().collect();
        let objects: Vec<usize> = text.iter().enumerate().filter(|(_, c)| **c == OBJECT).map(|(i, _)| i).collect();
        // Backwards, so fixes do not move what is still to check.
        for &i in objects.iter().rev() {
            let u = us + i;
            let mut table = false;
            let mut gone = false;
            for d in body.slice_delta(u, u + 1, PosType::Unicode)? {
                if let TextDelta::Insert { attributes: Some(a), .. } = d {
                    match (a.get(view::TABLE), a.get(view::IMAGE)) {
                        (Some(LoroValue::String(id)), _) => {
                            table = self.exists(&Object::Table(id.to_string()));
                            gone = !table;
                        }
                        (_, Some(LoroValue::String(id))) => gone = !self.exists(&Object::Image(id.to_string())),
                        _ => {}
                    }
                }
            }
            if gone {
                body.delete(u, 1)?;
            } else if table {
                let next = text.get(i + 1).copied();
                let before = if i > 0 { Some(text[i - 1]) } else if us > 0 { body.slice(us - 1, us)?.chars().next() } else { None };
                if next != Some('\n') {
                    body.insert(u + 1, "\n")?;
                }
                if u > 0 && before != Some('\n') {
                    body.insert(u, "\n")?;
                }
            }
        }
        Ok(())
    }

    /// Sets or clears a mark on UTF-16 `[from, to)`. A link must pass [`view::safe_link`].
    pub fn set_mark(&self, from: u32, to: u32, mark: &Mark, on: bool) -> R<()> {
        if let (Mark::Link(url), true) = (mark, on)
            && !view::safe_link(url)
        {
            return Err(ModelError::Invalid("link: http, https or mailto, at most 2048 bytes"));
        }
        let body = self.body();
        let (uf, ut) = utf16::range(&body, from, to)?;
        if ut == uf {
            return Ok(());
        }
        view::apply_mark(&body, uf, ut, mark, on)?;
        self.commit();
        Ok(())
    }

    /// Sets the alignment of every paragraph touching UTF-16 `[from, to]`; their kinds stay.
    pub fn set_align(&self, from: u32, to: u32, align: Align) -> R<()> {
        let body = self.body();
        utf16::range(&body, from, to)?;
        let mut pos = from;
        loop {
            let nl = self.paragraph_end(pos)?;
            let u = utf16::to_unicode(&body, nl)?;
            match view::align_tag(align) {
                Some(tag) => body.mark(u..u + 1, view::ALIGN, tag)?,
                None => body.unmark(u..u + 1, view::ALIGN)?,
            }
            if nl >= to {
                break;
            }
            pos = nl + 1;
        }
        self.commit();
        Ok(())
    }

    /// Sets the kind of every paragraph touching UTF-16 `[from, to]`. Items of a list join the list of the paragraph
    /// right before them (an item of the same kind, or of another level, or an attachment of the list), or start one;
    /// all paragraphs of one call share a list (lists).
    pub fn set_block(&self, from: u32, to: u32, block: Block) -> R<()> {
        let body = self.body();
        utf16::range(&body, from, to)?;
        let list = if is_list(block.kind) {
            let start = self.paragraph_start(from.min(self.len_utf16().saturating_sub(1)))?;
            let before = self.paragraph_mark_before(start)?;
            Some(match before {
                Some((b, Some(l))) if !is_list(b.kind) || same_kind(b.kind, block.kind) || b.depth != block.depth => l,
                _ => new_list_id()?,
            })
        } else {
            None
        };
        let mut pos = from;
        loop {
            let nl = self.paragraph_end(pos)?;
            let u = utf16::to_unicode(&body, nl)?;
            match &list {
                Some(l) => body.mark(u..u + 1, view::LIST, l.as_str())?,
                None => body.unmark(u..u + 1, view::LIST)?,
            }
            match view::block_tag(block) {
                Some(tag) => body.mark(u..u + 1, view::BLOCK, tag)?,
                None => body.unmark(u..u + 1, view::BLOCK)?,
            }
            if block.depth > 0 {
                body.mark(u..u + 1, view::DEPTH, block.depth.min(8) as i64)?;
            } else {
                body.unmark(u..u + 1, view::DEPTH)?;
            }
            if nl >= to {
                break;
            }
            pos = nl + 1;
        }
        self.commit();
        Ok(())
    }

    /// The kind and list of the paragraph that ends right before UTF-16 `start` (a paragraph's start), if any.
    fn paragraph_mark_before(&self, start: u32) -> R<Option<(Block, Option<String>)>> {
        if start == 0 {
            return Ok(None);
        }
        let attrs = self.runs_in(start - 1, start)?.into_iter().next().map(|r| r.attrs);
        Ok(attrs.and_then(|a| a.block.map(|b| (b, a.list))))
    }

    /// The paragraph marks from the paragraph holding `pos` on: (UTF-16 position of its `\n`, kind, list).
    fn paragraph_marks_from(&self, pos: u32) -> R<Vec<(u32, Block, Option<String>)>> {
        let start = self.paragraph_start(pos.min(self.len_utf16().saturating_sub(1)))?;
        let mut out = Vec::new();
        let mut at = start;
        for run in self.runs_in(start, self.len_utf16())? {
            let n = run.text.encode_utf16().count() as u32;
            if let Some(b) = run.attrs.block {
                out.push((at, b, run.attrs.list.clone()));
            }
            at += n;
        }
        Ok(out)
    }

    /// Sets the list of the paragraph whose `\n` is at UTF-16 `nl`.
    pub(crate) fn set_list_mark(&self, nl: u32, list: Option<&str>) -> R<()> {
        let body = self.body();
        let u = utf16::to_unicode(&body, nl)?;
        match list {
            Some(l) => body.mark(u..u + 1, view::LIST, l)?,
            None => body.unmark(u..u + 1, view::LIST)?,
        };
        Ok(())
    }

    /// «Начать заново с 1»: a new list from the item holding `at` to the end of the paragraphs right after it in its list.
    pub fn restart_list(&self, at: u32) -> R<()> {
        let marks = self.paragraph_marks_from(at)?;
        let Some((_, _, Some(old))) = marks.first().cloned() else {
            return Err(ModelError::Invalid("not in a list"));
        };
        let new = new_list_id()?;
        for (nl, _, list) in marks {
            if list.as_deref() != Some(old.as_str()) {
                break;
            }
            self.set_list_mark(nl, Some(&new))?;
        }
        self.commit();
        Ok(())
    }

    /// «Продолжить нумерацию»: the item holding `at` and the paragraphs right after it in its list join the nearest
    /// list of the same kind above.
    pub fn continue_list(&self, at: u32) -> R<()> {
        let start = self.paragraph_start(at.min(self.len_utf16().saturating_sub(1)))?;
        let marks = self.paragraph_marks_from(start)?;
        let Some((_, block, Some(old))) = marks.first().cloned() else {
            return Err(ModelError::Invalid("not in a list"));
        };
        let mut above = None;
        for run in self.runs_in(0, start)?.into_iter().rev() {
            if let (Some(b), Some(l)) = (run.attrs.block, run.attrs.list)
                && l != old
                && same_kind(b.kind, block.kind)
            {
                above = Some(l);
                break;
            }
        }
        let Some(target) = above else {
            return Err(ModelError::Invalid("no list above to continue"));
        };
        for (nl, _, list) in marks {
            if list.as_deref() != Some(old.as_str()) {
                break;
            }
            self.set_list_mark(nl, Some(&target))?;
        }
        self.commit();
        Ok(())
    }

    /// The numbers of the numbered items: (UTF-16 start of the paragraph, number). Per list and level; a level ≥ 1 starts
    /// again under every item of a lower level of its list.
    pub fn list_numbers(&self) -> Vec<(u32, u32)> {
        let mut counters: std::collections::HashMap<String, [u32; 9]> = std::collections::HashMap::new();
        let mut out = Vec::new();
        let (mut at, mut start) = (0u32, 0u32);
        for run in self.runs() {
            at += run.text.encode_utf16().count() as u32;
            if let Some(b) = run.attrs.block {
                if let Some(l) = run.attrs.list.filter(|_| is_list(b.kind)) {
                    let c = counters.entry(l).or_insert([0; 9]);
                    let d = usize::from(b.depth.min(8));
                    c[d] += 1;
                    c[d + 1..].iter_mut().for_each(|x| *x = 0);
                    if matches!(b.kind, BlockKind::Numbered) {
                        out.push((start, c[d]));
                    }
                }
                start = at;
            }
        }
        out
    }

    /// Makes the U+FFFC at UTF-16 `pos` a divider (the `.docx` import).
    pub(crate) fn mark_divider(&self, pos: u32) -> R<()> {
        let body = self.body();
        let u = utf16::to_unicode(&body, pos)?;
        body.mark(u..u + 1, view::DIVIDER, true)?;
        self.commit();
        Ok(())
    }

    /// Inserts a divider as a paragraph of its own at the start of the paragraph holding UTF-16 `at`.
    pub fn insert_divider(&self, at: u32) -> R<()> {
        let body = self.body();
        let start = self.paragraph_start(at.min(self.len_utf16().saturating_sub(1)))?;
        let u = utf16::to_unicode(&body, start)?;
        body.insert(u, &format!("{OBJECT}\n"))?;
        body.mark(u..u + 1, view::DIVIDER, true)?;
        // Its own paragraph mark is a plain paragraph, whatever paragraph it was inserted into.
        for key in [view::BLOCK, view::DEPTH, view::ALIGN] {
            body.unmark(u + 1..u + 2, key)?;
        }
        self.commit();
        Ok(())
    }

    /// Inserts a picture at a UTF-16 position as a paragraph of its own; returns its id. Inside a paragraph, the
    /// paragraph is split around it. In a list, the picture becomes an attachment of the list: a plain paragraph that
    /// keeps the list and level (no number of its own).
    pub fn insert_image(&self, at: u32, image: &ImageRef) -> R<String> {
        if image.blob.len() > 1024 || image.mime.len() > 64 || image.alt.len() > 4096 {
            return Err(ModelError::Invalid("picture reference too long"));
        }
        let body = self.body();
        let id = self.new_id("i", 0);
        let m = self.images_map().insert_container(&id, LoroMap::new())?;
        m.insert("blob", image.blob.as_str())?;
        m.insert("mime", image.mime.as_str())?;
        m.insert("w", image.width.min(view::MAX_PICTURE_SIDE) as i64)?;
        m.insert("h", image.height.min(view::MAX_PICTURE_SIDE) as i64)?;
        m.insert("alt", image.alt.as_str())?;
        // A picture is a paragraph of its own (across the text's width): an empty paragraph takes it; inside
        // a paragraph it is split around the picture. In a list it is an attachment of the list (no number).
        let at = at.min(self.len_utf16().saturating_sub(1));
        let (start, end) = (self.paragraph_start(at)?, self.paragraph_end(at)?);
        let marks = self.block_marks_at(end)?;
        let mark = |k: &str| marks.iter().find(|(key, _)| key == k).map(|(_, v)| v.clone());
        let in_list = mark(view::LIST).is_some()
            && self.runs_in(end, end + 1)?.first().is_some_and(|r| r.attrs.block.is_some_and(|b| is_list(b.kind)));
        let u = utf16::to_unicode(&body, at)?;
        // Where the picture goes and where its paragraph mark is; the mark that ends the text before it, if new.
        let (img, own, before) = if start == end {
            body.insert(u, &OBJECT.to_string())?;
            (u, u + 1, None)
        } else if at == start {
            body.insert(u, &format!("{OBJECT}\n"))?;
            (u, u + 1, None)
        } else if at == end {
            body.insert(u, &format!("\n{OBJECT}"))?;
            (u + 1, u + 2, Some(u))
        } else {
            body.insert(u, &format!("\n{OBJECT}\n"))?;
            (u + 1, u + 2, Some(u))
        };
        body.mark(img..img + 1, view::IMAGE, id.as_str())?;
        // The text before keeps its paragraph's kind, level, alignment and list.
        if let Some(nl) = before {
            for (k, v) in &marks {
                body.mark(nl..nl + 1, k, v.clone())?;
            }
        }
        // The picture's own paragraph: plain; in a list, an attachment that keeps the list and level.
        for k in [view::BLOCK, view::ALIGN] {
            body.unmark(own..own + 1, k)?;
        }
        if in_list {
            for k in [view::LIST, view::DEPTH] {
                if let Some(v) = mark(k) {
                    body.mark(own..own + 1, k, v)?;
                }
            }
        } else {
            body.unmark(own..own + 1, view::LIST)?;
            body.unmark(own..own + 1, view::DEPTH)?;
        }
        self.commit();
        Ok(id)
    }

    /// Changes a picture's alternative text.
    /// Points every picture whose file is `old` (an import's key `docx-image-N`, or a picture's local reference before it
    /// was uploaded) at the uploaded one: its storage reference, type and size; the caption stays. One edit; how many
    /// pictures it changed.
    pub fn set_image_blob(&self, old: &str, image: &ImageRef) -> R<u32> {
        let mut changed = 0;
        let map = self.images_map();
        for id in map.keys() {
            if let Some(ValueOrContainer::Container(Container::Map(m))) = map.get(&id)
                && matches!(m.get("blob"), Some(ValueOrContainer::Value(loro::LoroValue::String(b))) if b.as_str() == old)
            {
                m.insert("blob", image.blob.as_str())?;
                m.insert("mime", image.mime.as_str())?;
                m.insert("w", image.width.min(view::MAX_PICTURE_SIDE) as i64)?;
                m.insert("h", image.height.min(view::MAX_PICTURE_SIDE) as i64)?;
                changed += 1;
            }
        }
        if changed > 0 {
            self.commit();
        }
        Ok(changed)
    }

    pub fn set_image_alt(&self, id: &str, alt: &str) -> R<()> {
        match self.images_map().get(id) {
            Some(ValueOrContainer::Container(Container::Map(m))) => {
                m.insert("alt", alt)?;
                self.commit();
                Ok(())
            }
            _ => Err(ModelError::NoSuchObject(id.into())),
        }
    }

    /// Anchors the comment thread `thread` (its 16-byte id in the comment stream) on UTF-16 `[from, to)`. The
    /// anchor's id is the thread's id in 32 lowercase hex digits: `DocThread.id` and the anchor name one thread.
    pub fn add_anchor(&self, from: u32, to: u32, thread: &[u8; 16]) -> R<String> {
        let body = self.body();
        let (uf, ut) = utf16::range(&body, from, to)?;
        if ut == uf {
            return Err(ModelError::Invalid("an anchor covers at least one character"));
        }
        let id = anchor_id(thread);
        body.mark(uf..ut, &format!("{}{id}", view::COMMENT), true)?;
        self.commit();
        Ok(id)
    }

    /// Removes an anchor everywhere (the comment was deleted).
    pub fn remove_anchor(&self, id: &str) -> R<()> {
        let Some(anchor) = self.anchors().into_iter().find(|a| a.id == id) else {
            return Err(ModelError::NoSuchObject(id.into()));
        };
        let body = self.body();
        for (from, to) in anchor.ranges {
            let (uf, ut) = utf16::range(&body, from, to)?;
            body.unmark(uf..ut, &format!("{}{id}", view::COMMENT))?;
        }
        self.commit();
        Ok(())
    }

    // --- Undo ---------------------------------------------------------------------------------------------------

    /// Undoes the last own step (edits closer than the grouping interval are one step). Others' edits stay.
    pub fn undo(&self) -> R<bool> {
        lock(&self.events).origin = Origin::Undo;
        let done = lock(&self.undo).undo()?;
        lock(&self.events).origin = Origin::Local;
        Ok(done)
    }

    pub fn redo(&self) -> R<bool> {
        lock(&self.events).origin = Origin::Undo;
        let done = lock(&self.undo).redo()?;
        lock(&self.events).origin = Origin::Local;
        Ok(done)
    }

    pub fn can_undo(&self) -> bool {
        lock(&self.undo).can_undo()
    }

    pub fn can_redo(&self) -> bool {
        lock(&self.undo).can_redo()
    }

    /// Edits closer than this are one undo step (default 500 ms).
    pub fn set_undo_grouping_ms(&self, ms: i64) {
        self.grouping_ms.store(ms, std::sync::atomic::Ordering::Relaxed);
        lock(&self.undo).set_merge_interval(ms);
    }

    /// Runs `edit` as an undo step of its own: not grouped with what was typed just before.
    /// Runs `edit` — several commits — as one undo step of its own («Заменить все» in text, cells and captions).
    pub(crate) fn grouped<T>(&self, edit: impl FnOnce() -> R<T>) -> R<T> {
        self.alone(|| {
            lock(&self.undo).group_start()?;
            let out = edit();
            lock(&self.undo).group_end();
            out
        })
    }

    pub(crate) fn alone<T>(&self, edit: impl FnOnce() -> R<T>) -> R<T> {
        let ms = self.grouping_ms.load(std::sync::atomic::Ordering::Relaxed);
        {
            let mut undo = lock(&self.undo);
            undo.set_merge_interval(0);
            undo.record_new_checkpoint()?;
        }
        let out = edit();
        let mut undo = lock(&self.undo);
        undo.record_new_checkpoint()?;
        undo.set_merge_interval(ms);
        out
    }

    // --- Changes out --------------------------------------------------------------------------------------------

    /// Everything that changed since the last call, in order: local, remote and undo.
    pub fn take_changes(&self) -> Vec<Change> {
        std::mem::take(&mut lock(&self.events).changes)
    }

    /// Own edits not yet handed out, as records of at most `max_bytes` of engine bytes each (whole changes; a single
    /// larger change is one record — the caller's limit then refuses it, which [`MAX_INSERT`] prevents).
    pub fn take_outgoing(&self, max_bytes: usize) -> R<Vec<Outgoing>> {
        crate::engine::take_outgoing(&self.doc(), self.peer, &mut lock(&self.sent), max_bytes)
    }

    // --- Cursors of others --------------------------------------------------------------------------------------

    /// A stable position for presence: it follows the text through others' edits. `before`: the side of the
    /// character it sticks to.
    pub fn cursor(&self, at: u32, before: bool) -> R<Vec<u8>> {
        let body = self.body();
        let u = utf16::to_unicode(&body, at)?;
        let side = if before { Side::Left } else { Side::Right };
        body.get_cursor(u, side).map(|c| c.encode()).ok_or(ModelError::OutOfRange(at))
    }

    /// Where a cursor is now, in UTF-16; `None` if its text is gone or the bytes are not a cursor of this document.
    pub fn resolve(&self, cursor: &[u8]) -> Option<u32> {
        if cursor.len() > 2048 {
            return None;
        }
        let cursor = Cursor::decode(cursor).ok()?;
        if cursor.container != self.body().id() {
            return None;
        }
        let pos = self.doc().get_cursor_pos(&cursor).ok()?;
        Some(utf16::to_utf16(&self.body(), pos.current.pos))
    }

    // --- Snapshots ----------------------------------------------------------------------------------------------

    /// The full state with history: for `DocSession.write_snapshot` and the device's local copy.
    pub fn state(&self) -> R<Vec<u8>> {
        Ok(self.doc().export(ExportMode::Snapshot)?)
    }

    /// Checks a snapshot state someone else made against this verified document: version vector, every node's
    /// changes, and the state itself.
    pub fn verify(&self, state: &[u8]) -> R<StateCheck> {
        check_state(state)?;
        let other = LoroDoc::from_snapshot(state)?;
        let mine = self.doc().oplog_vv();
        let same_version = other.oplog_vv() == mine && other.oplog_frontiers() == self.doc().oplog_frontiers();
        let mut same_history = same_version;
        if same_version {
            for (peer, end) in mine.iter() {
                let span = IdSpan::new(*peer, 0, *end);
                let a = serde_json::to_vec(&self.doc().export_json_in_id_span(span)).map_err(|e| ModelError::Engine(e.to_string()))?;
                let b = serde_json::to_vec(&other.export_json_in_id_span(span)).map_err(|e| ModelError::Engine(e.to_string()))?;
                if a != b {
                    same_history = false;
                    break;
                }
            }
        }
        let same_state = same_history && other.get_deep_value() == self.doc().get_deep_value();
        Ok(StateCheck { same_version, same_history, same_state })
    }

    /// Whether a snapshot state has the content this document has at `version` (each peer and its next counter): the
    /// deep values compared, not the export's bytes. This document must contain `version`;
    /// a version it does not have is `false`.
    pub fn same_state(&self, state: &[u8], version: &[(u64, u64)]) -> R<bool> {
        check_state(state)?;
        let mut vv = loro::VersionVector::default();
        for &(peer, next) in version {
            let next = i32::try_from(next).map_err(|_| ModelError::Invalid("counter"))?;
            if next > 0 {
                vv.insert(peer, next);
            }
        }
        let mine = self.doc().oplog_vv();
        if vv.iter().any(|(peer, next)| mine.get(peer).copied().unwrap_or(0) < *next) {
            return Ok(false);
        }
        let other = LoroDoc::from_snapshot(state)?;
        if other.oplog_vv() != vv {
            return Ok(false);
        }
        let ours = if mine == vv {
            self.doc().get_deep_value()
        } else {
            let frontiers = self.doc().vv_to_frontiers(&vv);
            self.doc().fork_at(&frontiers)?.get_deep_value()
        };
        Ok(other.get_deep_value() == ours)
    }

    /// For tests and the fuzz: the whole CRDT value.
    #[cfg(feature = "testing")]
    pub fn deep_value(&self) -> LoroValue {
        self.doc().get_deep_value()
    }

    /// For tests: Loro's updates since a version (empty: all), to sync replicas without the records.
    #[cfg(feature = "testing")]
    pub fn updates_since(&self, version: &[u8]) -> R<Vec<u8>> {
        let vv = if version.is_empty() {
            loro::VersionVector::default()
        } else {
            loro::VersionVector::decode(version)?
        };
        Ok(self.doc().export(ExportMode::updates(&vv))?)
    }

    #[cfg(feature = "testing")]
    pub fn version(&self) -> Vec<u8> {
        self.doc().oplog_vv().encode()
    }

    /// For tests: imports without any check.
    #[cfg(feature = "testing")]
    pub fn import_raw(&self, bytes: &[u8]) -> R<()> {
        self.doc().import(bytes)?;
        Ok(())
    }

    /// The attributes of one position (tests).
    #[cfg(feature = "testing")]
    pub fn attrs_at(&self, pos: u32) -> R<crate::view::Attrs> {
        Ok(self.runs_in(pos, pos + 1)?.into_iter().next().map(|r| r.attrs).unwrap_or_default())
    }
}

fn image_ref(m: &LoroMap) -> ImageRef {
    let s = |k: &str| match m.get(k) {
        Some(ValueOrContainer::Value(LoroValue::String(s))) => s.to_string(),
        _ => String::new(),
    };
    let n = |k: &str| match m.get(k) {
        Some(ValueOrContainer::Value(LoroValue::I64(v))) => v.clamp(0, view::MAX_PICTURE_SIDE as i64) as u32,
        _ => 0,
    };
    ImageRef { blob: s("blob"), mime: s("mime"), width: n("w"), height: n("h"), alt: s("alt") }
}

impl Change {
    /// Whether the change is a text delta (tests).
    #[doc(hidden)]
    pub fn is_text(&self) -> bool {
        matches!(self, Change::Text { .. })
    }
}

/// The most graphemes a title from the text takes.
pub const TITLE_MOST: usize = 80;

/// The title [`DocModel::title_candidate`] takes from a text.
pub(crate) fn title_from(text: &str) -> Option<String> {
    use unicode_segmentation::UnicodeSegmentation;
    text.split(['\n', '\r', '\u{2028}', '\u{2029}']).find_map(|line| {
        let clean: String = line
            .chars()
            .map(|c| if c.is_control() && c.is_whitespace() { ' ' } else { c })
            .filter(|c| !c.is_control() && *c != OBJECT)
            .collect();
        let clean = clean.trim();
        if clean.is_empty() {
            return None;
        }
        let cut: String = clean.graphemes(true).take(TITLE_MOST).collect();
        Some(cut.trim_end().to_string())
    })
}
