// SPDX-License-Identifier: Apache-2.0
//! `.md` (CommonMark + GFM, the `markdown` crate 1.0.0, MIT) and `.txt` in and out.
//!
//! Untrusted files have the limits of a `.docx`: a size, a nesting checked line by line before the parser sees the
//! text, the parser on a thread of its own with a large stack under `catch_unwind` and a time limit, then the model's
//! own limits. What a file has that the model does not keep, and what the model has that Markdown cannot say, is
//! counted in [`Simplified`], as for `.docx`.

use crate::docx::{Deadline, DocxError, Imported, Simplified};
use crate::model::DocModel;
use crate::view::{Object, Run};
use crate::{Block, BlockKind, Font, Mark, OBJECT, Palette};
use markdown::mdast::Node;
use std::collections::{BTreeMap, HashMap};

/// The largest `.md` or `.txt` the import reads.
pub const MAX_TEXT_FILE: usize = 16 * 1024 * 1024;

/// The deepest nesting of quotes and lists a `.md` may have, counted on each line before parsing.
pub const MAX_MD_NESTING: usize = 64;

/// The deepest tree the parser may return, in nodes from the root. Emphasis nests without any sign of it on a line
/// (`*a **a *a **a … a** a* a** a*`), and the tree is walked — and dropped — by functions that call themselves for
/// every level. Quotes and lists at [`MAX_MD_NESTING`] are two nodes a level, with a paragraph and its marks inside:
/// a file that passed the check of its lines stays under this.
pub const MAX_MD_TREE_DEPTH: usize = 256;

/// The parser's stack: deep Markdown is parsed recursively.
const STACK: usize = 32 * 1024 * 1024;

type R<T> = Result<T, DocxError>;

/// Bytes of a text file → text: a UTF-8 byte order mark is dropped; bytes that are not UTF-8 are read as
/// Windows-1251 (the Russian files that are not UTF-8 are that). Line ends become `\n`; control characters other
/// than the tab are dropped.
pub fn decode_text(bytes: &[u8]) -> String {
    let bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF][..]).unwrap_or(bytes);
    let text = match std::str::from_utf8(bytes) {
        Ok(t) => t.to_string(),
        Err(_) => encoding_rs::WINDOWS_1251.decode_without_bom_handling(bytes).0.into_owned(),
    };
    let text = text.replace("\r\n", "\n").replace('\r', "\n");
    text.chars().filter(|c| *c == '\n' || *c == '\t' || !c.is_control()).collect()
}

/// Runs `work` on a thread with a large stack under `catch_unwind`, waiting at most the import's time.
fn on_thread(work: impl FnOnce(Deadline) -> R<Imported> + Send + 'static) -> R<Imported> {
    crate::docx::run_import_thread("zeyt-text-import", STACK, work)
}

/// Reads a `.txt`: every line a paragraph.
pub fn import_text(bytes: Vec<u8>, peer: u64) -> R<Imported> {
    if bytes.len() > MAX_TEXT_FILE {
        return Err(DocxError::TooLarge);
    }
    on_thread(move |deadline| {
        let text = decode_text(&bytes);
        let model = DocModel::create(peer)?;
        let body = text.strip_suffix('\n').unwrap_or(&text);
        // In pieces the model takes at once, each ending on a line.
        let mut at = 0u32;
        let mut rest = body;
        while !rest.is_empty() {
            deadline.check()?;
            let mut cut = rest.len().min(crate::MAX_INSERT / 4);
            while !rest.is_char_boundary(cut) {
                cut -= 1;
            }
            let (piece, tail) = rest.split_at(cut);
            model.replace(at, at, piece)?;
            at += piece.encode_utf16().count() as u32;
            rest = tail;
        }
        Ok(Imported { state: model.state()?, images: Vec::new(), comments: Vec::new(), simplified: Vec::new() })
    })
}

/// The marks of a piece of Markdown text.
#[derive(Debug, Clone, Copy, Default)]
struct Inline {
    bold: bool,
    italic: bool,
    strike: bool,
    mono: bool,
}

struct Builder {
    model: DocModel,
    /// The next paragraph goes into the empty one at the end.
    reuse: bool,
    lost: BTreeMap<Simplified, usize>,
    /// Link reference definitions: identifier → url.
    defs: HashMap<String, String>,
    /// Where the last paragraph started.
    last_start: u32,
    deadline: Deadline,
}

/// Where a block is: inside a quote, inside a list item (its kind and level).
#[derive(Debug, Clone, Copy, Default)]
struct Ctx {
    quote: bool,
    item: Option<(BlockKind, u8)>,
}

impl Builder {
    fn lose(&mut self, what: Simplified) {
        *self.lost.entry(what).or_default() += 1;
    }

    fn end(&self) -> u32 {
        self.model.len_utf16() - 1
    }

    /// A new paragraph at the end; returns where it starts.
    fn start(&mut self) -> R<u32> {
        self.deadline.check()?;
        let end = self.end();
        if self.reuse {
            self.reuse = false;
            self.last_start = end;
            return Ok(end);
        }
        self.model.replace(end, end, "\n")?;
        // The new paragraph mark takes no text marks from the run before it.
        for mark in no_marks() {
            self.model.set_mark(end, end + 1, &mark, false)?;
        }
        self.last_start = end + 1;
        Ok(end + 1)
    }

    fn text(&mut self, s: &str, inline: Inline, link: Option<&str>) -> R<()> {
        let s: String = s.chars().map(|c| if c == '\n' { ' ' } else { c }).filter(|c| *c == '\t' || !c.is_control()).collect();
        if s.is_empty() {
            return Ok(());
        }
        self.deadline.check()?;
        let start = self.end();
        self.model.insert_plain(start, &s)?;
        let end = start + s.encode_utf16().count() as u32;
        // Every mark set explicitly: text after a bold run grows bold otherwise.
        let font = if inline.mono { Font::Mono } else { Font::System };
        for (mark, on) in [
            (Mark::Bold, inline.bold),
            (Mark::Italic, inline.italic),
            (Mark::Strike, inline.strike),
            (Mark::Underline, false),
            (Mark::Font(font), true),
            (Mark::Color(Palette::Gray), false),
            (Mark::Highlight(Palette::Gray), false),
        ] {
            self.model.set_mark(start, end, &mark, on)?;
        }
        match link {
            Some(url) => self.model.set_mark(start, end, &Mark::Link(url.into()), true)?,
            None => self.model.set_mark(start, end, &Mark::Link(String::new()), false)?,
        }
        Ok(())
    }

    fn inline(&mut self, nodes: &[Node], inline: Inline, link: Option<&str>) -> R<()> {
        for n in nodes {
            match n {
                Node::Text(t) => self.text(&t.value, inline, link)?,
                Node::Strong(s) => self.inline(&s.children, Inline { bold: true, ..inline }, link)?,
                Node::Emphasis(e) => self.inline(&e.children, Inline { italic: true, ..inline }, link)?,
                Node::Delete(d) => self.inline(&d.children, Inline { strike: true, ..inline }, link)?,
                Node::InlineCode(c) => self.text(&c.value, Inline { mono: true, ..inline }, link)?,
                Node::Link(l) => {
                    let url = self.link(&l.url);
                    self.inline(&l.children, inline, url.as_deref())?;
                }
                Node::LinkReference(l) => {
                    let url = self.defs.get(&l.identifier).cloned().and_then(|u| self.link(&u));
                    self.inline(&l.children, inline, url.as_deref())?;
                }
                Node::Break(_) => {
                    self.lose(Simplified::LineBreaks);
                    self.text(" ", inline, link)?;
                }
                Node::Image(_) | Node::ImageReference(_) => self.lose(Simplified::MissingPictures),
                Node::FootnoteReference(_) => self.lose(Simplified::Footnotes),
                Node::Html(_) => self.lose(Simplified::Fields),
                other => {
                    self.lose(Simplified::Fields);
                    if let Some(children) = other.children() {
                        self.inline(children, inline, link)?;
                    }
                }
            }
        }
        Ok(())
    }

    /// A link the model keeps, or none (counted).
    fn link(&mut self, url: &str) -> Option<String> {
        if crate::view::safe_link(url) {
            Some(url.to_string())
        } else {
            self.lose(Simplified::UnsafeLinks);
            None
        }
    }

    fn kind_of(ctx: Ctx, own: BlockKind) -> Block {
        match ctx.item {
            Some((kind, depth)) => Block { kind, depth },
            None if ctx.quote => Block { kind: BlockKind::Quote, depth: 0 },
            None => Block { kind: own, depth: 0 },
        }
    }

    fn flow(&mut self, nodes: &[Node], ctx: Ctx) -> R<()> {
        for n in nodes {
            match n {
                Node::Paragraph(p) => {
                    let at = self.start()?;
                    self.inline(&p.children, Inline::default(), None)?;
                    self.model.set_block(at, at, Self::kind_of(ctx, BlockKind::Paragraph))?;
                }
                Node::Heading(h) => {
                    if h.depth > 3 {
                        self.lose(Simplified::ParagraphFormatting);
                    }
                    let at = self.start()?;
                    self.inline(&h.children, Inline::default(), None)?;
                    self.model.set_block(at, at, Block { kind: BlockKind::Heading(h.depth.clamp(1, 3)), depth: 0 })?;
                }
                Node::ThematicBreak(_) => {
                    let at = self.start()?;
                    self.model.replace(at, at, &OBJECT.to_string())?;
                    self.model.mark_divider(at)?;
                    self.model.set_block(at, at, Block::PARAGRAPH)?;
                }
                Node::Code(c) => {
                    let value = c.value.strip_suffix('\n').unwrap_or(&c.value);
                    for line in value.split('\n') {
                        let at = self.start()?;
                        self.text(line, Inline::default(), None)?;
                        self.model.set_block(at, at, Block { kind: BlockKind::Code, depth: 0 })?;
                    }
                }
                Node::Blockquote(b) => self.flow(&b.children, Ctx { quote: true, ..ctx })?,
                Node::List(l) => {
                    if l.ordered && l.start.is_some_and(|s| s != 1) {
                        self.lose(Simplified::ListFormatting);
                    }
                    let depth = ctx.item.map_or(0, |(_, d)| (d + 1).min(8));
                    for (k, item) in l.children.iter().enumerate() {
                        let Node::ListItem(li) = item else { continue };
                        let kind = match (li.checked, l.ordered) {
                            (Some(done), _) => BlockKind::Task { done },
                            (None, true) => BlockKind::Numbered,
                            (None, false) => BlockKind::Bullet,
                        };
                        let before = self.model.len_utf16();
                        let mut first_start = None;
                        let inner = Ctx { quote: ctx.quote, item: Some((kind, depth)) };
                        if li.children.is_empty() {
                            let at = self.start()?;
                            self.model.set_block(at, at, Block { kind, depth })?;
                        }
                        let mut first = true;
                        for child in &li.children {
                            if !first && matches!(child, Node::Paragraph(_)) {
                                self.lose(Simplified::ParagraphFormatting);
                            }
                            first = false;
                            self.flow(std::slice::from_ref(child), inner)?;
                            first_start.get_or_insert(self.last_start);
                        }
                        // One Markdown list, one list: its first item does not join a list right above it.
                        if k == 0 && depth == 0 && self.model.len_utf16() >= before {
                            let _ = self.model.restart_list(first_start.unwrap_or(self.last_start));
                        }
                    }
                }
                Node::Table(t) => self.table(t)?,
                Node::Definition(_) => {}
                Node::Html(_) => self.lose(Simplified::Fields),
                Node::FootnoteDefinition(_) => self.lose(Simplified::Footnotes),
                Node::Image(_) => self.lose(Simplified::MissingPictures),
                other => {
                    self.lose(Simplified::Fields);
                    if let Some(children) = other.children() {
                        self.flow(children, ctx)?;
                    }
                }
            }
        }
        Ok(())
    }

    fn table(&mut self, t: &markdown::mdast::Table) -> R<()> {
        let rows: Vec<&Vec<Node>> = t.children.iter().filter_map(|r| if let Node::TableRow(r) = r { Some(&r.children) } else { None }).collect();
        let cols = rows.iter().map(|r| r.len()).max().unwrap_or(0);
        if rows.is_empty() || cols == 0 {
            return Ok(());
        }
        if rows.len() > crate::table::MAX_ROWS || cols > crate::table::MAX_COLS {
            self.lose(Simplified::TableContent);
            return Ok(());
        }
        let at = self.start()?;
        let id = self.model.insert_table(at, rows.len() as u32, cols as u32)?;
        self.reuse = true;
        for (r, row) in rows.iter().enumerate() {
            for (c, cell) in row.iter().enumerate() {
                let Node::TableCell(cell) = cell else { continue };
                let mut pieces = Vec::new();
                flatten(&cell.children, Inline::default(), &mut pieces);
                let mut at = 0u32;
                for (text, inline) in pieces {
                    self.deadline.check()?;
                    self.model.cell_replace(&id, r as u32, c as u32, at, at, &text)?;
                    let end = at + text.encode_utf16().count() as u32;
                    for (mark, on) in [(Mark::Bold, inline.bold), (Mark::Italic, inline.italic), (Mark::Strike, inline.strike)] {
                        self.model.cell_set_mark(&id, r as u32, c as u32, at, end, &mark, on)?;
                    }
                    at = end;
                }
            }
        }
        Ok(())
    }
}

/// The text of inline nodes with their marks, for table cells.
fn flatten(nodes: &[Node], inline: Inline, out: &mut Vec<(String, Inline)>) {
    for n in nodes {
        match n {
            Node::Text(t) => out.push((t.value.clone(), inline)),
            Node::InlineCode(c) => out.push((c.value.clone(), Inline { mono: true, ..inline })),
            Node::Strong(s) => flatten(&s.children, Inline { bold: true, ..inline }, out),
            Node::Emphasis(e) => flatten(&e.children, Inline { italic: true, ..inline }, out),
            Node::Delete(d) => flatten(&d.children, Inline { strike: true, ..inline }, out),
            other => {
                if let Some(children) = other.children() {
                    flatten(children, inline, out);
                }
            }
        }
    }
}

/// Every inline mark off: what a new paragraph mark carries.
fn no_marks() -> [Mark; 8] {
    [
        Mark::Bold,
        Mark::Italic,
        Mark::Underline,
        Mark::Strike,
        Mark::Font(Font::Serif),
        Mark::Color(Palette::Gray),
        Mark::Highlight(Palette::Gray),
        Mark::Link(String::new()),
    ]
}

/// The nesting of quotes and lists on each line, before the parser: `>` and indentation steps.
fn nesting_ok(text: &str) -> bool {
    text.lines().all(|line| {
        let mut depth = 0usize;
        let mut spaces = 0usize;
        for c in line.chars() {
            match c {
                '>' => depth += 1,
                ' ' => spaces += 1,
                '\t' => spaces += 4,
                '-' | '*' | '+' => depth += 1,
                _ => break,
            }
        }
        depth + spaces / 2 <= MAX_MD_NESTING
    }) && {
        // Brackets of links and images, nested.
        let (mut depth, mut most) = (0usize, 0usize);
        for c in text.chars() {
            match c {
                '[' => {
                    depth += 1;
                    most = most.max(depth);
                }
                ']' => depth = depth.saturating_sub(1),
                '\n' => depth = 0,
                _ => {}
            }
        }
        most <= MAX_MD_NESTING
    }
}

/// Whether the tree is at most `most` nodes deep. Walked with a list of its own, not by calling itself: this is the
/// check that makes the walks that do safe.
fn tree_within(tree: &Node, most: usize) -> bool {
    let mut left = vec![(tree, 1usize)];
    while let Some((node, depth)) = left.pop() {
        if depth > most {
            return false;
        }
        if let Some(children) = node.children() {
            left.extend(children.iter().map(|c| (c, depth + 1)));
        }
    }
    true
}

/// Takes a tree apart from the root down, so that no node is dropped with children in it: dropping a deep tree as it
/// is calls itself for every level.
fn dismantle(tree: Node) {
    let mut left = vec![tree];
    while let Some(mut node) = left.pop() {
        if let Some(children) = node.children_mut() {
            left.append(children);
        }
    }
}

fn collect_defs(node: &Node, defs: &mut HashMap<String, String>) {
    if let Node::Definition(d) = node {
        defs.entry(d.identifier.clone()).or_insert_with(|| d.url.clone());
    }
    if let Some(children) = node.children() {
        for c in children {
            collect_defs(c, defs);
        }
    }
}

/// Reads a `.md`.
pub fn import_markdown(bytes: Vec<u8>, peer: u64) -> R<Imported> {
    if bytes.len() > MAX_TEXT_FILE {
        return Err(DocxError::TooLarge);
    }
    on_thread(move |deadline| {
        let text = decode_text(&bytes);
        if !nesting_ok(&text) {
            return Err(DocxError::Damaged);
        }
        let tree = markdown::to_mdast(&text, &markdown::ParseOptions::gfm()).map_err(|_| DocxError::Damaged)?;
        if !tree_within(&tree, MAX_MD_TREE_DEPTH) {
            dismantle(tree);
            return Err(DocxError::Damaged);
        }
        deadline.check()?;
        let mut defs = HashMap::new();
        collect_defs(&tree, &mut defs);
        let mut b = Builder { model: DocModel::create(peer)?, reuse: true, lost: BTreeMap::new(), defs, last_start: 0, deadline };
        if let Some(children) = tree.children() {
            b.flow(children, Ctx::default())?;
        }
        Ok(Imported { state: b.model.state()?, images: Vec::new(), comments: Vec::new(), simplified: b.lost.into_keys().collect() })
    })
}

// --- Out ------------------------------------------------------------------------------------------------------------

/// Markdown's special characters in plain text.
fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if matches!(c, '\\' | '*' | '_' | '`' | '[' | ']' | '<' | '>' | '#' | '~' | '|') {
            out.push('\\');
        }
        // A tab would make Markdown read an indented code block.
        out.push(if c == '\t' { ' ' } else { c });
    }
    out
}

/// A line's start Markdown would read as a block: `-`, `+`, `1.`.
fn escape_start(line: &str) -> String {
    // Spaces at a line's start: Markdown drops them or reads code.
    let line = line.trim_start_matches([' ', '\t']);
    let digits = line.chars().take_while(char::is_ascii_digit).count();
    if line.starts_with(['-', '+']) {
        format!("\\{line}")
    } else if digits > 0 && line[digits..].starts_with(['.', ')']) {
        format!("{}\\{}", &line[..digits], &line[digits..])
    } else {
        line.to_string()
    }
}

/// One run as Markdown, its spaces outside the markers (`** a**` is not bold).
fn run_md(run: &Run, lost: &mut BTreeMap<Simplified, usize>) -> String {
    let a = &run.attrs;
    if a.underline || a.color.is_some() || a.highlight.is_some() || a.font == Font::Serif {
        *lost.entry(Simplified::TextFormatting).or_default() += 1;
    }
    let text = &run.text;
    let core = text.trim_matches(' ');
    if core.is_empty() {
        return text.clone();
    }
    let lead = &text[..text.len() - text.trim_start_matches(' ').len()];
    let trail = &text[text.trim_end_matches(' ').len()..];
    let mut inner = if a.font == Font::Mono {
        let fence = if core.contains('`') { "``" } else { "`" };
        format!("{fence}{core}{fence}")
    } else {
        escape(core)
    };
    if a.strike {
        inner = format!("~~{inner}~~");
    }
    if a.italic {
        inner = format!("*{inner}*");
    }
    if a.bold {
        inner = format!("**{inner}**");
    }
    if let Some(url) = &a.link {
        inner = format!("[{inner}]({url})");
    }
    format!("{lead}{inner}{trail}")
}

/// The document as Markdown, and what Markdown cannot say.
pub fn export_markdown(model: &DocModel) -> (String, Vec<Simplified>) {
    let mut lost = BTreeMap::new();
    let numbers: HashMap<u32, u32> = model.list_numbers().into_iter().collect();
    let mut out = String::new();
    let mut line = String::new();
    let mut extra: Vec<String> = Vec::new();
    let mut at = 0u32;
    let mut start = 0u32;
    // The kind of the block written last: list items and code lines go on without a blank line between.
    let mut last: Option<BlockKind> = None;
    let mut in_code = false;
    for run in model.runs() {
        let n = run.text.encode_utf16().count() as u32;
        at += n;
        let Some(block) = run.attrs.block else {
            match &run.attrs.object {
                Some(Object::Divider) => extra.push("---".into()),
                Some(Object::Table(id)) => {
                    if let Some(t) = model.table(id) {
                        extra.push(table_md(&t));
                    }
                }
                Some(Object::Image(id)) => {
                    *lost.entry(Simplified::MissingPictures).or_default() += 1;
                    let alt = model.image(id).map(|i| i.image.alt).unwrap_or_default();
                    line.push_str(&format!("![{}]()", escape(&alt)));
                }
                None if run.text == OBJECT.to_string() => {}
                None => line.push_str(&run_md(&run, &mut lost)),
            }
            continue;
        };
        if run.attrs.align.is_some_and(|a| a != crate::Align::Left) {
            *lost.entry(Simplified::ParagraphFormatting).or_default() += 1;
        }
        let code = matches!(block.kind, BlockKind::Code);
        if in_code && !code {
            out.push_str("```\n");
            in_code = false;
        }
        let listy = |k: Option<BlockKind>| matches!(k, Some(BlockKind::Bullet | BlockKind::Numbered | BlockKind::Task { .. }));
        let is_list = listy(Some(block.kind));
        let joined = (is_list && listy(last)) || (code && in_code);
        if !out.is_empty() && !joined && !(line.is_empty() && extra.is_empty() && !code) {
            out.push('\n');
        }
        for e in extra.drain(..) {
            out.push_str(&e);
            out.push_str("\n\n");
        }
        let indent = "   ".repeat(usize::from(block.depth));
        let text = std::mem::take(&mut line);
        match block.kind {
            BlockKind::Heading(level) => out.push_str(&format!("{} {text}\n", "#".repeat(usize::from(level)))),
            BlockKind::Bullet => out.push_str(&format!("{indent}- {text}\n")),
            BlockKind::Numbered => out.push_str(&format!("{indent}{}. {text}\n", numbers.get(&start).copied().unwrap_or(1))),
            // An empty task is not one to Markdown (`- [x] ` alone reads as an item «[x]»): left out, as empty paragraphs are.
            BlockKind::Task { done } if !text.trim().is_empty() => {
                out.push_str(&format!("{indent}- [{}] {text}\n", if done { "x" } else { " " }))
            }
            BlockKind::Task { .. } => {}
            BlockKind::Quote => out.push_str(&format!("> {}\n", escape_start(&text))),
            BlockKind::Code => {
                if !in_code {
                    out.push_str("```\n");
                    in_code = true;
                }
                let raw: String = model
                    .runs_in(start, at.saturating_sub(1))
                    .map(|rs| rs.into_iter().map(|r| r.text).collect())
                    .unwrap_or_default();
                out.push_str(&raw);
                out.push('\n');
            }
            BlockKind::Paragraph => {
                if !text.is_empty() {
                    out.push_str(&escape_start(&text));
                    out.push('\n');
                }
            }
        }
        last = if text.is_empty() && matches!(block.kind, BlockKind::Paragraph) { last } else { Some(block.kind) };
        start = at;
    }
    if in_code {
        out.push_str("```\n");
    }
    for e in extra.drain(..) {
        out.push('\n');
        out.push_str(&e);
        out.push('\n');
    }
    (out, lost.into_keys().collect())
}

fn table_md(t: &crate::TableView) -> String {
    let (rows, cols) = (t.rows as usize, t.cols as usize);
    let mut grid = vec![vec![String::new(); cols]; rows];
    for c in &t.cells {
        let text: String = c.runs.iter().map(|r| r.text.replace('\n', " ")).collect();
        if let Some(cell) = grid.get_mut(c.row as usize).and_then(|r| r.get_mut(c.col as usize)) {
            *cell = escape(&text);
        }
    }
    let mut out = String::new();
    for (r, row) in grid.iter().enumerate() {
        out.push_str(&format!("| {} |\n", row.join(" | ")));
        if r == 0 {
            out.push_str(&format!("|{}\n", " --- |".repeat(cols)));
        }
    }
    out.trim_end().to_string()
}

/// The document as plain text: a line per paragraph; a table's rows as lines of cells split by tabs.
pub fn export_text(model: &DocModel) -> String {
    let mut out = String::new();
    for run in model.runs() {
        match &run.attrs.object {
            Some(Object::Table(id)) => {
                if let Some(t) = model.table(id) {
                    let mut grid = vec![vec![String::new(); t.cols as usize]; t.rows as usize];
                    for c in &t.cells {
                        let text: String = c.runs.iter().map(|r| r.text.replace('\n', " ")).collect();
                        if let Some(cell) = grid.get_mut(c.row as usize).and_then(|r| r.get_mut(c.col as usize)) {
                            *cell = text;
                        }
                    }
                    for row in grid {
                        out.push_str(&row.join("\t"));
                        out.push('\n');
                    }
                }
            }
            Some(_) => {}
            None => out.push_str(&run.text.replace(OBJECT, "")),
        }
    }
    out
}
