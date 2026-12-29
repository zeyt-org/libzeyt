// SPDX-License-Identifier: Apache-2.0
//! Find, replace and count words, in UTF-16 positions as every other call: one implementation for the three platforms. The text, the cells of tables and the captions of pictures are
//! searched, in the document's order; a match never spans a paragraph or an object. «е» and «ё» are one letter.

use unicode_segmentation::UnicodeSegmentation;

use crate::model::DocModel;
use crate::{ModelError, OBJECT, Object};

type R<T> = Result<T, ModelError>;

/// How to match (both off in v1's interface, kept in the API for 1.x).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FindOptions {
    /// «Учитывать регистр»: otherwise letters match whatever their case.
    pub case_sensitive: bool,
    /// «Слово целиком»: a match neither starts nor ends inside a word.
    pub whole_word: bool,
}

/// Matches past this many are not reported: the screen says «более 10 000».
pub const MATCHES_MOST: usize = 10_000;

/// Past this many UTF-16 units of text a document is too large to edit here: it opens read only, deleting
/// still goes. About 1 000 pages.
pub const EDITABLE_MOST: usize = 2_000_000;

/// Where a match is: in the text, in a cell of a table, or in a picture's caption — positions in UTF-16 of that text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Found {
    Text { from: u32, to: u32 },
    Cell { table: String, row: u32, col: u32, from: u32, to: u32 },
    Caption { image: String, from: u32, to: u32 },
}

/// The document's counts for «Статистика».
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WordCount {
    /// Words by Unicode's rules (UAX #29): «из-за» is two, «3,5» one.
    pub words: u32,
    /// Characters as a person counts them (graphemes), spaces included, paragraph breaks and objects not.
    pub characters: u32,
    /// The same without spaces.
    pub characters_no_spaces: u32,
    /// Paragraphs with text.
    pub paragraphs: u32,
}

fn fold(c: char, case_sensitive: bool) -> char {
    let c = match c {
        'ё' => 'е',
        'Ё' => 'Е',
        c => c,
    };
    if case_sensitive { c } else { c.to_lowercase().next().unwrap_or(c) }
}

fn in_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Matches of `needle` (folded) in `hay`, as UTF-16 ranges of `hay`.
fn matches(hay: &str, needle: &[char], options: FindOptions, limit: usize) -> Vec<(u32, u32)> {
    let text: Vec<char> = hay.chars().collect();
    let mut at = Vec::with_capacity(text.len() + 1);
    let mut unit = 0u32;
    for c in &text {
        at.push(unit);
        unit += c.len_utf16() as u32;
    }
    at.push(unit);
    let mut out = Vec::new();
    let mut i = 0;
    while i + needle.len() <= text.len() && out.len() < limit {
        let end = i + needle.len();
        let hit = needle.iter().enumerate().all(|(k, n)| fold(text[i + k], options.case_sensitive) == *n);
        let whole = !options.whole_word
            || ((i == 0 || !(in_word(text[i - 1]) && in_word(text[i])))
                && (end == text.len() || !(in_word(text[end - 1]) && in_word(text[end]))));
        if hit && whole {
            out.push((at[i], at[end]));
            i = end;
        } else {
            i += 1;
        }
    }
    out
}

fn needle(query: &str, options: FindOptions) -> Vec<char> {
    let n: Vec<char> = query.chars().map(|c| fold(c, options.case_sensitive)).collect();
    if n.contains(&OBJECT) || n.contains(&'\n') { Vec::new() } else { n }
}

impl DocModel {
    /// Every match of `query`, in the document's order: the text's, and each table's cells and each picture's caption
    /// where the object stands; at most [`MATCHES_MOST`]. An empty query matches nothing.
    pub fn find(&self, query: &str, options: FindOptions) -> Vec<Found> {
        let needle = needle(query, options);
        if needle.is_empty() {
            return Vec::new();
        }
        let text = self.plain_text();
        let mut out: Vec<Found> = Vec::new();
        let in_text = matches(&text, &needle, options, MATCHES_MOST);
        let mut next = in_text.into_iter().peekable();
        let mut unit = 0u32;
        for c in text.chars() {
            if c == OBJECT {
                while let Some(&(from, to)) = next.peek().filter(|(from, _)| *from < unit) {
                    out.push(Found::Text { from, to });
                    next.next();
                }
                match self.object_at(unit) {
                    Some(Object::Table(id)) => {
                        if let Some(table) = self.table(&id) {
                            for cell in &table.cells {
                                let hay: String = cell.runs.iter().map(|r| r.text.as_str()).collect();
                                for (from, to) in matches(&hay, &needle, options, MATCHES_MOST) {
                                    out.push(Found::Cell { table: id.clone(), row: cell.row, col: cell.col, from, to });
                                }
                            }
                        }
                    }
                    Some(Object::Image(id)) => {
                        if let Some(info) = self.image(&id) {
                            for (from, to) in matches(&info.image.alt, &needle, options, MATCHES_MOST) {
                                out.push(Found::Caption { image: id.clone(), from, to });
                            }
                        }
                    }
                    _ => {}
                }
            }
            unit += c.len_utf16() as u32;
        }
        out.extend(next.map(|(from, to)| Found::Text { from, to }));
        out.truncate(MATCHES_MOST);
        out
    }

    /// Replaces every match of `query` by `with` — in the text, the cells and the captions: one undo step («Заменить
    /// все»). How many it replaced.
    pub fn replace_all(&self, query: &str, with: &str, options: FindOptions) -> R<u32> {
        let found = self.find(query, options);
        if found.is_empty() {
            return Ok(0);
        }
        self.grouped(|| {
            // From the end of each text, so earlier positions stay where they were.
            for f in found.iter().rev() {
                match f {
                    Found::Text { from, to } => self.replace_uncommitted(*from, *to, with)?,
                    Found::Cell { table, row, col, from, to } => self.cell_replace(table, *row, *col, *from, *to, with)?,
                    Found::Caption { image, from, to } => {
                        if let Some(info) = self.image(image) {
                            let units: Vec<u16> = info.image.alt.encode_utf16().collect();
                            let mut alt = String::from_utf16_lossy(&units[..*from as usize]);
                            alt.push_str(with);
                            alt.push_str(&String::from_utf16_lossy(&units[*to as usize..]));
                            self.set_image_alt(image, &alt)?;
                        }
                    }
                }
            }
            self.commit();
            Ok(found.len() as u32)
        })
    }

    /// Whether the document may be edited here: false past [`EDITABLE_MOST`].
    pub fn editable(&self) -> bool {
        self.len_utf16() as usize <= EDITABLE_MOST
    }

    /// Words, characters and paragraphs of the text (tables and captions not counted, as Word's status bar).
    pub fn word_count(&self) -> WordCount {
        let text = self.plain_text();
        let mut count = WordCount::default();
        for paragraph in text.split('\n') {
            let clean: String = paragraph.chars().filter(|c| *c != OBJECT).collect();
            if clean.trim().is_empty() {
                continue;
            }
            count.paragraphs += 1;
            count.words += clean.unicode_words().count() as u32;
            for g in clean.graphemes(true) {
                count.characters += 1;
                if !g.chars().all(char::is_whitespace) {
                    count.characters_no_spaces += 1;
                }
            }
        }
        count
    }
}
