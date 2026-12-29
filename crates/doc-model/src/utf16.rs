// SPDX-License-Identifier: Apache-2.0
//! UTF-16 positions over Loro's texts.

use crate::ModelError;
use loro::LoroText;
use loro::cursor::PosType;

/// The Unicode index of a UTF-16 position, refusing one inside a character.
pub(crate) fn to_unicode(text: &LoroText, pos: u32) -> Result<usize, ModelError> {
    let len = text.len_utf16();
    if pos as usize > len {
        return Err(ModelError::OutOfRange(pos));
    }
    let unicode = text
        .convert_pos(pos as usize, PosType::Utf16, PosType::Unicode)
        .ok_or(ModelError::OutOfRange(pos))?;
    let back = text.convert_pos(unicode, PosType::Unicode, PosType::Utf16);
    if back != Some(pos as usize) {
        return Err(ModelError::InsideCharacter(pos));
    }
    Ok(unicode)
}

/// The UTF-16 position of a Unicode index.
pub(crate) fn to_utf16(text: &LoroText, unicode: usize) -> u32 {
    text.convert_pos(unicode, PosType::Unicode, PosType::Utf16).unwrap_or(0) as u32
}

/// A checked UTF-16 range as Unicode indices.
pub(crate) fn range(text: &LoroText, from: u32, to: u32) -> Result<(usize, usize), ModelError> {
    if to < from {
        return Err(ModelError::OutOfRange(to));
    }
    Ok((to_unicode(text, from)?, to_unicode(text, to)?))
}

/// The Unicode indices of the characters outside the BMP (two UTF-16 units each) of one text, kept in step with Loro's
/// events so their Unicode deltas convert to UTF-16 without the old text. Usually a handful (emoji).
#[derive(Debug, Default, Clone)]
pub(crate) struct Astral {
    at: Vec<usize>,
}

impl Astral {
    pub(crate) fn of(text: &str) -> Self {
        Astral { at: text.chars().enumerate().filter(|(_, c)| c.len_utf16() == 2).map(|(i, _)| i).collect() }
    }

    /// How many of them lie in `[from, to)`.
    fn count(&self, from: usize, to: usize) -> usize {
        self.at.partition_point(|&i| i < to) - self.at.partition_point(|&i| i < from)
    }

    /// Starts walking one event's delta over the old text.
    pub(crate) fn walk(&mut self) -> Walk<'_> {
        Walk { astral: self, old: 0, new: 0, next: Vec::new(), taken: 0 }
    }
}

/// One delta's walk: Unicode lengths in, UTF-16 lengths out, the index rebuilt for the new text.
pub(crate) struct Walk<'a> {
    astral: &'a mut Astral,
    old: usize,
    new: usize,
    next: Vec<usize>,
    /// How many old entries were consumed.
    taken: usize,
}

impl Walk<'_> {
    fn take_old(&mut self, n: usize, keep: bool) -> usize {
        let end = self.old + n;
        let wide = self.astral.count(self.old, end);
        let shift = self.new as isize - self.old as isize;
        if keep {
            for &i in &self.astral.at[self.taken..self.taken + wide] {
                self.next.push((i as isize + shift) as usize);
            }
            self.new += n;
        }
        self.taken += wide;
        self.old = end;
        n + wide
    }

    /// Retained Unicode length → UTF-16 length.
    pub(crate) fn retain(&mut self, n: usize) -> usize {
        self.take_old(n, true)
    }

    /// Deleted Unicode length → UTF-16 length.
    pub(crate) fn delete(&mut self, n: usize) -> usize {
        self.take_old(n, false)
    }

    /// Inserted text → UTF-16 length.
    pub(crate) fn insert(&mut self, text: &str) -> usize {
        let mut units = 0;
        for (i, c) in text.chars().enumerate() {
            if c.len_utf16() == 2 {
                self.next.push(self.new + i);
            }
            units += c.len_utf16();
        }
        self.new += text.chars().count();
        units
    }

    pub(crate) fn finish(mut self) {
        let shift = self.new as isize - self.old as isize;
        for &i in &self.astral.at[self.taken..] {
            self.next.push((i as isize + shift) as usize);
        }
        self.astral.at = std::mem::take(&mut self.next);
    }
}
