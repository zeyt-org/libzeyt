// SPDX-License-Identifier: Apache-2.0
//! Cell styles: kept once in the book's `styles` dictionary under a key derived from their content, so two people
//! making the same style at once make one entry (TABLES §3.2; one dictionary instead of a map per cell halves the
//! snapshot and quarters the opening time).

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Align {
    #[default]
    General,
    Left,
    Center,
    Right,
}

/// A cell style. The default style is no entry at all.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Style {
    #[serde(default, skip_serializing_if = "is_false")]
    pub bold: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub italic: bool,
    /// Text colour `#RRGGBB`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
    /// Fill colour `#RRGGBB`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fill: Option<String>,
    #[serde(default, skip_serializing_if = "is_general")]
    pub align: Align,
    #[serde(default, skip_serializing_if = "is_false")]
    pub wrap: bool,
    /// An Excel number format code (`0.00`, `# ##0 ₽`, `dd.mm.yyyy`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub number_format: Option<String>,
}

fn is_false(b: &bool) -> bool {
    !*b
}

fn is_general(a: &Align) -> bool {
    *a == Align::General
}

/// A change of some properties of a style; `None` keeps what is there.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StylePatch {
    pub bold: Option<bool>,
    pub italic: Option<bool>,
    pub color: Option<Option<String>>,
    pub fill: Option<Option<String>>,
    pub align: Option<Align>,
    pub wrap: Option<bool>,
    pub number_format: Option<Option<String>>,
}

fn colour_ok(c: &Option<String>) -> bool {
    match c {
        None => true,
        Some(c) => {
            c.len() == 7 && c.starts_with('#') && c[1..].chars().all(|x| x.is_ascii_hexdigit())
        }
    }
}

impl Style {
    pub fn apply(&self, patch: &StylePatch) -> Style {
        let mut s = self.clone();
        if let Some(v) = patch.bold {
            s.bold = v;
        }
        if let Some(v) = patch.italic {
            s.italic = v;
        }
        if let Some(v) = &patch.color {
            s.color = v.clone();
        }
        if let Some(v) = &patch.fill {
            s.fill = v.clone();
        }
        if let Some(v) = patch.align {
            s.align = v;
        }
        if let Some(v) = patch.wrap {
            s.wrap = v;
        }
        if let Some(v) = &patch.number_format {
            s.number_format = v.clone();
        }
        s
    }

    /// Whether the style may be stored: colours `#RRGGBB`, a number format of at most 255 characters.
    pub fn valid(&self) -> bool {
        colour_ok(&self.color)
            && colour_ok(&self.fill)
            && self
                .number_format
                .as_ref()
                .is_none_or(|f| !f.is_empty() && f.chars().count() <= 255)
    }

    pub fn is_default(&self) -> bool {
        *self == Style::default()
    }

    /// The canonical JSON the dictionary stores.
    pub(crate) fn canonical(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }

    /// The key: FNV-1a 64 of the canonical JSON, 16 hex digits. Equal styles, equal keys, on every replica.
    pub(crate) fn key(&self) -> String {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for b in self.canonical().bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        format!("{h:016x}")
    }

    /// A stored style, read strictly: unknown fields or invalid values are the default style.
    pub(crate) fn parse(json: &str) -> Style {
        serde_json::from_str::<Style>(json)
            .ok()
            .filter(Style::valid)
            .unwrap_or_default()
    }
}
