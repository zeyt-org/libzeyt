// SPDX-License-Identifier: Apache-2.0
//! Sorting rows: a stable order by Excel's rules, applied as moves of row ids (one edit).

use crate::book::plain_value;
use crate::{SheetError, ValueKind};
use loro::LoroMovableList;
use std::cmp::Ordering;

/// What a cell sorts by.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Key {
    Number(f64),
    Text(String),
    Boolean(bool),
    Error,
    Empty,
}

impl Key {
    pub(crate) fn of(input: &str) -> Key {
        let (display, kind) = plain_value(input);
        match kind {
            ValueKind::Number => display
                .parse()
                .map(Key::Number)
                .unwrap_or(Key::Text(display)),
            ValueKind::Text => Key::Text(display.to_lowercase()),
            ValueKind::Boolean => Key::Boolean(display == "TRUE"),
            ValueKind::Error => Key::Error,
            ValueKind::Empty => Key::Empty,
        }
    }

    fn rank(&self) -> u8 {
        match self {
            Key::Number(_) => 0,
            Key::Text(_) => 1,
            Key::Boolean(_) => 2,
            Key::Error => 3,
            Key::Empty => 4,
        }
    }
}

/// The new order (old indices) of `keys`, stable. Errors and empty cells stay last in both directions, as in Excel.
pub(crate) fn order(keys: &[Key], ascending: bool) -> Vec<usize> {
    let mut idx: Vec<usize> = (0..keys.len()).collect();
    idx.sort_by(|&a, &b| {
        let (x, y) = (&keys[a], &keys[b]);
        let last = |k: &Key| matches!(k, Key::Error | Key::Empty);
        if last(x) || last(y) {
            return x.rank().cmp(&y.rank());
        }
        let o = match (x, y) {
            (Key::Number(p), Key::Number(q)) => p.partial_cmp(q).unwrap_or(Ordering::Equal),
            (Key::Text(p), Key::Text(q)) => p.cmp(q),
            (Key::Boolean(p), Key::Boolean(q)) => p.cmp(q),
            _ => x.rank().cmp(&y.rank()),
        };
        if ascending { o } else { o.reverse() }
    });
    idx
}

/// Moves the list's items `[from, from + order.len())` into `order` (old offsets), in O(n log n): items are placed
/// front to back; an item's current position is its place plus the number of not yet placed items before it in the
/// old order (a Fenwick tree counts them).
pub(crate) fn apply(
    list: &LoroMovableList,
    from: usize,
    order: &[usize],
) -> Result<(), SheetError> {
    let n = order.len();
    let mut tree = vec![0i64; n + 1];
    let add = |tree: &mut Vec<i64>, mut i: usize, v: i64| {
        i += 1;
        while i <= n {
            tree[i] += v;
            i += i & i.wrapping_neg();
        }
    };
    let sum = |tree: &Vec<i64>, mut i: usize| -> i64 {
        let mut s = 0;
        while i > 0 {
            s += tree[i];
            i -= i & i.wrapping_neg();
        }
        s
    };
    for i in 0..n {
        add(&mut tree, i, 1);
    }
    for (place, &old) in order.iter().enumerate() {
        let before = sum(&tree, old) as usize;
        let current = place + before;
        if current != place {
            list.mov(from + current, from + place)?;
        }
        add(&mut tree, old, -1);
    }
    Ok(())
}
