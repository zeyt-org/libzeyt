// SPDX-License-Identifier: Apache-2.0
//! What a co-author's record costs on a large document: the check of its deletions follows what it does, not the
//! document's size (review of the book model, the removal check).
#![allow(clippy::unwrap_used)]

use std::sync::Arc;
use std::time::{Duration, Instant};
use zeyt_doc::engine::DocEngine;
use zeyt_doc_model::engine::{LoroEngine, MAX_CHANGES};
use zeyt_doc_model::{DocModel, Mark};

#[test]
fn a_deletion_in_a_hundred_pages_is_checked_in_milliseconds() {
    let a = DocModel::create(1).unwrap();
    let para = "Строка текста документа, обычная по длине, с запятыми и точками. ".repeat(10) + "\n";
    for i in 0..400 {
        let at = a.len_utf16() - 1;
        a.replace(at, at, &para).unwrap();
        if i % 50 == 0 {
            a.set_mark(at, at + 10, &Mark::Bold, true).unwrap();
        }
    }
    assert!(a.len_utf16() > 250_000, "about a hundred pages");
    let state = a.state().unwrap();
    let b = Arc::new(DocModel::open(&state, 2).unwrap());
    let mut engine = LoroEngine::new(b.clone());
    let c = DocModel::open(&state, 3).unwrap();
    c.replace(150_000, 150_010, "").unwrap();
    let mut took = Duration::ZERO;
    for r in c.take_outgoing(MAX_CHANGES).unwrap() {
        let t = Instant::now();
        engine.apply(&r.changes).unwrap();
        took += t.elapsed();
    }
    eprintln!("a deletion in {} characters: {took:?}", b.len_utf16());
    assert_eq!(b.plain_text(), c.plain_text());
    let most = if cfg!(debug_assertions) { Duration::from_millis(500) } else { Duration::from_millis(20) };
    assert!(took < most, "{took:?}");
}
