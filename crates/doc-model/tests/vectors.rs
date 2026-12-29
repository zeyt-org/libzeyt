// SPDX-License-Identifier: Apache-2.0
//! Vectors of engine 1's bytes: a fixed edit on the pinned Loro must give exactly these bytes, and
//! they must describe as written. A Loro upgrade that changes them needs a new wrapper or schema version.
#![allow(clippy::unwrap_used)]

use zeyt_doc_model::engine::describe;
use zeyt_doc_model::{Block, BlockKind, DocModel, Mark};

fn vector(name: &str) -> String {
    std::fs::read_to_string(format!("{}/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap().trim_end().to_string()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn engine1_vector() {
    // The creator's first record: the paragraph mark, a word, bold, a heading.
    let a = DocModel::create(0x5A11).unwrap();
    a.replace(0, 0, "Zeyt").unwrap();
    a.set_mark(0, 4, &Mark::Bold, true).unwrap();
    a.set_block(0, 0, Block { kind: BlockKind::Heading(1), depth: 0 }).unwrap();
    let record = a.take_outgoing(1 << 20).unwrap().remove(0);
    let changes = describe(&record.changes).unwrap();
    let described: Vec<String> = changes.iter().map(|c| format!("{:x} {} {} {:?}", c.peer, c.start, c.len, c.deps)).collect();
    let got = format!("{}\n{}\n{}", hex(&record.changes[..3]), String::from_utf8(record.changes[3..].to_vec()).unwrap(), described.join("\n"));
    if std::env::var("WRITE_VECTORS").is_ok() {
        std::fs::write(format!("{}/fixtures/engine1-vector.txt", env!("CARGO_MANIFEST_DIR")), &got).unwrap();
    }
    assert_eq!(got, vector("engine1-vector.txt"));
    assert_eq!((record.n, record.len), (0, 9));
}
