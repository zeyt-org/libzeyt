#![allow(clippy::unwrap_used)]
use zeyt_doc_model::{DocModel, ImageRef, Mark, TableEdit, Block, BlockKind};
#[test]
#[ignore]
fn print_json() {
    let a = DocModel::create(1).unwrap();
    let b = DocModel::open(&a.state().unwrap(), 2).unwrap();
    b.replace(0, 0, "Привет 😀\nмир").unwrap();
    b.set_mark(0, 6, &Mark::Bold, true).unwrap();
    b.set_mark(0, 6, &Mark::Bold, false).unwrap();
    b.set_block(0, 0, Block { kind: BlockKind::Heading(2), depth: 1 }).unwrap();
    b.replace(1, 3, "").unwrap();
    let t = b.insert_table(0, 2, 2).unwrap();
    b.table_edit(&t, TableEdit::InsertRow { at: 1 }).unwrap();
    b.table_edit(&t, TableEdit::DeleteCol { at: 0 }).unwrap();
    b.cell_replace(&t, 0, 0, 0, 0, "яч").unwrap();
    b.table_edit(&t, TableEdit::Merge { r0: 0, c0: 0, r1: 1, c1: 0 }).unwrap();
    b.table_edit(&t, TableEdit::Split { row: 0, col: 0 }).unwrap();
    b.insert_image(3, &ImageRef { blob: "f".into(), mime: "image/png".into(), width: 1, height: 2, alt: "a".into() }).unwrap();
    let id = b.add_anchor(3, 5, &[4; 16]).unwrap();
    b.remove_anchor(&id).unwrap();
    b.undo().unwrap();
    b.undo().unwrap();
    for out in b.take_outgoing(1 << 20).unwrap() {
        println!("{}", String::from_utf8(out.changes).unwrap());
    }
}
