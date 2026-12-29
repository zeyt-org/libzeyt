// SPDX-License-Identifier: Apache-2.0
//! The book of `office/prototype/sheet-bench`, built the same way, so numbers compare.

use ironcalc_base::Model;

/// Rows of the table.
pub const ROWS: i32 = 10_000;
/// Columns of the table.
pub const COLS: i32 = 10;

fn col_name(c: i32) -> char {
    char::from(b'A' + u8::try_from(c).unwrap_or(0))
}

/// The input of cell (row, column), 1-based, as sheet-bench writes it.
pub fn input(r: i32, c: i32) -> String {
    let a1 = |col: i32| format!("{}{}", col_name(col), r);
    match c - 1 {
        0 => format!("Позиция {r}"),
        k @ 1..=5 => format!("{}", (r * 7 + k * 13) % 1000),
        6 => format!("={}+{}*{}", a1(1), a1(2), a1(3)),
        7 => format!("={}*{}-{}", a1(6), a1(4), a1(5)),
        8 => format!("=IF({}>100,{},0)", a1(7), a1(7)),
        _ => format!("=SUM({}:{})", a1(1), a1(5)),
    }
}

/// The book: the table, a total under it and, with `lookups`, 1000 SUMIF and 1000 VLOOKUP over the whole table.
pub fn book(lookups: bool) -> Result<Model<'static>, String> {
    book_with(lookups, lookups)
}

/// The book with only the SUMIF block, only the VLOOKUP block, both or neither: to see what each costs.
pub fn book_with(sumif: bool, vlookup: bool) -> Result<Model<'static>, String> {
    let mut model = Model::new_empty("book", "en", "UTC", "en")?;
    for r in 1..=ROWS {
        for c in 1..=COLS {
            model.set_user_input(0, r, c, input(r, c))?;
        }
    }
    model.set_user_input(0, ROWS + 1, 10, format!("=SUM(J1:J{ROWS})"))?;
    for i in 1..=1000 {
        if sumif {
            model.set_user_input(0, i, 12, format!("=SUMIF(B1:B{ROWS},\">{}\",J1:J{ROWS})", i % 1000))?;
        }
        if vlookup {
            model.set_user_input(0, i, 13, format!("=VLOOKUP({},B1:J{ROWS},9,FALSE)", (i * 37) % 1000))?;
        }
    }
    Ok(model)
}

/// The edit the measurement makes: `B1`, which every lookup reads.
pub fn edit(model: &mut Model<'_>, value: i32) -> Result<(), String> {
    model.set_user_input(0, 1, 2, format!("{value}"))
}
