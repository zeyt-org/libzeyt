// SPDX-License-Identifier: Apache-2.0
//! Random books and edits, evaluated the published way and Zeyt's way, compared cell by cell. The tests run a few
//! rounds; `sheet-fuzz` runs as many as asked (outside the storage's night window).

use ironcalc_base::Model;

/// A small deterministic generator (xorshift), so a failing seed replays.
#[derive(Debug, Clone)]
pub struct Random(u64);

impl Random {
    /// From a seed; zero is moved off zero.
    pub fn new(seed: u64) -> Self {
        Random(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
    }

    /// The next number.
    pub fn step(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    /// A number below `n`.
    pub fn below(&mut self, n: u64) -> u64 {
        self.step() % n.max(1)
    }

    /// One of the items.
    pub fn pick<'a>(&mut self, items: &[&'a str]) -> &'a str {
        items[self.below(items.len() as u64) as usize]
    }
}

/// The shape of the random books.
#[derive(Debug, Clone, Copy)]
pub struct Shape {
    /// Rows of the data block.
    pub rows: i32,
    /// Columns of the data block (A…).
    pub columns: i32,
    /// Formulas added to the right of the data block.
    pub formulas: i32,
    /// A second sheet, a defined name, references between sheets, inserted rows and, in some books, array formulas.
    pub rich: bool,
}

fn col(c: i32) -> String {
    let mut c = c;
    let mut out = Vec::new();
    while c > 0 {
        let d = u8::try_from((c - 1) % 26).unwrap_or(0);
        out.push(char::from(b'A' + d));
        c = (c - 1) / 26;
    }
    out.iter().rev().collect()
}

/// A random constant or simple formula for a data cell.
pub fn data(random: &mut Random, shape: Shape, _row: i32) -> String {
    match random.below(20) {
        0 => String::new(),
        1 => random.pick(&["abc", "ABC", "b", "a*", "?", "", "TRUE", "x y"]).to_string(),
        2 => random.pick(&["TRUE", "FALSE"]).to_string(),
        3 => random.pick(&["=1/0", "=NA()", "=\"t\"&1"]).to_string(),
        4 => format!("{}", (random.below(2000) as f64 - 1000.0) / 7.0),
        5 => format!("0.{}", random.below(1000)),
        6 => format!("={}{}+1", col(1 + random.below(shape.columns as u64) as i32), 1 + random.below(shape.rows as u64)),
        // A data cell that reads a formula: through it, a lookup may read itself.
        7 => format!("={}{}", col(shape.columns + 1 + random.below(shape.formulas.max(1) as u64) as i32), 1 + random.below(shape.rows as u64)),
        _ => format!("{}", random.below(12)),
    }
}

/// A random formula of the kinds the range cache serves, and in a rich book also of the kinds that cross sheets,
/// read names or spill.
pub fn formula(random: &mut Random, shape: Shape) -> String {
    if shape.rich && random.below(4) == 0 {
        let rows = shape.rows;
        let n = 1 + random.below(rows as u64);
        return match random.below(5) {
            0 => format!("=SUM(Two!A1:B{rows})+Two!A{n}"),
            1 => "=SUM(Data)+COUNTIF(Data,\">2\")".to_string(),
            2 => format!("=VLOOKUP(4,Two!A1:B{rows},2,FALSE)"),
            3 => format!("=Two!B{n}*3"),
            _ => format!("=SUMIF(Two!A1:A{rows},\">3\",Two!B1:B{rows})"),
        };
    }
    let rows = shape.rows;
    let a = col(1 + random.below(shape.columns as u64) as i32);
    let b = col(1 + random.below(shape.columns as u64) as i32);
    let c = col(1 + random.below(shape.columns as u64) as i32);
    let top = 1 + random.below(3) as i32;
    let bottom = rows - random.below(3) as i32;
    let criterion = random.pick(&[
        "\">5\"", "\"<=2\"", "\"<>3\"", "\">=0\"", "\"<1\"", "\"=4\"", "4", "0", "\"abc\"", "\"a*\"", "\"?\"", "\"\"", "\"<>\"",
        "TRUE", "\">a\"", "\"1/2/2020\"", "\"=0.5\"", "-1",
    ]);
    let lookup = random.pick(&["4", "7", "0", "0.5", "-1", "\"abc\"", "\"a*\"", "TRUE", "11", "1000"]);
    let sorted = random.pick(&["FALSE", "TRUE", "0"]);
    match random.below(14) {
        0 => format!("=SUMIF({a}{top}:{a}{bottom},{criterion},{b}{top}:{b}{bottom})"),
        1 => format!("=SUMIF({a}{top}:{a}{bottom},{criterion})"),
        2 => format!("=SUMIFS({b}{top}:{b}{bottom},{a}{top}:{a}{bottom},{criterion},{c}{top}:{c}{bottom},\">0\")"),
        3 => format!("=COUNTIF({a}{top}:{a}{bottom},{criterion})"),
        4 => format!("=COUNTIFS({a}{top}:{a}{bottom},{criterion},{c}{top}:{c}{bottom},\"<>3\")"),
        5 => format!("=AVERAGEIF({a}{top}:{a}{bottom},{criterion},{b}{top}:{b}{bottom})"),
        6 => format!("=MAXIFS({b}{top}:{b}{bottom},{a}{top}:{a}{bottom},{criterion})"),
        7 => format!("=VLOOKUP({lookup},{a}{top}:{b}{bottom},1,{sorted})"),
        8 => format!("=LOOKUP({lookup},{a}{top}:{a}{bottom},{b}{top}:{b}{bottom})"),
        9 => format!("=SUMIF({a}:{a},{criterion},{b}:{b})"),
        10 => format!("=VLOOKUP({lookup},{a}{top}:{c}{bottom},1,FALSE)+COUNTIF({a}{top}:{a}{bottom},{criterion})"),
        // Reads the text does not show, and plain chains: what the incremental evaluation must still get right.
        11 => format!("=SUM(INDIRECT(\"{a}\"&{top}&\":{a}\"&{bottom}))+OFFSET({b}1,{},0)", random.below(rows as u64)),
        12 => format!("={a}{}*2+{b}{}", 1 + random.below(rows as u64), 1 + random.below(rows as u64)),
        _ => format!("=IF(ISNUMBER({a}{}),SUM({a}{top}:{b}{bottom}),\"-\")", 1 + random.below(rows as u64)),
    }
}

/// The same random book three times: evaluated the published way, Zeyt's way in full, and Zeyt's way incrementally.
pub fn books(random: &mut Random, shape: Shape) -> Result<[Model<'static>; 3], String> {
    let mut models = [
        Model::new_empty("book", "en", "UTC", "en")?,
        Model::new_empty("book", "en", "UTC", "en")?,
        Model::new_empty("book", "en", "UTC", "en")?,
    ];
    models[0].zeyt_set_published_evaluation(true);
    models[2].zeyt_enable_incremental();
    if shape.rich {
        for model in &mut models {
            model.add_sheet("Two")?;
            model.new_defined_name("Data", None, "Sheet1!$A$1:$A$8")?;
        }
        for row in 1..=shape.rows {
            for column in 1..=2 {
                let input = match random.below(6) {
                    0 => format!("=Sheet1!A{row}+1"),
                    1 => String::new(),
                    _ => format!("{}", random.below(9)),
                };
                for model in &mut models {
                    model.set_user_input(1, row, column, input.clone())?;
                }
            }
        }
    }
    for row in 1..=shape.rows {
        for column in 1..=shape.columns {
            let input = data(random, shape, row);
            for model in &mut models {
                model.set_user_input(0, row, column, input.clone())?;
            }
        }
    }
    for f in 0..shape.formulas {
        for row in 1..=shape.rows.min(4) {
            let input = formula(random, shape);
            for model in &mut models {
                model.set_user_input(0, row, shape.columns + 1 + f, input.clone())?;
            }
        }
    }
    Ok(models)
}

/// The first cell whose shown value differs, if any.
pub fn differ(published: &Model<'_>, ours: &Model<'_>, shape: Shape) -> Option<String> {
    let sheets = if shape.rich { 2 } else { 1 };
    // Inserted rows push the book down: look a little further.
    for sheet in 0..sheets {
        for row in 1..=shape.rows + 8 {
            for column in 1..=shape.columns + shape.formulas {
                let a = published.get_formatted_cell_value(sheet, row, column).ok();
                let b = ours.get_formatted_cell_value(sheet, row, column).ok();
                if a != b {
                    let input = published.get_localized_cell_content(sheet, row, column).unwrap_or_default();
                    return Some(format!("sheet {sheet} {}{row} `{input}`: published {a:?}, ours {b:?}", col(column)));
                }
            }
        }
    }
    None
}

/// What one round found.
#[derive(Debug, Default, Clone, Copy)]
pub struct Tally {
    /// Edits the incremental evaluation handled itself.
    pub incremental: usize,
    /// Edits where it ran the full evaluation instead.
    pub fallback: usize,
}

/// One round: a random book, then `edits` random edits of one or a few cells; after every evaluation, the full
/// evaluation of the fork and the incremental one are compared with the published one cell by cell. The first
/// difference, if any.
pub fn round(seed: u64, shape: Shape, edits: usize) -> Result<(Option<String>, Tally), String> {
    let mut random = Random::new(seed);
    let mut tally = Tally::default();
    let mut models = books(&mut random, shape)?;
    for model in &mut models {
        model.evaluate();
    }
    let check = |models: &[Model<'static>; 3], when: &str| {
        differ(&models[0], &models[1], shape)
            .map(|found| format!("seed {seed}, {when}, full: {found}"))
            .or_else(|| differ(&models[0], &models[2], shape).map(|found| format!("seed {seed}, {when}, incremental: {found}")))
    };
    if let Some(found) = check(&models, "before edits") {
        return Ok((Some(found), tally));
    }
    for step in 0..edits {
        if shape.rich && random.below(20) == 0 {
            // A structural change: not an edit of cells; every model evaluates in full after it.
            let row = 1 + random.below(shape.rows as u64) as i32;
            for model in &mut models {
                model.insert_rows(0, row, 1)?;
                model.evaluate();
            }
            if let Some(found) = check(&models, &format!("edit {step}, rows inserted at {row}")) {
                return Ok((Some(found), tally));
            }
            continue;
        }
        if shape.rich && seed.is_multiple_of(5) && random.below(25) == 0 {
            // An array formula: from now on the incremental evaluation must fall back, and still agree.
            let row = 1 + random.below(shape.rows as u64) as i32;
            for model in &mut models {
                model.set_user_input(0, row, shape.columns + 1, "=SEQUENCE(2)".to_string())?;
            }
            models[0].evaluate();
            models[1].evaluate();
            if models[2].zeyt_evaluate_incremental(&[(0, row, shape.columns + 1)]) {
                tally.incremental += 1;
            } else {
                tally.fallback += 1;
            }
            if let Some(found) = check(&models, &format!("edit {step}, array at {row}")) {
                return Ok((Some(found), tally));
            }
            continue;
        }
        let mut edited = Vec::new();
        for _ in 0..1 + random.below(3) {
            let row = 1 + random.below(shape.rows as u64) as i32;
            let column = 1 + random.below((shape.columns + shape.formulas) as u64) as i32;
            let input = if column > shape.columns { formula(&mut random, shape) } else { data(&mut random, shape, row) };
            for model in &mut models {
                model.set_user_input(0, row, column, input.clone())?;
            }
            edited.push((0, row, column));
        }
        models[0].evaluate();
        models[1].evaluate();
        if models[2].zeyt_evaluate_incremental(&edited) {
            tally.incremental += 1;
        } else {
            tally.fallback += 1;
        }
        if let Some(found) = check(&models, &format!("edit {step} {edited:?}")) {
            return Ok((Some(found), tally));
        }
    }
    Ok((None, tally))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn the_range_cache_changes_no_value() {
        let shape = Shape { rows: 24, columns: 4, formulas: 6, rich: false };
        let mut total = Tally::default();
        for seed in 1..=60 {
            let (found, tally) = round(seed, shape, 12).unwrap();
            if let Some(found) = found {
                panic!("{found}");
            }
            total.incremental += tally.incremental;
            total.fallback += tally.fallback;
        }
        // Most edits must be handled incrementally, or the comparison says little about it.
        assert!(total.incremental > total.fallback, "{total:?}");
        let rich = Shape { rich: true, ..shape };
        for seed in 1..=30 {
            if let (Some(found), _) = round(seed, rich, 12).unwrap() {
                panic!("{found}");
            }
        }
    }

    #[test]
    fn the_bench_book_has_the_same_values_both_ways() {
        let mut published = crate::bench::book(true).unwrap();
        published.zeyt_set_published_evaluation(true);
        let mut ours = crate::bench::book(true).unwrap();
        for step in 0..2 {
            crate::bench::edit(&mut published, 500 + step).unwrap();
            crate::bench::edit(&mut ours, 500 + step).unwrap();
            published.evaluate();
            ours.evaluate();
            for row in [1, 2, 500, 1000] {
                for column in [10, 12, 13] {
                    assert_eq!(
                        published.get_formatted_cell_value(0, row, column).unwrap(),
                        ours.get_formatted_cell_value(0, row, column).unwrap()
                    );
                }
            }
            let total = |m: &Model<'_>| m.get_formatted_cell_value(0, crate::bench::ROWS + 1, 10).unwrap();
            assert_eq!(total(&published), total(&ours));
        }
    }
}
