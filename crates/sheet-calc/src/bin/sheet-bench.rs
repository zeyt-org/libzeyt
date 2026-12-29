// SPDX-License-Identifier: Apache-2.0
//! `cargo run --release -p zeyt-sheet-calc --bin sheet-bench [lookups]`: load, first evaluation and evaluation after
//! the edit of `B1` (median of 5), as office/prototype/sheet-bench measures them.
#![allow(clippy::unwrap_used)]

use std::time::Instant;

use zeyt_sheet_calc::bench;

fn ms(t: Instant) -> f64 {
    t.elapsed().as_secs_f64() * 1000.0
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let has = |a: &str| args.iter().any(|x| x == a);
    let lookups = has("lookups");
    let (sumif, vlookup) = (lookups || has("sumif"), lookups || has("vlookup"));
    let t = Instant::now();
    let incremental = has("incremental");
    let mut model = bench::book_with(sumif, vlookup).unwrap();
    if incremental {
        model.zeyt_enable_incremental();
    }
    let load = ms(t);
    let t = Instant::now();
    model.evaluate();
    let first = ms(t);
    let mut times = Vec::new();
    for i in 0..5 {
        bench::edit(&mut model, 500 + i).unwrap();
        let t = Instant::now();
        if incremental {
            assert!(model.zeyt_evaluate_incremental(&[(0, 1, 2)]), "fell back to the full evaluation");
        } else {
            model.evaluate();
        }
        times.push(ms(t));
    }
    times.sort_by(f64::total_cmp);
    let total = model.get_formatted_cell_value(0, bench::ROWS + 1, 10).unwrap();
    let probe = model.get_formatted_cell_value(0, 1, 12).unwrap();
    println!(
        "sumif={sumif} vlookup={vlookup} incremental={incremental} ran={} load {load:.0} ms, first evaluate {first:.1} ms, after B1: {:.1} ms (min {:.1}, max {:.1}); total {total}, L1 {probe}",
        model.zeyt_last_incremental_run(),
        times[2],
        times[0],
        times[4]
    );
}
