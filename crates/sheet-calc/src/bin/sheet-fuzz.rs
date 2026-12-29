// SPDX-License-Identifier: Apache-2.0
//! Differential fuzzing of the fork: `sheet-fuzz [rounds] [first seed]` evaluates random books and edits the published
//! way, Zeyt's way in full and incrementally, and stops at the first cell that differs, printing the seed to replay.
//! Long runs only outside the storage's night window (03:00–09:00 Moscow), through heavy.sh.
#![allow(clippy::unwrap_used)]

use zeyt_sheet_calc::compare::{Shape, Tally, round};

fn main() {
    let args: Vec<u64> = std::env::args().skip(1).filter_map(|a| a.parse().ok()).collect();
    let rounds = args.first().copied().unwrap_or(1000);
    let first = args.get(1).copied().unwrap_or(1);
    let shapes = [
        Shape { rows: 12, columns: 3, formulas: 4, rich: false },
        Shape { rows: 40, columns: 5, formulas: 8, rich: false },
        Shape { rows: 30, columns: 4, formulas: 6, rich: true },
        Shape { rows: 200, columns: 6, formulas: 10, rich: true },
    ];
    let mut total = Tally::default();
    let start = std::time::Instant::now();
    for seed in first..first + rounds {
        let shape = shapes[(seed % shapes.len() as u64) as usize];
        let (found, tally) = round(seed, shape, 30).unwrap();
        total.incremental += tally.incremental;
        total.fallback += tally.fallback;
        if let Some(found) = found {
            println!("DIFFERENCE {found} ({shape:?})");
            std::process::exit(1);
        }
        if (seed - first + 1) % 100 == 0 {
            println!("{} rounds, {total:?}, {:.0} s", seed - first + 1, start.elapsed().as_secs_f64());
        }
    }
    println!("ok: {rounds} rounds from seed {first}, {total:?}, {:.0} s", start.elapsed().as_secs_f64());
}
