// SPDX-License-Identifier: Apache-2.0
//! Recalculation of Zeyt Tables: IronCalc's engine, forked in `vendor/ironcalc-base`, made
//! fast enough that an edit of one cell costs milliseconds, not the whole book.
//!
//! - [`bench`]: the book of office/prototype/sheet-bench, the target of the work: 10 000 × 10 cells, 40 000 simple
//!   formulas, 1000 SUMIF and 1000 VLOOKUP over the whole table, and an edit of `B1` that every lookup reads.
//! - [`compare`]: random books and edits evaluated the published way and ours, compared cell by cell.
//! - [`guard`]: what a formula from a file or a co-author may be: bounded, and cut off from the world outside the book.
//! - [`ids`]: the thin adapter to the sheet model by row and column ids.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

// The work budget of a recalculation stops an evaluation by unwinding (vendor/ironcalc-base/src/zeyt_budget.rs); with
// panic = "abort" that would end the process instead. Every profile of libzeyt and drive unwinds; a build that does
// not must not build at all.
#[cfg(panic = "abort")]
compile_error!("zeyt-sheet-calc needs panic = \"unwind\": the recalculation's work budget stops by unwinding");

pub mod bench;
#[cfg(any(test, feature = "compare"))]
pub mod compare;
pub mod guard;
pub mod ids;

pub use ironcalc_base::Model;
