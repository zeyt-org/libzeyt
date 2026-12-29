// SPDX-License-Identifier: Apache-2.0
//! Files and formulas from outside (zeyt-doc-model, zeyt-sheet-model, zeyt-sheet-calc), without libFuzzer: a real
//! input of every kind the targets read. The seeds alone, not their mutations as in the other tests: these readers
//! can still end the process on a changed file or formula (a stack overflow or a failed allocation is not a panic),
//! and that is for the fuzzer to find, not for every `cargo test` to trip over.

#[test]
fn documents_from_outside() {
    for seed in zeyt_fuzz::doc_file_seeds() {
        zeyt_fuzz::doc_file(&seed);
    }
}

#[test]
fn tables_from_outside() {
    for seed in zeyt_fuzz::sheet_file_seeds() {
        zeyt_fuzz::sheet_file(&seed);
    }
}

#[test]
fn inputs_of_a_cell() {
    for seed in zeyt_fuzz::sheet_formula_seeds() {
        zeyt_fuzz::sheet_formula(&seed);
    }
}
