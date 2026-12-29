// Zeyt's change to IronCalc (libzeyt/crates/sheet-calc/README.md): the bounds on what one formula may build.
//
// A formula from a co-author or a file runs on every replica that opens the book. The work budget (`zeyt_budget.rs`)
// bounds how long a recalculation runs; these bound what a single step of it may hold in memory or on the stack, and
// are checked before the step builds it. A formula past a bound gets an error, the rest of the book is evaluated.

/// How deep calls of a LAMBDA may nest, one in the body or the arguments of another. A LAMBDA that calls itself has
/// no other end, and every call uses the stack of the thread. Past it, #CALC!.
pub const LAMBDA_DEPTH_MOST: usize = 64;

/// The most stack, in bytes, nested calls of a LAMBDA may use, counted from the outermost one: a body nested as deep
/// as the parser allows needs many times what a plain one does, in a debug build most of all. Past it, #CALC!.
pub const LAMBDA_STACK_MOST: usize = 16 * 1024 * 1024;

/// The most elements an array may have, whether a formula builds it or reads it from a range: four whole columns.
/// An array in memory is dense, 32 bytes an element whatever the cells hold. Past it, #VALUE!.
pub const ARRAY_MOST: usize = 4 * 1_048_576;

/// The most text, in bytes, the elements of one array may hold together. A million cells of sixty bytes each fit;
/// one long text shared by a million cells does not. Past it, #VALUE!.
pub const ARRAY_TEXT_MOST: usize = 64 * 1024 * 1024;

/// The most cells the dynamic arrays of a book may spill into together: as many as a book may have cells with input
/// (`CELLS_MOST` of sheet-calc's guard). An array past it does not spill: #SPILL!.
pub const SPILL_MOST: usize = 2_000_000;

/// How many bytes of text, in a value a step of a formula gives, cost one unit of work: as much as an element of an
/// array takes. With the elements costing a unit each, a recalculation holds at most 32 bytes of values per unit of
/// its budget.
pub(crate) const TEXT_PER_UNIT: usize = 32;

/// How many multiplications of a product or an inverse of matrices cost one unit of work.
pub(crate) const MATRIX_STEPS_PER_UNIT: usize = 16;
