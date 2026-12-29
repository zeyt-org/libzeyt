// Zeyt's change to IronCalc (libzeyt/crates/sheet-calc/README.md): a bound on the work of one recalculation.
//
// A formula from a co-author runs on every replica that opens the book. Without a bound, one over a huge explicit range,
// or many of them, holds every co-author's processor for as long as it likes. Each cell read (`evaluate_cell`) and each
// step of a formula (`evaluate_node_in_context`) costs one unit; an evaluation may spend the budget the caller set
// (`Model::zeyt_set_work_budget`, none by default, as published). When it is spent, the evaluation in progress is
// abandoned by an unwind (`resume_unwind`, which calls no panic hook) up to the driver of the pass, which gives the
// formulas that were running, and every formula not evaluated yet, the error #CALC! and says so
// (`Model::zeyt_out_of_work`). Values evaluated before stay. Nothing is half-written: the unwind starts only from
// `zeyt_charge` and `zeyt_charge_n`, at the top of a read or a step or before an array is spilled, never inside an
// update of the model.
//
// The budget is one for a whole `evaluate()`, however many passes it takes. Work that a step does on its own costs
// what it does: an array costs a unit an element, text a unit for every `TEXT_PER_UNIT` bytes, a loop over a number
// (the days of NETWORKDAYS) a unit a turn, a product of matrices its multiplications. What a step may build at once
// is bounded apart from the budget (`zeyt_limits.rs`): `zeyt_array_result` and `array_fits` are those checks.

use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};

use crate::calc_result::CalcResult;
use crate::evaluation::{CellState, Evaluation, FormulaCell};
use crate::expressions::parser::ArrayNode;
use crate::expressions::token::Error;
use crate::expressions::types::CellReferenceIndex;
use crate::model::Model;
use crate::zeyt_limits::{ARRAY_MOST, ARRAY_TEXT_MOST, LAMBDA_DEPTH_MOST, LAMBDA_STACK_MOST, TEXT_PER_UNIT};

/// The payload of the unwind that stops a pass out of work.
struct OutOfWork;

impl Model<'_> {
    /// Zeyt: the most work (cell reads and formula steps) one evaluation may do, all its passes together; `None`
    /// (the default) for no bound. Past it, what is still running and everything not evaluated yet is #CALC!.
    pub fn zeyt_set_work_budget(&mut self, budget: Option<u64>) {
        self.evaluation.zeyt_budget = budget;
    }

    /// Zeyt: whether the last evaluation ran out of work: the screen says «Пересчёт остановлен: слишком сложная
    /// формула», and the cells show #CALC!.
    pub fn zeyt_out_of_work(&self) -> bool {
        self.evaluation.zeyt_exhausted
    }

    /// One unit of work; unwinds to the driver of the pass when none is left.
    #[inline]
    pub(crate) fn zeyt_charge(&mut self) {
        self.evaluation.zeyt_charge_n(1);
    }

    /// `units` of work at once, for a step that does that much on its own; unwinds like `zeyt_charge`.
    #[inline]
    pub(crate) fn zeyt_charge_n(&mut self, units: usize) {
        self.evaluation.zeyt_charge_n(units as u64);
    }

    /// An array a step of a formula gave: bounded in elements and in text (`zeyt_limits.rs`), an element whose text
    /// is longer than a cell's is #VALUE!, and the whole costs work by its size. An array past the bounds is an
    /// error. Every array a formula builds comes through here, whatever function built it.
    pub(crate) fn zeyt_array_result(&mut self, mut array: Vec<Vec<ArrayNode>>, cell: CellReferenceIndex) -> CalcResult {
        let (mut elements, mut text) = (0usize, 0usize);
        for row in &mut array {
            elements = elements.saturating_add(row.len());
            for node in row {
                if let ArrayNode::String(value) = node {
                    if crate::zeyt_cache::text_is_too_long(value) {
                        *node = ArrayNode::Error(Error::VALUE);
                    } else {
                        text = text.saturating_add(value.len());
                    }
                }
            }
        }
        if elements > ARRAY_MOST || text > ARRAY_TEXT_MOST {
            return array_too_large(cell);
        }
        self.zeyt_charge_n(elements.saturating_add(text / TEXT_PER_UNIT));
        CalcResult::Array(array)
    }

    /// Enters a call of a LAMBDA: `false` when calls are nested as deep as they may be, in number or in stack
    /// (`zeyt_limits.rs`), and the call must not be made. After `true`, `zeyt_leave_lambda` when the call is over.
    pub(crate) fn zeyt_enter_lambda(&mut self) -> bool {
        let here = stack_address();
        let evaluation = &mut self.evaluation;
        if evaluation.zeyt_lambda_depth == 0 {
            evaluation.zeyt_lambda_base = here;
        } else if evaluation.zeyt_lambda_depth >= LAMBDA_DEPTH_MOST
            || evaluation.zeyt_lambda_base.abs_diff(here) >= LAMBDA_STACK_MOST
        {
            return false;
        }
        evaluation.zeyt_lambda_depth += 1;
        true
    }

    /// Leaves a call of a LAMBDA entered with `zeyt_enter_lambda`.
    pub(crate) fn zeyt_leave_lambda(&mut self) {
        self.evaluation.zeyt_lambda_depth = self.evaluation.zeyt_lambda_depth.saturating_sub(1);
    }

    /// The driver's evaluation of one root of a pass, stopping it cleanly when the work runs out.
    pub(crate) fn zeyt_evaluate_root(&mut self, cell: CellReferenceIndex) {
        let key = (cell.sheet, cell.row, cell.column);
        if self.evaluation.zeyt_exhausted {
            if !matches!(self.evaluation.cells.get(&key), Some(CellState::Evaluated)) {
                self.zeyt_stopped(&[cell]);
            }
            return;
        }
        let this = &mut *self;
        let Err(payload) = catch_unwind(AssertUnwindSafe(|| {
            this.evaluate_cell(cell);
        })) else {
            return;
        };
        if !payload.is::<OutOfWork>() {
            resume_unwind(payload);
        }
        self.evaluation.zeyt_exhausted = true;
        let mut running: Vec<CellReferenceIndex> = self.evaluation.stack.drain(..).collect();
        running.push(cell);
        self.evaluation.depth = 0;
        self.evaluation.unwinding = false;
        // The calls of LAMBDA the unwind went through never left.
        self.evaluation.zeyt_lambda_depth = 0;
        self.zeyt_stopped(&running);
    }

    /// The formulas the work ran out on: #CALC!, evaluated for the rest of the pass.
    fn zeyt_stopped(&mut self, cells: &[CellReferenceIndex]) {
        for &cell in cells {
            let Some(formula) = self.fetch_cell(cell).as_deref().and_then(FormulaCell::of) else { continue };
            let error = CalcResult::new_error(Error::CALC, cell, "Calculation stopped: too much work".to_string());
            let _ = self.set_cells_with_result(cell, formula, &error);
            self.evaluation.cells.insert((cell.sheet, cell.row, cell.column), CellState::Evaluated);
        }
    }
}

impl Evaluation {
    /// `units` of work; unwinds to the driver of the pass when fewer are left. Here, not on the model, so that a
    /// read can be charged while the sheet it is made in is still borrowed.
    #[inline]
    pub(crate) fn zeyt_charge_n(&mut self, units: u64) {
        if self.zeyt_budget.is_none() || !self.in_pass {
            return;
        }
        if self.zeyt_left < units {
            self.zeyt_left = 0;
            resume_unwind(Box::new(OutOfWork));
        }
        self.zeyt_left -= units;
    }
}

/// Whether an array of `rows` by `columns` may be built (`ARRAY_MOST`): asked before it is, wherever the size of
/// the result is not the size of an argument.
pub(crate) fn array_fits(rows: usize, columns: usize) -> bool {
    rows.checked_mul(columns).is_some_and(|elements| elements <= ARRAY_MOST)
}

/// The error of an array past the bounds of `zeyt_limits.rs`.
pub(crate) fn array_too_large(cell: CellReferenceIndex) -> CalcResult {
    CalcResult::new_error(Error::VALUE, cell, "Array is too large".to_string())
}

/// The error of a LAMBDA called deeper than it may be.
pub(crate) fn lambda_too_deep(cell: CellReferenceIndex) -> CalcResult {
    CalcResult::new_error(Error::CALC, cell, "LAMBDA calls are nested too deeply".to_string())
}

/// Roughly where the stack is: the address of a local.
#[inline(never)]
fn stack_address() -> usize {
    let marker = 0u8;
    std::hint::black_box(&marker) as *const u8 as usize
}
