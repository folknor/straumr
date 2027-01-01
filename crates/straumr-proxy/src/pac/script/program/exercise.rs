//! The coverage runner must finish an input without starting any threads.
//! Run on its stack, with no worker, DNS lookups, address probes or civil clock.
use super::{BUDGET, EVALUATIONS, Heap, NAMES, Program, RUNTIME, ScriptFailure};
use crate::pac::script::{PacScript, arm};
use crate::tuning::{
    PacInputs,
    pac::exercise::{BYTES, GLOB_STEPS, STEPS},
};
use straumr_base::time::{Cutoff, Timeout};

type Answer = Result<String, (ScriptFailure, bool)>;

fn begin(loading: bool) {
    let clock = RUNTIME.with_borrow(|r| r.clock.clone());
    arm(Cutoff::after(clock, Timeout::Off), loading);
    BUDGET.with_borrow_mut(|b| {
        let budget = b.as_mut().expect("armed");
        budget.lookups = 0;
        budget.steps = GLOB_STEPS;
    });
}

impl PacScript {
    /// For the workspace fuzz runner. Report a rejected heap reservation separately
    /// from other execution limits, both during load and on each successive call.
    #[doc(hidden)]
    pub fn exercise(text: &str) -> Result<[Answer; 2], (ScriptFailure, bool)> {
        let inputs = PacInputs::default().dates(|| 0, |_| 0).probe(|_| Ok(None));
        let previous = RUNTIME.with_borrow_mut(|r| std::mem::replace(&mut r.tuning.inputs, inputs));
        let names = NAMES.take();
        let budget = BUDGET.take();
        let epoch = EVALUATIONS.take();
        let heap = Heap::new(BYTES);
        begin(true);
        let result = Program::start(text, heap.clone(), STEPS)
            .map_err(|e| (e.failure(true), heap.refused()))
            .map(|mut program| {
                [
                    ("http://a.example/", "a.example"),
                    ("https://b.example/", "b.example"),
                ]
                .map(|(url, host)| {
                    begin(false);
                    program
                        .ask_with_steps(url, host, STEPS)
                        .map_err(|e| (e, heap.refused()))
                })
            });
        EVALUATIONS.set(epoch);
        BUDGET.set(budget);
        NAMES.set(names);
        RUNTIME.with_borrow_mut(|r| r.tuning.inputs = previous);
        // Even a failed load or a retained cycle must return every ticket.
        assert_eq!(heap.remaining(), BYTES);
        result
    }
}
