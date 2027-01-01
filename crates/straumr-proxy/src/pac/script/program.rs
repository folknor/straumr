//! Boa context and script execution.
use super::{
    BUDGET, ENTRY_POINT, PRELUDE, RUNTIME, Refused, ScriptClock,
    functions::FUNCTIONS,
    names::{NAMES, Names},
    place, spend,
};
use crate::error::ScriptFailure;
use crate::tuning::pac as limits;
use boa_engine::{
    Context, JsError, JsResult, JsString, JsValue, NativeFunction, Source as Code,
    error::EngineError, object::builtins::JsFunction,
};
use std::sync::Arc;
fn entry(context: &mut Context) -> JsResult<JsFunction> {
    context
        .global_object()
        .get(JsString::from(ENTRY_POINT), context)?
        .as_object()
        .and_then(JsFunction::from_object)
        .ok_or_else(|| JsError::from_opaque(JsValue::undefined()))
}

/// A loaded script.
pub(super) struct Program {
    pub(super) context: Context,
    places: place::Places,
}

/// Keep engine execution limits distinct from shortages reported by host functions.
pub(super) fn load(text: &str) -> std::result::Result<Program, ScriptFailure> {
    NAMES.with_borrow_mut(Names::forget_doubts);
    let mut context = engine().map_err(|_| ScriptFailure::Engine)?;
    let places = place::Places::of(&context);
    let parsed = boa_engine::Script::parse(place::source(text), None, &mut context);
    let is_script = parsed.is_ok();
    let loaded = parsed
        .and_then(|script| script.evaluate(&mut context))
        .and_then(|_| entry(&mut context));
    let Err(error) = loaded else {
        return Ok(Program { context, places });
    };
    let (late, short) = BUDGET.with_borrow(|budget| {
        let budget = budget.as_ref();
        budget.map_or((false, false), |b| (b.late.get(), !b.short.is_empty()))
    });
    if late {
        return Err(ScriptFailure::LoadTimeout);
    }
    if let Some(Refused::Short(cause)) = Refused::of(&error) {
        return Err(ScriptFailure::Shortage(cause));
    }
    let engine = of_engine(&error);
    // What a host function throws can be caught, and lead to another failure further on, also to
    // a loop without an end. That of the engine itself is none of the script's.
    if short && !matches!(engine, Some(ScriptFailure::Engine)) {
        return Err(ScriptFailure::Inconclusive);
    }
    Err(engine.unwrap_or_else(|| ScriptFailure::DoesNotLoad {
        at: if is_script {
            places.of_error(error, &mut context)
        } else {
            place::of_syntax(text)
        },
    }))
}

/// `None` if the script failed and the engine did not.
fn of_engine(error: &JsError) -> Option<ScriptFailure> {
    error.as_engine().map(|error| match error {
        EngineError::RuntimeLimit(_) => ScriptFailure::ExecutionLimit,
        _ => ScriptFailure::Engine,
    })
}

impl Program {
    /// Unlike a load, a call that fails is told apart by what ended it. It says nothing
    /// about later ones.
    pub(super) fn ask(
        &mut self,
        url: &str,
        host: &str,
    ) -> std::result::Result<String, ScriptFailure> {
        let context = &mut self.context;
        let args = [url, host].map(|s| JsValue::from(JsString::from(s)));
        let answer =
            entry(context).and_then(|entry| entry.call(&JsValue::undefined(), &args, context));
        match answer {
            // Browsers count anything else as a failure.
            Ok(answer) => answer
                .as_string()
                .map(|s| s.to_std_string_lossy())
                .ok_or(ScriptFailure::NotText),
            Err(error) => Err(of_engine(&error)
                .or_else(|| {
                    Refused::of(&error).map(|refused| match refused {
                        Refused::Late => ScriptFailure::NoAnswer,
                        Refused::Short(cause) => ScriptFailure::Shortage(cause),
                    })
                })
                // What a script throws can quote the URL, so it is not passed on. Where
                // it did is two numbers.
                .unwrap_or_else(|| ScriptFailure::Threw {
                    at: self.places.of_error(error, context),
                })),
        }
    }
}
/// All that a script finds there.
fn engine() -> JsResult<Context> {
    let dates = RUNTIME.with_borrow(|runtime| runtime.tuning.inputs.dates.as_ref().map(Arc::clone));
    let mut builder = Context::builder();
    if let Some(dates) = dates {
        let clock = std::rc::Rc::new(ScriptClock {
            monotonic: Default::default(),
            dates,
        });
        builder = builder.clock(std::rc::Rc::clone(&clock)).host_hooks(clock);
    }
    let mut context = builder.build()?;
    let vm_limits = context.runtime_limits_mut();
    vm_limits.set_loop_iteration_limit(limits::LOOP_ITERATIONS);
    vm_limits.set_recursion_limit(limits::RECURSION);
    for &(name, args, function) in FUNCTIONS {
        context.register_global_builtin_callable(
            JsString::from(name),
            args,
            // Every host function passes here. The budget is let go before the
            // function runs, which can use it and call another one.
            NativeFunction::from_copy_closure(move |this, args, context| {
                spend(|_| Some(())).map_err(|refused| refused.thrown(context))?;
                function(this, args, context)
            }),
        )?;
    }
    context.eval(Code::from_bytes(PRELUDE))?;
    Ok(context)
}
