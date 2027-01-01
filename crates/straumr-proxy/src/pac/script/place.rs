//! Where in a script something went wrong, as two numbers. The engine has the frames of an
//! exception only as text, next to what was thrown.
use super::{Code, Context, JsError, JsString, JsValue};
use crate::error::ScriptPosition;
use crate::tuning::pac::THROWN_TEXT;
use boa_engine::parser::{self, lexer};
use std::path::Path;

/// The name of the script among the sources of the engine. Its own functions, the
/// prelude's and those of `eval` have none or another one.
const SCRIPT: &str = "pac";

pub(super) fn source(text: &str) -> Code<'_, parser::source::UTF8Input<&[u8]>> {
    Code::from_bytes(text).with_path(Path::new(SCRIPT))
}

/// Finds the place of an exception.
pub(super) struct Places {
    /// The getter of `Error.prototype.stack`, which gives the frames and nothing else.
    /// Taken before the script could put another one there.
    stack: Option<JsValue>,
}

impl Places {
    pub(super) fn of(context: &Context) -> Self {
        let error = context.intrinsics().constructors().error().prototype();
        let error = error.borrow();
        let stack = error.properties().get(&JsString::from("stack").into());
        Self {
            stack: stack.and_then(|property| property.get().cloned()),
        }
    }

    pub(super) fn of_error(&self, error: JsError, context: &mut Context) -> Option<ScriptPosition> {
        let thrown = error.as_opaque().filter(|thrown| !thrown.is_object());
        if let Some(thrown) = thrown {
            let short = thrown
                .as_string()
                .is_none_or(|text| text.len() <= THROWN_TEXT);
            if !short || thrown.is_symbol() || thrown.is_bigint() {
                return None;
            }
            // The frames follow what was thrown, which can look like one.
            let whole = error.to_string();
            return innermost(whole.strip_prefix(&thrown.display().to_string())?);
        }
        // An object is never rendered. That goes through all that it refers to, over and
        // over where that is shared. One that is no `Error` has no frames here.
        let thrown = error.into_opaque(context).ok()?;
        let frames = self
            .stack
            .as_ref()?
            .as_callable()?
            .call(&thrown, &[], context)
            .ok()?;
        innermost(&frames.as_string()?.to_std_string_lossy())
    }
}

/// Of the first frame in the script. Without a place in it the next one, which called it,
/// would be another statement.
fn innermost(frames: &str) -> Option<ScriptPosition> {
    let place = |line: &str| {
        let (_, at) = line.strip_suffix(')')?.rsplit_once(" (")?;
        at.strip_prefix(SCRIPT)?
            .strip_prefix(':')
            .map(str::to_owned)
    };
    let at = frames.lines().find_map(place)?;
    let (line, column) = at.split_once(':')?;
    let number = |text: &str| text.parse().ok().filter(|number| *number > 0);
    Some(ScriptPosition {
        line: number(line)?,
        column: number(column)?,
    })
}

/// Of what is no JavaScript. The engine turns the parser's error into a text, so the
/// parser is asked once more.
pub(super) fn of_syntax(text: &str) -> Option<ScriptPosition> {
    use boa_engine::{ast::scope::Scope, interner::Interner};
    let parsed = parser::Parser::new(source(text))
        .parse_script(&Scope::new_global(), &mut Interner::default());
    let at = match parsed.err()? {
        parser::Error::Expected { span, .. } | parser::Error::Unexpected { span, .. } => {
            span.start()
        }
        parser::Error::General { position, .. } => position,
        parser::Error::Lex {
            err: lexer::error::Error::Syntax(_, position),
        } => position,
        parser::Error::Lex { .. }
        | parser::Error::AbruptEnd
        | parser::Error::ScopeAnalysis { .. } => return None,
    };
    Some(ScriptPosition {
        line: at.line_number(),
        column: at.column_number(),
    })
}

#[cfg(test)]
mod tests {
    use super::super::{PacScript, ask_once};
    use crate::{LookupError as Error, ScriptFailure};
    use std::time::Duration;

    /// Line and column of the exception, `None` without them.
    fn call(text: &str) -> Option<(u32, u32)> {
        let Err(Error::Script(why)) = ask_once(text) else {
            panic!("no exception: {text}");
        };
        let ScriptFailure::Threw { at } = why else {
            panic!("{why:?}: {text}");
        };
        assert!(!format!("{why:?} {why}").contains("secret"));
        at.map(|at| (at.line, at.column))
    }
    fn body(body: &str) -> Option<(u32, u32)> {
        call(&format!(
            "function FindProxyForURL(url, host) {{\n{body}\n}}"
        ))
    }

    #[test]
    fn an_exception_has_a_place_and_no_text() {
        for (text, line) in [
            ("throw new Error('secret');", Some(2)),
            ("throw 'secret';", Some(2)),
            ("throw url;", Some(2)),
            ("\nthrow 5;", Some(3)),
            ("throw undefined;", Some(2)),
            // A name that is not defined is placed only at what the engine marks around
            // it, here the function.
            ("\n\nreturn missing;", Some(1)),
            ("return url.secret.length;", Some(2)),
            // Where it was made.
            ("var e = new Error('secret');\nthrow e;", Some(2)),
            ("try { null.x; } catch (e) {\nthrow e; }", Some(2)),
            // Of what is not the script's own, the place that called.
            ("\nreturn eval('\\n\\n\\n\\nmissing');", Some(3)),
            (
                "\n\nreturn dnsResolve({toString: null, valueOf: null});",
                Some(4),
            ),
            ("\nreturn [1].map(function () {\nthrow 1; });", Some(4)),
            // What was thrown looks like a frame, and is none.
            ("throw '\\n    at f (pac:77:7)';", Some(2)),
            (
                "var e = new Error('\\n    at f (pac:77:7)');\nthrow e;",
                Some(2),
            ),
            (
                "var e = new Error('x'); e.stack = '    at f (pac:77:7)';\nthrow e;",
                Some(2),
            ),
            // Not rendered.
            ("throw {secret: 1};", None),
            ("throw Symbol('secret');", None),
            ("throw 'x'.repeat(70000);", None),
            (
                "var a = [1]; for (var i = 0; i < 60; i++) a = {a: a, b: a};\nthrow a;",
                None,
            ),
        ] {
            let at = body(text);
            assert_eq!(at.map(|(line, _)| line), line, "{text}: {at:?}");
        }
        assert_eq!(body("var a;\n  a.b.c;"), Some((3, 5)));
        // The script does not get at the getter.
        let text = "Object.defineProperty(Error.prototype, 'stack', { get: function () {
            return '    at f (pac:77:7)'; } });\nfunction FindProxyForURL() { null.x; }";
        assert_eq!(call(text).map(|(line, _)| line), Some(3));
    }

    #[test]
    fn a_script_that_does_not_load_has_a_place_if_there_is_one() {
        for (text, line) in [
            ("var a = 1;\nvar b = ;", Some(2)),
            ("\n\nvar a = 1n2;", Some(3)),
            // The parser does not say where a text ends too early.
            ("\n\n'secret", None),
            ("function FindProxyForURL(u, h) {\n return 'DIRECT'", None),
            ("\nthrow new Error('secret');", Some(2)),
            // A runtime error of the same kind, and not one of this text.
            ("\n\neval('\\n\\n\\n\\n\\nvar b = ;');", Some(3)),
            ("var x = 1;", None),
        ] {
            let Err(Error::Script(why)) = PacScript::new(
                text,
                straumr_base::time::Timeout::After(Duration::from_secs(20)),
            ) else {
                panic!("it loads: {text}");
            };
            let ScriptFailure::DoesNotLoad { at } = why else {
                panic!("{why:?}: {text}");
            };
            assert_eq!(at.map(|at| at.line), line, "{text}");
            assert!(!why.to_string().contains("secret"));
        }
        let at = crate::ScriptPosition { line: 3, column: 9 };
        let shown = ScriptFailure::DoesNotLoad { at: Some(at) }.to_string();
        assert_eq!(shown, "the script does not load at line 3, column 9");
    }
}
