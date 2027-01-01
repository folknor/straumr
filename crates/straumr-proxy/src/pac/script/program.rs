//! Portable PAC interpreter. The source language is a subset of JavaScript.
//! No native object or allocator is exposed to the script.
use super::{
    BUDGET, ENTRY_POINT, EVALUATIONS, RUNTIME, Refused, functions, limits,
    names::{NAMES, Names, resolve},
    spend,
};
use crate::error::{ScriptFailure, ScriptPosition};
use memory::{Heap, List, Text};
use objects::Objects;
use parser::{END, Id, Node, Op};
mod builtins;
mod dates;
mod exercise;
pub(super) mod host;
mod memory;
mod objects;
mod parser;

#[derive(Clone)]
enum Value {
    Undefined,
    Null,
    Bool(bool),
    Num(f64),
    Str(Text),
    Object(Id),
    Function(Id, Id),
    Native(&'static str),
    Date(i64),
    Class(u128),
    Getter(Id, Id),
    Error(ScriptPosition),
    Host(u64, Refused),
    Symbol,
}
impl Value {
    fn truth(&self) -> bool {
        match self {
            Self::Undefined | Self::Null => false,
            Self::Bool(b) => *b,
            Self::Num(n) => !n.is_nan() && *n != 0.,
            Self::Str(s) => !s.is_empty(),
            _ => true,
        }
    }
    fn number(&self) -> f64 {
        match self {
            Self::Num(n) => *n,
            Self::Null => 0.,
            Self::Bool(b) => f64::from(*b),
            Self::Str(s) => functions::js_number(s).unwrap_or(f64::NAN),
            _ => f64::NAN,
        }
    }
    fn equal(&self, rhs: &Self) -> bool {
        match (self, rhs) {
            (Self::Undefined, Self::Undefined) | (Self::Null, Self::Null) => true,
            (Self::Num(a), Self::Num(b)) => a.partial_cmp(b) == Some(std::cmp::Ordering::Equal),
            (Self::Bool(a), Self::Bool(b)) => a == b,
            (Self::Str(a), Self::Str(b)) => **a == **b,
            (Self::Object(a), Self::Object(b)) => a == b,
            (Self::Function(a, x), Self::Function(b, y)) => a == b && x == y,
            (Self::Native(a), Self::Native(b)) => a == b,
            _ => false,
        }
    }
}
enum Fault {
    Limit,
    Late,
    Syntax(Option<ScriptPosition>),
    Throw(Value, Option<ScriptPosition>),
    Return(Value),
    Break,
}
type Run<T> = Result<T, Fault>;
fn error(at: ScriptPosition) -> Fault {
    Fault::Throw(Value::Error(at), Some(at))
}
impl From<Refused> for Fault {
    fn from(r: Refused) -> Self {
        Self::Throw(Value::Host(EVALUATIONS.get(), r), None)
    }
}
impl Fault {
    fn failure(self, loading: bool) -> ScriptFailure {
        let (late, short) = BUDGET.with_borrow(|b| {
            b.as_ref()
                .map_or((false, false), |b| (b.late.get(), !b.short.is_empty()))
        });
        if matches!(self, Self::Late) {
            return if loading {
                ScriptFailure::LoadTimeout
            } else {
                ScriptFailure::NoAnswer
            };
        }
        if loading && late {
            return ScriptFailure::LoadTimeout;
        }
        if let Self::Throw(Value::Host(epoch, r), _) = &self
            && *epoch == EVALUATIONS.get()
        {
            return match r {
                Refused::Late => ScriptFailure::NoAnswer,
                Refused::Short(c) => ScriptFailure::Shortage(*c),
            };
        }
        if loading && short {
            return ScriptFailure::Inconclusive;
        }
        let at = match self {
            Self::Limit => return ScriptFailure::ExecutionLimit,
            Self::Syntax(at) | Self::Throw(_, at) => at,
            _ => None,
        };
        if loading {
            ScriptFailure::DoesNotLoad { at }
        } else {
            ScriptFailure::Threw { at }
        }
    }
}
pub(super) struct Program {
    heap: Heap,
    nodes: List<Node>,
    objects: Objects,
    scope: Id,
    depth: usize,
    steps: u64,
    frame: ScriptPosition,
}
pub(super) fn load(text: &str) -> Result<Program, ScriptFailure> {
    bounded(text, limits::HEAP_BYTES)
}
pub(super) fn bounded(text: &str, bytes: usize) -> Result<Program, ScriptFailure> {
    NAMES.with_borrow_mut(Names::forget_doubts);
    Program::start(text, Heap::new(bytes), limits::STEPS).map_err(|e| e.failure(true))
}
impl Program {
    fn start(text: &str, heap: Heap, steps: u64) -> Run<Self> {
        let (nodes, body) = parser::parse(text, &heap)?;
        let mut objects = Objects::new();
        let scope = objects.alloc(&heap)?;
        let mut p = Self {
            heap,
            nodes,
            objects,
            scope,
            steps,
            depth: 0,
            frame: ScriptPosition { line: 1, column: 1 },
        };
        p.put(0, Text::Static("globalThis"), Value::Object(0))?;
        p.sequence(body)?;
        p.entry()?;
        p.objects.collect();
        Ok(p)
    }
    fn entry(&self) -> Run<Value> {
        match self.objects.slots[0].get(ENTRY_POINT) {
            Some(f @ Value::Function(..)) => Ok(f.clone()),
            _ => Err(Fault::Syntax(None)),
        }
    }
    pub(super) fn ask(&mut self, url: &str, host: &str) -> Result<String, ScriptFailure> {
        self.ask_with_steps(url, host, limits::STEPS)
    }
    fn ask_with_steps(
        &mut self,
        url: &str,
        host: &str,
        steps: u64,
    ) -> Result<String, ScriptFailure> {
        self.steps = steps;
        let result = self.question(url, host).map_err(|e| e.failure(false));
        self.objects.collect();
        let Value::Str(s) = result? else {
            return Err(ScriptFailure::NotText);
        };
        if s.encode_utf16().count() > limits::ANSWER_UNITS {
            return Err(ScriptFailure::ExecutionLimit);
        }
        let _answer = self.heap.reserve(s.len()).map_err(|e| e.failure(false))?;
        Ok(s.to_string())
    }
    fn question(&mut self, url: &str, host: &str) -> Run<Value> {
        let args = [
            Value::Str(self.heap.text(url)?),
            Value::Str(self.heap.text(host)?),
        ];
        self.call(&self.entry()?, &args, self.frame, false)
    }
    fn tick(&mut self) -> Run<()> {
        self.steps = self.steps.checked_sub(1).ok_or(Fault::Limit)?;
        // The caller can already have stopped waiting. Check periodically
        // even in a loop that never calls a host function.
        if self.steps.is_multiple_of(256)
            && BUDGET.with_borrow(|b| b.as_ref().is_some_and(|b| b.deadline.expired()))
        {
            return Err(Fault::Late);
        }
        Ok(())
    }
    fn alloc(&mut self) -> Run<Id> {
        self.objects.alloc(&self.heap)
    }
    fn put(&mut self, id: Id, name: Text, v: Value) -> Run<()> {
        self.objects.slots[id].put(&self.heap, name, v)
    }
    fn owner(&self, name: &str) -> Option<Id> {
        let mut id = self.scope;
        while id != END {
            let obj = &self.objects.slots[id];
            if obj.get(name).is_some() {
                return Some(id);
            }
            id = obj.parent;
        }
        None
    }
    fn lookup(&self, name: &str) -> Run<Value> {
        if let Some(id) = self.owner(name) {
            return Ok(self.objects.slots[id].get(name).expect("binding").clone());
        }
        match name {
            "undefined" => Ok(Value::Undefined),
            "this" => Ok(Value::Object(0)),
            "NaN" => Ok(Value::Num(f64::NAN)),
            _ => builtins::native(name)
                .map(Value::Native)
                .ok_or_else(|| error(self.frame)),
        }
    }
    fn sequence(&mut self, mut id: Id) -> Run<()> {
        let mut decl = id;
        while decl != END {
            if let Op::Function(Some(name), _, _) = &self.nodes[decl].op {
                self.put(self.scope, name.clone(), Value::Function(decl, self.scope))?;
            }
            decl = self.nodes[decl].next;
        }
        while id != END {
            self.eval(id)?;
            id = self.nodes[id].next;
        }
        Ok(())
    }
    fn eval(&mut self, id: Id) -> Run<Value> {
        if id == END {
            return Ok(Value::Undefined);
        }
        self.tick()?;
        if self.depth >= limits::RECURSION {
            return Err(Fault::Limit);
        }
        self.depth += 1;
        let v = self.execute(id);
        self.depth -= 1;
        v
    }
    fn execute(&mut self, id: Id) -> Run<Value> {
        let at = self.nodes[id].at;
        match self.nodes[id].op.clone() {
            Op::Literal(value) => return Ok(value),
            Op::Name(name) => return self.lookup(&name),
            Op::Function(..) => return Ok(Value::Function(id, self.scope)),
            Op::Block(first) => self.sequence(first)?,
            Op::Var(name, expr) => {
                if expr != END || self.objects.slots[self.scope].get(&name).is_none() {
                    let value = self.eval(expr)?;
                    self.put(self.scope, name, value)?;
                }
            }
            Op::Return(expr) => return Err(Fault::Return(self.eval(expr)?)),
            Op::Break => return Err(Fault::Break),
            Op::Throw(expr) => {
                let value = self.eval(expr)?;
                let pos = match &value {
                    Value::Error(at) => Some(*at),
                    Value::Object(_) | Value::Symbol => None,
                    Value::Str(s) if s.len() > limits::THROWN_TEXT => None,
                    _ => Some(at),
                };
                return Err(Fault::Throw(value, pos));
            }
            Op::If(test, yes, no) | Op::Conditional(test, yes, no) => {
                let branch = if self.eval(test)?.truth() { yes } else { no };
                return self.eval(branch);
            }
            Op::Loop(init, test, step, body, mut first) => {
                self.sequence(init)?;
                while first || test == END || self.eval(test)?.truth() {
                    first = false;
                    match self.eval(body) {
                        Err(Fault::Break) => break,
                        other => {
                            other?;
                        }
                    }
                    self.eval(step)?;
                }
            }
            Op::Switch(test, mut cases) => {
                let key = self.eval(test)?;
                let mut selected = END;
                while cases != END {
                    let Op::Case(c, _) = self.nodes[cases].op else {
                        unreachable!()
                    };
                    if c == END {
                        selected = cases;
                    } else if key.equal(&self.eval(c)?) {
                        selected = cases;
                        break;
                    }
                    cases = self.nodes[cases].next;
                }
                while selected != END {
                    let Op::Case(_, body) = self.nodes[selected].op else {
                        unreachable!()
                    };
                    match self.sequence(body) {
                        Err(Fault::Break) => break,
                        other => other?,
                    }
                    selected = self.nodes[selected].next;
                }
            }
            Op::Try(body, name, handler, finally) => {
                let mut result = self.sequence(body);
                if let (Err(Fault::Throw(v, _)), Some(name)) = (&result, name) {
                    let env = self.alloc()?;
                    self.objects.slots[env].parent = self.scope;
                    self.put(env, name, v.clone())?;
                    let saved = std::mem::replace(&mut self.scope, env);
                    result = self.sequence(handler);
                    self.scope = saved;
                }
                if !matches!(result, Err(Fault::Limit | Fault::Late)) {
                    self.sequence(finally)?;
                }
                result?;
            }
            Op::Array(mut item) | Op::Object(mut item) => {
                let obj = self.alloc()?;
                if matches!(self.nodes[id].op, Op::Array(_)) {
                    self.objects.slots[obj].array = Some(0);
                }
                while item != END {
                    let (key, value) = if let Op::Field(k, v) = &self.nodes[item].op {
                        (k.clone(), *v)
                    } else {
                        (self.index(self.objects.slots[obj].fields.len())?, item)
                    };
                    let v = self.eval(value)?;
                    self.objects.slots[obj].fields.push(&self.heap, (key, v))?;
                    item = self.nodes[item].next;
                }
                let record = &mut self.objects.slots[obj];
                if record.array.is_some() {
                    record.array = Some(record.fields.len());
                }
                return Ok(Value::Object(obj));
            }
            Op::Member(base, key) => {
                let (v, k) = self.member(base, key)?;
                return self.property(&v, &k, at);
            }
            Op::Call(callee, args, new) => return self.invoke(callee, args, new, at),
            Op::Unary(op, arg) => return self.unary(op, arg, at),
            Op::Binary(op, a, b) => return self.binary(op, a, b, at),
            Op::Field(..) | Op::Case(..) => unreachable!(),
        }
        Ok(Value::Undefined)
    }
    fn member(&mut self, base: Id, key: Id) -> Run<(Value, Text)> {
        let object = self.eval(base)?;
        let k = self.eval(key)?;
        Ok((object, self.string(&k, self.nodes[key].at)?))
    }
    fn location(&mut self, id: Id, at: ScriptPosition) -> Run<(Id, Text)> {
        match self.nodes[id].op.clone() {
            Op::Name(name) => Ok((self.owner(&name).unwrap_or(0), name)),
            Op::Member(base, key) => {
                let (v, k) = self.member(base, key)?;
                match v {
                    Value::Object(id) => Ok((id, k)),
                    Value::Native(n) => Ok((self.namespace(n)?, k)),
                    Value::Error(_) => Ok((self.alloc()?, k)),
                    _ => Err(error(at)),
                }
            }
            _ => Err(error(at)),
        }
    }
    fn unary(&mut self, op: &str, arg: Id, at: ScriptPosition) -> Run<Value> {
        if matches!(op, "++" | "--" | "post++" | "post--") {
            let (id, key) = self.location(arg, at)?;
            let old = self.objects.slots[id]
                .get(&key)
                .ok_or_else(|| error(at))?
                .number();
            let new = old + if op.ends_with("++") { 1. } else { -1. };
            self.put(id, key, Value::Num(new))?;
            return Ok(Value::Num(if op.starts_with("post") { old } else { new }));
        }
        let v = self.eval(arg)?;
        Ok(match op {
            "!" => Value::Bool(!v.truth()),
            "-" => Value::Num(-v.number()),
            "+" => Value::Num(v.number()),
            _ => Value::Str(Text::Static(match v {
                Value::Bool(_) => "boolean",
                Value::Undefined => "undefined",
                Value::Num(_) => "number",
                Value::Str(_) => "string",
                Value::Function(..) | Value::Native(_) => "function",
                Value::Symbol => "symbol",
                _ => "object",
            })),
        })
    }
    fn binary(&mut self, op: &str, a: Id, b: Id, at: ScriptPosition) -> Run<Value> {
        if matches!(op, "=" | "+=" | "-=") {
            let (id, key) = self.location(a, at)?;
            let old = self.objects.slots[id]
                .get(&key)
                .cloned()
                .unwrap_or(Value::Undefined);
            let rhs = self.eval(b)?;
            let value = if op == "=" {
                rhs
            } else {
                self.combine(&op[..1], &old, &rhs, at)?
            };
            self.put(id, key, value.clone())?;
            return Ok(value);
        }
        let x = self.eval(a)?;
        if matches!(op, "||" | "&&") {
            return if x.truth() == (op == "||") {
                Ok(x)
            } else {
                self.eval(b)
            };
        }
        let y = self.eval(b)?;
        self.combine(op, &x, &y, at)
    }
    fn combine(&mut self, op: &str, x: &Value, y: &Value, at: ScriptPosition) -> Run<Value> {
        use Value::{Bool, Num, Str};
        let (a, b) = (x.number(), y.number());
        let order = match (x, y) {
            (Str(x), Str(y)) => x.as_bytes().partial_cmp(y.as_bytes()),
            _ => a.partial_cmp(&b),
        };
        Ok(match op {
            "+" if matches!(x, Str(_)) || matches!(y, Str(_)) => {
                let a = self.string(x, at)?;
                let b = self.string(y, at)?;
                Str(self.heap.build(a.len() + b.len(), |s| {
                    s.push_str(&a);
                    s.push_str(&b);
                })?)
            }
            "+" => Num(a + b),
            "-" => Num(a - b),
            "*" => Num(a * b),
            "/" => Num(a / b),
            "%" => Num(a % b),
            "<" => Bool(order.is_some_and(std::cmp::Ordering::is_lt)),
            ">" => Bool(order.is_some_and(std::cmp::Ordering::is_gt)),
            "<=" => Bool(order.is_some_and(std::cmp::Ordering::is_le)),
            ">=" => Bool(order.is_some_and(std::cmp::Ordering::is_ge)),
            _ => {
                let loose = op.len() == 2;
                let equal = x.equal(y)
                    || loose
                        && (matches!(
                            (x, y),
                            (Value::Null, Value::Undefined) | (Value::Undefined, Value::Null)
                        ) || std::mem::discriminant(x) != std::mem::discriminant(y)
                            && matches!(x, Num(_) | Str(_) | Bool(_))
                            && matches!(y, Num(_) | Str(_) | Bool(_))
                            && a.partial_cmp(&b) == Some(std::cmp::Ordering::Equal));
                Bool(equal != op.starts_with('!'))
            }
        })
    }
    fn invoke(&mut self, callee: Id, mut args: Id, new: bool, at: ScriptPosition) -> Run<Value> {
        let mut receiver = None;
        let function = if let Op::Member(base, key) = self.nodes[callee].op {
            let (v, k) = self.member(base, key)?;
            receiver = Some((v, k));
            None
        } else {
            Some(self.eval(callee)?)
        };
        let mut values = List::default();
        while args != END {
            let v = self.eval(args)?;
            values.push(&self.heap, v)?;
            args = self.nodes[args].next;
        }
        if let Some((v, k)) = receiver {
            return self.method(&v, &k, &values, at);
        }
        self.call(&function.expect("plain call"), &values, at, new)
    }
    fn call(&mut self, f: &Value, args: &[Value], at: ScriptPosition, new: bool) -> Run<Value> {
        self.tick()?;
        if self.depth >= limits::RECURSION {
            return Err(Fault::Limit);
        }
        self.depth += 1;
        let result = match f {
            Value::Native(n) => self.builtin(n, args, at, new),
            Value::Function(id, parent) => self.apply(*id, *parent, args),
            _ => Err(error(at)),
        };
        self.depth -= 1;
        result
    }
    fn apply(&mut self, id: Id, parent: Id, args: &[Value]) -> Run<Value> {
        let Op::Function(name, mut params, body) = self.nodes[id].op.clone() else {
            unreachable!()
        };
        let env = self.alloc()?;
        self.objects.slots[env].parent = parent;
        if let Some(name) = name {
            self.put(env, name, Value::Function(id, parent))?;
        }
        let mut i = 0;
        while params != END {
            let Op::Name(key) = &self.nodes[params].op else {
                unreachable!()
            };
            self.put(
                env,
                key.clone(),
                args.get(i).cloned().unwrap_or(Value::Undefined),
            )?;
            params = self.nodes[params].next;
            i += 1;
        }
        let scope = std::mem::replace(&mut self.scope, env);
        let frame = std::mem::replace(&mut self.frame, self.nodes[id].at);
        let result = self.sequence(body);
        self.scope = scope;
        self.frame = frame;
        match result {
            Ok(()) => Ok(Value::Undefined),
            Err(Fault::Return(v)) => Ok(v),
            Err(e) => Err(e),
        }
    }
}
