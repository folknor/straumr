//! Pratt parser. Flat storage also bounds destruction of long left-associative
//! expressions. Lists link siblings, never nesting a frame per argument or rule.
use super::{Fault, Heap, List, Run, Text, Value, limits};
use crate::error::ScriptPosition;

pub(super) type Id = usize;
pub(super) const END: Id = usize::MAX;
#[derive(Clone)]
pub(super) enum Op {
    Literal(Value),
    Name(Text),
    Function(Option<Text>, Id, Id),
    Block(Id),
    Var(Text, Id),
    Return(Id),
    Throw(Id),
    Break,
    If(Id, Id, Id),
    Loop(Id, Id, Id, Id, bool),
    Try(Id, Option<Text>, Id, Id),
    Switch(Id, Id),
    Case(Id, Id),
    Array(Id),
    Object(Id),
    Field(Text, Id),
    Member(Id, Id),
    Call(Id, Id, bool),
    Unary(&'static str, Id),
    Binary(&'static str, Id, Id),
    Conditional(Id, Id, Id),
}
pub(super) struct Node {
    pub op: Op,
    pub next: Id,
    pub at: ScriptPosition,
}
struct Parser<'a> {
    rest: &'a str,
    word: &'a str,
    at: ScriptPosition,
    cursor: ScriptPosition,
    heap: &'a Heap,
    nodes: List<Node>,
    depth: usize,
}
pub(super) fn parse(source: &str, heap: &Heap) -> Run<(List<Node>, Id)> {
    let start = ScriptPosition { line: 1, column: 1 };
    let mut p = Parser {
        rest: source,
        word: "",
        at: start,
        cursor: start,
        heap,
        nodes: List::default(),
        depth: 0,
    };
    p.advance()?;
    let root = p.statements()?;
    if !p.word.is_empty() {
        return Err(p.invalid());
    }
    Ok((p.nodes, root))
}
fn ident(b: u8) -> bool {
    b.is_ascii_alphabetic() || matches!(b, b'_' | b'$')
}
impl Parser<'_> {
    fn invalid(&self) -> Fault {
        Fault::Syntax((!self.word.is_empty()).then_some(self.at))
    }
    fn skip(&mut self, n: usize) {
        for c in self.rest[..n].chars() {
            if c == '\n' {
                self.cursor.line += 1;
                self.cursor.column = 1;
            } else {
                self.cursor.column += 1;
            }
        }
        self.rest = &self.rest[n..];
    }
    fn advance(&mut self) -> Run<()> {
        loop {
            let s = self.rest;
            let trimmed = s.trim_start_matches(|c: char| c.is_whitespace() || c == '\u{feff}');
            if trimmed.len() != s.len() {
                self.skip(s.len() - trimmed.len());
                continue;
            }
            if s.starts_with("//") {
                self.skip(
                    s.find(['\r', '\n', '\u{2028}', '\u{2029}'])
                        .unwrap_or(s.len()),
                );
                continue;
            }
            if let Some(comment) = s.strip_prefix("/*") {
                self.skip(comment.find("*/").ok_or(Fault::Syntax(None))? + 4);
                continue;
            }
            break;
        }
        self.at = self.cursor;
        let s = self.rest;
        let Some(&b) = s.as_bytes().first() else {
            self.word = "";
            return Ok(());
        };
        let n = if ident(b) {
            s.bytes()
                .take_while(|&x| ident(x) || x.is_ascii_digit())
                .count()
        } else if b.is_ascii_digit() {
            s.bytes()
                .take_while(|x| x.is_ascii_alphanumeric() || *x == b'.')
                .count()
        } else if matches!(b, b'\'' | b'"') {
            let mut chars = s.char_indices().skip(1);
            loop {
                match chars.next() {
                    Some((i, c)) if c == char::from(b) => break i + 1,
                    Some((_, '\\')) => {
                        chars.next();
                    }
                    None | Some((_, '\n' | '\r')) => return Err(Fault::Syntax(None)),
                    _ => {}
                }
            }
        } else if b == b'/' && s.starts_with("/^") {
            s[1..].find('/').ok_or(Fault::Syntax(None))? + 2
        } else {
            [
                "===", "!==", "==", "!=", "<=", ">=", "&&", "||", "++", "--", "+=", "-=",
            ]
            .into_iter()
            .find(|o| s.starts_with(o))
            .map_or_else(|| s.chars().next().expect("nonempty").len_utf8(), str::len)
        };
        self.word = &s[..n];
        self.skip(n);
        Ok(())
    }
    fn take(&mut self, w: &str) -> Run<bool> {
        let yes = self.word == w;
        if yes {
            self.advance()?;
        }
        Ok(yes)
    }
    fn need(&mut self, w: &str) -> Run<()> {
        if self.take(w)? {
            Ok(())
        } else {
            Err(self.invalid())
        }
    }
    fn name(&mut self) -> Run<Text> {
        if !self.word.bytes().next().is_some_and(ident) {
            return Err(self.invalid());
        }
        let s = self.heap.text(self.word)?;
        self.advance()?;
        Ok(s)
    }
    fn node(&mut self, at: ScriptPosition, op: Op) -> Run<Id> {
        self.nodes.push(self.heap, Node { at, op, next: END })
    }
    fn append(&mut self, list: &mut (Id, Id), id: Id) {
        if list.1 == END {
            list.0 = id;
        } else {
            self.nodes[list.1].next = id;
        }
        list.1 = id;
    }
    fn enter(&mut self) -> Run<()> {
        self.depth += 1;
        if self.depth > limits::RECURSION {
            Err(Fault::Limit)
        } else {
            Ok(())
        }
    }
    fn statements(&mut self) -> Run<Id> {
        let mut list = (END, END);
        while !matches!(self.word, "" | "}" | "case" | "default") {
            let id = self.statement()?;
            self.append(&mut list, id);
        }
        Ok(list.0)
    }
    fn block(&mut self) -> Run<Id> {
        self.need("{")?;
        let body = self.statements()?;
        self.need("}")?;
        Ok(body)
    }
    fn parens(&mut self) -> Run<Id> {
        self.need("(")?;
        let e = self.expr(0)?;
        self.need(")")?;
        Ok(e)
    }
    fn variables(&mut self) -> Run<Id> {
        let mut list = (END, END);
        loop {
            let at = self.at;
            let name = self.name()?;
            let value = if self.take("=")? { self.expr(0)? } else { END };
            let id = self.node(at, Op::Var(name, value))?;
            self.append(&mut list, id);
            if !self.take(",")? {
                return Ok(list.0);
            }
        }
    }
    fn statement(&mut self) -> Run<Id> {
        self.enter()?;
        let at = self.at;
        let mut semi = false;
        let op = match self.word {
            ";" => {
                self.advance()?;
                Op::Block(END)
            }
            "{" => Op::Block(self.block()?),
            "function" => {
                self.advance()?;
                let name = self.name()?;
                self.function(Some(name))?
            }
            "var" => {
                self.advance()?;
                semi = true;
                Op::Block(self.variables()?)
            }
            "return" | "throw" | "break" => {
                let w = self.word;
                self.advance()?;
                semi = true;
                match w {
                    "break" => Op::Break,
                    "throw" => {
                        if self.at.line != at.line {
                            return Err(self.invalid());
                        }
                        Op::Throw(self.expr(0)?)
                    }
                    _ => Op::Return(
                        if self.at.line != at.line || matches!(self.word, ";" | "}" | "") {
                            END
                        } else {
                            self.expr(0)?
                        },
                    ),
                }
            }
            "if" => {
                self.advance()?;
                let test = self.parens()?;
                let yes = self.statement()?;
                Op::If(
                    test,
                    yes,
                    if self.take("else")? {
                        self.statement()?
                    } else {
                        END
                    },
                )
            }
            "while" => {
                self.advance()?;
                Op::Loop(END, self.parens()?, END, self.statement()?, false)
            }
            "do" => {
                self.advance()?;
                let body = self.statement()?;
                self.need("while")?;
                semi = true;
                Op::Loop(END, self.parens()?, END, body, true)
            }
            "for" => {
                self.advance()?;
                self.need("(")?;
                let init = if self.take("var")? {
                    self.variables()?
                } else if self.word == ";" {
                    END
                } else {
                    self.expr(0)?
                };
                self.need(";")?;
                let test = if self.word == ";" { END } else { self.expr(0)? };
                self.need(";")?;
                let step = if self.word == ")" { END } else { self.expr(0)? };
                self.need(")")?;
                Op::Loop(init, test, step, self.statement()?, false)
            }
            "try" => {
                self.advance()?;
                let body = self.block()?;
                let (name, handler) = if self.take("catch")? {
                    self.need("(")?;
                    let n = self.name()?;
                    self.need(")")?;
                    (Some(n), self.block()?)
                } else {
                    (None, END)
                };
                let finally = if self.take("finally")? {
                    self.block()?
                } else if name.is_some() {
                    END
                } else {
                    return Err(self.invalid());
                };
                Op::Try(body, name, handler, finally)
            }
            "switch" => {
                self.advance()?;
                let test = self.parens()?;
                self.need("{")?;
                let mut cases = (END, END);
                while !self.take("}")? {
                    let test = if self.take("case")? {
                        self.expr(0)?
                    } else {
                        self.need("default")?;
                        END
                    };
                    self.need(":")?;
                    let body = self.statements()?;
                    let id = self.node(at, Op::Case(test, body))?;
                    self.append(&mut cases, id);
                }
                Op::Switch(test, cases.0)
            }
            _ => {
                let id = self.expr(0)?;
                self.terminate()?;
                self.depth -= 1;
                return self.node(at, Op::Block(id));
            }
        };
        if semi {
            self.terminate()?;
        }
        self.depth -= 1;
        self.node(at, op)
    }
    fn terminate(&mut self) -> Run<()> {
        if matches!(self.word, "}" | "") || self.take(";")? {
            Ok(())
        } else {
            Err(self.invalid())
        }
    }
    fn function(&mut self, name: Option<Text>) -> Run<Op> {
        self.need("(")?;
        let params = self.list(")", true)?;
        Ok(Op::Function(name, params, self.block()?))
    }
    fn list(&mut self, end: &str, params: bool) -> Run<Id> {
        let mut list = (END, END);
        while !self.take(end)? {
            let at = self.at;
            let id = if params {
                let n = self.name()?;
                self.node(at, Op::Name(n))?
            } else {
                self.expr(0)?
            };
            self.append(&mut list, id);
            if !self.take(",")? {
                self.need(end)?;
                break;
            }
        }
        Ok(list.0)
    }
    fn quoted(&mut self) -> Run<Text> {
        let raw = &self.word[1..self.word.len() - 1];
        self.advance()?;
        if !raw.contains('\\') {
            return self.heap.text(raw);
        }
        let mut valid = true;
        let s = self.heap.build(raw.len(), |out| {
            let mut chars = raw.chars();
            while let Some(c) = chars.next() {
                if c != '\\' {
                    out.push(c);
                    continue;
                }
                match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some(c @ ('u' | 'x')) => {
                        let mut code = 0;
                        for _ in 0..if c == 'u' { 4 } else { 2 } {
                            let Some(n) = chars.next().and_then(|c| c.to_digit(16)) else {
                                valid = false;
                                return;
                            };
                            code = code * 16 + n;
                        }
                        let Some(c) = char::from_u32(code) else {
                            valid = false;
                            return;
                        };
                        out.push(c);
                    }
                    Some(c @ ('\'' | '"' | '\\' | '/')) => out.push(c),
                    _ => {
                        valid = false;
                        return;
                    }
                }
            }
        })?;
        if valid { Ok(s) } else { Err(self.invalid()) }
    }
    fn key(&mut self) -> Run<Text> {
        if self.word.starts_with(['\'', '"']) {
            self.quoted()
        } else {
            self.name()
        }
    }
    fn atom(&mut self) -> Run<Id> {
        let at = self.at;
        let w = self.word;
        let op = match w {
            "(" => return self.parens(),
            "[" => {
                self.advance()?;
                Op::Array(self.list("]", false)?)
            }
            "{" => {
                self.advance()?;
                let mut fields = (END, END);
                while !self.take("}")? {
                    let name = self.key()?;
                    self.need(":")?;
                    let value = self.expr(0)?;
                    let id = self.node(at, Op::Field(name, value))?;
                    self.append(&mut fields, id);
                    if !self.take(",")? {
                        self.need("}")?;
                        break;
                    }
                }
                Op::Object(fields.0)
            }
            "function" => {
                self.advance()?;
                let name = if self.word == "(" {
                    None
                } else {
                    Some(self.name()?)
                };
                let f = self.function(name)?;
                return self.node(at, f);
            }
            "!" | "-" | "+" | "++" | "--" | "typeof" => {
                let op = ["!", "-", "+", "++", "--", "typeof"]
                    .into_iter()
                    .find(|&x| x == w)
                    .expect("prefix");
                self.advance()?;
                Op::Unary(op, self.expr(9)?)
            }
            "true" | "false" | "null" => {
                self.advance()?;
                Op::Literal(if w == "null" {
                    Value::Null
                } else {
                    Value::Bool(w == "true")
                })
            }
            _ if w.starts_with(['\'', '"']) => Op::Literal(Value::Str(self.quoted()?)),
            _ if w.starts_with("/^") => {
                let class = w
                    .strip_prefix("/^[")
                    .and_then(|s| s.strip_suffix("]+$/"))
                    .ok_or_else(|| self.invalid())?;
                if !class.is_ascii() || class.is_empty() || class.contains(['\\', '^', ']']) {
                    return Err(self.invalid());
                }
                // An anchored, nonempty run of a positive ASCII class.
                // Compile once so each byte of the target takes one test.
                let mut pattern = 0u128;
                let mut rest = class.as_bytes();
                while let Some((&first, tail)) = rest.split_first() {
                    let last = if let [b'-', last, after @ ..] = tail {
                        rest = after;
                        *last
                    } else {
                        rest = tail;
                        first
                    };
                    if last < first {
                        return Err(self.invalid());
                    }
                    for byte in first..=last {
                        pattern |= 1u128 << byte;
                    }
                }
                self.advance()?;
                Op::Literal(Value::Class(pattern))
            }
            _ if w.as_bytes().first().is_some_and(u8::is_ascii_digit) => {
                let n = w.parse().map_err(|_| self.invalid())?;
                self.advance()?;
                Op::Literal(Value::Num(n))
            }
            _ => Op::Name(self.name()?),
        };
        self.node(at, op)
    }
    fn expr(&mut self, min: u8) -> Run<Id> {
        self.enter()?;
        let mut new = self.take("new")?;
        let mut left = self.atom()?;
        loop {
            let at = self.at;
            let op = match self.word {
                "." => {
                    self.advance()?;
                    let pos = self.at;
                    let key = self.name()?;
                    let id = self.node(pos, Op::Literal(Value::Str(key)))?;
                    left = self.node(pos, Op::Member(left, id))?;
                    continue;
                }
                "[" => {
                    self.advance()?;
                    let key = self.expr(0)?;
                    self.need("]")?;
                    Op::Member(left, key)
                }
                "(" => {
                    self.advance()?;
                    let args = self.list(")", false)?;
                    Op::Call(left, args, std::mem::take(&mut new))
                }
                "++" | "--" => {
                    let add = self.word == "++";
                    self.advance()?;
                    Op::Unary(if add { "post++" } else { "post--" }, left)
                }
                "?" if min <= 2 => {
                    self.advance()?;
                    let yes = self.expr(0)?;
                    self.need(":")?;
                    Op::Conditional(left, yes, self.expr(0)?)
                }
                _ => {
                    let Some((op, prec)) = [
                        ("=", 1),
                        ("+=", 1),
                        ("-=", 1),
                        ("||", 3),
                        ("&&", 4),
                        ("==", 5),
                        ("!=", 5),
                        ("===", 5),
                        ("!==", 5),
                        ("<", 6),
                        (">", 6),
                        ("<=", 6),
                        (">=", 6),
                        ("+", 7),
                        ("-", 7),
                        ("*", 8),
                        ("/", 8),
                        ("%", 8),
                    ]
                    .into_iter()
                    .find(|&(op, _)| op == self.word) else {
                        break;
                    };
                    if prec < min {
                        break;
                    }
                    self.advance()?;
                    Op::Binary(op, left, self.expr(if prec == 1 { 1 } else { prec + 1 })?)
                }
            };
            left = self.node(at, op)?;
        }
        if new {
            return Err(self.invalid());
        }
        self.depth -= 1;
        Ok(left)
    }
}
