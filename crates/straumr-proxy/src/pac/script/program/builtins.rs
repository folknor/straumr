//! Intrinsics of the PAC language. Host calls use their own entry points,
//! independent of changes to the script's global object.
use super::{
    Fault, Id, List, Program, Run, ScriptPosition, Text, Value, dates, error, host::FUNCTIONS,
    limits,
};
use Value::{Bool, Native, Num, Object, Str, Undefined};
use std::fmt::Write;

pub(super) fn native(name: &str) -> Option<&'static str> {
    FUNCTIONS
        .iter()
        .map(|p| p.0)
        .chain([
            "String",
            "Number",
            "Object",
            "Array",
            "ArrayBuffer",
            "Date",
            "Error",
            "Symbol",
            "Promise",
            "JSON",
            "Reflect",
            "Function",
            "Proxy",
            "eval",
            "parseInt",
            "isNaN",
        ])
        .find(|&n| n == name)
}
fn first(args: &[Value]) -> &Value {
    args.first().unwrap_or(&Undefined)
}
fn integer(n: f64, at: ScriptPosition) -> Run<usize> {
    if !(0.0..=f64::from(u32::MAX)).contains(&n) {
        return Err(error(at));
    }
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "bounded nonnegative JS size above"
    )]
    Ok(n as usize)
}
impl Program {
    pub(super) fn index(&self, i: usize) -> Run<Text> {
        self.heap.build(20, |s| write!(s, "{i}").expect("string"))
    }
    pub(super) fn string(&mut self, v: &Value, at: ScriptPosition) -> Run<Text> {
        Ok(match v {
            Str(s) => s.clone(),
            Undefined => Text::Static("undefined"),
            Value::Null => Text::Static("null"),
            Bool(b) => Text::Static(if *b { "true" } else { "false" }),
            Num(n) => self
                .heap
                .build(340, |s| write!(s, "{n}").expect("string"))?,
            Object(id) => {
                if let Some(method) = self.objects.slots[*id].get("toString").cloned() {
                    let Str(text) = self.call(&method, &[], at, false)? else {
                        return Err(error(at));
                    };
                    text
                } else if self.objects.slots[*id].array.is_some() {
                    return Err(error(at));
                } else {
                    Text::Static("[object Object]")
                }
            }
            _ => return Err(error(at)),
        })
    }
    pub(super) fn namespace(&mut self, n: &str) -> Run<Id> {
        let key = self.heap.build(n.len() + 1, |s| {
            s.push('#');
            s.push_str(n);
        })?;
        if let Some(Object(id)) = self.objects.slots[0].get(&key) {
            return Ok(*id);
        }
        let id = self.alloc()?;
        self.put(0, key, Object(id))?;
        Ok(id)
    }
    pub(super) fn property(&mut self, v: &Value, k: &str, at: ScriptPosition) -> Run<Value> {
        match (v, k) {
            (Object(id), "length") if self.objects.slots[*id].array.is_some() => {
                Ok(Num(self.objects.slots[*id].array.unwrap_or_default() as f64))
            }
            (Object(id), _) => match self.objects.slots[*id].get(k).cloned() {
                Some(Value::Getter(code, parent)) => {
                    self.call(&Value::Function(code, parent), &[], at, false)
                }
                other => Ok(other.unwrap_or(Undefined)),
            },
            (Str(s), "length") => Ok(Num(s.encode_utf16().count() as f64)),
            (Str(s), _) => {
                if let Some(c) = k.parse().ok().and_then(|i| s.chars().nth(i)) {
                    return Ok(Str(self.heap.build(4, |s| s.push(c))?));
                }
                Ok(Undefined)
            }
            (Native("Object"), "prototype") => Ok(Native("Object.prototype")),
            (Native("Object.prototype"), "hasOwnProperty") => Ok(Native("hasOwnProperty")),
            (Native("Symbol"), "iterator") => Ok(Str(Text::Static("@@iterator"))),
            (Native(n), "prototype") => Ok(Object(self.namespace(n)?)),
            _ => Err(error(at)),
        }
    }
    pub(super) fn builtin(
        &mut self,
        n: &str,
        args: &[Value],
        at: ScriptPosition,
        new: bool,
    ) -> Run<Value> {
        let a = first(args);
        if let Some(&(_, count)) = FUNCTIONS.iter().find(|p| p.0 == n) {
            return self.host(n, args, count, at);
        }
        Ok(match n {
            "String" if !new => Str(if args.is_empty() {
                Text::Static("")
            } else {
                self.string(a, at)?
            }),
            "Number" if !new => Num(a.number()),
            "isNaN" => Bool(a.number().is_nan()),
            "parseInt" => Num(self
                .string(a, at)?
                .trim()
                .parse::<i64>()
                .map_or(f64::NAN, |i| i as f64)),
            "Error" => Value::Error(at),
            "Symbol" => Value::Symbol,
            "Date" if new => {
                let date = if args.is_empty() {
                    dates::now()
                } else if args.len() == 1 {
                    #[expect(
                        clippy::cast_possible_truncation,
                        reason = "Date truncates finite milliseconds in its range"
                    )]
                    let ms = if a.number().abs() <= 8.64e15 {
                        a.number() as i64
                    } else {
                        return Err(error(at));
                    };
                    ms
                } else {
                    return Err(error(at));
                };
                Value::Date(date)
            }
            "ArrayBuffer" if new => {
                let size = integer(a.number(), at)?;
                let max = if let Some(Object(id)) = args.get(1)
                    && let Some(max) = self.objects.slots[*id].get("maxByteLength")
                {
                    integer(max.number(), at)?
                } else {
                    size
                };
                if max < size || max > limits::BUFFER_BYTES {
                    return Err(error(at));
                }
                // Only byteLength is exposed. Charge the entire reservation even
                // though the immutable zero bytes need no physical backing.
                let id = self.alloc()?;
                self.objects.slots[id].buffer = Some(self.heap.reserve(max)?);
                self.put(id, Text::Static("byteLength"), Num(size as f64))?;
                Object(id)
            }
            "Array" => {
                let id = self.alloc()?;
                let len = if let [Num(n)] = args {
                    integer(*n, at)?
                } else {
                    args.len()
                };
                self.objects.slots[id].array = Some(len);
                if !matches!(args, [Num(_)]) {
                    for (i, v) in args.iter().enumerate() {
                        self.put(id, self.index(i)?, v.clone())?;
                    }
                }
                Object(id)
            }
            _ => return Err(error(at)),
        })
    }
    pub(super) fn method(
        &mut self,
        v: &Value,
        k: &str,
        args: &[Value],
        at: ScriptPosition,
    ) -> Run<Value> {
        let a = first(args);
        Ok(match (v, k) {
            (Native("Date"), "now") => Num(dates::now() as f64),
            (Value::Date(ms), _) => dates::getter(*ms, k).ok_or_else(|| error(at))?,
            (Native("String"), "fromCodePoint") => {
                let c = u32::try_from(integer(a.number(), at)?)
                    .ok()
                    .and_then(char::from_u32)
                    .ok_or_else(|| error(at))?;
                Str(self.heap.build(4, |s| s.push(c))?)
            }
            (Native("Object"), "freeze" | "seal" | "preventExtensions") => {
                if let Object(id) = a {
                    let obj = &mut self.objects.slots[*id];
                    obj.sealed = true;
                    obj.frozen |= k == "freeze";
                }
                a.clone()
            }
            (Native("Object"), "defineProperty") => {
                let [Object(id), key, Object(desc)] = args else {
                    return Err(error(at));
                };
                let key = self.string(key, at)?;
                let fields = &self.objects.slots[*desc];
                let value = if let Some(Value::Function(code, parent)) = fields.get("get") {
                    Value::Getter(*code, *parent)
                } else if let Some(value) = fields.get("value") {
                    value.clone()
                } else {
                    return Err(error(at));
                };
                self.put(*id, key, value)?;
                a.clone()
            }
            (Native("hasOwnProperty"), "call") => {
                let Object(id) = a else {
                    return Err(error(at));
                };
                let key = self.string(args.get(1).unwrap_or(&Undefined), at)?;
                Bool(self.objects.slots[*id].get(&key).is_some())
            }
            (Native("Promise"), "resolve") | (Native("pending"), "then") => Native("pending"),
            (Value::Class(pattern), "test") => {
                let s = self.string(a, at)?;
                Bool(!s.is_empty() && s.bytes().all(|b| b < 128 && pattern & (1u128 << b) != 0))
            }
            (Object(id), "hasOwnProperty") => {
                let key = self.string(a, at)?;
                Bool(self.objects.slots[*id].get(&key).is_some())
            }
            (Object(id), _) => {
                if let Some(f) = self.objects.slots[*id].get(k).cloned() {
                    return self.call(&f, args, at, false);
                }
                let len = self.objects.slots[*id].array.ok_or_else(|| error(at))?;
                self.array_method(*id, len, k, args, at)?
            }
            (Str(s), _) => self.string_method(s, k, args, at)?,
            _ => return Err(error(at)),
        })
    }
    fn string_method(
        &mut self,
        s: &str,
        k: &str,
        args: &[Value],
        at: ScriptPosition,
    ) -> Run<Value> {
        let a = first(args);
        Ok(match k {
            "repeat" => {
                let n = integer(a.number(), at)?;
                if s.is_empty() {
                    return Ok(Str(Text::Static("")));
                }
                let size = s.len().checked_mul(n).ok_or(Fault::Limit)?;
                Str(self.heap.build(size, |out| out.repeat(s, n))?)
            }
            "toLowerCase" | "toUpperCase" => {
                let lower = k == "toLowerCase";
                let bytes = s
                    .chars()
                    .map(|c| {
                        if lower {
                            c.to_lowercase().map(char::len_utf8).sum::<usize>()
                        } else {
                            c.to_uppercase().map(char::len_utf8).sum()
                        }
                    })
                    .sum();
                Str(self.heap.build(bytes, |out| {
                    for c in s.chars() {
                        if lower {
                            out.extend(c.to_lowercase());
                        } else {
                            out.extend(c.to_uppercase());
                        }
                    }
                })?)
            }
            "trim" => Str(self.heap.text(s.trim())?),
            "substring" | "slice" => {
                let offset = |v: &Value| -> Run<usize> {
                    let i = integer(v.number().max(0.), at)?;
                    Ok(s.char_indices().nth(i).map_or(s.len(), |p| p.0))
                };
                let mut start = offset(a)?;
                let mut end = args.get(1).map_or(Ok(s.len()), offset)?;
                if start > end && k == "substring" {
                    std::mem::swap(&mut start, &mut end);
                }
                Str(self.heap.text(&s[start.min(end)..end])?)
            }
            "split" => {
                let sep = self.string(a, at)?;
                let id = self.alloc()?;
                self.objects.slots[id].array = Some(0);
                for piece in s.split(&*sep) {
                    if sep.is_empty() && piece.is_empty() {
                        continue;
                    }
                    let key = self.index(self.objects.slots[id].fields.len())?;
                    let value = Str(self.heap.text(piece)?);
                    self.objects.slots[id]
                        .fields
                        .push(&self.heap, (key, value))?;
                }
                self.objects.slots[id].array = Some(self.objects.slots[id].fields.len());
                Object(id)
            }
            "indexOf" | "startsWith" | "endsWith" | "includes" => {
                let needle = self.string(a, at)?;
                let start = if let Some(v) = args.get(1) {
                    integer(v.number().max(0.), at)?
                } else {
                    0
                };
                let pos = s.char_indices().nth(start).map_or(s.len(), |p| p.0);
                match k {
                    "startsWith" => Bool(s[pos..].starts_with(&*needle)),
                    "endsWith" => Bool(s.ends_with(&*needle)),
                    "includes" => Bool(s[pos..].contains(&*needle)),
                    _ => Num(s[pos..]
                        .find(&*needle)
                        .map_or(-1., |i| s[..pos + i].encode_utf16().count() as f64)),
                }
            }
            _ => return Err(error(at)),
        })
    }
    fn array_method(
        &mut self,
        id: Id,
        len: usize,
        k: &str,
        args: &[Value],
        at: ScriptPosition,
    ) -> Run<Value> {
        match k {
            "push" => {
                for v in args {
                    let array = &mut self.objects.slots[id];
                    if array.sealed {
                        return Err(error(at));
                    }
                    let n = array.array.expect("array");
                    if n >= u32::MAX as usize {
                        return Err(error(at));
                    }
                    let key = self.heap.build(20, |s| write!(s, "{n}").expect("string"))?;
                    array.fields.push(&self.heap, (key, v.clone()))?;
                    array.array = Some(n + 1);
                }
                Ok(Num(self.objects.slots[id].array.unwrap_or_default() as f64))
            }
            "join" => {
                let sep = if args.is_empty() {
                    Text::Static(",")
                } else {
                    self.string(first(args), at)?
                };
                let mut bytes = sep.len().saturating_mul(len.saturating_sub(1));
                let mut parts = List::default();
                for i in 0..len {
                    self.tick()?;
                    let item = self.item(id, i)?;
                    let part = if matches!(item, Undefined | Value::Null) {
                        Text::Static("")
                    } else {
                        self.string(&item, at)?
                    };
                    bytes = bytes.checked_add(part.len()).ok_or(Fault::Limit)?;
                    parts.push(&self.heap, part)?;
                }
                Ok(Str(self.heap.build(bytes, |s| {
                    for (i, p) in parts.iter().enumerate() {
                        if i != 0 {
                            s.push_str(&sep);
                        }
                        s.push_str(p);
                    }
                })?))
            }
            "map" => {
                let out = self.alloc()?;
                self.objects.slots[out].array = Some(0);
                for i in 0..len {
                    let item = self.item(id, i)?;
                    let v =
                        self.call(first(args), &[item, Num(i as f64), Object(id)], at, false)?;
                    self.put(out, self.index(i)?, v)?;
                }
                Ok(Object(out))
            }
            "sort" => {
                for i in 1..len {
                    for j in (1..=i).rev() {
                        let x = self.item(id, j - 1)?;
                        let y = self.item(id, j)?;
                        if self
                            .call(first(args), &[x.clone(), y.clone()], at, false)?
                            .number()
                            <= 0.
                        {
                            break;
                        }
                        self.put(id, self.index(j - 1)?, y)?;
                        self.put(id, self.index(j)?, x)?;
                    }
                }
                Ok(Object(id))
            }
            _ => Err(error(at)),
        }
    }
    fn item(&self, id: Id, i: usize) -> Run<Value> {
        let k = self.index(i)?;
        Ok(self.objects.slots[id].get(&k).cloned().unwrap_or(Undefined))
    }
}
