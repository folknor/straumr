//! Typed values on the instrument boundary. Keep integer counts exact and
//! round only when the final frame is rendered.
use crate::common::{Failure, Outcome};
use std::io::Write as _;

#[derive(Clone, Copy)]
pub enum Origin {
    Asked,
    Observed,
    Derived,
}

impl Origin {
    pub(super) const fn name(self) -> &'static str {
        match self {
            Self::Asked => "asked",
            Self::Observed => "observed",
            Self::Derived => "derived",
        }
    }
}

macro_rules! units {
    ($($variant:ident => $name:literal),+ $(,)?) => {
        #[derive(Clone, Copy)]
        pub enum Unit { $($variant),+ }
        impl Unit {
            pub(super) const fn name(self) -> &'static str {
                match self { $(Self::$variant => $name),+ }
            }
        }
    }
}

#[path = "generated/units.rs"]
mod units;
pub use units::Unit;

mod sealed {
    pub trait Scalar {}
}

/// Only primitive numbers can enter a numeric field. No string conversion
/// or examination of the spelling determines whether a value is a label.
pub trait Number: sealed::Scalar {
    fn render(self) -> String;
}

macro_rules! integers {
    ($($ty:ty),+) => {$(
        impl sealed::Scalar for $ty {}
        impl Number for $ty {
            fn render(self) -> String { self.to_string() }
        }
    )+}
}

integers!(
    u8, u16, u32, u64, u128, usize, i8, i16, i32, i64, i128, isize
);

impl sealed::Scalar for f64 {}
impl Number for f64 {
    fn render(self) -> String {
        format!("{self:.6}")
    }
}

pub struct Metric(&'static str, Origin, Unit);
pub struct Label(&'static str, Origin);

#[path = "generated/fields.rs"]
pub mod field;

struct Field {
    key: String,
    origin: Origin,
    unit: Option<Unit>,
    value: String,
}

#[derive(Default)]
pub struct Report {
    lines: Vec<Field>,
    required: Vec<&'static str>,
}

impl Report {
    pub fn measure(&mut self, Metric(key, origin, unit): Metric, value: impl Number) {
        self.number(key, origin, unit, value);
    }

    pub fn describe(&mut self, Label(key, origin): Label, value: impl std::fmt::Display) {
        self.label(key, origin, value);
    }

    pub fn require(&mut self, fields: &[&'static str]) {
        self.required.extend_from_slice(fields);
    }

    pub fn number(&mut self, key: &str, origin: Origin, unit: Unit, value: impl Number) {
        self.lines.push(Field {
            key: key.into(),
            origin,
            unit: Some(unit),
            value: value.render(),
        });
    }

    pub fn label(&mut self, key: &str, origin: Origin, value: impl std::fmt::Display) {
        self.lines.push(Field {
            key: key.into(),
            origin,
            unit: None,
            value: value.to_string(),
        });
    }

    pub(crate) fn frame(&self) -> Result<String, Failure> {
        use std::fmt::Write as _;
        let mut seen = std::collections::BTreeSet::new();
        let mut block = String::from("@straumr-v2 begin\n");
        for Field {
            key,
            origin,
            unit,
            value,
        } in &self.lines
        {
            if key.is_empty()
                || key.len() > 128
                || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            {
                return Err(format!("invalid report key {key:?}").into());
            }
            if !seen.insert(key.as_str()) {
                return Err(format!("report key {key} given twice").into());
            }
            if value.contains(['\n', '\r', '\0']) {
                return Err(format!("invalid value for {key}").into());
            }
            if unit.is_some() && !value.parse::<f64>().is_ok_and(f64::is_finite) {
                return Err(format!("non-finite {key}").into());
            }
            writeln!(
                block,
                "@straumr-v2 {} {} {key}={value}",
                origin.name(),
                unit.map_or("label", Unit::name)
            )
            .map_err(|e| e.to_string())?;
            if block.len() > 512 * 1024 {
                return Err("instrument report exceeds 512 KiB".into());
            }
        }
        for key in &self.required {
            if !seen.contains(key) {
                return Err(format!("missing required field {key}").into());
            }
        }
        writeln!(block, "@straumr-v2 end {}", seen.len()).map_err(|e| e.to_string())?;
        Ok(block)
    }

    pub fn emit(self) -> Outcome {
        if self.lines.is_empty() && self.required.is_empty() {
            return Ok(());
        }
        let frame = self.frame()?;
        std::io::stderr()
            .lock()
            .write_all(frame.as_bytes())
            .map_err(|e| e.to_string().into())
    }
}

#[test]
fn report_rejects_invalid_fields_before_printing() {
    for (key, value) in [
        ("", "x"),
        ("a=b", "x"),
        ("a", "one\ntwo"),
        ("a", "one\rtwo"),
    ] {
        let mut r = Report::default();
        r.label(key, Origin::Asked, value);
        assert!(r.frame().is_err());
    }
    for n in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        let mut r = Report::default();
        r.number("time", Origin::Observed, Unit::Seconds, n);
        assert!(r.frame().is_err());
    }
    let mut r = Report::default();
    r.require(&["n"]);
    for label in ["", "3", "0,12", "inf", "nan", "001", "a=b"] {
        let key = format!("label{}", r.lines.len());
        r.label(&key, Origin::Asked, label);
        assert!(r.frame().is_err());
    }
    r.number("n", Origin::Observed, Unit::Bytes, 2);
    let frame = r.frame().unwrap();
    assert!(frame.contains("asked label label5=001\n"));
    assert!(frame.ends_with("observed bytes n=2\n@straumr-v2 end 8\n"));
    r.number("n", Origin::Derived, Unit::Count, 3);
    assert!(r.frame().is_err());
}
