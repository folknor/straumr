//! Per-message resource accounting.
use super::Limits;
use crate::tuning::FIELD_COST;
/// A remaining allowance always reports the original bound.
#[derive(Clone, Copy)]
pub(crate) struct ByteBudget {
    pub(crate) left: usize,
    pub(crate) over: crate::OverLimit,
}

impl ByteBudget {
    fn new(over: crate::OverLimit) -> Self {
        Self {
            left: usize::try_from(over.max()).expect("local byte budget"),
            over,
        }
    }
    fn after(self, used: usize) -> Self {
        Self {
            left: self.left.saturating_sub(used),
            ..self
        }
    }
    /// The receiver wins a tie.
    fn tighter(self, other: Self) -> Self {
        if self.left <= other.left { self } else { other }
    }
}

/// Shared accounting for a field section. The scanner charges actual
/// octets. A structured section charges name and value plus four units
/// per field, two for the section and twelve for the request controls.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub(crate) struct SectionBudget {
    bytes: usize,
    pub(crate) count: usize,
}
impl SectionBudget {
    pub(crate) const EMPTY: Self = Self { bytes: 0, count: 0 };
    pub(crate) fn allowance(self, limits: &Limits, start: Option<usize>) -> ByteBudget {
        let over = if start.is_some() {
            limits.over_header_bytes()
        } else {
            limits.over_trailer_bytes()
        };
        let line = ByteBudget::new(over)
            .after(self.bytes)
            .tighter(ByteBudget::new(limits.over_field_line()));
        if let Some(start) = start {
            line.tighter(ByteBudget::new(limits.over_head()).after(start + self.bytes))
        } else {
            line
        }
    }
    pub(crate) fn admit(
        &mut self,
        limits: &Limits,
        start: Option<usize>,
        size: usize,
    ) -> Result<(), crate::OverLimit> {
        let allowed = self.allowance(limits, start);
        if size > allowed.left {
            return Err(allowed.over);
        }
        let (bytes, count) = if start.is_some() {
            (limits.over_header_bytes(), limits.over_headers())
        } else {
            (limits.over_trailer_bytes(), limits.over_trailer_fields())
        };
        if (self.bytes + size + 2) as u64 > bytes.max() {
            return Err(bytes);
        }
        if self.count as u64 >= count.max() {
            return Err(count);
        }
        self.bytes += size;
        self.count += 1;
        Ok(())
    }
    pub(crate) fn field(
        &mut self,
        limits: &Limits,
        start: Option<usize>,
        name: usize,
        value: usize,
    ) -> Result<(), crate::OverLimit> {
        self.admit(
            limits,
            start,
            name.saturating_add(value).saturating_add(FIELD_COST),
        )
    }
    pub(crate) fn end(self, limits: &Limits, start: Option<usize>) -> Result<(), crate::OverLimit> {
        let allowed = self.allowance(limits, start);
        if allowed.left < 2 {
            Err(allowed.over)
        } else {
            Ok(())
        }
    }
    pub(crate) fn used(self) -> usize {
        self.bytes
    }
}

pub(crate) fn request_cost(
    limits: &Limits,
    method: usize,
    target: usize,
) -> Result<usize, crate::OverLimit> {
    control_cost(limits, method.saturating_add(target).saturating_add(12))
}

#[cfg(feature = "h2")]
pub(crate) fn response_cost(limits: &Limits) -> Result<usize, crate::OverLimit> {
    // Three digits and the minimum envelope of a status line.
    control_cost(limits, 14)
}

fn control_cost(limits: &Limits, size: usize) -> Result<usize, crate::OverLimit> {
    let bound = start_budget(limits, 0);
    if size > bound.left {
        Err(bound.over)
    } else {
        Ok(size)
    }
}

pub(crate) fn start_budget(limits: &Limits, skipped: usize) -> ByteBudget {
    let start = ByteBudget::new(limits.over_start_line()).after(skipped);

    start.tighter(ByteBudget::new(limits.over_head()).after(skipped))
}

/// A section is charged what its lines take when it is forwarded to HTTP/1.1.
#[test]
fn a_structured_section_costs_its_lines() {
    use crate::{field_line, h1::lines::write_request_line, tuning};
    assert_eq!(FIELD_COST, field_line::FIELD_OVERHEAD);
    assert_eq!(tuning::COOKIE_JOIN, "; ".len());
    assert_eq!(
        tuning::STREAM_FIELD_COST,
        field_line::field_line_len(b"transfer-encoding", b"chunked")
    );
    let mut line = Vec::new();
    write_request_line(&mut line, b"GET", b"/a?bc");
    assert_eq!(request_cost(&Limits::new(), 3, 5), Ok(line.len()));
}
