use super::*;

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
