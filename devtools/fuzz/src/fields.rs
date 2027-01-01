//! What the targets for single fields share: an input as the lines of one field, a request that
//! has them, and the parts of the grammar that every second reading needs. Nothing here uses the
//! readers that are under test.
use straumr_fuzz_engine::MAX_INPUT;
use straumr_http_core::h1::{RequestHead, ServerConn, ServerEvent};

/// The lines of an input, each the value of a field. `None` if one has a byte that no field can
/// have, which is for the targets of whole heads, and if they are more than a head takes. An
/// input without a byte has no line.
pub fn lines(data: &[u8]) -> Option<Vec<&[u8]>> {
    let refused = |b: &u8| (*b < b' ' && !matches!(b, b'\t' | b'\n')) || *b == 0x7f;
    let lines: Vec<_> = data.split(|&b| b == b'\n').collect();
    if data.len() > MAX_INPUT || lines.len() > 16 || data.iter().any(refused) {
        return None;
    }
    Some(if data.is_empty() { Vec::new() } else { lines })
}

/// What `read` makes of a request that has the field `name` once for each of `values`.
pub fn request<T>(name: &str, values: &[&[u8]], read: impl FnOnce(&RequestHead<'_>) -> T) -> T {
    let fields: Vec<_> = values.iter().map(|value| (name, *value)).collect();
    request_with("GET", &fields, read)
}

/// What `read` makes of a request with this method and these fields.
pub fn request_with<T>(
    method: &str,
    fields: &[(&str, &[u8])],
    read: impl FnOnce(&RequestHead<'_>) -> T,
) -> T {
    let mut wire = format!("{method} / HTTP/1.1\r\nHost: a\r\n").into_bytes();
    for (name, value) in fields {
        wire.extend([name.as_bytes(), b": ", value, b"\r\n"].concat());
    }
    wire.extend(b"\r\n");
    let mut conn = ServerConn::new();
    assert_eq!(conn.feed(&wire), wire.len());
    match conn.poll() {
        Ok(ServerEvent::Request(head)) => read(&head),
        _ => panic!("a request"),
    }
}

/// Without the spaces and tabs around it.
pub fn bare(value: &[u8]) -> &[u8] {
    let inner = |b: &u8| !matches!(b, b' ' | b'\t');
    match (value.iter().position(inner), value.iter().rposition(inner)) {
        (Some(first), Some(last)) => &value[first..=last],
        _ => &[],
    }
}

/// Of `token68` (RFC 9110 section 11.2), apart from the padding.
pub fn in_token68(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"-._~+/".contains(&b)
}
