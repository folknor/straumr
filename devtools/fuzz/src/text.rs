//! An input as text, for the targets whose readers take a `&str`.

/// All of it up to the first byte that is not UTF-8.
pub fn text(data: &[u8]) -> &str {
    let end = std::str::from_utf8(data).map_or_else(|e| e.valid_up_to(), str::len);
    std::str::from_utf8(&data[..end]).unwrap_or_default()
}
