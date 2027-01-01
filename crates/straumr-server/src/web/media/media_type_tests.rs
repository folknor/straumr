use super::*;

#[test]
fn a_content_type_is_one_well_formed_media_type() {
    for value in [
        "",
        "  ",
        "text",
        "text/",
        "/plain",
        "text/plain ",
        "text/plain, text/html",
        "text/plain; charset",
        "text/plain; x=\"open",
        "text/plain\r\nx: y",
        "text/plain; x=\"\0\"",
    ] {
        assert_eq!(
            MediaType::new(value),
            Err(crate::FieldError::Malformed),
            "{value:?}"
        );
    }
    for value in [
        "text/plain",
        "text/plain; charset=utf-8",
        "a/b+c; d=\"e, f\"",
    ] {
        assert_eq!(MediaType::new(value).map(MediaType::as_str), Ok(value));
    }
}
