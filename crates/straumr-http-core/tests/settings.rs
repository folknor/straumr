#![cfg(feature = "h2")]
//! Both published settings tables use the effective values of the public API.
use straumr_test_support::guide::{bytes, tables};

macro_rules! method {
    ($path:path) => {{
        let _ = $path;
        concat!("`", stringify!($path), "`")
    }};
}

#[test]
fn guide_http_core() {
    use straumr_http_core::{
        Limits,
        h2::conn::{ClientConfig, ServerConfig as Config},
    };
    let l = Limits::new();
    let c = Config::new();
    let (resets, controls) = (c.get_reset_budget(), c.get_control_budget());
    assert_eq!(c.get_message_limits(), l);
    assert!(!c.get_auto_release() && !c.get_connect_protocol());
    tables(
        "http-core",
        &[
            (
                "| Limit | Default | What determines it |",
                &[
                    (
                        method!(Limits::try_with_max_start_line),
                        bytes(l.max_start_line()),
                    ),
                    (
                        method!(Limits::try_with_max_header_bytes),
                        bytes(l.max_header_bytes()),
                    ),
                    (
                        method!(Limits::try_with_max_headers),
                        l.max_headers().to_string(),
                    ),
                    (
                        method!(Limits::try_with_max_field_line),
                        bytes(l.max_field_line()),
                    ),
                    (
                        method!(Limits::try_with_max_head_bytes),
                        bytes(l.max_head_bytes()),
                    ),
                    (
                        method!(Limits::try_with_max_trailer_bytes),
                        bytes(l.max_trailer_bytes()),
                    ),
                    (
                        method!(Limits::try_with_max_trailer_fields),
                        l.max_trailer_fields().to_string(),
                    ),
                    (
                        method!(Limits::try_with_max_chunk_line),
                        bytes(l.max_chunk_line()),
                    ),
                    (
                        method!(Limits::try_with_max_chunk_extension_bytes),
                        bytes(l.max_chunk_extension_bytes()),
                    ),
                    (
                        method!(Limits::try_with_max_interim_bytes),
                        bytes(l.max_interim_bytes()),
                    ),
                    (
                        method!(Limits::with_max_interim),
                        l.max_interim().to_string(),
                    ),
                    (method!(Limits::with_max_body), bytes(l.max_body().0)),
                    (
                        method!(Limits::try_with_pipeline_depth),
                        l.pipeline_depth().to_string(),
                    ),
                ],
            ),
            (
                "| HTTP/2 setting | Default | What determines it |",
                &[
                    (method!(Config::message_limits), "`Limits::new()`".into()),
                    (
                        method!(Config::try_max_concurrent_streams),
                        c.get_max_concurrent_streams().to_string(),
                    ),
                    (
                        method!(Config::try_stream_window),
                        bytes(c.get_stream_window()),
                    ),
                    (
                        method!(Config::try_connection_window),
                        bytes(c.get_connection_window()),
                    ),
                    (
                        method!(Config::try_max_frame_size),
                        bytes(c.get_max_frame_size()),
                    ),
                    (
                        method!(Config::try_header_table_size),
                        bytes(c.get_header_table_size()),
                    ),
                    (
                        method!(Config::try_encoder_table_size),
                        bytes(c.get_encoder_table_size()),
                    ),
                    (
                        method!(Config::try_max_header_list_size),
                        bytes(c.get_max_header_list_size()),
                    ),
                    (
                        method!(Config::try_max_header_block),
                        bytes(c.get_max_header_block()),
                    ),
                    (
                        method!(Config::max_continuations),
                        c.get_max_continuations().to_string(),
                    ),
                    (
                        method!(ClientConfig::max_interim),
                        ClientConfig::new().get_max_interim().to_string(),
                    ),
                    (
                        method!(Config::reset_budget),
                        format!(
                            "{}, {} for each response",
                            resets.burst, resets.per_response
                        ),
                    ),
                    (
                        method!(Config::control_budget),
                        format!(
                            "{}, {} for each piece of work",
                            controls.burst, controls.per_work
                        ),
                    ),
                    (
                        method!(Config::try_max_unread_answers),
                        c.get_max_unread_answers().to_string(),
                    ),
                    (method!(Config::try_max_output), bytes(c.get_max_output())),
                ],
            ),
        ],
    );
}
