/// TLS keeps the socket code on its transport error. A local cancellation
/// or terminal timeout can have the same outer kind as a socket abort.
/// Only follow wrappers belonging to TLS, including TLS inside a tunnel.
pub fn departed(mut error: &std::io::Error) -> bool {
    while let Some(cause) = straumr_tls::transport_error(error) {
        error = cause;
    }
    straumr_host::failure::departed(error)
}
