//! Reproducible masking bytes.

pub fn client(seed: [u8; 32]) -> straumr_ws::Connection {
    straumr_test_ws::client(seed)
}
