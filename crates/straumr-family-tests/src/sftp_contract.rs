//! Stream framing for the repository peer.
use std::io;
use straumr_sftp::proto::{MAX_PACKET, kinds};
pub const VERSION: &[u8; 9] = &[0, 0, 0, 5, kinds::VERSION, 0, 0, 0, 3];

/// A request body starts with the kind and a version or request ID.
pub fn request_length(prefix: [u8; 4]) -> io::Result<usize> {
    let size = u32::from_be_bytes(prefix) as usize;
    if !(5..=MAX_PACKET).contains(&size) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid SFTP packet length",
        ));
    }
    Ok(size)
}
