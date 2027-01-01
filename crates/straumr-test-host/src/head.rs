//! Heads of HTTP/1.1, read a byte at a time so that nothing behind them is taken.

use std::io::{self, Read};

/// Generous even for the large-field tests. Never include a field value,
/// a request target or the invalid UTF-8 bytes in a failure message.
const MAX_HEAD: usize = 1024 * 1024;

#[derive(Default)]
pub struct Head {
    pub bytes: Vec<u8>,
    pub error: Option<io::Error>,
}

impl Head {
    fn more(&mut self, read: io::Result<usize>, byte: u8) -> bool {
        match read {
            Ok(1) => {
                self.bytes.push(byte);
                if self.bytes.ends_with(b"\r\n\r\n") {
                    return false;
                }
                if self.bytes.len() < MAX_HEAD {
                    return true;
                }
                self.error = Some(io::Error::new(io::ErrorKind::InvalidData, "head too large"));
            }
            Ok(0) => self.error = Some(io::ErrorKind::UnexpectedEof.into()),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => return true,
            Err(e) => self.error = Some(e),
            Ok(_) => unreachable!("a one-byte read returned more than one byte"),
        }
        false
    }

    pub fn complete(self) -> io::Result<Vec<u8>> {
        if let Some(error) = self.error {
            return Err(io::Error::new(
                error.kind(),
                format!(
                    "reading HTTP head after {} bytes: {}",
                    self.bytes.len(),
                    error.kind()
                ),
            ));
        }
        Ok(self.bytes)
    }

    fn text(self) -> String {
        String::from_utf8(self.complete().unwrap()).unwrap_or_else(|e| {
            panic!(
                "HTTP head is not UTF-8 after {} bytes",
                e.utf8_error().valid_up_to()
            )
        })
    }
}

/// The bytes received and how the read ended. A clean end between
/// requests is an empty buffer with UnexpectedEof.
pub fn receive_head(stream: &mut impl Read) -> Head {
    let mut head = Head::default();
    let mut byte = [0];
    while head.more(stream.read(&mut byte), byte[0]) {}
    head
}

/// Through the empty line. Any premature end fails the test.
pub fn read_head(stream: &mut impl Read) -> String {
    receive_head(stream).text()
}

/// A clean EOF between requests is allowed.
pub fn next_head(stream: &mut impl Read) -> Option<String> {
    let head = receive_head(stream);
    if head.bytes.is_empty()
        && head
            .error
            .as_ref()
            .is_some_and(|e| e.kind() == io::ErrorKind::UnexpectedEof)
    {
        return None;
    }
    Some(head.text())
}

/// Return a complete head or the prefix before a disconnect.
/// A deadline or any other read failure still fails the test.
pub fn head_so_far(stream: &mut impl Read) -> Vec<u8> {
    let head = receive_head(stream);
    if head.error.as_ref().is_some_and(|error| {
        error.kind() == io::ErrorKind::UnexpectedEof || straumr_host::failure::departed(error)
    }) {
        return head.bytes;
    }
    head.complete().unwrap()
}

/// Like read_head for a byte reader that can wait asynchronously.
pub async fn read_head_async(mut read: impl AsyncFnMut(&mut [u8]) -> io::Result<usize>) -> Vec<u8> {
    let mut head = Head::default();
    let mut byte = [0];
    while head.more(read(&mut byte).await, byte[0]) {}
    head.complete().unwrap()
}

#[cfg(test)]
mod tests;
