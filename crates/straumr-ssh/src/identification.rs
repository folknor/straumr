//! Incremental RFC 4253 §4.2 identification. Prelines are discarded.
use crate::limits;

pub const CLIENT: &[u8] = b"SSH-2.0-straumr";
pub const GREETING: &[u8] = b"SSH-2.0-straumr\r\n";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Limit,
    Invalid,
    Version,
    Truncated,
}

#[derive(Default)]
pub struct Identification {
    line: Vec<u8>,
    lines: usize,
    bytes: usize,
    complete: bool,
    failure: Option<Error>,
}
impl Identification {
    /// Stops after the LF of the server identification line. Subsequent
    /// input belongs to the binary transport.
    pub fn feed(&mut self, input: &[u8]) -> Result<usize, Error> {
        if let Some(e) = self.failure {
            return Err(e);
        }
        if self.complete {
            return Ok(0);
        }
        for (i, &byte) in input.iter().enumerate() {
            if let Err(e) = self.push(byte) {
                self.failure = Some(e);
                return Err(e);
            }
            if self.complete {
                return Ok(i + 1);
            }
        }
        Ok(input.len())
    }
    fn push(&mut self, b: u8) -> Result<(), Error> {
        if b == 0 || (self.line.last() == Some(&b'\r') && b != b'\n') {
            return Err(Error::Invalid);
        }
        self.line.push(b);
        let id = self.line.starts_with(b"SSH-");
        let n = self.line.len();
        if n > limits::PRELINE
            || (id && n > limits::IDENTIFICATION)
            || (!id
                && !b"SSH-".starts_with(&self.line)
                && (self.bytes + n > limits::PRELINE_BYTES || self.lines == limits::PRELINES))
        {
            return Err(Error::Limit);
        }
        if b != b'\n' {
            return Ok(());
        }
        if !id {
            self.bytes += n;
            self.lines += 1;
            self.line.clear();
            return Ok(());
        }
        self.line.pop();
        let cr = self.line.last() == Some(&b'\r');
        if cr {
            self.line.pop();
        }
        let rest = if let Some(rest) = self.line.strip_prefix(b"SSH-2.0-") {
            if !cr {
                return Err(Error::Invalid);
            }
            rest
        } else {
            self.line.strip_prefix(b"SSH-1.99-").ok_or(Error::Version)?
        };
        let software = rest.split(|&b| b == b' ').next().ok_or(Error::Invalid)?;
        if software.is_empty() || software.iter().any(|b| !b.is_ascii_graphic() || *b == b'-') {
            return Err(Error::Invalid);
        }
        self.complete = true;
        Ok(())
    }
    pub fn server(&self) -> Option<&[u8]> {
        self.complete.then_some(&self.line)
    }
    /// Consume on EOF or at the transition to binary input.
    pub fn finish(self) -> Result<Vec<u8>, Error> {
        if self.complete {
            Ok(self.line)
        } else {
            Err(self.failure.unwrap_or(Error::Truncated))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn read(bytes: &[u8]) -> Result<Vec<u8>, Error> {
        let mut id = Identification::default();
        id.feed(bytes)?;
        id.finish()
    }
    #[test]
    fn every_split() {
        assert_eq!(GREETING.strip_suffix(b"\r\n"), Some(CLIENT));
        for line in [
            b"SSH-2.0-a  comment \r\n".as_slice(),
            b"SSH-1.99-old\n",
            b"SSH-1.99-old\r\n",
        ] {
            let wire = [b"\n\xff\r\n", line, b"\0\0\x01\x04"].concat();
            for i in 0..=wire.len() {
                let mut id = Identification::default();
                let n = id.feed(&wire[..i]).unwrap();
                let m = id.feed(&wire[i..]).unwrap();
                assert_eq!(&wire[n + m..], b"\0\0\x01\x04");
                let expected = line
                    .strip_suffix(b"\r\n")
                    .or_else(|| line.strip_suffix(b"\n"))
                    .unwrap();
                assert_eq!(id.finish().unwrap(), expected);
            }
        }
    }
    #[test]
    fn first_version_is_final() {
        for bad in [
            "SSH-1.5-x",
            "SSH-2.0-",
            "SSH-2.0-a-b",
            "SSH-2.0- bad",
            "SSH-2.0-a\0",
            "SSH-2.0-x\ry",
        ] {
            let mut id = Identification::default();
            assert!(id.feed(format!("{bad}\r\n").as_bytes()).is_err());
            assert!(id.feed(GREETING).is_err());
        }
        assert_eq!(read(b"SSH-2.0-x\n"), Err(Error::Invalid));
        assert_eq!(read(b"SSH-2.0-x\r"), Err(Error::Truncated));
    }
    #[test]
    fn inclusive_limits() {
        for (prefix, extra) in [
            (b"\n".repeat(1023), b"\n".as_slice()),
            (
                format!("{}\n", "a".repeat(8191)).repeat(8).into_bytes(),
                b"\n",
            ),
            (vec![b'a'; 8191], b"a"),
        ] {
            let end = if prefix.ends_with(b"\n") {
                GREETING
            } else {
                b"\nSSH-2.0-x\r\n"
            };
            assert!(read(&[prefix.as_slice(), end].concat()).is_ok());
            assert_eq!(
                read(&[prefix.as_slice(), extra, end].concat()),
                Err(Error::Limit)
            );
        }
        for prefix in [
            b"\n".repeat(1022),
            [vec![b'a'; 8190], vec![b'\n']].concat(),
            format!("{}\n", "a".repeat(8191))
                .repeat(7)
                .into_bytes()
                .into_iter()
                .chain([b'a'; 8190])
                .chain(std::iter::once(b'\n'))
                .collect(),
        ] {
            assert_eq!(
                read(&[prefix.as_slice(), GREETING].concat()).unwrap(),
                CLIENT
            );
        }
        for n in [254, 255, 256] {
            assert_eq!(
                read(format!("SSH-2.0-{}\r\n", "a".repeat(n - 10)).as_bytes()).is_ok(),
                n <= 255
            );
        }
    }
}
