//! Bounded regular-file reads and decoding of installed roots.
use super::*;
/// Bound reads even if a file grows after the metadata check.
#[cfg(test)]
pub(super) fn read_root_file(path: &Path, limit: u64) -> Result<Vec<u8>, SkipReason> {
    read_with(path, limit, open_root)
}

pub(super) fn open_root(path: &Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Hash directories normally use symlinks. Follow them, but never
        // wait for a FIFO writer if the target changes before open.
        options.custom_flags(rustix::fs::OFlags::NONBLOCK.bits().cast_signed());
    }
    options.open(path)
}

#[cfg(test)]
pub(super) fn read_with(
    path: &Path,
    limit: u64,
    open: impl FnOnce(&Path) -> std::io::Result<std::fs::File>,
) -> Result<Vec<u8>, SkipReason> {
    read(path, limit, &mut Budget::default(), open).map_err(|e| match e {
        ReadFailure::Entry(reason) => reason,
        ReadFailure::Limit(_) => panic!("test exceeds aggregate limit"),
    })
}

pub(super) enum ReadFailure {
    Entry(SkipReason),
    Limit(RootLimit),
}
impl From<SkipReason> for ReadFailure {
    fn from(reason: SkipReason) -> Self {
        Self::Entry(reason)
    }
}
pub(super) fn read(
    path: &Path,
    limit: u64,
    left: &mut Budget,
    open: impl FnOnce(&Path) -> std::io::Result<std::fs::File>,
) -> Result<Vec<u8>, ReadFailure> {
    use std::io::Read;
    let io = |e| SkipReason::Io(Arc::new(e));
    if !std::fs::metadata(path).map_err(io)?.is_file() {
        return Err(SkipReason::NotAFile.into());
    }
    let file = open(path).map_err(io)?;
    let metadata = file.metadata().map_err(io)?;
    if !metadata.is_file() {
        return Err(SkipReason::NotAFile.into());
    }
    if metadata.len() > limit {
        return Err(SkipReason::TooLarge {
            limit,
            observed: metadata.len(),
        }
        .into());
    }
    if metadata.len() > left.bytes {
        return Err(ReadFailure::Limit(RootLimit::Bytes));
    }
    let mut bytes = Vec::new();
    let result = file.take(limit.min(left.bytes) + 1).read_to_end(&mut bytes);
    left.bytes = left
        .bytes
        .checked_sub(bytes.len() as u64)
        .ok_or(ReadFailure::Limit(RootLimit::Bytes))?;
    result.map_err(io)?;
    if bytes.len() as u64 > limit {
        return Err(SkipReason::TooLarge {
            limit,
            observed: bytes.len() as u64,
        }
        .into());
    }
    Ok(bytes)
}

/// Whether to take a file for one DER certificate and never look for PEM in it.
///
/// The tag of a SEQUENCE is also the digit 0, with which the text before a PEM block can
/// begin. But no certificate goes without the tags of an INTEGER, an OBJECT IDENTIFIER and
/// a BIT STRING, which are control characters, and text has none but blanks and line
/// ends. So a DER file stays one if it is damaged or refused: PEM that is somewhere within
/// it must not become a root. A text that begins with a 0 and has a stray control
/// character is refused as a whole for that.
fn is_der(bytes: &[u8]) -> bool {
    let binary = |b: &u8| b.is_ascii_control() && !b.is_ascii_whitespace();
    bytes.first() == Some(&0x30) && bytes.iter().any(binary)
}

/// Every PEM certificate in a file, or the file as one DER certificate.
#[cfg(test)]
pub(super) fn add_file(
    store: &mut RootCertStore,
    out: &mut NativeRoots,
    path: &Path,
    bytes: &[u8],
) {
    decode(store, out, path, bytes, &mut Budget::default()).unwrap();
}

pub(super) fn decode(
    store: &mut RootCertStore,
    out: &mut NativeRoots,
    path: &Path,
    bytes: &[u8],
    left: &mut Budget,
) -> Result<(), LoadStop> {
    let mut add =
        |out: &mut NativeRoots, index, der: Result<&[u8], SkipReason>| -> Result<(), LoadStop> {
            left.certificates = left
                .certificates
                .checked_sub(1)
                .ok_or(LoadStop::Limit(RootLimit::Certificates))?;
            match der.and_then(|der| {
                store
                    .admit(der, crate::tls::pki::Origin::BUNDLE)
                    .map_err(SkipReason::Refused)
            }) {
                Ok(admission) => {
                    out.accepted += 1;
                    out.loaded += usize::from(admission == crate::tls::pki::Admission::Inserted);
                }
                Err(reason) => out.skip(path, index, reason),
            }
            Ok(())
        };
    if is_der(bytes) {
        return add(out, None, Ok(bytes));
    }
    let decoded = alloc::string::String::from_utf8_lossy(bytes);
    let mut blocks = Certificates::new(&decoded);
    for (index, der) in blocks.by_ref() {
        add(
            out,
            Some(index),
            der.as_deref().map_err(|err| SkipReason::Pem(*err)),
        )?;
    }
    if blocks.no_certificate().is_some() {
        out.skip(
            path,
            None,
            match decoded {
                Cow::Borrowed(_) => SkipReason::NoCertificate,
                Cow::Owned(_) => SkipReason::UnknownFormat,
            },
        );
    }
    Ok(())
}
