//! Bounded regular-file reads and decoding of installed roots.
use super::*;
/// Bound reads even if a file grows after the metadata check.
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

pub(super) fn read_with(
    path: &Path,
    limit: u64,
    open: impl FnOnce(&Path) -> std::io::Result<std::fs::File>,
) -> Result<Vec<u8>, SkipReason> {
    use std::io::Read;
    let io = |e| SkipReason::Io(Arc::new(e));
    if !std::fs::metadata(path).map_err(io)?.is_file() {
        return Err(SkipReason::NotAFile);
    }
    let file = open(path).map_err(io)?;
    let metadata = file.metadata().map_err(io)?;
    if !metadata.is_file() {
        return Err(SkipReason::NotAFile);
    }
    if metadata.len() > limit {
        return Err(SkipReason::TooLarge {
            limit,
            observed: metadata.len(),
        });
    }
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes).map_err(io)?;
    if bytes.len() as u64 > limit {
        return Err(SkipReason::TooLarge {
            limit,
            observed: bytes.len() as u64,
        });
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
pub(super) fn add_file(
    store: &mut RootCertStore,
    out: &mut NativeRoots,
    path: &Path,
    bytes: &[u8],
) {
    let mut skip = |index, reason| {
        out.skipped.push(Skipped {
            path: path.to_path_buf(),
            index,
            reason,
        });
    };
    // The store knows by its bytes a root that it has. One that it refuses is
    // reported at every occurrence.
    let mut add = |der: &[u8]| -> Result<(), crate::tls::StoreError> {
        let before = store.len();
        store.admit(der, crate::tls::pki::Origin::Bundle)?;
        out.accepted += 1;
        out.loaded += store.len() - before;
        Ok(())
    };
    // OpenSSL takes a DER file in a hashed directory too.
    if is_der(bytes) {
        if let Err(e) = add(bytes) {
            skip(None, SkipReason::Refused(e));
        }
        return;
    }
    // The text between the certificates can be in any encoding. A character that
    // is replaced here inside a block makes that block malformed.
    let decoded = alloc::string::String::from_utf8_lossy(bytes);
    let mut blocks = Certificates::new(&decoded);
    for (index, decoded) in blocks.by_ref() {
        let result = decoded
            .map_err(SkipReason::Pem)
            .and_then(|der| add(&der).map_err(SkipReason::Refused));
        if let Err(reason) = result {
            skip(Some(index), reason);
        }
    }
    if blocks.no_certificate().is_some() {
        // Nothing is replaced in what is text to begin with.
        let reason = match decoded {
            Cow::Borrowed(_) => SkipReason::NoCertificate,
            Cow::Owned(_) => SkipReason::UnknownFormat,
        };
        skip(None, reason);
    }
}
