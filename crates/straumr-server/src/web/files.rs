//! Representation selection for GET and HEAD. Disk trees must be maintained
//! by a trusted publisher. Replace files atomically and refresh precompressed
//! siblings together. Disk access is blocking, use a sync route or offload.
use super::{
    Reply,
    coding::{ranked, unavailable},
    conditional::{self, ByteRange, EntityTag, Plan},
};
use crate::{Method, MethodSet, RequestHead, Response};
#[cfg(any(unix, windows))]
use std::io::{self, Read, Seek};
use std::time::{SystemTime, UNIX_EPOCH};
use straumr_http_core::ContentCoding;

// Check the method before choosing a coding. The resource supports the
// same methods even when none of its representations is acceptable.
fn method_refusal(h: &RequestHead<'_>) -> Option<Reply> {
    let methods = MethodSet::of(&[Method::GET]);
    if methods.allows(&h.method()) {
        return None;
    }
    let mut allow = Vec::new();
    methods.write_allow(&mut allow);
    Some(
        Response::new(crate::FinalStatus::METHOD_NOT_ALLOWED)
            .header("allow", allow)
            .into(),
    )
}

struct Meta<'a> {
    len: u64,
    tag: &'a str,
    modified: Option<SystemTime>,
    encoding: ContentCoding,
    mime: &'a str,
}
impl Meta<'_> {
    fn plan(&self, h: &RequestHead<'_>) -> (Response, Option<ByteRange>) {
        use straumr_http_core::HttpDate;
        let m = self
            .modified
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs());
        let modified = m.map(HttpDate::from_unix_seconds);
        let response = |code| {
            let mut r = Response::new(code)
                .header("vary", "Accept-Encoding")
                .header("etag", self.tag);
            if let Some(d) = &modified {
                r = r.header("last-modified", d.as_str());
            }
            r
        };
        let tag = EntityTag::parse(self.tag.as_bytes());
        let (mut r, span) = match conditional::plan(h, tag, m, Some(self.len)) {
            Plan::NotModified => return (response(crate::FinalStatus::NOT_MODIFIED), None),
            Plan::PreconditionFailed => {
                return (response(crate::FinalStatus::PRECONDITION_FAILED), None);
            }
            Plan::Unsatisfiable => {
                return (
                    response(crate::FinalStatus::RANGE_NOT_SATISFIABLE)
                        .header("content-range", format!("bytes */{}", self.len)),
                    None,
                );
            }
            Plan::Full => (
                response(crate::FinalStatus::OK),
                ByteRange {
                    start: 0,
                    count: self.len,
                },
            ),
            Plan::Partial(span) => (
                response(crate::FinalStatus::PARTIAL_CONTENT).header(
                    "content-range",
                    format!(
                        "bytes {}-{}/{}",
                        span.start,
                        span.start + span.count - 1,
                        self.len
                    ),
                ),
                span,
            ),
        };
        if self.encoding != ContentCoding::Identity {
            r = r.header("content-encoding", self.encoding.token());
        }
        (
            r.header("accept-ranges", "bytes")
                .header("content-type", self.mime),
            Some(span),
        )
    }
}
/// Supply a distinct, quoted strong entity tag for each immutable variant.
/// Supported codings include identity, gzip, br and zstd.
pub struct Asset {
    pub data: &'static [u8],
    pub encoding: ContentCoding,
    pub etag: &'static str,
}
pub fn embedded(h: &RequestHead<'_>, mime: &str, variants: &[Asset]) -> Reply {
    if let Some(reply) = method_refusal(h) {
        return reply;
    }
    let Some(asset) = ranked(h).find_map(|coding| variants.iter().find(|a| a.encoding == coding))
    else {
        return unavailable();
    };
    let meta = Meta {
        len: asset.data.len() as u64,
        tag: asset.etag,
        modified: None,
        encoding: asset.encoding,
        mime,
    };
    let (r, span) = meta.plan(h);
    match span {
        None => r.into(),
        Some(ByteRange { start: s, count: n }) => {
            let start = usize::try_from(s).expect("range starts within the asset");
            let end = usize::try_from(s + n).expect("range ends within the asset");
            r.body(&asset.data[start..end]).into()
        }
    }
}

#[cfg(any(unix, windows))]
mod disk {
    use super::*;
    use std::{
        fs::{File, Metadata},
        path::Path,
    };
    #[cfg(windows)]
    mod windows;
    // Segment policy adapted from web-net under MIT, see NOTICE.
    /// Windows device names, refused everywhere so a site behaves the same on
    /// every system.
    fn is_device_name(seg: &str) -> bool {
        // Windows ignores spaces before the extension (`CON .txt`) and takes
        // superscript digits as port numbers (`COM¹`).
        let stem = seg
            .split('.')
            .next()
            .unwrap_or(seg)
            .trim_end()
            .to_ascii_uppercase();
        if matches!(
            stem.as_str(),
            "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
        ) {
            return true;
        }
        let Some(port) = stem
            .strip_prefix("COM")
            .or_else(|| stem.strip_prefix("LPT"))
        else {
            return false;
        };
        let mut chars = port.chars();
        matches!(
            (chars.next(), chars.next()),
            (Some('0'..='9' | '¹' | '²' | '³'), None)
        )
    }

    /// Whether this has the form of the second name that Windows makes for a
    /// file whose own does not fit into 8.3 characters. It opens the file as
    /// well, and shows nothing of what the first one is refused for: `GIT~1`
    /// is `.git`. Refused everywhere, as device names are.
    fn is_short_name(seg: &str) -> bool {
        let (stem, extension) = seg.split_once('.').unwrap_or((seg, ""));
        let numbered = stem.rsplit_once('~').is_some_and(|(_, number)| {
            !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit())
        });
        numbered
            && stem.chars().count() <= 8
            && extension.chars().count() <= 3
            && !extension.contains('.')
    }

    /// Whether a decoded segment may name a file.
    fn safe_segment(seg: &str) -> bool {
        !seg.is_empty()
            && !seg.starts_with('.')
            && !seg.contains([':', '\\', '/', '\0'])
            && !seg.ends_with(['.', ' '])
            && !is_device_name(seg)
            && !is_short_name(seg)
    }
    fn segment(s: &str) -> Option<String> {
        let s = crate::web::RawPath::new(s).decode()?;
        (safe_segment(&s) && !s.chars().any(char::is_control)).then_some(s)
    }
    fn missing(error: &io::Error) -> bool {
        // What a link and a socket say, neither of which is served. FreeBSD
        // has MLINK for the one, and macOS OPNOTSUPP for the other.
        #[cfg(unix)]
        {
            use rustix::io::Errno;
            let unserved = [Errno::LOOP, Errno::MLINK, Errno::NXIO, Errno::OPNOTSUPP];
            if Errno::from_io_error(error).is_some_and(|errno| unserved.contains(&errno)) {
                return true;
            }
        }
        // An optional sibling may exceed the component length limit even
        // when the identity file exists. Keep trying the remaining codings.
        matches!(
            error.kind(),
            io::ErrorKind::NotFound | io::ErrorKind::NotADirectory | io::ErrorKind::InvalidFilename
        )
    }

    #[cfg(unix)]
    fn open_child(parent: &File, name: &str, directory: bool) -> io::Result<File> {
        use rustix::fs::{Mode, OFlags, openat};
        let mut flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK;
        if directory {
            flags |= OFlags::DIRECTORY;
        }
        Ok(File::from(openat(parent, name, flags, Mode::empty())?))
    }

    #[cfg(windows)]
    use windows::open_child;

    #[cfg(unix)]
    fn local_tag(meta: &Metadata, coding: &str) -> String {
        use std::os::unix::fs::MetadataExt;
        format!(
            "W/\"{coding}-{}-{}-{}-{}-{}\"",
            meta.dev(),
            meta.ino(),
            meta.len(),
            meta.mtime(),
            meta.mtime_nsec()
        )
    }

    #[cfg(windows)]
    fn local_tag(meta: &Metadata, coding: &str) -> String {
        use std::os::windows::fs::MetadataExt;
        format!(
            "W/\"{coding}-{}-{}-{}\"",
            meta.creation_time(),
            meta.last_write_time(),
            meta.file_size()
        )
    }

    pub struct Directory {
        root: File,
        revision: Option<u64>,
    }
    impl Directory {
        pub fn open(root: impl AsRef<Path>) -> io::Result<Self> {
            let root = root.as_ref();
            #[cfg(unix)]
            let dir = File::open(root)?;
            #[cfg(windows)]
            let dir = windows::open_root(root)?;
            if !dir.metadata()?.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::NotADirectory,
                    "the document root is not a directory",
                ));
            }
            Ok(Self {
                root: dir,
                revision: None,
            })
        }

        /// Open an immutable publication whose identity and compressed
        /// representations were deployed together. Use the same revision
        /// for the same files on every replica and a new revision for
        /// every changed publication.
        pub fn open_release(root: impl AsRef<Path>, revision: u64) -> io::Result<Self> {
            let mut directory = Self::open(root)?;
            directory.revision = Some(revision);
            Ok(directory)
        }

        /// Pass the raw, percent-encoded tail under the mount, without a leading slash.
        ///
        /// Only regular files are served, and none through a link. On every
        /// system these names are a 404, for a directory on the way too:
        /// those that start with a dot or end with a dot or a space, that
        /// have a colon, a slash, a backslash or a control character in them,
        /// the device names of Windows, and those of the form it gives its
        /// short ones, such as `REPORT~1.PDF`.
        pub fn serve(
            &self,
            h: &RequestHead<'_>,
            raw: crate::web::RawPath<'_>,
            mime: &str,
        ) -> Reply {
            match self.find(h, raw, mime) {
                Ok(reply) => reply,
                Err(error) if missing(&error) => {
                    Response::new(crate::FinalStatus::NOT_FOUND).into()
                }
                Err(error) => error.into(),
            }
        }
        fn find(
            &self,
            h: &RequestHead<'_>,
            raw: crate::web::RawPath<'_>,
            mime: &str,
        ) -> io::Result<Reply> {
            let mut parent = self.root.try_clone()?;
            let mut parts = raw.as_str().split('/');
            let absent = || io::Error::from(io::ErrorKind::NotFound);
            let name = parts.next_back().and_then(segment).ok_or_else(absent)?;
            for part in parts {
                parent = open_child(&parent, &segment(part).ok_or_else(absent)?, true)?;
            }
            let open = |ext: &str| {
                let file = open_child(&parent, &format!("{name}{ext}"), false)?;
                let meta = file.metadata()?;
                if meta.is_file() {
                    Ok((file, meta))
                } else {
                    Err(absent())
                }
            };
            let (mut file, mut meta) = open("")?;
            if let Some(reply) = method_refusal(h) {
                return Ok(reply);
            }
            // Publish a compressed sibling after its identity file, with a
            // modification time at least as recent. Filesystems with coarse
            // timestamps require publishing the representations together.
            let original = meta.modified().ok();
            let mut chosen = None;
            for enc in ranked(h) {
                if enc == ContentCoding::Identity {
                    chosen = Some(enc);
                    break;
                }
                let ext = match enc {
                    ContentCoding::Br => ".br",
                    ContentCoding::Zstd => ".zst",
                    ContentCoding::Gzip => ".gz",
                    ContentCoding::Identity => "",
                };
                let (candidate, m) = match open(ext) {
                    Ok(file) => file,
                    Err(error) if missing(&error) => continue,
                    Err(error) => return Err(error),
                };
                if self.revision.is_some()
                    || m.modified().ok().zip(original).is_some_and(|(a, b)| a >= b)
                {
                    file = candidate;
                    meta = m;
                    chosen = Some(enc);
                    break;
                }
            }
            let Some(encoding) = chosen else {
                return Ok(unavailable());
            };
            let coding = encoding.token();
            let (modified, tag) = match self.revision {
                Some(revision) => (None, format!("W/\"{coding}-{revision:016x}\"")),
                None => {
                    let modified = meta.modified().ok().filter(|t| {
                        t.duration_since(UNIX_EPOCH)
                            .is_ok_and(|d| d.as_secs() <= straumr_http_core::HttpDate::MAX_SECONDS)
                    });
                    // These validators describe a local filesystem. The
                    // release policy uses the publication revision instead.
                    (modified, local_tag(&meta, coding))
                }
            };
            let (r, span) = Meta {
                len: meta.len(),
                tag: &tag,
                modified,
                encoding,
                mime,
            }
            .plan(h);
            Ok(match span {
                None => r.into(),
                Some(ByteRange { start: s, count: n }) => {
                    file.seek(io::SeekFrom::Start(s))?;
                    Reply::reader(r, Some(n), file.take(n))
                }
            })
        }
    }
}
#[cfg(any(unix, windows))]
pub use disk::Directory;
