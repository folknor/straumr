//! Representation selection for GET and HEAD. Disk trees must be maintained
//! by a trusted publisher. Replace files atomically and refresh precompressed
//! siblings together. Disk access is blocking, use a sync route or offload.
use super::{
    Reply,
    coding::{ranked, unavailable},
    conditional::{self, ByteRange, Plan},
};
use crate::{Method, MethodSet, RequestHead, Response};
use std::io::{self, Read, Seek};
use std::time::{SystemTime, UNIX_EPOCH};
use straumr_http_core::ContentCoding;
use straumr_http_core::EntityTag;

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
    parsed: EntityTag<'a>,
    modified: Option<SystemTime>,
    encoding: ContentCoding,
    mime: &'a str,
}
impl Meta<'_> {
    fn plan(&self, h: &RequestHead<'_>, now: Option<SystemTime>) -> (Response, Option<ByteRange>) {
        use straumr_http_core::HttpDate;
        let m = self
            .modified
            // Use the same date for the field and preconditions even if
            // the publisher's clock runs ahead (RFC 9110 section 8.8.2.1).
            .map(|t| t.min(now.unwrap_or(t)))
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .filter(|&s| s <= HttpDate::MAX_SECONDS);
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
        let (mut r, span) = match conditional::plan(h, Some(self.parsed), m, Some(self.len), now) {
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
#[derive(Clone, Copy)]
pub struct Asset {
    pub data: &'static [u8],
    pub encoding: ContentCoding,
    pub etag: &'static str,
}
/// Invalid metadata for an embedded resource.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AssetError {
    InvalidContentType,
    InvalidStrongTag,
    DuplicateCoding,
    DuplicateTag,
}
impl std::fmt::Display for AssetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InvalidContentType => "invalid embedded Content-Type field",
            Self::InvalidStrongTag => "expected a quoted strong entity tag",
            Self::DuplicateCoding => "duplicate embedded content coding",
            Self::DuplicateTag => "embedded variants share an entity tag",
        })
    }
}
impl std::error::Error for AssetError {}

/// Immutable representations of one resource. The publisher must change
/// a tag whenever the bytes it identifies change.
pub struct Embedded<'a> {
    mime: &'a str,
    variants: Vec<(Asset, EntityTag<'static>)>,
}
impl<'a> Embedded<'a> {
    /// Check the field value, codings and validators once before serving.
    pub fn new(mime: &'a str, assets: &[Asset]) -> Result<Self, AssetError> {
        if mime.trim().is_empty() || !straumr_http_core::grammar::is_field_value(mime.as_bytes()) {
            return Err(AssetError::InvalidContentType);
        }
        let mut set = Self {
            mime,
            variants: Vec::new(),
        };
        for &asset in assets {
            let tag = EntityTag::parse(asset.etag.as_bytes())
                .filter(|_| !asset.etag.starts_with("W/"))
                .ok_or(AssetError::InvalidStrongTag)?;
            for (other, parsed) in &set.variants {
                if other.encoding == asset.encoding {
                    return Err(AssetError::DuplicateCoding);
                }
                if *parsed == tag {
                    return Err(AssetError::DuplicateTag);
                }
            }
            set.variants.push((asset, tag));
        }
        Ok(set)
    }

    /// Serves the variant that the client likes best, by [`ranked`]. If it accepts none
    /// of them, that is a 406. A client that sends no `Accept-Encoding` gets the identity variant,
    /// or if there is none a compressed one, with gzip before br and zstd.
    pub fn serve(&self, h: &RequestHead<'_>) -> Reply {
        if let Some(reply) = method_refusal(h) {
            return reply;
        }
        let Some((asset, parsed)) =
            ranked(h).find_map(|coding| self.variants.iter().find(|(a, _)| a.encoding == coding))
        else {
            return unavailable();
        };
        let meta = Meta {
            len: asset.data.len() as u64,
            tag: asset.etag,
            parsed: *parsed,
            modified: None,
            encoding: asset.encoding,
            mime: self.mime,
        };
        // An asset has no modification time, so no date is compared with one.
        let (r, span) = meta.plan(h, Some(UNIX_EPOCH));
        match span {
            None => r.into(),
            Some(ByteRange { start: s, count: n }) => {
                #[expect(
                    clippy::expect_used,
                    reason = "the range was cut to the length of the asset, which is a `usize`"
                )]
                let [start, end] =
                    [s, s + n].map(|at| usize::try_from(at).expect("within the asset"));
                r.body(&asset.data[start..end]).into()
            }
        }
    }
}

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

    // The hash has no key, or every restart would make every client download
    // everything again. So whoever guesses all that is in it can check the
    // guess, and no inode or device is in it: they are nobody's business, and
    // some filesystems number them anew at each mount. Length and modification
    // time alone would be the same for other bytes where a deployment sets all
    // times to one, and an `index.html` keeps its length when a hash in it
    // changes. The time of the last status change tells those apart, since
    // nothing can set it. It differs between replicas, as the inode did. They
    // share the tags of a release.
    //
    // The hasher can be another in another Rust release, which costs one
    // download. Keep a separate namespace from hexadecimal release revisions.
    fn local_tag(meta: &Metadata, coding: &str) -> String {
        use std::hash::{DefaultHasher, Hash, Hasher};
        #[cfg(unix)]
        let fields = {
            use std::os::unix::fs::MetadataExt;
            (
                meta.len(),
                meta.mtime(),
                meta.mtime_nsec(),
                meta.ctime(),
                meta.ctime_nsec(),
            )
        };
        #[cfg(windows)]
        let fields = {
            use std::os::windows::fs::MetadataExt;
            (
                meta.creation_time(),
                meta.last_write_time(),
                meta.file_size(),
            )
        };
        let mut hasher = DefaultHasher::new();
        fields.hash(&mut hasher);
        format!("W/\"{coding}-local-{:016x}\"", hasher.finish())
    }

    pub(crate) struct FileError {
        tail_bytes: usize,
        representation: ContentCoding,
        source: io::Error,
    }
    impl std::fmt::Debug for FileError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("FileError")
                .field("tail_bytes", &self.tail_bytes)
                .field("representation", &self.representation)
                .field("source", &crate::failure::shown(&self.source))
                .finish()
        }
    }
    impl std::fmt::Display for FileError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(
                f,
                "could not serve a file (encoded tail {} bytes, representation {})",
                self.tail_bytes,
                self.representation.token()
            )
        }
    }
    impl std::error::Error for FileError
    where
        Self: Send + Sync + 'static,
    {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            Some(&self.source)
        }
    }
    fn file_error(
        tail_bytes: usize,
        representation: ContentCoding,
        source: io::Error,
    ) -> io::Error {
        io::Error::new(
            source.kind(),
            FileError {
                tail_bytes,
                representation,
                source,
            },
        )
    }

    #[test]
    fn file_failure_keeps_the_os_error_and_identifies_the_attempt() {
        let error = file_error(17, ContentCoding::Gzip, io::Error::from_raw_os_error(13));
        assert!(error.to_string().contains("17 bytes, representation gzip"));
        let detail = error
            .get_ref()
            .unwrap()
            .downcast_ref::<FileError>()
            .unwrap();
        assert_eq!(detail.source.raw_os_error(), Some(13));
    }

    #[test]
    fn local_tags_are_opaque_and_repeatable() {
        let root = straumr_test_support::Scratch::new("local-tag");
        let path = root.path().join("index.html");
        std::fs::write(&path, b"page").unwrap();
        let meta = std::fs::metadata(path).unwrap();
        let tag = local_tag(&meta, "identity");
        assert_eq!(tag, local_tag(&meta, "identity"));
        assert!(tag.starts_with("W/\"identity-local-"));
        assert_eq!(tag.len(), "W/\"identity-local-0000000000000000\"".len());
        assert_ne!(tag, local_tag(&meta, "gzip"));
    }

    /// As a deployment does that gives every file the same time.
    #[cfg(unix)]
    #[test]
    fn other_bytes_of_the_same_length_and_time_have_another_tag() {
        use std::os::unix::fs::MetadataExt as _;
        let root = straumr_test_support::Scratch::new("tag");
        let path = root.path().join("index.html");
        let publish = |data: &[u8]| {
            std::fs::write(&path, data).unwrap();
            let file = File::options().write(true).open(&path).unwrap();
            file.set_modified(UNIX_EPOCH).unwrap();
            let meta = file.metadata().unwrap();
            assert_eq!(meta.modified().unwrap(), UNIX_EPOCH);
            meta
        };
        let first = publish(b"app-1.js");
        let changed = |meta: &std::fs::Metadata| (meta.ctime(), meta.ctime_nsec());
        let mut second = publish(b"app-2.js");
        // The clock that filesystems go by has to tick in between.
        straumr_test_support::eventually("a later change", || {
            second = publish(b"app-2.js");
            changed(&second) != changed(&first)
        });
        assert_ne!(
            local_tag(&second, "identity"),
            local_tag(&first, "identity")
        );
    }

    pub struct Directory {
        root: File,
        revision: Option<u64>,
    }
    impl Directory {
        /// The entity tags are weak and come from the length and the times of a
        /// file. They stay the same when the server restarts. A copy of the
        /// files has others, on a replica for one: use [`Self::open_release`]
        /// for tags that those share.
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
        ///
        /// `now` is the wall time of the driver, `req.info.clocks.time()`, as for
        /// [`conditional::plan`]. It also bounds the Last-Modified date when
        /// the file's timestamp is ahead of that clock.
        pub fn serve(
            &self,
            h: &RequestHead<'_>,
            raw: crate::web::RawPath<'_>,
            mime: &str,
            now: Option<SystemTime>,
        ) -> Reply {
            let mut representation = ContentCoding::Identity;
            match self.find(h, raw, mime, now, &mut representation) {
                Ok(reply) => reply,
                Err(error) if missing(&error) => {
                    Response::new(crate::FinalStatus::NOT_FOUND).into()
                }
                Err(error) => file_error(raw.as_str().len(), representation, error).into(),
            }
        }
        fn find(
            &self,
            h: &RequestHead<'_>,
            raw: crate::web::RawPath<'_>,
            mime: &str,
            now: Option<SystemTime>,
            representation: &mut ContentCoding,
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
                *representation = enc;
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
                    // These validators describe a local filesystem. The
                    // release policy uses the publication revision instead.
                    (meta.modified().ok(), local_tag(&meta, coding))
                }
            };
            let (r, span) = Meta {
                len: meta.len(),
                tag: &tag,
                parsed: EntityTag::parse(tag.as_bytes()).ok_or(io::ErrorKind::InvalidData)?,
                modified,
                encoding,
                mime,
            }
            .plan(h, now);
            Ok(match span {
                None => r.into(),
                Some(ByteRange { start: s, count: n }) => {
                    *representation = encoding;
                    file.seek(io::SeekFrom::Start(s))?;
                    Reply::reader(r, Some(n), file.take(n))
                }
            })
        }
    }
}
pub use disk::Directory;
pub(crate) use disk::FileError;
