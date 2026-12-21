//! Representation selection for GET and HEAD. Disk trees must be maintained
//! by a trusted publisher. Replace files atomically and refresh precompressed
//! siblings together. Disk access is blocking, use a sync route or offload.
use super::{Reply, coding::score, headers::unique};
use crate::{Method, MethodSet, RequestHead, Response};
#[cfg(any(unix, windows))]
use std::io::{self, Read, Seek};
use std::time::{SystemTime, UNIX_EPOCH};

struct Meta<'a> {
    len: u64,
    tag: String,
    modified: Option<SystemTime>,
    encoding: &'a str,
    mime: &'a str,
}
fn number(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(s.bytes().fold(0u64, |n, b| {
        n.saturating_mul(10).saturating_add(u64::from(b - b'0'))
    }))
}
fn range(value: &str, len: u64) -> Option<Result<(u64, u64), ()>> {
    let (unit, span) = value.split_once('=')?;
    if !unit.eq_ignore_ascii_case("bytes") || span.contains(',') {
        return None;
    }
    let (a, b) = span.trim_ascii().split_once('-')?;
    let last = len.saturating_sub(1);
    let (start, end) = if a.is_empty() {
        (len.saturating_sub(number(b)?), last)
    } else {
        let n = number(a)?;
        let m = if b.is_empty() {
            last
        } else {
            let m = number(b)?;
            if m < n {
                return None;
            }
            m.min(last)
        };
        (n, m)
    };
    Some(if start >= len {
        Err(())
    } else {
        Ok((start, end - start + 1))
    })
}
fn weak(s: &str) -> &str {
    s.strip_prefix("W/").unwrap_or(s)
}
fn tags(h: &RequestHead<'_>, field: &str, tag: &str, strong: bool) -> bool {
    h.header_all(field).any(|line| {
        let Ok(s) = std::str::from_utf8(line) else {
            return false;
        };
        if s == "*" {
            return true;
        }
        let mut quoted = false;
        s.split(|c| {
            if c == '"' {
                quoted = !quoted;
            }
            c == ',' && !quoted
        })
        .any(|v| {
            let v = v.trim_ascii();
            if strong {
                !tag.starts_with("W/") && v == tag
            } else {
                weak(v) == weak(tag)
            }
        })
    })
}
impl Meta<'_> {
    fn plan(&self, h: &RequestHead<'_>) -> (Response, Option<(u64, u64)>) {
        use straumr_http_core::HttpDate;
        let m = self
            .modified
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs());
        let modified = m.map(HttpDate::from_unix_seconds);
        let date = |name: &str| {
            unique(h, name)
                .ok()
                .flatten()
                .and_then(HttpDate::parse_unix_seconds)
        };
        let response = |code| {
            let mut r = Response::new(code)
                .header("vary", "Accept-Encoding")
                .header("etag", &self.tag);
            if let Some(d) = &modified {
                r = r.header("last-modified", d.as_str());
            }
            r
        };
        const METHODS: MethodSet = MethodSet::of(&[Method::Get]);
        if !METHODS.allows(h.method()) {
            let mut allow = Vec::new();
            METHODS.write_allow(&mut allow);
            return (Response::new(405).header("allow", allow), None);
        }
        let precondition_failed = if h.header("if-match").is_some() {
            !tags(h, "if-match", &self.tag, true)
        } else {
            m.zip(date("if-unmodified-since"))
                .is_some_and(|(a, b)| a > b)
        };
        if precondition_failed {
            return (response(412), None);
        }
        let not_modified = if h.header("if-none-match").is_some() {
            tags(h, "if-none-match", &self.tag, false)
        } else {
            m.zip(date("if-modified-since"))
                .is_some_and(|(a, b)| a <= b)
        };
        if not_modified {
            return (response(304), None);
        }
        let valid = match unique(h, "if-range") {
            Ok(None) => true,
            Ok(Some(v)) => {
                // Disk mtimes can repeat within a second or be preserved
                // across replacements. Never use one to splice two versions.
                !self.tag.starts_with("W/") && v == self.tag
            }
            Err(_) => false,
        };
        let selected = if valid && h.method() == crate::Method::Get {
            unique(h, "range")
                .ok()
                .flatten()
                .and_then(|v| range(v, self.len))
        } else {
            None
        };
        let (mut r, start, count) = match selected {
            None => (response(200), 0, self.len),
            Some(Err(())) => {
                return (
                    response(416).header("content-range", format!("bytes */{}", self.len)),
                    None,
                );
            }
            Some(Ok((s, n))) => (
                response(206).header(
                    "content-range",
                    format!("bytes {s}-{}/{}", s + n - 1, self.len),
                ),
                s,
                n,
            ),
        };
        if self.encoding != "identity" {
            r = r.header("content-encoding", self.encoding);
        }
        (
            r.header("accept-ranges", "bytes")
                .header("content-type", self.mime),
            Some((start, count)),
        )
    }
}
/// Supply a distinct, quoted strong entity tag for each immutable variant.
/// Supported codings include identity, gzip, br and zstd.
pub struct Asset {
    pub data: &'static [u8],
    pub encoding: &'static str,
    pub etag: &'static str,
}
fn unavailable() -> Reply {
    Response::new(406).header("vary", "Accept-Encoding").into()
}
pub fn embedded(h: &RequestHead<'_>, mime: &str, variants: &[Asset]) -> Reply {
    let Some(asset) = variants
        .iter()
        .filter(|a| score(h, a.encoding) > 0)
        .max_by_key(|a| score(h, a.encoding))
    else {
        return unavailable();
    };
    let meta = Meta {
        len: asset.data.len() as u64,
        tag: asset.etag.into(),
        modified: None,
        encoding: asset.encoding,
        mime,
    };
    let (r, span) = meta.plan(h);
    match span {
        None => r.into(),
        Some((s, n)) => {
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

    /// Whether a decoded segment may name a file.
    fn safe_segment(seg: &str) -> bool {
        !seg.is_empty()
            && !seg.starts_with('.')
            && !seg.contains([':', '\\', '/', '\0'])
            && !seg.ends_with(['.', ' '])
            && !is_device_name(seg)
    }
    fn segment(s: &str) -> Option<String> {
        let s = crate::web::decode_component(s)?;
        (safe_segment(&s) && !s.chars().any(char::is_control)).then_some(s)
    }
    fn missing(error: &io::Error) -> bool {
        #[cfg(unix)]
        if rustix::io::Errno::from_io_error(error) == Some(rustix::io::Errno::LOOP) {
            return true;
        }
        matches!(
            error.kind(),
            io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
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
                    format!("document root {}", root.display()),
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
        pub fn serve(&self, h: &RequestHead<'_>, raw: &str, mime: &str) -> Reply {
            match self.find(h, raw, mime) {
                Ok(reply) => reply,
                Err(error) if missing(&error) => Response::new(404).into(),
                Err(error) => error.into(),
            }
        }
        fn find(&self, h: &RequestHead<'_>, raw: &str, mime: &str) -> io::Result<Reply> {
            let mut parent = self.root.try_clone()?;
            let mut parts = raw.split('/');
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
            // Publish a compressed sibling after its identity file, with a
            // modification time at least as recent. Filesystems with coarse
            // timestamps require publishing the representations together.
            let original = meta.modified().ok();
            let mut coding = "identity";
            let mut best = score(h, coding);
            for (enc, ext) in [("gzip", ".gz"), ("br", ".br"), ("zstd", ".zst")] {
                let q = score(h, enc);
                if q == 0 || q < best {
                    continue;
                }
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
                    coding = enc;
                    best = q;
                }
            }
            if best == 0 {
                return Ok(unavailable());
            }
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
                tag,
                modified,
                encoding: coding,
                mime,
            }
            .plan(h);
            Ok(match span {
                None => r.into(),
                Some((s, n)) => {
                    file.seek(io::SeekFrom::Start(s))?;
                    Reply::reader(r, Some(n), file.take(n))
                }
            })
        }
    }
}
#[cfg(any(unix, windows))]
pub use disk::Directory;
