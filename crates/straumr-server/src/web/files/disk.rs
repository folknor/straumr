use super::*;
use std::{
    fs::{File, Metadata},
    path::Path,
};
mod component;
#[cfg(windows)]
mod windows;
use component::{Component, segment};
mod publication;
use publication::Publication;
pub use publication::Revision;
#[derive(Clone, Copy)]
enum Role {
    Directory,
    File,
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
fn open_child(parent: &File, name: &Component, role: Role) -> io::Result<File> {
    use rustix::fs::{Mode, OFlags, openat};
    let mut flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK;
    if matches!(role, Role::Directory) {
        flags |= OFlags::DIRECTORY;
    }
    Ok(File::from(openat(
        parent,
        name.name(),
        flags,
        Mode::empty(),
    )?))
}

#[cfg(windows)]
use windows::open_child;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileOperation {
    CloneRoot,
    Open,
    Metadata,
    Modified,
    Validate,
    Seek,
    Read,
}
#[derive(Clone, Copy)]
struct Attempt {
    tail_bytes: usize,
    representation: ContentCoding,
    component: usize,
}
impl Attempt {
    fn error(self, operation: FileOperation, source: io::Error) -> io::Error {
        io::Error::new(
            source.kind(),
            FileError {
                tail_bytes: self.tail_bytes,
                representation: self.representation,
                component: self.component,
                operation,
                source,
            },
        )
    }
    fn child(self, parent: &File, name: &Component, role: Role) -> io::Result<Option<File>> {
        self.opened(open_child(parent, name, role))
    }
    fn opened(self, result: io::Result<File>) -> io::Result<Option<File>> {
        match result {
            Ok(f) => Ok(Some(f)),
            Err(e) if missing(&e) => Ok(None),
            Err(e) => Err(self.error(FileOperation::Open, e)),
        }
    }
}
struct Body {
    source: io::Take<File>,
    attempt: Attempt,
}
impl Read for Body {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.source
            .read(buf)
            .and_then(|n| {
                if n == 0 && !buf.is_empty() && self.source.limit() > 0 {
                    Err(io::ErrorKind::UnexpectedEof.into())
                } else {
                    Ok(n)
                }
            })
            .map_err(|e| self.attempt.error(FileOperation::Read, e))
    }
}

/// Context carried by an I/O error while serving a file.
///
/// ```
/// use straumr_server::web::files::FileError;
///
/// fn encoded_tail_length(error: &std::io::Error) -> Option<usize> {
///     Some(error.get_ref()?.downcast_ref::<FileError>()?.tail_bytes)
/// }
/// ```
pub struct FileError {
    pub operation: FileOperation,
    /// One-based, or zero for the root.
    pub component: usize,
    pub representation: ContentCoding,
    /// Length in bytes of the encoded path tail supplied to the directory.
    pub tail_bytes: usize,

    source: io::Error,
}
impl std::fmt::Debug for FileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileError")
            .field("operation", &self.operation)
            .field("component", &self.component)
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
            "could not serve a file ({:?} component {}, encoded tail {} bytes, representation {})",
            self.operation,
            self.component,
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
#[test]
fn only_component_open_can_turn_failure_into_absence() {
    let attempt = Attempt {
        tail_bytes: 17,
        representation: ContentCoding::Gzip,
        component: 2,
    };
    assert!(
        attempt
            .opened(Err(io::ErrorKind::NotFound.into()))
            .unwrap()
            .is_none()
    );
    for op in [
        FileOperation::Metadata,
        FileOperation::Read,
        FileOperation::Seek,
    ] {
        let error = attempt.error(op, io::Error::from_raw_os_error(2));
        assert!(error.to_string().contains("17 bytes, representation gzip"));
        let detail = error
            .get_ref()
            .unwrap()
            .downcast_ref::<FileError>()
            .unwrap();
        assert_eq!(detail.tail_bytes, 17);
        assert_eq!(detail.source.raw_os_error(), Some(2));
        assert_eq!((detail.operation, detail.component), (op, 2));
    }
}
pub struct Directory {
    root: File,
    publication: Publication,
}
impl Directory {
    /// Open an absolute, operator-controlled path. Root links are followed
    /// once. Below that handle, links are refused and names follow the host
    /// filesystem's case rules (case-insensitive lookup on Windows). Use an
    /// exact-name index such as embedded assets for uniform replica lookup.
    /// The strong ETag hashes the selected file even for HEAD and ranges.
    /// Publish by atomic replacement. Never edit a published file in place,
    /// even through another name. The same open handle supplies the hash
    /// and later the bytes, including after a replacement.
    /// For date-only clients advance modification times by at least a second.
    /// Siblings must be strictly newer and published together. Use a release
    /// on coarse clocks.
    pub fn open(root: impl AsRef<Path>) -> io::Result<Self> {
        let root = root.as_ref();
        if !root.is_absolute() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        #[cfg(unix)]
        let dir = {
            use rustix::fs::{Mode, OFlags, open};
            File::from(open(
                root,
                OFlags::RDONLY | OFlags::CLOEXEC | OFlags::DIRECTORY | OFlags::NONBLOCK,
                Mode::empty(),
            )?)
        };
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
            publication: Publication::Local,
        })
    }

    /// Resolve a trusted relative configuration against an explicit absolute base.
    pub fn open_at(base: &Path, root: &Path) -> io::Result<Self> {
        if !base.is_absolute()
            || root.has_root()
            || root
                .components()
                .any(|c| matches!(c, std::path::Component::Prefix(_)))
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Self::open(base.join(root))
    }

    /// Open an immutable publication whose identity and compressed
    /// representations were deployed together. Use the same revision
    /// for the same files on every replica and a new revision for
    /// every changed publication. The revision and coding form the strong
    /// ETag. For each resource, the bytes of each coding must be identical
    /// everywhere that revision is used, including precompressed siblings.
    ///
    /// A strong tag stands for these very bytes, so
    /// [`App::compress`](crate::web::App::compress) leaves these replies alone, as it does
    /// those of [`open`](Self::open) for their date. Deploy the siblings that clients should get.
    pub fn open_release(root: impl AsRef<Path>, revision: Revision) -> io::Result<Self> {
        let mut directory = Self::open(root)?;
        directory.publication = Publication::Release(revision);
        Ok(directory)
    }

    /// Pass the raw, percent-encoded tail under the mount, without a leading slash.
    ///
    /// Only regular files are served, and none through a link. On every
    /// system these names are a 404, for a directory on the way too:
    /// those that start with a dot or end with a dot or a space, that
    /// have a colon, a slash, a backslash or a control character in them,
    /// the device names of Windows, and those of the form it gives its
    /// short ones, such as `REPORT~1.PDF`. Characters that a file system may ignore, such as a
    /// zero-width joiner, do not count for this, and an ellipsis or another character that
    /// stands for dots counts as a dot at the start.
    ///
    /// `mime` is that of this file, so one directory can have files of several types. Make
    /// the [`ContentType`]s at setup.
    ///
    /// `now` is the wall time of the driver, `req.info().clocks.time()`, as for
    /// [`conditional::plan`]. It also bounds the Last-Modified date when
    /// the file's timestamp is ahead of that clock.
    pub fn serve(
        &self,
        h: &RequestMessage<'_>,
        raw: crate::web::RawPath<'_>,
        mime: ContentType<'_>,
        now: Option<SystemTime>,
    ) -> Reply {
        match self.find(h, raw, mime, now) {
            Ok(Some(reply)) => reply,
            Ok(None) => crate::FinalStatus::NOT_FOUND.into(),
            Err(error) => error.into(),
        }
    }
    fn find(
        &self,
        h: &RequestMessage<'_>,
        raw: crate::web::RawPath<'_>,
        mime: ContentType<'_>,
        now: Option<SystemTime>,
    ) -> io::Result<Option<Reply>> {
        let root = Attempt {
            tail_bytes: raw.as_str().len(),
            representation: ContentCoding::Identity,
            component: 0,
        };
        let mut parent = self
            .root
            .try_clone()
            .map_err(|e| root.error(FileOperation::CloneRoot, e))?;
        let mut parts = raw.as_str().split('/');
        let Some(name) = parts.next_back().and_then(segment) else {
            return Ok(None);
        };
        let mut component = 1;
        for part in parts {
            let Some(part) = segment(part) else {
                return Ok(None);
            };
            let Some(dir) =
                (Attempt { component, ..root }).child(&parent, &part, Role::Directory)?
            else {
                return Ok(None);
            };
            parent = dir;
            component += 1;
        }
        let open = |representation| -> io::Result<Option<(File, Metadata, Attempt)>> {
            let attempt = Attempt {
                component,
                representation,
                ..root
            };
            let Some(file) = attempt.child(&parent, &name.sibling(representation), Role::File)?
            else {
                return Ok(None);
            };
            let meta = file
                .metadata()
                .map_err(|e| attempt.error(FileOperation::Metadata, e))?;
            Ok(meta.is_file().then_some((file, meta, attempt)))
        };
        let Some(original) = open(ContentCoding::Identity)? else {
            return Ok(None);
        };
        if let Some(reply) = method_refusal(h) {
            return Ok(Some(reply));
        }
        let timestamp = self
            .publication
            .modified(|| original.1.modified(), original.2)?;
        for encoding in ranked(h) {
            let (mut file, meta, attempt, modified) = if encoding == ContentCoding::Identity {
                (original.0, original.1, original.2, timestamp)
            } else {
                let Some((file, meta, attempt)) = open(encoding)? else {
                    continue;
                };
                let modified = self.publication.modified(|| meta.modified(), attempt)?;
                if !self.publication.fresh(timestamp, modified) {
                    continue;
                }
                (file, meta, attempt, modified)
            };
            let tag = self
                .publication
                .tag(&mut file, encoding.token())
                .map_err(|e| attempt.error(FileOperation::Validate, e))?;
            let parsed = EntityTag::strong(tag.as_bytes()).ok_or_else(|| {
                attempt.error(FileOperation::Validate, io::ErrorKind::InvalidData.into())
            })?;
            let delivery = Meta {
                len: meta.len(),
                tag: &tag,
                parsed,
                modified,
                encoding,
                mime,
            }
            .plan(h, now);
            return Ok(Some(delivery.send(|r, start, count| {
                if let Err(e) = file.seek(io::SeekFrom::Start(start)) {
                    return attempt.error(FileOperation::Seek, e).into();
                }
                Reply::reader(
                    r,
                    Some(count),
                    Body {
                        source: file.take(count),
                        attempt,
                    },
                )
            })));
        }
        Ok(Some(unavailable()))
    }
}

#[cfg(unix)]
#[test]
fn root_uses_directory_semantics_and_follows_trusted_links() {
    use rustix::fs::{CWD, Mode, mkfifoat};
    let root = straumr_test_support::Scratch::new("directory-root");
    let fifo = root.path().join("fifo");
    mkfifoat(CWD, &fifo, Mode::RUSR | Mode::WUSR).unwrap();
    let rescue = fifo.clone();
    straumr_test_support::guarded(
        move || {
            let _result = File::options().read(true).write(true).open(rescue);
        },
        || {
            assert_eq!(
                Directory::open(&fifo).err().unwrap().kind(),
                io::ErrorKind::NotADirectory
            );
        },
    );
    std::os::unix::fs::symlink(".", root.path().join("link")).unwrap();
    assert!(Directory::open("link").is_err());
    Directory::open_at(root.path(), Path::new("link")).unwrap();
}
