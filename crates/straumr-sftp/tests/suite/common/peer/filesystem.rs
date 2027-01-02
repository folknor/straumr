//! A version 3 peer for transfers against real files in test scratch.
//! Only our test client writes to its private pipes. A handle names one
//! open object until CLOSE, including across cancellation and cleanup.

use std::collections::HashMap;
use std::fs::{self, File, Metadata, Permissions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt, symlink};
use std::path::Path;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, UNIX_EPOCH};

use straumr_sftp::{Extension, SessionOptions, Sftp, StatusCode, proto::kinds::*};

use super::{Peer, Seen, check_opening, read_request, send, served};
use crate::common::{Fields, data, fields, handle, names, split, status, version};

/// Returned before the session in a binding so the session drops first.
pub fn blocking(options: SessionOptions) -> (Peer, Sftp) {
    interruptible(options, Arc::default())
}

pub fn interruptible(options: SessionOptions, stop: Arc<AtomicBool>) -> (Peer, Sftp) {
    let (peer, read, write) = served::play(move |r, w| serve(r, w, &stop));
    let client = straumr_sftp::test_peer::blocking(read, write, None, options).unwrap();
    (peer, client)
}

#[cfg(feature = "tokio")]
pub fn pipes() -> (Peer, tokio::io::DuplexStream, tokio::io::DuplexStream) {
    served::on_tokio::play(|r, w| serve(r, w, &AtomicBool::new(false)))
}

#[cfg(feature = "tokio")]
pub async fn asynchronous(options: SessionOptions) -> (Peer, straumr_sftp::tokio::Sftp) {
    let (peer, read, write) = pipes();
    let client = straumr_sftp::test_peer::tokio(read, write, options)
        .await
        .unwrap();
    (peer, client)
}

fn serve(read: &mut dyn Read, write: &mut dyn Write, stop: &AtomicBool) -> io::Result<()> {
    check_opening(read_request(read)?)?;
    let extensions = [
        Extension::POSIX_RENAME,
        Extension::FSYNC,
        Extension::STATVFS,
        Extension::HARDLINK,
        Extension::LIMITS,
    ];
    write.write_all(&version(&extensions))?;
    let mut files = Files::default();
    while let Some(request) = read_request(read)? {
        if stop.load(Ordering::Acquire) {
            break;
        }
        let reply = files.answer(&request).unwrap_or_else(|error| {
            status(
                request.id,
                match error.kind() {
                    io::ErrorKind::NotFound => StatusCode::NoSuchFile,
                    io::ErrorKind::PermissionDenied => StatusCode::PermissionDenied,
                    _ => StatusCode::Failure,
                },
            )
        });
        if !send(write, &reply)? {
            break;
        }
    }
    Ok(())
}

struct Input<'a>(&'a [u8]);

impl<'a> Input<'a> {
    fn number(&mut self) -> u32 {
        u32::from_be_bytes(self.0.split_off(..4).unwrap().try_into().unwrap())
    }

    fn long(&mut self) -> u64 {
        u64::from_be_bytes(self.0.split_off(..8).unwrap().try_into().unwrap())
    }

    fn bytes(&mut self) -> &'a [u8] {
        let (field, rest) = split(self.0);
        self.0 = rest;
        field
    }

    fn path(&mut self) -> &'a Path {
        Path::new(std::ffi::OsStr::from_bytes(self.bytes()))
    }

    fn creation_mode(&mut self, default: u32) -> u32 {
        let mode = match self.number() {
            0 => default,
            4 => self.number(),
            flags => panic!("unexpected creation attributes {flags}"),
        };
        // Fixed server umask, without changing the test process's.
        mode & !0o027
    }

    fn apply(&mut self, file: &File) -> io::Result<()> {
        let flags = self.number();
        assert_eq!(flags & !(1 | 4 | 8), 0);
        if flags & 1 != 0 {
            file.set_len(self.long())?;
        }
        if flags & 4 != 0 {
            file.set_permissions(Permissions::from_mode(self.number()))?;
        }
        if flags & 8 != 0 {
            let mut time = || UNIX_EPOCH + Duration::from_secs(self.number().into());
            file.set_times(
                fs::FileTimes::new()
                    .set_accessed(time())
                    .set_modified(time()),
            )?;
        }
        Ok(())
    }
}

fn attributes(body: Fields, stat: &Metadata) -> Fields {
    let seconds = |n| u32::try_from(n).unwrap();
    body.u32(15)
        .u64(stat.len())
        .u32(stat.uid())
        .u32(stat.gid())
        .u32(stat.mode())
        .u32(seconds(stat.atime()))
        .u32(seconds(stat.mtime()))
}

enum Object {
    File(File, bool),
    Directory(fs::ReadDir),
}

#[derive(Default)]
struct Files {
    next: u32,
    open: HashMap<Vec<u8>, Object>,
}

impl Files {
    fn keep(&mut self, id: u32, object: Object) -> Vec<u8> {
        self.next += 1;
        let key = self.next.to_be_bytes();
        assert!(self.open.insert(key.to_vec(), object).is_none());
        handle(id, &key)
    }

    fn file(&mut self, key: &[u8]) -> &mut File {
        let Object::File(file, _) = self.open.get_mut(key).expect("live handle") else {
            panic!("expected a file")
        };
        file
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "only the scratch files of the test client"
    )]
    fn open(&mut self, id: u32, input: &mut Input<'_>) -> io::Result<Vec<u8>> {
        let path = input.path();
        let flags = input.number();
        let mode = input.creation_mode(0o666);
        let append = flags & 4 != 0;
        let mut options = File::options();
        options
            .read(flags & 1 != 0)
            .write(flags & 2 != 0)
            .append(append)
            .truncate(flags & 16 != 0)
            .mode(mode);
        // Exclusive creation first distinguishes a new file without a
        // metadata race. Undo any additional mask inherited by the test.
        let file = if flags & 8 != 0 {
            match options.create_new(true).open(path) {
                Ok(file) => {
                    file.set_permissions(Permissions::from_mode(mode))?;
                    file
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists && flags & 32 == 0 => {
                    options.create_new(false).open(path)?
                }
                Err(e) => return Err(e),
            }
        } else {
            options.open(path)?
        };
        Ok(self.keep(id, Object::File(file, append)))
    }

    fn list(&mut self, id: u32, key: &[u8]) -> io::Result<Vec<u8>> {
        let Object::Directory(entries) = self.open.get_mut(key).expect("live handle") else {
            panic!("expected a directory")
        };
        let batch = entries.take(64).collect::<io::Result<Vec<_>>>()?;
        if batch.is_empty() {
            return Ok(status(id, StatusCode::Eof));
        }
        let mut body = fields()
            .u32(id)
            .u32(u32::try_from(batch.len()).map_err(io::Error::other)?);
        for entry in batch {
            let name = entry.file_name();
            body = attributes(
                body.bytes(name.as_bytes()).bytes(name.as_bytes()),
                &entry.metadata()?,
            );
        }
        Ok(body.message(NAME))
    }

    fn extended(&mut self, id: u32, input: &mut Input<'_>) -> io::Result<Vec<u8>> {
        match input.bytes() {
            name if name == Extension::LIMITS.name.as_bytes() => {
                return Ok(fields()
                    .u32(id)
                    .u64(262144)
                    .u64(261120)
                    .u64(261120)
                    .u64(1024)
                    .message(EXTENDED_REPLY));
            }
            name if name == Extension::FSYNC.name.as_bytes() => {
                self.file(input.bytes()).sync_all()?;
            }
            name if name == Extension::HARDLINK.name.as_bytes() => {
                fs::hard_link(input.path(), input.path())?;
            }
            name if name == Extension::POSIX_RENAME.name.as_bytes() => {
                fs::rename(input.path(), input.path())?;
            }
            name if name == Extension::STATVFS.name.as_bytes() => {
                fs::metadata(input.path())?;
                let mut reply = fields().u32(id);
                for value in [4096, 4096, 100, 50, 50, 100, 50, 50, 1, 0, 255] {
                    reply = reply.u64(value);
                }
                return Ok(reply.message(EXTENDED_REPLY));
            }
            name => panic!("unknown extension {name:?}"),
        }
        Ok(status(id, StatusCode::Ok))
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "SETSTAT on a regular file of the test"
    )]
    fn answer(&mut self, request: &Seen) -> io::Result<Vec<u8>> {
        let id = request.id;
        let mut input = Input(&request.body);
        let reply = match request.kind {
            OPEN => self.open(id, &mut input)?,
            OPENDIR => self.keep(id, Object::Directory(fs::read_dir(input.path())?)),
            READDIR => self.list(id, input.bytes())?,
            READ => {
                let file = self.file(input.bytes());
                file.seek(SeekFrom::Start(input.long()))?;
                let mut buf = vec![0; input.number() as usize];
                let n = file.read(&mut buf)?;
                if n == 0 {
                    status(id, StatusCode::Eof)
                } else {
                    data(id, &buf[..n])
                }
            }
            STAT | LSTAT | FSTAT => {
                let stat = match request.kind {
                    STAT => fs::metadata(input.path())?,
                    LSTAT => fs::symlink_metadata(input.path())?,
                    _ => self.file(input.bytes()).metadata()?,
                };
                attributes(fields().u32(id), &stat).message(ATTRS)
            }
            REALPATH | READLINK => {
                let path = if request.kind == REALPATH {
                    fs::canonicalize(input.path())?
                } else {
                    fs::read_link(input.path())?
                };
                names(id, &[path.as_os_str().as_bytes()])
            }
            EXTENDED => self.extended(id, &mut input)?,
            kind => {
                match kind {
                    CLOSE => {
                        self.open.remove(input.bytes()).expect("live handle");
                    }
                    WRITE => {
                        let Object::File(file, append) =
                            self.open.get_mut(input.bytes()).expect("live handle")
                        else {
                            panic!("expected a file")
                        };
                        let offset = input.long();
                        if !*append {
                            file.seek(SeekFrom::Start(offset))?;
                        }
                        file.write_all(input.bytes())?;
                    }
                    FSETSTAT => {
                        let file = self.file(input.bytes());
                        input.apply(file)?;
                    }
                    SETSTAT => {
                        let file = File::options().write(true).open(input.path())?;
                        input.apply(&file)?;
                    }
                    SYMLINK => symlink(input.path(), input.path())?,
                    RENAME => {
                        let (from, to) = (input.path(), input.path());
                        fs::hard_link(from, to)?;
                        fs::remove_file(from)?;
                    }
                    REMOVE => fs::remove_file(input.path())?,
                    MKDIR => {
                        let path = input.path();
                        let mode = input.creation_mode(0o777);
                        fs::DirBuilder::new().mode(mode).create(path)?;
                        fs::set_permissions(path, Permissions::from_mode(mode))?;
                    }
                    RMDIR => fs::remove_dir(input.path())?,
                    _ => panic!("unexpected request {kind}"),
                }
                status(id, StatusCode::Ok)
            }
        };
        assert!(input.0.is_empty(), "trailing request fields");
        Ok(reply)
    }
}
