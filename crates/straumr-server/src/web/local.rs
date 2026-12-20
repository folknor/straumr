//! Unlinks a bound socket path. Adapted from net-io local.rs under MIT. See NOTICE.
use std::{io, path::PathBuf};

pub(super) struct SocketFile {
    path: PathBuf,
    id: (u64, u64),
}
impl SocketFile {
    /// `path` is absolute and just bound.
    pub fn new(path: PathBuf) -> io::Result<Self> {
        let id = identity(&path)?;
        Ok(Self { path, id })
    }
}
fn identity(path: &std::path::Path) -> io::Result<(u64, u64)> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.file_type().is_socket() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok((meta.dev(), meta.ino()))
}
impl Drop for SocketFile {
    fn drop(&mut self) {
        // Someone else may have bound the path since.
        if identity(&self.path).ok() == Some(self.id) {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}
