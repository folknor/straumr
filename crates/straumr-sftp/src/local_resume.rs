use std::io::{self, SeekFrom};

/// The local file rules shared by the blocking and Tokio drivers.
pub(crate) struct LocalResume {
    pub(crate) offset: u64,
}

impl LocalResume {
    pub(crate) fn create_download(&self) -> bool {
        self.offset == 0
    }

    pub(crate) fn checked_seek(&self, len: u64) -> io::Result<SeekFrom> {
        if len < self.offset {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the local file is shorter than the checkpoint",
            ));
        }
        Ok(SeekFrom::Start(self.offset))
    }
}
