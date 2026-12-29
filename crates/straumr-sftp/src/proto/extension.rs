/// An SFTP extension and the advertisement version this crate supports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Extension {
    /// Name sent on the wire.
    pub name: &'static str,
    /// Version expected in the server's advertisement.
    pub version: &'static [u8],
}

impl Extension {
    /// Rename that replaces the target.
    pub const POSIX_RENAME: Self = Self {
        name: "posix-rename@openssh.com",
        version: b"1",
    };
    /// Flush an open file to storage.
    pub const FSYNC: Self = Self {
        name: "fsync@openssh.com",
        version: b"1",
    };
    /// Space and inode counts of a file system.
    pub const STATVFS: Self = Self {
        name: "statvfs@openssh.com",
        version: b"2",
    };
    /// Create a hard link.
    pub const HARDLINK: Self = Self {
        name: "hardlink@openssh.com",
        version: b"1",
    };
    /// The server's size limits.
    pub const LIMITS: Self = Self {
        name: "limits@openssh.com",
        version: b"1",
    };
}

/// SFTP extension records in wire order. Repeated names are preserved.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Extensions(Vec<ExtensionRecord>);

/// An extension name and its opaque wire data.
#[derive(Clone, PartialEq, Eq)]
pub struct ExtensionRecord {
    /// The wire name.
    pub name: Vec<u8>,
    /// The wire data.
    pub data: Vec<u8>,
}

impl std::fmt::Debug for ExtensionRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExtensionRecord")
            .field("name", &crate::proto::Hidden(self.name.len()))
            .field("data", &crate::proto::Hidden(self.data.len()))
            .finish()
    }
}

impl Extensions {
    /// An empty set of extension records.
    pub const fn new() -> Self {
        Self(Vec::new())
    }

    /// Append a record in wire order.
    pub fn push(&mut self, record: ExtensionRecord) {
        self.0.push(record);
    }

    /// Data in the first record with this name.
    pub fn get(&self, name: &[u8]) -> Option<&[u8]> {
        self.iter()
            .find(|record| record.name == name)
            .map(|record| record.data.as_slice())
    }

    /// Whether any record advertises this exact extension version.
    pub fn supports(&self, extension: Extension) -> bool {
        self.iter().any(|record| {
            record.name == extension.name.as_bytes() && record.data == extension.version
        })
    }

    /// Iterate over records in wire order.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = &ExtensionRecord> {
        self.0.iter()
    }
}
