/// An operation on the local transport or subprocess.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SftpPipeOp {
    /// Reading SFTP output.
    ReadOutput,
    /// Writing SFTP input.
    WriteInput,
    /// Flushing SFTP input.
    FlushInput,
    /// Shutting down SFTP input.
    ShutdownInput,
    /// Reading process stderr.
    ReadStderr,
    /// Copying the collected diagnostic tail to a caller-owned sink.
    WriteDiagnostics,
    /// Looking whether the SFTP process has ended, while the session lives.
    Wait,
}

impl SftpPipeOp {
    /// Whether failure ends the SFTP byte stream.
    pub const fn is_transport(self) -> bool {
        match self {
            Self::ReadOutput | Self::WriteInput | Self::FlushInput | Self::ShutdownInput => true,
            Self::ReadStderr | Self::WriteDiagnostics | Self::Wait => false,
        }
    }
}

impl std::fmt::Display for SftpPipeOp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::ReadOutput => "reading SFTP output",
            Self::WriteInput => "writing SFTP input",
            Self::FlushInput => "flushing SFTP input",
            Self::ShutdownInput => "shutting down SFTP input",
            Self::WriteDiagnostics => "writing collected process diagnostics",
            Self::ReadStderr => "reading process stderr",
            Self::Wait => "waiting for the SFTP process",
        })
    }
}

/// The deadline that expired.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SftpTimeout {
    /// Connecting to the server.
    Connect,
    /// The deadline for the session has passed.
    Deadline,
    /// No progress from the server.
    Idle,
}

impl std::fmt::Display for SftpTimeout {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Connect => "connecting to the server",
            Self::Deadline => "the deadline for the session has passed",
            Self::Idle => "no progress from the server",
        })
    }
}

/// What ended an SFTP client session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SftpEnd {
    /// The transport ended during opening without a more specific verdict.
    Connect,
    /// SSH refused the host key.
    HostKey,
    /// SSH reported a login refusal.
    Authentication,
    TimedOut(SftpTimeout),
    /// The transport ended after opening.
    Transport,
    /// The client rejected a protocol message.
    Protocol,
    /// A local failure prevented further work.
    Local,
    /// The caller finished closing the session.
    Closed,
    /// The caller dropped a session that was still open, or gave up opening one.
    Dropped,
}
