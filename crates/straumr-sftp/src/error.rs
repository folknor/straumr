//! Errors. A message is about this layer: what caused it is only in `source()`.

use std::sync::Arc;
use std::{fmt, io};

use straumr_base::entropy::EntropyError;
use straumr_base::{Known, Shown};

use crate::RemotePath;
use crate::change::{DroppedChanges, Mutation};
use crate::proto::{Extension, StatusCode};
use crate::text::{ForeignText, WholeLine};

pub use crate::proto::Op;

pub use crate::model::{SftpPipeOp as PipeOp, SftpTimeout as Timeout};
pub use straumr_host::ProcessStopOp as StopOp;

/// An operation on the local source or sink of a transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LocalOp {
    /// Opening the file to upload.
    OpenSource,
    /// Opening or checking the download destination.
    OpenTarget,
    /// Positioning a local file at the checkpoint.
    Seek,
    /// Truncating the destination to the checkpoint.
    Resize,
    /// Reading the source of an upload.
    ReadSource,
    /// Writing to the sink of a download. A local file is opened by the first
    /// write or flush.
    WriteSink,
    /// Flushing the sink of a download.
    FlushSink,
}

impl fmt::Display for LocalOp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::OpenSource => "opening the upload source",
            Self::OpenTarget => "opening the download target",
            Self::Seek => "seeking to the local checkpoint",
            Self::Resize => "resizing the download target",
            Self::ReadSource => "reading the upload source",
            Self::WriteSink => "writing the download sink",
            Self::FlushSink => "flushing the download sink",
        })
    }
}

/// An I/O error that is the cause of another. It is the original one, and can be
/// shared.
///
/// `Debug` shows only the kind of one that was made around some other error, unless
/// that is known to quote nobody. The payload is there for who asks
/// with `get_ref()`.
#[derive(Clone)]
pub struct IoCause(pub(crate) Arc<io::Error>);

impl From<io::Error> for IoCause {
    fn from(error: io::Error) -> Self {
        Self(Arc::new(error))
    }
}

impl From<io::ErrorKind> for IoCause {
    fn from(kind: io::ErrorKind) -> Self {
        io::Error::from(kind).into()
    }
}

impl std::ops::Deref for IoCause {
    type Target = io::Error;

    fn deref(&self) -> &io::Error {
        &self.0
    }
}

impl fmt::Debug for IoCause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Shown::new(&*self.0, known).fmt(f)
    }
}

/// The errors that a cause can hold and that quote nobody, for [`Shown`].
///
/// [`Error`] is not among them: it holds paths, and what the server and `ssh` said.
fn known<'a>(error: &'a (dyn std::error::Error + 'static)) -> Option<Known<'a>> {
    straumr_base::plain!(error; InvalidConfig, LocalFault).or_else(|| straumr_host::known(error))
}

pub use crate::proto::{Mismatch, Violation};
/// Local file or adapter failure.
#[derive(Debug, Clone)]
pub enum LocalFault {
    /// The original OS or adapter error.
    Io(IoCause),
    /// A terminal pipe event was followed by WouldBlock.
    TerminalReadiness,
    /// The opened object is not a regular file.
    NotRegular,
    /// A checkpoint requires a longer prefix.
    ShortPrefix {
        /// Minimum required bytes.
        required: crate::Offset,
        /// Observed length.
        actual: crate::ByteCount,
    },
    /// Adapter reported more bytes than its buffer.
    Count {
        /// Buffer length.
        offered: crate::model::Offered,
        /// Reported progress.
        claimed: crate::model::Claimed,
    },
}
impl LocalFault {
    /// Original I/O cause, for a failure of the system or supplied adapter.
    pub fn as_io(&self) -> Option<&io::Error> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
    pub(crate) fn transport(error: io::Error) -> Self {
        straumr_host::over(error).into()
    }

    /// Classification for conversion to standard I/O errors.
    pub fn kind(&self) -> io::ErrorKind {
        match self {
            Self::Io(e) => e.kind(),
            Self::NotRegular => io::ErrorKind::InvalidInput,
            Self::ShortPrefix { .. } => io::ErrorKind::InvalidData,
            Self::Count { .. } | Self::TerminalReadiness => io::ErrorKind::Other,
        }
    }
    fn cause(&self) -> &(dyn std::error::Error + 'static) {
        match self {
            Self::Io(e) => &**e,
            _ => self,
        }
    }
}
impl From<io::Error> for LocalFault {
    fn from(e: io::Error) -> Self {
        Self::Io(e.into())
    }
}
impl From<io::ErrorKind> for LocalFault {
    fn from(e: io::ErrorKind) -> Self {
        Self::Io(e.into())
    }
}
impl fmt::Display for LocalFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => fmt::Display::fmt(&**e, f),
            Self::TerminalReadiness => f.write_str("the pipe failed without saying why"),
            Self::NotRegular => f.write_str("expected a regular local file"),
            Self::ShortPrefix { required, actual } => write!(
                f,
                "checkpoint requires {required} bytes but the file has {actual}"
            ),
            Self::Count { offered, claimed } => write!(
                f,
                "adapter reported {claimed} bytes for a buffer of {offered}"
            ),
        }
    }
}
impl std::error::Error for LocalFault where Self: Send + Sync + 'static {}

/// Why the transfer no longer matches its checkpoint or opening metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Change {
    /// Its size or time differs from the checkpoint.
    CheckpointMismatch,
    /// It is shorter than the checkpoint.
    ShorterThanCheckpoint,
    /// It ended before its size.
    EarlyEof,
    /// During the transfer.
    DuringTransfer,
}

impl fmt::Display for Change {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::CheckpointMismatch => "its size or time differs from the checkpoint",
            Self::ShorterThanCheckpoint => "it is shorter than the checkpoint",
            Self::EarlyEof => "it ended before its size",
            Self::DuringTransfer => "during the transfer",
        })
    }
}

/// A transfer, session or encoding bound.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Limit {
    /// File size allowed by the caller.
    MaxSize {
        /// Maximum bytes, including any resumed prefix.
        limit: crate::ByteCount,
    },
    /// Directory entry count allowed by the caller.
    MaxEntries {
        /// The directory being listed.
        path: RemotePath,
        /// Maximum entries, excluding dot entries.
        limit: crate::EntryLimit,
    },
    /// Byte budget for directory listings.
    ListingBytes {
        /// The directory being listed.
        path: RemotePath,
        /// Maximum accounted bytes.
        limit: crate::ListingBytes,
    },
    /// The file or directory listing cannot fit in local memory.
    Collection(RemotePath),
    /// Decoded replies waiting for collection.
    ReplyBytes(usize),
    /// Open handles, including those waiting for cleanup.
    OpenFiles(usize),
    /// Component budget for recursive directory creation.
    DirectoryDepth(usize),
    /// Byte budget of missing ancestors.
    DirectoryBytes(usize),
    /// Ordinary request slots.
    Outstanding(usize),
    /// Abandoned handle close reserve.
    Cleanup(usize),
    /// Encoded request or field size.
    RequestTooLong {
        /// Request being encoded.
        operation: Op,
        /// Maximum body size, in bytes.
        limit: usize,
    },
    /// The header and handle leave no room for a single data byte.
    NoWriteRoom {
        /// Size of the server handle.
        handle_bytes: usize,
        /// Maximum body size.
        limit: usize,
    },
    /// File offset exceeds 64 bits.
    Offset,
}

impl fmt::Display for Limit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MaxSize { limit } => write!(f, "the file exceeds {limit} bytes"),
            Self::MaxEntries { path, limit } => {
                write!(f, "too many entries in {path} (limit {limit})")
            }
            Self::ListingBytes { path, limit } => {
                write!(f, "listing of {path} exceeds {limit} bytes")
            }
            Self::Collection(path) => write!(f, "cannot collect the reply for {path}"),
            Self::ReplyBytes(_) => f.write_str("decoded replies exceed the session byte budget"),
            Self::OpenFiles(_) => f.write_str("too many open files"),
            Self::DirectoryDepth(n) => write!(f, "more than {n} directory ancestors"),
            Self::DirectoryBytes(n) => write!(f, "directory ancestors exceed {n} bytes"),
            Self::Outstanding(_) => f.write_str("too many outstanding requests"),
            Self::Cleanup(_) => f.write_str("too many handles to clean up"),
            Self::RequestTooLong { operation, limit } => {
                write!(f, "the {operation} request exceeds {limit} bytes")
            }
            Self::NoWriteRoom {
                handle_bytes,
                limit,
            } => write!(
                f,
                "no write fits a {handle_bytes}-byte handle in {limit} bytes"
            ),
            Self::Offset => f.write_str("a file offset beyond 64 bits"),
        }
    }
}

/// A server capability required by an operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Capability {
    /// Support for the required extension version.
    Extension(Extension),
    /// Reporting the size of an open file.
    OpenFileSize,
    /// Reporting the times of an open file.
    OpenFileTimes,
}

/// The setting that an [`InvalidConfig`] is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Setting {
    /// The monotonic session clock.
    Clock,
    /// The host.
    Host,
    /// The port.
    Port,
    /// The remote user name.
    User,
    /// The password.
    Password,
    /// The passphrase of the private key.
    Passphrase,
    /// The path of the private key.
    PrivateKey,
    /// The path of the known hosts file.
    KnownHosts,
    /// The path of the `ssh` configuration file.
    ConfigFile,
    /// The `ssh` program.
    Program,
    /// The askpass program.
    Askpass,
    /// The name of an extra option, by its position, counting from 0.
    OptionName(crate::model::OptionIndex),
    /// Index of an additional inherited variable.
    EnvironmentName(crate::model::EnvironmentIndex),
    /// Index in the supplied environment.
    EnvironmentEntry(crate::model::EnvironmentIndex),
    /// Directory for relative SSH settings.
    BaseDirectory,
    /// Working directory of the child.
    WorkingDirectory,
    /// The value of an extra option, by its position, counting from 0.
    OptionValue(crate::model::OptionIndex),
    /// A session timeout.
    Timeout,
}

impl fmt::Display for Setting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Clock => "the session clock",
            Self::Host => "the host",
            Self::Port => "the port",
            Self::User => "the user name",
            Self::Password => "the password",
            Self::Passphrase => "the passphrase",
            Self::PrivateKey => "the private key file",
            Self::KnownHosts => "the known hosts file",
            Self::ConfigFile => "the configuration file",
            Self::Program => "the SSH program",
            Self::Askpass => "the askpass program",
            Self::WorkingDirectory => "child working directory",
            Self::BaseDirectory => "the SSH settings directory",
            Self::EnvironmentEntry(index) => return write!(f, "environment entry #{index}"),
            Self::EnvironmentName(index) => return write!(f, "environment variable #{index}"),
            Self::OptionName(index) => return write!(f, "the name of extra option #{index}"),
            Self::OptionValue(index) => return write!(f, "the value of extra option #{index}"),
            Self::Timeout => "the timeout",
        })
    }
}

/// The rule that a setting broke.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SettingFault {
    /// A blocking call would prevent this clock from advancing.
    BlockingClock,
    /// It is empty.
    Empty,
    /// It is neither a host name nor an address. A URL, `user@host` and
    /// `host:port` are not accepted.
    NotAHost,
    /// It starts with `-`, ends with a backslash, or holds a character that
    /// `ssh` refuses in a user name.
    UnsafeText,
    /// It holds something other than ASCII letters and digits.
    NotAlphanumeric,
    /// Expected an ASCII identifier.
    InvalidIdentifier,
    /// An empty variable name, an equals sign in it, or a NUL in either part.
    InvalidEnvironment,
    /// A base directory must be absolute. Drive-relative paths are unsupported.
    RelativePath,
    /// The path has a name that the system would change, or is in a namespace without
    /// ordinary files. This is found on Windows only.
    Reinterpreted,
    /// It holds a line break or a NUL.
    LineBreakOrNul,
    /// It has more than `max` bytes.
    TooLong {
        /// The most bytes there can be.
        max: crate::ByteCount,
    },
    /// The number is zero or beyond its limit.
    OutOfRange,
    /// The command already fixes this option.
    AlreadySet,
    /// The path is not UTF-8.
    NotUtf8,
    /// The path holds a control character or `${`, which `ssh` would expand.
    UnquotablePath,
    /// The absolute path has a character across byte 100, where `ssh` cuts its
    /// question for the passphrase.
    CutByPrompt,
    /// The path could not be made absolute. The error has the cause.
    Unresolved,
    /// The file could not be examined or opened. The error has the cause.
    Unreadable,
    /// The path names something other than a regular file, or can name only a directory.
    NotAFile,
    /// The file may not be executed.
    NotExecutable,
    /// The search in `PATH` came to no usable program of this name.
    ProgramNotFound,
    /// It is not set, and something else needs it.
    Required(RequiredBy),
}

impl fmt::Display for SettingFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "is empty",
            Self::BlockingClock => "requires a running executor",
            Self::NotAHost => "is not a host name or address",
            Self::UnsafeText => "is not one that ssh accepts",
            Self::InvalidEnvironment => "has an empty name, an equals sign in the name, or a NUL",
            Self::RelativePath => "requires an absolute path",
            Self::Reinterpreted => "has a path that the system takes for another one",
            Self::InvalidIdentifier => "is not an ASCII identifier",
            Self::NotAlphanumeric => "holds more than ASCII letters and digits",
            Self::LineBreakOrNul => "holds a line break or a NUL",
            Self::TooLong { max } => return write!(f, "has more than {max} bytes"),
            Self::AlreadySet => "is already set by the SFTP command",
            Self::OutOfRange => "is out of range",
            Self::NotUtf8 => "has a path that is not UTF-8",
            Self::UnquotablePath => "has a path with a control character or \"${\"",
            Self::CutByPrompt => {
                return write!(
                    f,
                    "has a path with a character across byte {}",
                    crate::limits::PROMPT_BYTES
                );
            }
            Self::Unresolved => "has a path that cannot be made absolute",
            Self::Unreadable => "cannot be read",
            Self::NotAFile => "is not a regular file",
            Self::NotExecutable => "is not executable",
            Self::ProgramNotFound => "was not found in PATH as a usable program",
            Self::Required(by) => return write!(f, "is missing, which {by}"),
        })
    }
}

/// What needs a setting that is absent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RequiredBy {
    /// A secret together with a configuration file, whose commands would see
    /// what the built-in askpass passes on.
    ConfigFile,
    /// A secret where the built-in askpass is not available.
    NoBuiltInAskpass,
    /// A secret together with a `=` in this setting, or for
    /// [`Setting::PrivateKey`] in its absolute path. The built-in askpass
    /// needs a variable with that in its name.
    EqualsSign(Setting),
    /// A secret together with `SendEnv` or `Include` as the name of the extra
    /// option at this position, counting from 0.
    LeakingOption(crate::model::OptionIndex),
    /// A password where this setting, the host or the value of an extra option,
    /// leaves open which host `ssh` names in its question. The built-in askpass answers
    /// only the one that it expects.
    UnforeseenPrompt(Setting),
}

impl fmt::Display for RequiredBy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ConfigFile => f.write_str("a secret with a configuration file needs"),
            Self::NoBuiltInAskpass => f.write_str("a secret needs on this system"),
            Self::EqualsSign(Setting::PrivateKey) => {
                f.write_str("a secret needs with \"=\" in the absolute path of the private key")
            }
            Self::EqualsSign(setting) => write!(f, "a secret needs with \"=\" in {setting}"),
            Self::LeakingOption(index) => {
                write!(
                    f,
                    "a secret needs with SendEnv or Include as extra option #{index}"
                )
            }
            Self::UnforeseenPrompt(setting) => {
                write!(f, "a password needs where {setting} leaves its prompt open")
            }
        }
    }
}

/// A setting that cannot be used, and the rule it broke.
///
/// It never holds the value, a path included: a password or a whole URL can
/// end up in any setting by mistake.
#[derive(Clone, Debug)]
pub struct InvalidConfig {
    candidate: Option<Box<(crate::model::CandidateIndex, InvalidConfig)>>,
    setting: Setting,
    fault: SettingFault,
    source: Option<IoCause>,
}

impl InvalidConfig {
    /// The first PATH or built-in helper candidate that failed for a reason other than absence,
    /// or the first missing candidate if all were missing. No path is retained.
    pub fn candidate(&self) -> Option<(crate::model::CandidateIndex, &Self)> {
        self.candidate
            .as_deref()
            .map(|(index, cause)| (*index, cause))
    }
    /// The setting.
    pub fn setting(&self) -> Setting {
        self.setting
    }

    /// The rule it broke. For [`SettingFault::Unresolved`] and
    /// [`SettingFault::Unreadable`] the source, of this and of the [`Error`]
    /// around it, is what the system said.
    pub fn fault(&self) -> SettingFault {
        self.fault
    }
}

impl fmt::Display for InvalidConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if matches!(self.setting, Setting::Timeout) && self.fault == SettingFault::OutOfRange {
            return write!(
                f,
                "{} must be positive and at most {:?}",
                self.setting,
                crate::limits::MAX_TIMEOUT
            );
        }
        write!(f, "{} {}", self.setting, self.fault)
    }
}

impl std::error::Error for InvalidConfig
where
    Self: Send + Sync + 'static,
{
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source.as_ref().map(|source| &**source as _)
    }
}

/// The result of an SFTP operation.
pub type Result<T> = std::result::Result<T, Error>;

/// The budget that expired, with the configured length where there is one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Expired {
    /// Opening a session.
    Connect(crate::SessionTimeout),
    /// No transport progress.
    Idle(crate::SessionTimeout),
    /// Absolute deadline.
    Deadline,
}

impl Expired {
    pub(crate) fn error(self, failure: Failure) -> Error {
        Error::TimedOut {
            limit: self,
            failure,
        }
    }

    /// Classification used by diagnostics.
    pub fn kind(self) -> Timeout {
        match self {
            Self::Connect(_) => Timeout::Connect,
            Self::Idle(_) => Timeout::Idle,
            Self::Deadline => Timeout::Deadline,
        }
    }
    /// Configured length, absent for an absolute deadline.
    pub fn duration(self) -> Option<std::time::Duration> {
        match self {
            Self::Connect(t) | Self::Idle(t) => Some(t.get()),
            Self::Deadline => None,
        }
    }
}

/// What is known about a connection that failed.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct Failure {
    pub(crate) session: Option<straumr_base::ids::SessionId>,
    pub(crate) transport: Option<Box<PipeFailure>>,
    /// Evidence from a child, absent for a caller-supplied transport.
    pub process: Option<Box<crate::ProcessReport>>,
}

/// A step in ending the process that failed.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct StopFailure {
    /// The step.
    pub operation: StopOp,
    /// What the system said.
    pub source: IoCause,
}

/// An operation on a pipe or the process that failed.
#[derive(Clone)]
#[non_exhaustive]
pub struct PipeFailure {
    // The pipes and the process record errors independently. Order them before
    // reporting to an observer, which can delay either side indefinitely. It wraps,
    // and is no wider since every error of this crate would grow with it.
    order: u32,
    /// The operation.
    pub operation: PipeOp,
    /// What the system, or a caller's own reader or writer, said. A timeout of the connection
    /// itself has ended that, and is a `ConnectionAborted` with the original as its source: it is
    /// no limit of the session. [`straumr_host::ended_by`] finds it.
    pub source: LocalFault,
}

impl fmt::Debug for PipeFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PipeFailure")
            .field("operation", &self.operation)
            .field("source", &self.source)
            .finish_non_exhaustive()
    }
}

impl PipeFailure {
    fn precedes(&self, other: &Self) -> bool {
        // The two are close together, also where the count has wrapped between them.
        other.order.wrapping_sub(self.order) <= u32::MAX / 2
    }

    /// Return the discarded error so a caller holding a lock can drop it later.
    pub(crate) fn record(slot: &mut Option<Self>, mut candidate: Option<Self>) -> Option<Self> {
        if let Some(new) = &candidate
            && slot.as_ref().is_none_or(|old| new.precedes(old))
        {
            std::mem::swap(slot, &mut candidate);
        }
        candidate
    }

    /// Tell of a failure and keep it.
    #[cfg(feature = "tokio")]
    pub(crate) fn new(
        session: straumr_base::ids::SessionId,
        operation: PipeOp,
        error: io::Error,
    ) -> Self {
        let failure = Self::untold(operation, error);
        crate::reports::Report::begin(&failure, session).tell();
        failure
    }

    /// For whoever makes it known under a lock, with a [`Report`](crate::reports::Report).
    pub(crate) fn untold(operation: PipeOp, error: io::Error) -> Self {
        Self::from_fault(
            operation,
            if operation.is_transport() {
                LocalFault::transport(error)
            } else {
                error.into()
            },
        )
    }
    pub(crate) fn from_fault(operation: PipeOp, source: LocalFault) -> Self {
        use std::sync::atomic::{AtomicU32, Ordering};
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let order = NEXT.fetch_add(1, Ordering::Relaxed);
        Self {
            order,
            operation,
            source,
        }
    }
}

#[test]
fn metadata_omits_ssh_output() {
    let id = crate::session::next_id();
    let mut failure = Failure::of(id);
    failure.process = Some(Box::new(crate::ProcessReport {
        capture: Some(crate::Capture {
            message: ForeignText::new(b"user@host".to_vec()),
            ..Default::default()
        }),
        ..Default::default()
    }));
    let error = Error::Authentication(failure);
    assert!(error.to_string().contains("user@host"));
    let meta = error.metadata();
    assert_eq!(meta.kind, ErrorKind::Authentication);
    assert_eq!(meta.session, Some(id));
    assert_eq!(meta.status, None);
    assert!(!format!("{meta:?}").contains("user@host"));
    assert_eq!(
        error.metadata().to_string(),
        format!("Authentication session=Some({id}) status=None")
    );
}

impl Failure {
    /// Stderr when collected by this session.
    pub fn capture(&self) -> Option<&crate::Capture> {
        self.process.as_ref()?.capture.as_ref()
    }

    /// The retained stderr text, empty if no stream was collected.
    pub fn message(&self) -> &ForeignText {
        self.capture()
            .map_or(&crate::text::EMPTY, |capture| &capture.message)
    }

    /// The earliest I/O failure across the transport, stderr reader and child wait.
    pub fn io(&self) -> Option<&PipeFailure> {
        let mut first = self.transport.as_deref();
        if let Some(process) = &self.process {
            if let crate::Termination::Failed(error) = &process.termination
                && first.is_none_or(|old| error.precedes(old))
            {
                first = Some(error);
            }
            if let Some(crate::Collection::Failed(error)) =
                process.capture.as_ref().map(|capture| &capture.state)
                && first.is_none_or(|old| error.precedes(old))
            {
                first = Some(error);
            }
        }
        first
    }

    fn cleanup(&self) -> Option<&StopFailure> {
        self.process.as_ref()?.cleanup.as_ref()
    }

    /// Write the retained stderr tail once, synchronously, without flushing.
    /// Use a trusted sink. This text may contain server-controlled bytes.
    /// An error may follow a partial write. The sink controls blocking and has
    /// no connection to the child or its descendants.
    pub fn write_diagnostics(
        &self,
        mut sink: impl io::Write,
    ) -> std::result::Result<(), LocalFault> {
        let bytes = self.message().as_bytes();
        let mut rest = &bytes[..bytes.len().min(crate::limits::STDERR_TAIL)];
        while !rest.is_empty() {
            match sink
                .write(rest)
                .map_err(LocalFault::from)
                .and_then(|n| crate::transport::checked_write(n, rest.len()))
            {
                Ok(count) => rest = &rest[count..],
                Err(error) => {
                    if let Some(session) = self.session() {
                        straumr_diagnostics::report!(crate::telemetry::Event::SftpPipeFailed {
                            session,
                            op: PipeOp::WriteDiagnostics,
                            kind: error.kind()
                        });
                    }
                    return Err(error);
                }
            }
        }
        Ok(())
    }

    /// Attribution of SSH diagnostics. Absent for custom transports.
    pub fn login_marks(&self) -> Option<crate::LoginMarks> {
        Some(self.capture()?.login.as_ref()?.marks)
    }

    /// Lines that could not establish a verdict. Absent without SSH parsing.
    pub fn login_evidence(&self) -> Option<crate::LoginEvidence> {
        Some(self.capture()?.login.as_ref()?.evidence)
    }

    /// An option refusal on shared stderr. This hint never determines the error category.
    pub fn rejected_option(&self) -> Option<crate::RejectedOption> {
        self.capture()?.login.as_ref()?.hint
    }

    /// Exit status when observed.
    pub fn exit(&self) -> Option<std::process::ExitStatus> {
        match self.process.as_ref()?.termination {
            crate::Termination::Exited(status) => Some(status),
            _ => None,
        }
    }

    /// Exit code when the child exited normally.
    pub fn exit_code(&self) -> Option<crate::model::ExitCode> {
        self.exit()?.code().map(crate::model::ExitCode::new)
    }
    /// Terminating signal on Unix.
    pub fn signal(&self) -> Option<crate::model::SignalNumber> {
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt;
            self.exit()?.signal().map(crate::model::SignalNumber::new)
        }
        #[cfg(not(unix))]
        {
            None
        }
    }

    /// Nothing is known yet but whose failure it is.
    pub(crate) fn of(session: straumr_base::ids::SessionId) -> Self {
        Self {
            session: Some(session),
            ..Self::default()
        }
    }

    /// The number of the session that failed, as the diagnostic events about it have it.
    pub fn session(&self) -> Option<straumr_base::ids::SessionId> {
        self.session
    }

    fn is_silent(&self) -> bool {
        self.exit_code().is_none()
            && self.signal().is_none()
            && self.message().is_empty()
            && self.io().is_none()
            && self.cleanup().is_none()
    }

    /// The cleanup cause omitted from the primary error chain when I/O failed first.
    pub fn secondary_cause(&self) -> Option<&io::Error> {
        self.io()?;
        Some(&self.cleanup()?.source)
    }

    fn cause(&self) -> Option<&(dyn std::error::Error + 'static)> {
        if let Some(failure) = self.io() {
            return Some(failure.source.cause());
        }
        Some(&*self.cleanup()?.source)
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut detail = false;
        if let Some(error) = self.io() {
            write!(f, "{} failed", error.operation)?;
            detail = true;
        }
        if let Some(error) = self.cleanup() {
            if detail {
                f.write_str(", ")?;
            }
            write!(f, "{} failed", error.operation)?;
            detail = true;
        }
        if detail {
            if self.exit_code().is_none() && self.signal().is_none() && self.message().is_empty() {
                return Ok(());
            }
            f.write_str(": ")?;
        }
        let exit = self
            .exit_code()
            .map(|code| ("exit status", code.get()))
            .or_else(|| self.signal().map(|signal| ("signal", signal.get())));
        match (exit, self.message().is_empty()) {
            (Some((kind, value)), true) => write!(f, "{kind}: {value}, with no message"),
            (Some((kind, value)), false) => write!(f, "{} ({kind}: {value})", self.message()),
            (None, true) => f.write_str("no further detail"),
            (None, false) => write!(f, "{}", self.message()),
        }
    }
}

/// Why a remote path cannot be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PathFault {
    /// It is empty.
    Empty,
    /// It holds a NUL byte.
    Nul,
    /// It does not name a file.
    MissingFileName,
    /// The name is `.` or `..` or contains a slash.
    InvalidComponent,
    /// The server returned more than two dot entries in a directory.
    ExcessDotEntries,
}

impl fmt::Display for PathFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "it is empty",
            Self::Nul => "it holds a NUL byte",
            Self::ExcessDotEntries => "the server returned more than two dot entries",
            Self::InvalidComponent => "the name is . or .. or contains a slash",
            Self::MissingFileName => "it does not name a file",
        })
    }
}

/// Why a path cannot be a [`LocalPath`](crate::LocalPath).
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum LocalPathFault {
    /// It is empty.
    Empty,
    /// It, or the directory that it counts from, holds a NUL byte.
    Nul,
    /// The directory that it counts from is not absolute.
    RelativeBase,
    /// It counts from the current directory of a Windows drive, as `D:file` does.
    DriveRelative,
    /// It ends with a separator, `.` or `..`, or is a root, so it can name only a directory.
    NamesDirectory,
    /// The system would change the name, or it is in a namespace without ordinary files.
    /// This is found on Windows only.
    Reinterpreted,
    /// The system could not make it absolute, or say what the working directory is.
    Unresolved(IoCause),
}

impl fmt::Display for LocalPathFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "it is empty",
            Self::Nul => "it holds a NUL byte",
            Self::RelativeBase => "its base directory is not absolute",
            Self::DriveRelative => "it is relative to a drive",
            Self::NamesDirectory => "it names a directory",
            Self::Reinterpreted => "the system takes it for another path",
            Self::Unresolved(_) => "it cannot be made absolute",
        })
    }
}

/// Which internal SFTP invariant failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum InternalFault {
    /// The driver claimed more bytes than were available.
    OutputCount,
    /// A checked reply did not match the ticket that requested it.
    ReplyType,
    /// A blocking operation did not finish.
    BlockingPending,
    /// A change has no entry.
    MissingEntry,
    /// A wait nobody could stop was stopped.
    UnexpectedStop,
    /// An opened file has no handle.
    MissingHandle,
}

impl fmt::Display for InternalFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::OutputCount => "the driver consumed more than the available output",
            Self::ReplyType => "a checked reply disagreed with its ticket",
            Self::BlockingPending => "a blocking operation did not finish",
            Self::MissingEntry => "a change has no entry",
            Self::UnexpectedStop => "a wait nobody could stop was stopped",
            Self::MissingHandle => "an opened file has no handle",
        })
    }
}

/// Everything that can go wrong.
///
/// Query the client's `is_usable()` after an operation to determine whether
/// the connection can still be used.
///
/// No error says which host it is about, and neither does a session. A caller with several
/// sessions has to keep the name beside each and add it to what it logs. Only the caller has
/// it in every case: a connect that fails leaves no session to ask, and a session made from
/// a command was told no host. [`Error::session`] leads from an error that ended a session,
/// or kept it from opening, to the diagnostic events about that session.
///
/// If the session ends before the server has answered a request that changes
/// something, the error is [`Error::Unconfirmed`], or for the rename of an atomic
/// upload [`Error::CommitUnknown`], which has one more cause. With any other error
/// the server has answered every such request of the call, or cannot have acted on it. There are two
/// exceptions. Of the data of an upload the checkpoint says how much is known to be
/// written, and more can be. And what an atomic upload does to its temporary file
/// is in `Sftp::interrupted_upload`.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum Error {
    /// The connection settings cannot be used. Nothing was started.
    InvalidConfig(InvalidConfig),
    /// The remote path cannot be used for this operation. Nothing was sent.
    InvalidPath(PathFault),
    /// The path cannot name a local file. It is not in here.
    InvalidLocalPath(LocalPathFault),
    /// The handle belongs to another session.
    ForeignHandle,
    /// The checkpoint was begun for another remote path, or with another
    /// [`UploadOptions::overwrite`](crate::UploadOptions::overwrite), or lacks
    /// confirmation of creation for a nonzero exclusive resume.
    CheckpointMismatch,
    /// A [`Session`](crate::session::Session) was given a request before the
    /// server's version arrived. It can still be used.
    NotReady,
    /// A mistake of this crate.
    Internal(InternalFault),
    /// [`SessionOptions::entropy`](crate::SessionOptions::entropy) gave no random bytes for
    /// a temporary upload name. Nothing was asked of the server.
    RandomUnavailable(EntropyError),
    /// The entropy source generated the destination itself as the temporary name.
    TemporaryNameCollision,
    /// Starting the configured process failed. Which
    /// program that was is left out, as is every value in [`InvalidConfig`].
    Spawn {
        /// Attempt that failed, when launched for a session.
        session: Option<straumr_base::ids::SessionId>,
        /// Whether the crate chose the default SSH program.
        program_choice: crate::ProgramChoice,
        /// What the system said.
        source: IoCause,
    },
    /// Setting up driver pipes failed. If the child had started, the driver
    /// requested that it be killed.
    Pipes {
        /// Attempt that failed, when launched for a session.
        session: Option<straumr_base::ids::SessionId>,
        /// Setup step and stream involved.
        stage: crate::PipeStage,
        /// What the system said.
        source: IoCause,
    },
    /// All places for child processes or blocking workers are in use.
    WorkerCapacity {
        /// The role that needed a place. The reaper holds one per child.
        role: straumr_host::ThreadRole,
        /// Number of places in the shared pool.
        limit: crate::model::WorkerLimit,
        /// The attempt that needed the place.
        session: Option<straumr_base::ids::SessionId>,
    },
    /// A named SFTP driver thread could not be started.
    WorkerSpawn {
        /// Attempt that failed, when launched for a session.
        session: Option<straumr_base::ids::SessionId>,
        /// Role of the driver thread.
        role: straumr_host::ThreadRole,
        /// The thread creation error.
        source: IoCause,
    },
    /// No SFTP session could be set up.
    Connect(Failure),
    /// `ssh` refused the server's host key.
    ///
    /// This and [`Error::Authentication`] are read from standard error of `ssh`,
    /// where others write too. Each needs a line that the `ssh` started here has marked
    /// with its process ID, and none counts once `ssh` was seen to say that the login
    /// succeeded. So neither is about a jump host: a refusal there is
    /// [`Error::Connect`], with its text. A guessed ID can still deceive, so tell the
    /// user, but trust no other key because of it.
    ///
    /// When OpenSSH omits its process ID, both failures are
    /// [`Error::Connect`]. [`SshConfig::program`](crate::SshConfig::program) names other
    /// cases.
    HostKey(Failure),
    /// The login failed: the server refused the credentials, or `ssh` could not use
    /// them, such as an encrypted key without its passphrase.
    ///
    /// The words for too many attempts are read from an unmarked line, if the marked one
    /// behind it says that the same peer ended the connection.
    ///
    /// The server can say that there were too many failures before `ssh` has checked its
    /// host key, so this alone does not show that a password is wrong.
    Authentication(Failure),
    /// A time limit expired.
    TimedOut {
        /// Which one.
        limit: Expired,
        /// What was known by then. Nothing more was waited for.
        failure: Failure,
    },
    /// The connection ended while the session was in use.
    Closed(Failure),
    /// An earlier failure ended this session. Connect again.
    Disconnected,
    /// The server broke the protocol.
    Protocol {
        /// How.
        violation: Violation,
        /// The number of the session, or `None` from a
        /// [`Decoder`](crate::proto::Decoder) that is in none.
        session: Option<straumr_base::ids::SessionId>,
    },
    /// A directory listing contained an unsafe name.
    UnsafeName(RemotePath, ForeignText, PathFault),
    /// The server refused a request.
    Status {
        /// The server's outcome code.
        code: StatusCode,
        /// The server's text.
        message: ForeignText,
        /// The request that was refused.
        operation: Op,
        /// The remote path involved.
        path: RemotePath,
        /// Both operands and their roles for link and rename requests.
        operands: Option<Box<Mutation>>,
    },
    /// The session ended after the server was sent this and before it answered.
    /// The change may have been made or not.
    Unconfirmed {
        /// What the server was asked for.
        change: Mutation,
        /// What ended the session.
        source: Box<Error>,
    },
    /// MKDIR was refused and the follow-up directory check itself failed.
    DirectoryCheck {
        /// The original refusal, including the directory name.
        creation: Box<Error>,
        /// The failure of STAT or OPENDIR.
        source: Box<Error>,
    },
    /// A positional read failed after delivering a prefix.
    PartialRead {
        /// Number of bytes copied into the caller's buffer.
        delivered: crate::model::Delivered,
        /// What prevented reading the rest.
        source: Box<Error>,
    },
    /// `write_at` failed after part of the data was written.
    PartialWrite {
        /// How many bytes, from the first on, the server says it has written. Of
        /// a part that it refused it can have written the beginning: with
        /// [`Error::Status`] as the source that is the one after these. No other
        /// was sent.
        confirmed: crate::Confirmed,
        /// What the rest failed on.
        source: Box<Error>,
    },
    /// The session was closed, and calls, or files open for writing, had been
    /// dropped before. Nobody has asked what became of their changes, and not all
    /// of those are known to be made. See `Sftp::take_dropped_changes`.
    Unsettled {
        /// All that nobody has asked about.
        dropped: DroppedChanges,
        /// What else went wrong while closing.
        source: Option<Box<Error>>,
    },
    /// A path exists but is not a directory.
    NotADirectory {
        /// The path that was expected to be a directory.
        path: RemotePath,
    },
    /// The server lacks a capability the operation needs.
    Unsupported(Capability),
    /// A limit the caller set, or a fixed limit of this crate, was reached.
    LimitExceeded(Limit),
    /// The remote file is not the one the transfer began with. Bytes already
    /// delivered must be discarded. Resumable transfers reset the checkpoint.
    Changed(RemotePath, Change),
    /// After an upload the remote file does not have the expected size.
    /// Resumable uploads reset the checkpoint: see
    /// [`UploadCheckpoint`](crate::UploadCheckpoint) for what that means for an
    /// exclusive one.
    SizeMismatch {
        /// Remote file checked after writing.
        path: RemotePath,
        /// Bytes sent.
        expected: crate::Offset,
        /// Size the server reports.
        actual: crate::ByteCount,
    },
    /// The local source or sink failed.
    Local {
        /// What was done with it.
        operation: LocalOp,
        /// Its own error.
        source: LocalFault,
    },
    /// I/O on a named local file failed.
    LocalFile {
        /// The local file involved in the operation.
        path: std::path::PathBuf,
        /// What was done with it.
        operation: LocalOp,
        /// The local cause.
        source: LocalFault,
    },
    /// Nobody can tell whether an atomic upload was published. The target may have
    /// the new contents. `Sftp::interrupted_upload` says what is known of the
    /// temporary file.
    ///
    /// Either the session ended before the server answered the rename. Or the
    /// server refused the rename, and then the temporary file, which it had
    /// confirmed to have made, was not there to be removed: the rename was done
    /// after all, or somebody else removed the file. The session can go on after
    /// that.
    CommitUnknown {
        /// The intended final name.
        target: RemotePath,
        /// The temporary remote name.
        temporary: RemotePath,
        /// What ended the session, or [`Error::Status`] with the refusal of the
        /// rename. [`Error::status`] does not look in here, since that refusal
        /// is in doubt.
        source: Box<Error>,
    },
}

impl Error {
    pub(crate) fn record_candidate(
        &mut self,
        index: crate::model::CandidateIndex,
        reason: InvalidConfig,
    ) {
        let Self::InvalidConfig(error) = self else {
            return;
        };
        let absent = |c: &InvalidConfig| {
            c.source
                .as_ref()
                .is_some_and(|e| e.0.kind() == io::ErrorKind::NotFound)
        };
        if error
            .candidate()
            .is_none_or(|(_, old)| absent(old) && !absent(&reason))
        {
            error.candidate = Some(Box::new((index, reason)));
        }
    }

    pub(crate) fn config(setting: Setting, fault: SettingFault) -> Self {
        Self::InvalidConfig(InvalidConfig {
            candidate: None,
            setting,
            fault,
            source: None,
        })
    }

    /// A setting with a path that is none of a local file.
    pub(crate) fn misplaced(setting: Setting, fault: LocalPathFault) -> Self {
        let fault = match fault {
            LocalPathFault::Unresolved(source) => {
                return Self::InvalidConfig(InvalidConfig {
                    candidate: None,
                    setting,
                    fault: SettingFault::Unresolved,
                    source: Some(source),
                });
            }
            LocalPathFault::Empty => SettingFault::Empty,
            LocalPathFault::Nul => SettingFault::LineBreakOrNul,
            LocalPathFault::RelativeBase | LocalPathFault::DriveRelative => {
                SettingFault::RelativePath
            }
            LocalPathFault::NamesDirectory => SettingFault::NotAFile,
            LocalPathFault::Reinterpreted => SettingFault::Reinterpreted,
        };
        Self::config(setting, fault)
    }

    pub(crate) fn unreadable(setting: Setting, source: io::Error) -> Self {
        Self::InvalidConfig(InvalidConfig {
            candidate: None,
            setting,
            fault: SettingFault::Unreadable,
            source: Some(source.into()),
        })
    }

    /// Whether a resumable transfer must discard its checkpoint. It has done so
    /// itself when it returns this error. An exclusive upload then no longer
    /// counts the file as its own: see [`UploadCheckpoint`](crate::UploadCheckpoint).
    pub fn invalidates_checkpoint(&self) -> bool {
        matches!(self, Self::Changed(..) | Self::SizeMismatch { .. })
    }

    pub(crate) fn worker_capacity(
        role: straumr_host::ThreadRole,
        full: straumr_base::Full,
    ) -> Self {
        Self::WorkerCapacity {
            role,
            limit: crate::model::WorkerLimit::new(full.limit),
            session: None,
        }
    }

    pub(crate) fn with_local_path(self, path: &crate::LocalPath) -> Self {
        match self {
            Self::Local { operation, source } => Self::LocalFile {
                path: path.as_ref().to_owned(),
                operation,
                source,
            },
            error => error,
        }
    }

    /// Whether the server said that the file does not exist.
    pub fn is_not_found(&self) -> bool {
        self.status().is_some_and(StatusCode::means_absent)
    }

    /// Whether the server denied permission.
    pub fn is_permission_denied(&self) -> bool {
        self.status().is_some_and(StatusCode::denied)
    }

    /// Bounded log metadata without paths, server messages, SSH output or foreign errors.
    /// Use [`crate::WithCauses`] only where those details may be disclosed.
    pub fn metadata(&self) -> ErrorMetadata {
        ErrorMetadata {
            kind: self.kind(),
            session: self.session(),
            status: self.status(),
            dropped: if let Self::Unsettled { dropped, .. } = self {
                Some(dropped.counts())
            } else {
                None
            },
        }
    }
    /// The number of the session that this error ended or kept from opening, as the diagnostic
    /// events about it have it. `None` for one that is about a single call or its arguments,
    /// that came before transport setup (including SSH settings resolution), or that only repeats that
    /// the session is over.
    pub fn session(&self) -> Option<straumr_base::ids::SessionId> {
        self.details().0
    }

    // Every wrapper chooses both projections together. Status forwarding and
    // retry semantics have independent rules.
    fn details(
        &self,
    ) -> (
        Option<straumr_base::ids::SessionId>,
        Option<&(dyn std::error::Error + 'static)>,
    ) {
        use std::error::Error as _;
        match self {
            Self::Connect(f)
            | Self::HostKey(f)
            | Self::Authentication(f)
            | Self::TimedOut { failure: f, .. }
            | Self::Closed(f) => (f.session(), f.cause()),
            Self::Protocol { session, .. } | Self::WorkerCapacity { session, .. } => {
                (*session, None)
            }
            Self::InvalidConfig(e) => (None, e.source()),
            Self::InvalidLocalPath(LocalPathFault::Unresolved(source)) => (None, Some(&**source)),
            Self::WorkerSpawn {
                session, source, ..
            }
            | Self::Spawn {
                session, source, ..
            }
            | Self::Pipes {
                session, source, ..
            } => (*session, Some(&**source)),
            Self::DirectoryCheck { source, .. }
            | Self::CommitUnknown { source, .. }
            | Self::Unconfirmed { source, .. }
            | Self::PartialRead { source, .. }
            | Self::PartialWrite { source, .. }
            | Self::Unsettled {
                source: Some(source),
                ..
            } => (source.session(), Some(source.as_ref())),
            Self::Local { source, .. } | Self::LocalFile { source, .. } => {
                (None, Some(source.cause()))
            }
            Self::RandomUnavailable(error) => (None, Some(error)),
            Self::Unsettled { source: None, .. }
            | Self::InvalidPath(..)
            | Self::InvalidLocalPath(..)
            | Self::ForeignHandle
            | Self::CheckpointMismatch
            | Self::NotReady
            | Self::Internal(..)
            | Self::TemporaryNameCollision
            | Self::Disconnected
            | Self::UnsafeName(..)
            | Self::Status { .. }
            | Self::NotADirectory { .. }
            | Self::Unsupported(..)
            | Self::LimitExceeded(..)
            | Self::Changed(..)
            | Self::SizeMismatch { .. } => (None, None),
        }
    }

    /// Say whose this is, if that was not known where it was made.
    pub(crate) fn in_session(mut self, id: straumr_base::ids::SessionId) -> Self {
        match &mut self {
            Self::Protocol { session, .. }
            | Self::WorkerCapacity { session, .. }
            | Self::WorkerSpawn { session, .. }
            | Self::Spawn { session, .. }
            | Self::Pipes { session, .. } => {
                session.get_or_insert(id);
            }
            Self::InvalidConfig(..)
            | Self::InvalidPath(..)
            | Self::InvalidLocalPath(..)
            | Self::ForeignHandle
            | Self::CheckpointMismatch
            | Self::NotReady
            | Self::Internal(..)
            | Self::RandomUnavailable(..)
            | Self::TemporaryNameCollision
            | Self::Connect(..)
            | Self::HostKey(..)
            | Self::Authentication(..)
            | Self::TimedOut { .. }
            | Self::Closed(..)
            | Self::Disconnected
            | Self::UnsafeName(..)
            | Self::Status { .. }
            | Self::Unconfirmed { .. }
            | Self::DirectoryCheck { .. }
            | Self::PartialRead { .. }
            | Self::PartialWrite { .. }
            | Self::Unsettled { .. }
            | Self::NotADirectory { .. }
            | Self::Unsupported(..)
            | Self::LimitExceeded(..)
            | Self::Changed(..)
            | Self::SizeMismatch { .. }
            | Self::Local { .. }
            | Self::LocalFile { .. }
            | Self::CommitUnknown { .. } => {}
        }
        self
    }

    /// The server's status code, if it answered with one.
    pub fn status(&self) -> Option<StatusCode> {
        match self {
            Error::Status { code, .. } => Some(*code),
            Error::DirectoryCheck { creation, .. } => creation.status(),
            Error::PartialRead { source, .. } | Error::PartialWrite { source, .. } => {
                source.status()
            }
            _ => None,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::InvalidConfig(invalid) => write!(f, "invalid SFTP settings: {invalid}"),
            Error::RandomUnavailable(_) => {
                f.write_str("no random bytes for the name of a temporary file")
            }
            Error::TemporaryNameCollision => {
                f.write_str("temporary upload name collides with its destination")
            }
            Error::InvalidPath(text) => write!(f, "invalid remote path: {text}"),
            Error::InvalidLocalPath(text) => write!(f, "invalid local path: {text}"),
            Error::WorkerCapacity { role, limit, .. } => {
                let pool = if *role == straumr_host::ThreadRole::Reaper {
                    "child process"
                } else {
                    "blocking worker"
                };
                write!(f, "all {limit} {pool} places in use")
            }
            Error::WorkerSpawn { role, .. } => write!(f, "cannot start the {} thread", role.name()),
            Error::ForeignHandle => f.write_str("the handle was not opened by this session"),
            Error::CheckpointMismatch => f.write_str("the checkpoint does not fit this transfer"),
            Error::NotReady => f.write_str("the SFTP session has not begun yet"),
            Error::Internal(text) => write!(f, "internal SFTP error: {text}"),
            Error::Pipes { stage, .. } => write!(f, "cannot set up the SFTP pipes ({stage:?})"),
            Error::Spawn { program_choice, .. } => {
                let program = if *program_choice == crate::ProgramChoice::DefaultSsh {
                    "default SSH"
                } else {
                    "configured SFTP"
                };
                write!(f, "cannot start the {program} process")
            }
            Error::Connect(failure) => write!(f, "cannot open an SFTP session: {failure}"),
            Error::HostKey(failure) => write!(f, "host key verification failed: {failure}"),
            Error::Authentication(failure) => write!(f, "authentication failed: {failure}"),
            Error::TimedOut { limit, failure } => {
                write!(f, "timed out: {}", limit.kind())?;
                if let Some(length) = limit.duration() {
                    write!(f, " ({length:?})")?;
                }
                if failure.is_silent() {
                    return Ok(());
                }
                write!(f, ": {failure}")
            }
            Error::Closed(failure) => write!(f, "the SFTP connection closed: {failure}"),
            Error::Disconnected => f.write_str("the SFTP session has already ended"),
            Error::UnsafeName(path, _, PathFault::ExcessDotEntries) => {
                write!(
                    f,
                    "the listing of {path} contains more than two dot entries"
                )
            }
            Error::UnsafeName(path, name, _) => {
                write!(f, "the listing of {path} holds the unsafe name \"{name}\"")
            }
            Error::Protocol { violation, .. } => write!(f, "SFTP protocol error: {violation}"),
            Error::Status {
                code,
                message,
                operation,
                path,
                operands,
            } => {
                if let Some(change) = operands {
                    write!(f, "{change}: ")?;
                } else {
                    write!(f, "{operation} {path}: ")?;
                }
                let code = code.as_raw();
                if message.is_empty() {
                    write!(f, "SFTP status {code}")
                } else {
                    write!(f, "{message} (SFTP status {code})")
                }
            }
            Error::Unconfirmed { change, .. } => write!(
                f,
                "the SFTP session ended before the server confirmed: {change}"
            ),
            Error::DirectoryCheck { creation, .. } => {
                write!(f, "{creation}, then checking the directory failed")
            }
            Error::PartialRead { delivered, .. } => {
                write!(f, "read {delivered} bytes before the failure")
            }
            Error::PartialWrite { confirmed, .. } => {
                write!(f, "writing failed after {confirmed} bytes")
            }
            Error::Unsettled { dropped, .. } => {
                f.write_str("changes of dropped calls were refused, cut off or not confirmed:")?;
                let mut separator = " ";
                let mut changes = dropped.changes.iter().filter(|change| !change.is_done());
                let mut uploads = dropped.uploads.iter().filter(|upload| !upload.is_settled());
                for change in changes.by_ref().take(crate::limits::EXAMPLES) {
                    write!(f, "{separator}{}", change.change())?;
                    separator = ", ";
                }
                for upload in uploads.by_ref().take(crate::limits::EXAMPLES) {
                    write!(f, "{separator}atomic upload of {}", upload.path)?;
                    separator = ", ";
                }
                let omitted = changes.count() + uploads.count();
                if omitted != 0 {
                    write!(f, "{separator}{omitted} more")?;
                    separator = ", ";
                }
                if dropped.forgotten.get() != 0 {
                    write!(f, "{separator}{} forgotten", dropped.forgotten)?;
                }
                Ok(())
            }
            Error::NotADirectory { path } => {
                write!(f, "create_dir_all {path}: exists and is not a directory")
            }
            Error::Unsupported(capability) => {
                let what = match capability {
                    Capability::Extension(extension) => extension.name,
                    Capability::OpenFileSize => "stating the size of an open file",
                    Capability::OpenFileTimes => "stating the times of an open file",
                };
                write!(f, "the server does not support {what}")
            }
            Error::LimitExceeded(what) => write!(f, "limit exceeded: {what}"),
            Error::Changed(path, text) => write!(f, "the remote file {path} changed: {text}"),
            Error::SizeMismatch {
                path,
                expected,
                actual,
            } => {
                write!(f, "sent {expected} bytes but {path} has {actual}")
            }
            Error::Local { operation, .. } => write!(f, "{operation} failed"),
            Error::LocalFile {
                path, operation, ..
            } => {
                let path = WholeLine(path.as_os_str().as_encoded_bytes());
                write!(f, "{operation} {path} failed")
            }
            Error::CommitUnknown { temporary, .. } => write!(
                f,
                "cannot tell whether the atomic upload by way of {temporary} was published"
            ),
        }
    }
}

impl std::error::Error for Error
where
    Self: Send + Sync + 'static,
{
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.details().1
    }
}

/// No kind here makes whoever gets it repeat the call by itself, which could do
/// something twice or go on for ever: what is not known, and why `ssh` got no
/// session, are `Other`, and so is a local `Interrupted` or `WouldBlock`. A
/// `TimedOut` has ended the session or prevented it from opening.
impl From<Error> for io::Error {
    fn from(error: Error) -> Self {
        let kind = match &error {
            Error::InvalidLocalPath(LocalPathFault::Unresolved(source)) => {
                straumr_host::lasting(source.kind())
            }
            Error::InvalidConfig(_)
            | Error::InvalidPath(_)
            | Error::InvalidLocalPath(_)
            | Error::ForeignHandle
            | Error::CheckpointMismatch
            | Error::NotReady => io::ErrorKind::InvalidInput,
            Error::WorkerCapacity { .. } => io::ErrorKind::QuotaExceeded,
            Error::WorkerSpawn { source, .. }
            | Error::Spawn { source, .. }
            | Error::Pipes { source, .. } => straumr_host::lasting(source.kind()),
            Error::Local { source, .. } | Error::LocalFile { source, .. } => {
                straumr_host::lasting(source.kind())
            }
            Error::Authentication(_) => io::ErrorKind::PermissionDenied,
            Error::TimedOut { .. } => io::ErrorKind::TimedOut,
            Error::Closed(_) => io::ErrorKind::ConnectionAborted,
            Error::Disconnected => io::ErrorKind::NotConnected,
            Error::Protocol { .. }
            | Error::UnsafeName(..)
            | Error::Changed(..)
            | Error::SizeMismatch { .. } => io::ErrorKind::InvalidData,
            Error::Status { code, .. } => code.io_kind(),
            Error::NotADirectory { .. } => io::ErrorKind::NotADirectory,
            Error::Unsupported(_) => io::ErrorKind::Unsupported,
            Error::Connect(_)
            | Error::HostKey(_)
            | Error::Unconfirmed { .. }
            | Error::DirectoryCheck { .. }
            | Error::PartialRead { .. }
            | Error::PartialWrite { .. }
            | Error::Unsettled { .. }
            | Error::CommitUnknown { .. }
            | Error::Internal(_)
            | Error::LimitExceeded(_)
            | Error::TemporaryNameCollision
            | Error::RandomUnavailable(_) => io::ErrorKind::Other,
        };
        io::Error::new(kind, error)
    }
}

pub(crate) fn protocol(violation: Violation) -> Error {
    Error::Protocol {
        violation,
        session: None,
    }
}

/// An end stays in the session until delivery. A dropped call loses only
/// its context, even if it has already learned that the connection failed.
#[derive(Debug)]
pub(crate) enum Fault {
    Call(Error),
    End(Vec<Frame>),
}

#[derive(Debug)]
pub(crate) enum Frame {
    Unconfirmed(Mutation),
    Unsettled(DroppedChanges),
    PartialWrite(crate::Confirmed),
    PartialRead(crate::model::Delivered),
    CommitUnknown(RemotePath, RemotePath),
    DirectoryCheck(Box<Error>),
}

impl Frame {
    fn wrap(self, error: Error) -> Error {
        let source = Box::new(error);
        match self {
            Self::Unconfirmed(change) => Error::Unconfirmed { change, source },
            Self::Unsettled(dropped) => Error::Unsettled {
                dropped,
                source: Some(source),
            },
            Self::PartialWrite(confirmed) => Error::PartialWrite { confirmed, source },
            Self::PartialRead(delivered) => Error::PartialRead { delivered, source },
            Self::CommitUnknown(target, temporary) => Error::CommitUnknown {
                target,
                temporary,
                source,
            },
            Self::DirectoryCheck(creation) => Error::DirectoryCheck { creation, source },
        }
    }
}

impl From<Error> for Fault {
    fn from(error: Error) -> Self {
        Self::Call(error)
    }
}

impl Fault {
    pub(crate) fn unconfirmed(&self) -> bool {
        match self {
            Self::Call(error) => matches!(error, Error::Unconfirmed { .. }),
            Self::End(frames) => matches!(frames.last(), Some(Frame::Unconfirmed(_))),
        }
    }

    pub(crate) fn within(self, frame: Frame) -> Self {
        match self {
            Self::Call(error) => frame.wrap(error).into(),
            Self::End(mut frames) => {
                frames.push(frame);
                Self::End(frames)
            }
        }
    }

    pub(crate) fn deliver(self, end: impl FnOnce() -> Error) -> Error {
        match self {
            Self::Call(error) => error,
            Self::End(frames) => frames
                .into_iter()
                .fold(end(), |error, frame| frame.wrap(error)),
        }
    }
}

/// What the client's own functions give.
pub(crate) type Res<T> = std::result::Result<T, Fault>;

macro_rules! categories {
    ($($variant:ident),* $(,)?) => {
        /// Classification without private details.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[non_exhaustive]
        pub enum ErrorKind {
            $(#[doc=concat!("See [`Error::",stringify!($variant),"`].")] $variant,)*
        }
        impl Error {
            /// Category of the outer error.
            pub fn kind(&self) -> ErrorKind {
                match self { $(Self::$variant { .. } => ErrorKind::$variant,)* }
            }
        }
    };
}

categories! {
    InvalidConfig,
    InvalidPath,
    InvalidLocalPath,
    ForeignHandle,
    CheckpointMismatch,
    NotReady,
    Internal,
    RandomUnavailable,
    TemporaryNameCollision,
    Spawn,
    Pipes,
    WorkerCapacity,
    WorkerSpawn,
    Connect,
    HostKey,
    Authentication,
    TimedOut,
    Closed,
    Disconnected,
    Protocol,
    UnsafeName,
    Status,
    Unconfirmed,
    DirectoryCheck,
    PartialRead,
    PartialWrite,
    Unsettled,
    NotADirectory,
    Unsupported,
    LimitExceeded,
    Changed,
    SizeMismatch,
    Local,
    LocalFile,
    CommitUnknown,
}

/// Bounded fields safe for diagnostic output.
#[derive(Debug, Clone, Copy)]
pub struct ErrorMetadata {
    /// Outer error.
    pub kind: ErrorKind,
    /// Attempt that failed.
    pub session: Option<straumr_base::ids::SessionId>,
    /// Server refusal.
    pub status: Option<StatusCode>,
    dropped: Option<crate::change::DroppedCounts>,
}
impl fmt::Display for ErrorMetadata {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:?} session={:?} status={:?}",
            self.kind, self.session, self.status
        )?;
        if let Some(dropped) = self.dropped {
            write!(f, " {dropped:?}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
