straumr_base::described! {
    /// A socket path rejected before connecting.
    UnixPathError {
        /// The path given to the `Unix` connector is empty, too long or has a zero
        /// byte in it. A name outside the file system, which Linux has, begins with
        /// one and can have more.
        EmptySocketPath = "empty Unix socket name",
        RelativeSocketPath = "Unix socket path must be absolute",
        SocketPathNul = "Unix socket path contains a zero byte",
        SocketPathTooLong = "Unix socket name is too long",
    }
}
impl std::error::Error for UnixPathError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for UnixPathError {}
