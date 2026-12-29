//! The ordinary ephemeral listener in either runtime.
pub trait Loopback: Sized {
    fn loopback() -> Self;
}
impl Loopback for std::net::TcpListener {
    fn loopback() -> Self {
        Self::bind("127.0.0.1:0").unwrap()
    }
}
impl Loopback for tokio::net::TcpListener {
    fn loopback() -> Self {
        let listener = std::net::TcpListener::loopback();
        listener.set_nonblocking(true).unwrap();
        Self::from_std(listener).unwrap()
    }
}
