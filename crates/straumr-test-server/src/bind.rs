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
        crate::on_tokio(std::net::TcpListener::loopback())
    }
}
