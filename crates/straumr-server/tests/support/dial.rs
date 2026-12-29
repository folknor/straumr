//! Keep the connect itself bounded even when no outer operation has a deadline.
use std::{io, net::SocketAddr};
pub trait Dial: Sized {
    async fn dial(addr: SocketAddr) -> io::Result<Self>;
}
impl Dial for tokio::net::TcpStream {
    async fn dial(addr: SocketAddr) -> io::Result<Self> {
        straumr_test_support::woken_within(straumr_test_support::patience(), Self::connect(addr))
            .await?
    }
}
