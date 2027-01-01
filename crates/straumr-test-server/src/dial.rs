//! Keep the connect itself bounded even when no outer operation has a deadline.
use std::{io, net::SocketAddr};
pub trait Dial: Sized {
    fn dial(addr: SocketAddr) -> impl Future<Output = io::Result<Self>> + Send;
}
impl Dial for tokio::net::TcpStream {
    async fn dial(addr: SocketAddr) -> io::Result<Self> {
        straumr_test_wait::woken_within(straumr_test_wait::patience(), Self::connect(addr)).await?
    }
}
