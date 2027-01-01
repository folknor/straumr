//! Fetch one response over a blocking TLS stream, using configured trust roots.
use std::{io::Write, net::TcpStream, time::Duration};
use straumr_host::socket::TimedSocket;
use straumr_tls::{
    TlsStream,
    tls::{ClientConfig, ClientPolicy, Connection, Trust},
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let trust = Trust::configured()?;
    let target = ClientConfig::builder(ClientPolicy::public(), trust)
        .server_name("example.com")
        .alpn(vec![b"http/1.1".to_vec()])
        .build()?;
    let conn = Connection::client(&target)?;
    let mut tcp = TimedSocket::new(TcpStream::connect("example.com:443")?)?;
    tcp.set_read_timeout(straumr_base::time::Timeout::After(Duration::from_secs(30)));
    tcp.set_write_timeout(straumr_base::time::Timeout::After(Duration::from_secs(30)));
    let mut tls = TlsStream::new(tcp, conn)?;
    tls.write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")?;
    tls.flush()?;
    std::io::copy(&mut tls, &mut std::io::stdout())?;
    tls.close()?;
    Ok(())
}
