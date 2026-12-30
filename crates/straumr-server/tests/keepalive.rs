//! What the system says about the keepalive of a connection the server has
//! accepted. The options go through socket2, whose units and defaults differ by
//! platform.
#![cfg(all(
    any(target_os = "linux", target_os = "macos", windows),
    feature = "tokio",
    feature = "web"
))]

#[path = "support/bind.rs"]
mod bind;
use crate::bind::Loopback as _;
#[path = "support/dial.rs"]
mod dial;
use crate::dial::Dial as _;
use std::time::Duration;
use straumr_server::web::{App, runtime::Server};
use tokio::net::{TcpListener, TcpStream};

#[cfg(unix)]
fn idle(socket: &TcpStream) -> Duration {
    rustix::net::sockopt::tcp_keepidle(socket).unwrap()
}

#[cfg(windows)]
#[allow(
    unsafe_code,
    reason = "neither the standard library nor socket2 reads these options"
)]
fn seconds(socket: &TcpStream, option: i32) -> Duration {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{IPPROTO_TCP, getsockopt};
    let mut value = 0_u32;
    let mut size = 4;
    // SAFETY: the socket is open, and both pointers are to live values, of
    // which `size` gives the length of the first.
    let failed = unsafe {
        getsockopt(
            usize::try_from(socket.as_raw_socket()).unwrap(),
            IPPROTO_TCP,
            option,
            (&raw mut value).cast(),
            &raw mut size,
        )
    };
    assert_eq!(failed, 0, "{}", std::io::Error::last_os_error());
    assert_eq!(size, 4);
    Duration::from_secs(value.into())
}

#[cfg(windows)]
fn idle(socket: &TcpStream) -> Duration {
    use windows_sys::Win32::Networking::WinSock::{TCP_KEEPIDLE, TCP_KEEPINTVL};
    // Without one of its own the probes would follow each other at once.
    assert_eq!(seconds(socket, TCP_KEEPINTVL), Duration::from_secs(1));
    seconds(socket, TCP_KEEPIDLE)
}

/// Both servers have the same, also after somebody has replaced the configuration.
#[test]
fn the_defaults_are_those_of_the_configuration() {
    use straumr_server::web::{Config, blocking};
    for config in [
        Config::default(),
        Server::new(App::default()).config,
        blocking::Server::new(App::default()).config,
    ] {
        let tcp = config.transport.tcp;
        assert_eq!(
            tcp.keepalive,
            straumr_time::Timeout::After(Duration::from_secs(60))
        );
        assert_eq!(tcp.user_timeout_floor, straumr_time::Timeout::Off);
    }
}

#[tokio::test]
async fn an_accepted_socket_has_the_keepalive_asked_for() {
    let unusual = Duration::from_secs(37);
    for (asked, expected) in [
        // As it comes.
        (None, Some(Duration::from_secs(60))),
        (Some(unusual.into()), Some(unusual)),
        (Some(straumr_time::Timeout::Off), None),
    ] {
        let listener = TcpListener::loopback();
        let _peer = TcpStream::dial(listener.local_addr().unwrap())
            .await
            .unwrap();
        let mut server = Server::new(App::default());
        if let Some(keepalive) = asked {
            server.config.transport.tcp.keepalive = keepalive;
        }
        // The server catches a panic in the hook, so it only hands the socket
        // over.
        let (tx, mut accepted) = tokio::sync::mpsc::unbounded_channel();
        let serving = server.tcp_with(
            listener,
            std::future::pending(),
            move |socket: TcpStream| {
                let _taken = tx.send(socket);
                async { Err::<TcpStream, _>(std::io::ErrorKind::Other.into()) }
            },
        );
        let accepting = async {
            tokio::select! {
                socket = accepted.recv() => socket.unwrap(),
                ended = serving => panic!("{ended:?}"),
            }
        };
        let accepting =
            straumr_test_support::woken_within(straumr_test_support::patience(), accepting);
        let socket = accepting.await.expect("nothing accepted");
        let on = socket2::SockRef::from(&socket).keepalive().unwrap();
        assert_eq!(on.then(|| idle(&socket)), expected, "{asked:?}");
    }
}
