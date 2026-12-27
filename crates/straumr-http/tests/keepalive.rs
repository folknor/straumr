//! What the system says about the keepalive of a socket that was dialled. The
//! options go through socket2, whose units and defaults differ by platform.
#![cfg(all(
    any(target_os = "linux", target_os = "macos", windows),
    any(feature = "blocking", feature = "tokio")
))]

use std::net::{TcpListener, TcpStream};
use std::time::Duration;
use straumr_http::{
    Cutoff,
    socket::{DialContext, DialOptions, DialWaitObserver, Driver},
};

/// No default of ours or of a system.
const IDLE: Duration = Duration::from_secs(37);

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

async fn check(driver: Driver) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let to = listener.local_addr().unwrap();
    let cutoff = Cutoff::after(driver.clock(), Duration::from_secs(30));
    // Linux takes no more than the last.
    let longest = Duration::from_secs(32_767);
    for (keepalive, set) in [
        (Duration::MAX, None),
        (IDLE, Some(IDLE)),
        (longest + IDLE, Some(longest)),
    ] {
        let options = DialOptions {
            keepalive,
            ..DialOptions::default()
        };
        let socket = DialContext::new(options)
            .dial(vec![to], driver, &cutoff, &DialWaitObserver::default())
            .await
            .unwrap()
            .into_std()
            .unwrap();
        let on = socket2::SockRef::from(&socket).keepalive().unwrap();
        assert_eq!(on, set.is_some());
        if let Some(time) = set {
            assert_eq!(idle(&socket), time);
        }
    }
}

#[cfg(feature = "blocking")]
#[test]
fn a_dialled_socket_has_the_keepalive_asked_for() {
    futures_lite::future::block_on(check(Driver::Blocking));
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn a_dialled_socket_has_the_keepalive_asked_for_on_tokio() {
    check(Driver::Tokio).await;
}
