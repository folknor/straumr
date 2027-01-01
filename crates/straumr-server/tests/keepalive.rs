//! What the system says about the keepalive of a connection the server has
//! accepted. The options go through socket2, whose units and defaults differ by
//! platform.
#![cfg(any(target_os = "linux", target_os = "macos", windows))]

#[path = "support/bind.rs"]
mod bind;
use crate::bind::Loopback as _;
#[path = "support/dial.rs"]
mod dial;
use crate::dial::Dial as _;
use std::time::Duration;
#[cfg(target_os = "linux")]
use straumr_server::web::runtime::Opening;
use straumr_server::web::{
    App,
    runtime::{Opened, Server},
};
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
            straumr_base::time::Timeout::After(Duration::from_secs(60))
        );
        assert_eq!(tcp.user_timeout_floor, Duration::from_secs(90));
    }
}

#[tokio::test]
async fn an_accepted_socket_has_the_keepalive_asked_for() {
    let unusual = Duration::from_secs(37);
    for (asked, expected) in [
        // As it comes.
        (None, Some(Duration::from_secs(60))),
        (Some(unusual.into()), Some(unusual)),
        (Some(straumr_base::time::Timeout::Off), None),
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
            move |socket: TcpStream, _| {
                let _taken = tx.send(socket);
                async { Err::<Opened<TcpStream>, _>(std::io::ErrorKind::Other.into()) }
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

/// Look below the hook at the very moment each reply is written.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn only_the_paused_reply_clears_the_kernel_timer() {
    use std::{
        io,
        pin::Pin,
        task::{Context, Poll},
    };
    use straumr_base::time::Timeout;
    use straumr_server::{BodyLimit, FinalStatus, Method, Response, web::Reply};
    use tokio::io::{AsyncWrite, AsyncWriteExt};

    struct Watch(
        tokio::net::tcp::OwnedWriteHalf,
        tokio::sync::mpsc::UnboundedSender<Option<Duration>>,
    );
    impl AsyncWrite for Watch {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            let sent = Pin::new(&mut self.0).poll_write(cx, data);
            if matches!(sent, Poll::Ready(Ok(n)) if n > 0) && data.starts_with(b"HTTP/1.1") {
                let time = socket2::SockRef::from(self.0.as_ref()).tcp_user_timeout()?;
                let _sent = self.1.send(time);
            }
            sent
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(cx)
        }
        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }

    let mut app = App::default();
    app.routes.add(
        Method::GET,
        "/pause",
        BodyLimit(0),
        straumr_server::web::Handler::future(|_| async {
            Reply::from(Response::new(FinalStatus::OK)).write_timeout(Timeout::Off)
        }),
    );
    app.routes.add(
        Method::GET,
        "/long",
        BodyLimit(0),
        straumr_server::web::Handler::future(|_| async {
            Reply::from(Response::new(FinalStatus::OK)).write_timeout(Duration::from_secs(130))
        }),
    );
    let listener = TcpListener::loopback();
    let mut peer = TcpStream::dial(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let serving = Server::new(app).tcp_with(
        listener,
        std::future::pending(),
        move |socket, opening: Opening| {
            let (r, w) = socket.into_split();
            std::future::ready(Ok(
                opening.cleartext(tokio::io::join(r, Watch(w, tx.clone())))
            ))
        },
    );
    let check = async {
        peer.write_all(b"GET /pause HTTP/1.1\r\nHost: a\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\nGET /long HTTP/1.1\r\nHost: a\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n")
            .await
            .unwrap();
        assert_eq!(rx.recv().await, Some(None));
        for seconds in [90, 130, 90] {
            assert_eq!(rx.recv().await, Some(Some(Duration::from_secs(seconds))));
        }
    };
    let run = async {
        tokio::select! {
            ended = serving => panic!("{ended:?}"),
            () = check => {}
        }
    };
    straumr_test_support::woken_within(straumr_test_support::patience(), run)
        .await
        .unwrap();
}

/// How many descriptors of this process are the socket from `local` to `remote`. Other tests
/// have sockets of their own.
#[cfg(target_os = "linux")]
fn descriptors(local: std::net::SocketAddr, remote: std::net::SocketAddr) -> usize {
    let ends = [local, remote].map(|end| {
        let std::net::SocketAddr::V4(end) = end else {
            panic!("{end}");
        };
        let address = u32::from_ne_bytes(end.ip().octets());
        format!("{address:08X}:{:04X}", end.port())
    });
    let table = std::fs::read_to_string("/proc/self/net/tcp").unwrap();
    let inode = table
        .lines()
        .map(|line| line.split_whitespace().collect::<Vec<_>>())
        .find(|fields| fields[1..3] == ends)
        .expect("the connection is in the table")[9]
        .to_owned();
    let socket = std::path::PathBuf::from(format!("socket:[{inode}]"));
    std::fs::read_dir("/proc/self/fd")
        .unwrap()
        // One that another test has closed meanwhile is none.
        .filter_map(|entry| std::fs::read_link(entry.unwrap().path()).ok())
        .filter(|target| *target == socket)
        .count()
}

/// What a second one would cost is half of the connections that the limit of the process allows.
/// The options still change with each reply, and with a takeover.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_connection_has_one_descriptor() {
    use straumr_base::time::Timeout;
    use straumr_server::{
        BodyLimit, FinalStatus, Method, Response,
        web::{Reply, runtime::Listener},
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[derive(Clone, Copy, Debug)]
    enum Way {
        Tcp,
        Mixed,
        Hook,
    }
    let read_head = async |peer: &mut TcpStream| {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(peer.read_u8().await.unwrap());
        }
        head
    };
    for way in [Way::Tcp, Way::Mixed, Way::Hook] {
        let (tx, mut timers) = tokio::sync::mpsc::unbounded_channel();
        let mut app = App::default();
        app.routes.add(
            Method::GET,
            "/pause",
            BodyLimit(0),
            straumr_server::web::Handler::future(|_| async {
                Reply::from(Response::new(FinalStatus::OK)).write_timeout(Timeout::Off)
            }),
        );
        app.routes.add(
            Method::GET,
            "/takeover",
            BodyLimit(0),
            straumr_server::web::Handler::future(move |_| {
                let tx = tx.clone();
                async move {
                    let head = Response::switching_protocols("test");
                    Reply::takeover_tokio(head, move |mut up| async move {
                        up.stream.try_set_write_timeout(Timeout::Off)?;
                        let stream = up.stream.downcast::<TcpStream>().unwrap();
                        let time = socket2::SockRef::from(&*stream).tcp_user_timeout()?;
                        let _sent = tx.send((time, stream));
                        Ok(())
                    })
                }
            }),
        );
        let listener = TcpListener::loopback();
        let local = listener.local_addr().unwrap();
        let mut peer = TcpStream::dial(local).await.unwrap();
        let remote = peer.local_addr().unwrap();
        let server = Server::new(app);
        let forever = std::future::pending::<()>();
        let serving = async {
            match way {
                Way::Tcp => server.tcp(listener, forever).await,
                Way::Mixed => server.serve([Listener::Tcp(listener)], forever).await,
                Way::Hook => {
                    server
                        .tcp_with(listener, forever, async |s, opening: Opening| {
                            Ok(opening.cleartext(s))
                        })
                        .await
                }
            }
        };
        let check = async {
            peer.write_all(b"GET /pause HTTP/1.1\r\nHost: a\r\n\r\n")
                .await
                .unwrap();
            assert!(read_head(&mut peer).await.starts_with(b"HTTP/1.1 200"));
            assert_eq!(descriptors(local, remote), 1, "{way:?}");
            peer.write_all(
                b"GET /takeover HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\nUpgrade: test\r\n\r\n",
            )
            .await
            .unwrap();
            assert!(read_head(&mut peer).await.starts_with(b"HTTP/1.1 101"));
            let (time, _stream) = timers.recv().await.unwrap();
            assert_eq!(time, None, "{way:?}");
            assert_eq!(descriptors(local, remote), 1, "{way:?}");
        };
        let run = async {
            tokio::select! {
                ended = serving => panic!("{ended:?}"),
                () = check => {}
            }
        };
        straumr_test_support::woken_within(straumr_test_support::patience(), run)
            .await
            .unwrap();
    }
}

/// The system may hold the end of it for as long as the client pauses, though the server has
/// written it all, and is done with the connection.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn the_end_of_a_paused_reply_keeps_the_kernel_timer_off() {
    use straumr_server::{BodyLimit, FinalStatus, Method, Response, web::Reply};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut app = App::default();
    app.routes.add(
        Method::GET,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::future(|_| async {
            Reply::from(Response::new(FinalStatus::OK))
                .write_timeout(straumr_base::time::Timeout::Off)
        }),
    );
    let listener = TcpListener::loopback();
    let mut peer = TcpStream::dial(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let serving = Server::new(app).tcp_with(
        listener,
        std::future::pending(),
        move |socket, opening: Opening| {
            let _sent = tx.send(socket2::SockRef::from(&socket).try_clone().unwrap());
            std::future::ready(Ok(opening.cleartext(socket)))
        },
    );
    let check = async {
        peer.write_all(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut reply = Vec::new();
        peer.read_to_end(&mut reply).await.unwrap();
        assert!(reply.starts_with(b"HTTP/1.1 200"));
        let socket = rx.recv().await.unwrap();
        assert_eq!(socket.tcp_user_timeout().unwrap(), None);
    };
    let run = async {
        tokio::select! {
            ended = serving => panic!("{ended:?}"),
            () = check => {}
        }
    };
    straumr_test_support::woken_within(straumr_test_support::patience(), run)
        .await
        .unwrap();
}
