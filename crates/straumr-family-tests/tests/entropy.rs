#![cfg(straumr_sftp_peer)]
//! One source of randomness of the application's own, handed to every crate that takes one.
//! The observer hears the whole process, so the test runs in a child.

use std::{
    error::Error as StdError,
    io::{self, Cursor, Read, Write},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{Receiver, Sender, channel},
    },
};
use straumr_base::entropy::{EntropyError, entropy_source};
use straumr_dial::Dispatch;
use straumr_http::{Body, Multipart, Request};
use straumr_pki::RootCertStore;
use straumr_sftp::telemetry::Event;
use straumr_sftp::{RemotePath, SessionOptions, UploadOptions};
use straumr_test_events::process_events;
use straumr_tls::tls::{ClientConfig, ClientPolicy, Connection, Trust};
use straumr_ws::{ClientHandshake, ClientOpening};

/// The version of an SFTP server once it is asked, and nothing more until the session is
/// over.
struct Server {
    version: Cursor<[u8; 9]>,
    asked: Receiver<()>,
    stopped: Receiver<()>,
}

impl Read for Server {
    fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
        if self.version.position() == 0 {
            // A version ahead of the client's INIT is refused.
            self.asked.recv().ok();
        }
        let n = self.version.read(into)?;
        if n == 0 {
            // It ends when the session drops the other side.
            self.stopped.recv().ok();
        }
        Ok(n)
    }
}

/// Takes all that the client sends, the INIT in one piece, and tells the server.
struct Requests(Sender<()>);

impl Write for Requests {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.0.send(()).ok();
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The version is asked for with the one session, and nothing of the upload.
fn upload(
    source: &straumr_base::entropy::SharedEntropy,
) -> (straumr_base::ids::SessionId, straumr_sftp::Error) {
    let (stop, stopped) = channel();
    let (ask, asked) = channel();
    let server = Server {
        version: Cursor::new(*straumr_family_tests::sftp_contract::VERSION),
        asked,
        stopped,
    };
    let options = SessionOptions {
        entropy: source.clone(),
        ..SessionOptions::default()
    };
    let interrupt = Box::new(move || drop(stop));
    let mut sftp =
        straumr_sftp::test_peer::blocking(server, Requests(ask), Some(interrupt), options).unwrap();
    let options = UploadOptions {
        overwrite: straumr_sftp::Overwrite::Exclusive,
        ..UploadOptions::default()
    };
    let path = RemotePath::new("/d/f").unwrap();
    (
        sftp.session(),
        sftp.upload_atomic(&path, &b"x"[..], &options).unwrap_err(),
    )
}

fn hello(
    source: &straumr_base::entropy::SharedEntropy,
) -> Result<Connection, straumr_tls::tls::Error> {
    Connection::client(&config(source))
}

fn config(source: &straumr_base::entropy::SharedEntropy) -> straumr_tls::tls::ClientTarget {
    let mut roots = RootCertStore::new();
    let identity = straumr_test_tls::server_identity!(&["a.test"]);
    roots.add_pem(&identity.certificate_pem()).unwrap();
    ClientConfig::builder(ClientPolicy::public(), Trust::roots(roots).unwrap())
        .server_name("a.test")
        .rng(source.clone())
        .build()
        .unwrap()
}

straumr_test_wait::isolated_test!(
    one_source_serves_every_crate_and_each_failed_draw_is_told_once,
    exercise
);

fn exercise() {
    let _capture = process_events::filtered(|event| {
        !matches!(
            event.get(),
            Some(Event::SftpStarted { .. } | Event::SftpEnded { .. })
        )
    });
    let told = process_events::drain;

    let dry = Arc::new(AtomicBool::new(false));
    let is_dry = Arc::clone(&dry);
    let source = entropy_source(move |dest| {
        // What a source has written by then is not to be used.
        dest.fill(7);
        if is_dry.load(Ordering::Relaxed) {
            return Err(EntropyError::Os(5));
        }
        Ok(())
    });
    let form = || {
        Multipart::new()
            .part("a", None, "text/plain", Body::empty())
            .with_entropy(source.clone())
    };
    let request = || Request::get("http://a.test/");
    let template = ClientHandshake::template();
    let open = || {
        ClientOpening::with_entropy(
            &template,
            straumr_ws::Destination::new("a.test", "/").unwrap(),
            source.clone(),
        )
    };

    let sent = request().multipart(form()).build().unwrap();
    let boundary = format!("boundary=straumr-{}", "07".repeat(16));
    let content_type = sent.headers()["content-type"].to_str().unwrap();
    assert!(content_type.ends_with(&boundary), "{content_type}");
    let key = ClientHandshake::with_nonce([7; 16]).key().to_owned();
    let opening = open().unwrap();
    assert!(String::from_utf8_lossy(opening.request()).contains(&key));
    hello(&source).unwrap();
    assert!(told().is_empty());

    // Making a form or a session draws nothing.
    dry.store(true, Ordering::Relaxed);
    let form = form();
    assert!(told().is_empty());

    let http = request().multipart(form).build().err().unwrap();
    assert_eq!(
        told(),
        [straumr_diagnostics::EntropyEvent::EntropyUnavailable]
    );
    assert_eq!(http.dispatch(), Some(Dispatch::NotSent));
    let nonce = open().err().unwrap();
    assert_eq!(
        told(),
        [straumr_diagnostics::EntropyEvent::EntropyUnavailable]
    );
    let masks = straumr_ws::ConnectionOptions::new()
        .client_numbered(straumr_ws::ConnectionId::next(), source.clone())
        .unwrap_err();
    assert_eq!(
        told(),
        [straumr_diagnostics::EntropyEvent::EntropyUnavailable]
    );
    assert_eq!(masks, EntropyError::Os(5));
    let (session, name) = upload(&source);
    assert_eq!(told(), [Event::SftpUploadEntropyUnavailable { session }]);
    let tls = hello(&source).err().unwrap();
    assert_eq!(
        tls,
        straumr_tls::tls::Error::Entropy(EntropyError::Os(5).into())
    );
    assert_eq!(
        told(),
        [straumr_diagnostics::EntropyEvent::EntropyUnavailable]
    );

    let error: [&(dyn StdError + 'static); 5] = [&http, &nonce, &masks, &name, &tls];
    for error in error {
        let mut next = Some(error);
        let mut causes = 0;
        while let Some(cause) = next {
            causes += usize::from(cause.downcast_ref() == Some(&EntropyError::Os(5)));
            next = cause.source();
        }
        assert_eq!(causes, 1, "{error:?}");
    }
}
