//! One source of randomness of the application's own, handed to every crate that takes one.
//! The observer is one for the whole process, so this has a test binary of its own, with
//! one test.

use std::{
    error::Error as StdError,
    io::{self, Cursor, Read, Write},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc::{Receiver, Sender, channel},
    },
};
use straumr_crypto::rng::{EntropySource, RngError, entropy_source};
use straumr_diagnostics::Event;
use straumr_http::{Body, Dispatch, Multipart, Request};
use straumr_sftp::{RemotePath, SessionOptions, Sftp, UploadOptions};
use straumr_tls::tls::{ClientConfig, ClientPolicy, Connection, RootCertStore, Trust};
use straumr_ws::{ClientHandshake, ClientOpening};

static EVENTS: Mutex<Vec<Event>> = Mutex::new(Vec::new());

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
    source: &Arc<dyn EntropySource>,
) -> (straumr_diagnostics::SessionId, straumr_sftp::Error) {
    let (stop, stopped) = channel();
    let (ask, asked) = channel();
    let server = Server {
        version: Cursor::new(*straumr_family_tests::sftp_contract::VERSION),
        asked,
        stopped,
    };
    let options = SessionOptions {
        entropy: Arc::clone(source),
        ..SessionOptions::default()
    };
    let interrupt = Box::new(move || drop(stop));
    let mut sftp = Sftp::from_io(server, Requests(ask), Some(interrupt), options).unwrap();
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

fn hello(source: &Arc<dyn EntropySource>) -> Result<Connection, straumr_tls::tls::Error> {
    Connection::client(&config(source))
}

fn config(source: &Arc<dyn EntropySource>) -> straumr_tls::tls::ClientTarget {
    let mut roots = RootCertStore::new();
    let identity = straumr_server::tls::Identity::self_signed(&["a.test"]).unwrap();
    roots.add_pem(&identity.certificate_pem()).unwrap();
    ClientConfig::builder(ClientPolicy::public(), Trust::roots(roots).unwrap())
        .server_name("a.test")
        .rng(Arc::clone(source))
        .build()
        .unwrap()
}

#[test]
fn one_source_serves_every_crate_and_each_failed_draw_is_told_once() {
    straumr_test_support::child::isolated(
        "one_source_serves_every_crate_and_each_failed_draw_is_told_once",
        exercise,
    );
}

fn exercise() {
    const CAP: usize = 32;
    straumr_diagnostics::set_observer(|event| {
        let mut events = EVENTS.lock().unwrap();
        if events.len() < CAP {
            events.push(event);
        }
    })
    .unwrap();
    // That the SFTP session began and ended is no news of a draw, and its end can be told
    // from another thread.
    let told = || {
        let mut events = std::mem::take(&mut *EVENTS.lock().unwrap());
        assert!(events.len() < CAP, "event capture filled");
        events
            .retain(|event| !matches!(event, Event::SftpStarted { .. } | Event::SftpEnded { .. }));
        events
    };

    let dry = Arc::new(AtomicBool::new(false));
    let is_dry = Arc::clone(&dry);
    let source = entropy_source(move |dest| {
        // What a source has written by then is not to be used.
        dest.fill(7);
        if is_dry.load(Ordering::Relaxed) {
            return Err(RngError::Os(5));
        }
        Ok(())
    });
    let form = || {
        Multipart::new()
            .part("a", None, "text/plain", Body::empty())
            .with_entropy(Arc::clone(&source))
    };
    let request = || Request::get("http://a.test/").unwrap();
    let template = ClientHandshake::template();
    let open = || ClientOpening::with_entropy(&template, "a.test", "/", Arc::clone(&source));

    let sent = request().multipart(form()).unwrap();
    let boundary = format!("boundary=straumr-{}", "07".repeat(16));
    let content_type = sent.headers["content-type"].to_str().unwrap();
    assert!(content_type.ends_with(&boundary), "{content_type}");
    let key = ClientHandshake::with_nonce([7; 16]).key().to_owned();
    let opening = open().unwrap();
    assert!(String::from_utf8_lossy(opening.request()).contains(&key));
    hello(&source).unwrap();
    assert_eq!(told(), []);

    // Making a form or a session draws nothing.
    dry.store(true, Ordering::Relaxed);
    let form = form();
    assert_eq!(told(), []);

    let http = request().multipart(form).err().unwrap();
    assert_eq!(told(), [Event::EntropyUnavailable]);
    assert_eq!(http.dispatch(), Some(Dispatch::NotSent));
    let nonce = open().err().unwrap();
    assert_eq!(told(), [Event::EntropyUnavailable]);
    let masks = straumr_ws::Connection::try_client_with_entropy(Arc::clone(&source)).unwrap_err();
    assert_eq!(told(), [Event::EntropyUnavailable]);
    assert_eq!(masks, RngError::Os(5));
    let (session, name) = upload(&source);
    assert_eq!(told(), [Event::SftpUploadEntropyUnavailable { session }]);
    let error: [&(dyn StdError + 'static); 4] = [&http, &nonce, &masks, &name];
    for error in error {
        let mut next = Some(error);
        let mut causes = 0;
        while let Some(cause) = next {
            causes += usize::from(cause.downcast_ref() == Some(&RngError::Os(5)));
            next = cause.source();
        }
        assert_eq!(causes, 1, "{error:?}");
    }

    let tls = hello(&source).err().unwrap();
    assert_eq!(tls, straumr_tls::tls::Error::Entropy(RngError::Os(5)));
    assert_eq!(told(), [Event::EntropyUnavailable]);
}
