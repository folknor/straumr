//! Verify each freshly issued chain against the same isolated root in both engines.
mod openssl_verify;

use crate::{Evidence, Run};
use openssl_verify::Answer;
use std::{
    fs,
    io::{self, Error, Read},
    process::{Command, Stdio},
    sync::mpsc,
};
use straumr_test_pki::Graph;
use straumr_test_wait::{child, patience};

pub(super) const CASES: &[(&str, Run)] = &[("pki.pki_openssl_differential", run)];

// The distinction between stdout and stderr is part of the verify protocol.
// Read both concurrently, with a limit on each and on the wait for EOF.
fn capture(pipe: io::PipeReader) -> mpsc::Receiver<io::Result<String>> {
    let (send, receive) = mpsc::channel();
    std::thread::spawn(move || {
        let result = io::read_to_string(pipe.take(65537)).and_then(|text| {
            if text.len() > 65536 {
                Err(Error::other("oversized openssl verify output"))
            } else {
                Ok(text)
            }
        });
        let _ignored = send.send(result);
    });
    receive
}

fn run() -> io::Result<Evidence> {
    let bytes = child::checked(Command::new("openssl").arg("version"), 1024);
    let version = str::from_utf8(&bytes).map_err(Error::other)?.trim();
    let mut parts = version
        .strip_prefix("OpenSSL ")
        .unwrap_or_default()
        .split('.');
    let mut number = || parts.next().and_then(|part| part.parse::<u32>().ok());
    if !matches!((number(), number()), (Some(major), Some(minor)) if (major,minor) >= (3,6)) {
        return Err(Error::other(format!(
            "expected OpenSSL 3.6 or later, got {version}"
        )));
    }
    const ISSUER: &str = "issuer.pem";
    const LEAF: &str = "leaf.pem";
    let g = Graph::fixture();
    let scratch = straumr_test_base::Scratch::new("verify");
    let dir = scratch.path();
    fs::write(dir.join("ca.pem"), g.root.to_pem())?;
    for row in g.differential_rows() {
        row.check(&g);
        let what = row.what;
        fs::write(dir.join(ISSUER), row.intermediate.to_pem())?;
        fs::write(dir.join(LEAF), row.leaf.to_pem())?;
        let (out, stdout) = io::pipe()?;
        let (err, stderr) = io::pipe()?;
        let mut peer = child::Running::spawn(
            Command::new("openssl")
                .stdin(Stdio::null())
                .stdout(stdout)
                .stderr(stderr)
                .current_dir(dir)
                .args([
                    "verify",
                    "-x509_strict",
                    "-attime",
                    &row.time.unix_second().get().to_string(),
                    "-purpose",
                    "sslserver",
                    "-verify_hostname",
                    row.host,
                    "-trusted",
                    "ca.pem",
                    "-untrusted",
                    ISSUER,
                    LEAF,
                ]),
        )?;
        let out = capture(out);
        let err = capture(err);
        let status = peer.wait(patience())?;
        let stdout = out.recv_timeout(patience()).map_err(Error::other)??;
        let stderr = err.recv_timeout(patience()).map_err(Error::other)??;
        let theirs = openssl_verify::answer(status.code(), &stdout, &stderr, LEAF);
        let theirs = theirs.map_err(|error| Error::other(format!("{what}: {error}")))?;
        let alike = match &row.refusal {
            None => theirs == Answer::Verified,
            Some(refusal) => theirs.refuses_for(refusal.openssl, refusal.besides),
        };
        assert!(alike, "{what}: OpenSSL says {theirs:?}");
    }
    Ok(Evidence {
        version: version.to_owned(),
        recording: None,
    })
}
