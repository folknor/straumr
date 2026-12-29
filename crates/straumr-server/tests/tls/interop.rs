use super::*;
use std::{
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus},
};

// Never format a Command, Output or UTF-8 conversion error here. Even a failed
// key conversion can have written a PEM prefix to either pipe.
struct ReplyFromPeer {
    status: ExitStatus,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

impl ReplyFromPeer {
    fn summary(&self) -> String {
        format!(
            "{}, stdout {} bytes, stderr {} bytes",
            self.status,
            self.stdout.len(),
            self.stderr.len()
        )
    }

    fn console_contains(&self, needle: &str) -> bool {
        [&self.stdout, &self.stderr]
            .into_iter()
            .any(|pipe| String::from_utf8_lossy(pipe).contains(needle))
    }

    fn success(&self) -> Result<(), String> {
        if self.status.success() {
            Ok(())
        } else {
            Err(self.summary())
        }
    }
}

struct RunningPeer(Child);

impl RunningPeer {
    fn stop(&mut self) -> io::Result<()> {
        if self.0.try_wait()?.is_none() {
            // The peer may have exited between try_wait and kill.
            if let Err(error) = self.0.kill()
                && self.0.try_wait()?.is_none()
            {
                return Err(error);
            }
            self.0.wait()?;
        }
        Ok(())
    }
}

impl Drop for RunningPeer {
    fn drop(&mut self) {
        // Also cover an unwind while setting up the pipe workers.
        drop(self.stop());
    }
}

fn capture(pipe: impl Read) -> io::Result<Vec<u8>> {
    const MAX_BYTES: u64 = 1024 * 1024;
    let mut bytes = Vec::new();
    pipe.take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err(io::Error::other("peer output exceeded one MiB"));
    }
    Ok(bytes)
}

// Drain both pipes while writing the request. Include the workers in the
// deadline, since even a peer that exits can leave a pipe open in a descendant.
fn exchange(command: &mut Command, input: &[u8], limit: Duration) -> io::Result<ReplyFromPeer> {
    let mut peer = RunningPeer(
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?,
    );
    let start = Instant::now();
    let missing = || io::Error::other("missing peer pipe");
    let mut stdin = peer.0.stdin.take().ok_or_else(missing)?;
    let stdout = peer.0.stdout.take().ok_or_else(missing)?;
    let stderr = peer.0.stderr.take().ok_or_else(missing)?;
    let input = input.to_vec();
    let writer = thread::spawn(move || stdin.write_all(&input));
    let output = thread::spawn(move || capture(stdout));
    let errors = thread::spawn(move || capture(stderr));
    loop {
        if let Some(status) = peer.0.try_wait()?
            && writer.is_finished()
            && output.is_finished()
            && errors.is_finished()
        {
            // A rejected handshake can close stdin before reading the request.
            let failed = |_| io::Error::other("peer pipe worker panicked");
            let written = writer.join().map_err(failed)?;
            let stdout = output.join().map_err(failed)??;
            let stderr = errors.join().map_err(failed)??;
            if status.success() {
                written?;
            }
            return Ok(ReplyFromPeer {
                status,
                stdout,
                stderr,
            });
        }
        if start.elapsed() >= limit {
            peer.stop()?;
            return Err(ErrorKind::TimedOut.into());
        }
        // real-time: poll the child and pipe completion until the hang guard expires.
        thread::sleep(Duration::from_millis(1));
    }
}

fn openssl_pem(command: &mut Command) -> Result<String, String> {
    let out = exchange(command, &[], patience()).map_err(|error| error.to_string())?;
    out.success()?;
    String::from_utf8(out.stdout).map_err(|_| "OpenSSL emitted invalid PEM text".to_owned())
}

fn pem_file(root: &Path, name: &str, id: &Identity) -> PathBuf {
    let path = root.join(format!("{name}.pem"));
    std::fs::write(&path, id.certificate_pem()).unwrap();
    path
}

// These diagnostics describe s_client's console format. Keep them separate
// from the HTTP response, which must be on stdout.
fn check_console(out: &ReplyFromPeer, required: &str, clean_close: bool) {
    assert!(
        out.console_contains(required),
        "missing {required}: {}",
        out.summary()
    );
    if clean_close {
        assert!(
            !out.console_contains("unexpected eof"),
            "unexpected EOF: {}",
            out.summary()
        );
    }
}

#[test]
fn openssl_s_client() {
    let Some(openssl) = straumr_test_support::test_peer("openssl") else {
        return;
    };
    for kind in ALL {
        let id = identity();
        let scratch = straumr_test_support::Scratch::new("server-ca");
        let ca = pem_file(scratch.path(), &format!("s-client-{kind:?}"), &id);
        let server = start(kind, Acceptor::new(id).unwrap(), BEYOND, 8);
        let run = |version: &str, alpn: &str, input: &[u8]| {
            let mut command = openssl.command();
            command
                .args(["s_client", "-connect", &server.addr.to_string()])
                .arg("-CAfile")
                .arg(&ca)
                .arg("-verify_return_error")
                .args(["-servername", "localhost", "-verify_hostname", "localhost"])
                .args([version, "-alpn", alpn, "-ign_eof"]);
            exchange(&mut command, input, patience()).unwrap()
        };
        for (flag, version) in [("-tls1_2", "TLSv1_2"), ("-tls1_3", "TLSv1_3")] {
            let web = kind != Kind::Blocking && flag == "-tls1_3";
            // It has no HTTP/2 to go on with, and is served what it says.
            let offer = if web { "http/1.1" } else { "h2,http/1.1" };
            let out = run(flag, offer, LAST);
            out.success().unwrap();
            let text = String::from_utf8_lossy(&out.stdout);
            let body = format!("sni=localhost alpn=http/1.1 certs=0 {version}");
            assert!(
                text.contains("HTTP/1.1 200") && text.contains(&body),
                "missing {body}: {}",
                out.summary()
            );
            check_console(&out, "Verify return code: 0 (ok)", true);

            let out = run(flag, "h2", LAST);
            if web {
                check_console(&out, "ALPN protocol: h2", false);
                continue;
            }
            assert!(!out.status.success(), "accepted h2: {}", out.summary());
            assert!(
                !out.console_contains("HTTP/1.1 200"),
                "served HTTP/1.1: {}",
                out.summary()
            );
            if kind != Kind::Tokio {
                check_console(&out, "no application protocol", false);
            }
        }
        server.finish();
    }
}

#[test]
fn node_https() {
    let Some(node) = straumr_test_support::test_peer("node") else {
        return;
    };
    for kind in ALL {
        let id = identity();
        // Node argv is text. Give it the PEM on stdin so no path needs decoding.
        let ca = id.certificate_pem();
        let server = start(kind, Acceptor::new(id).unwrap(), BEYOND, 8);
        let script = r#"
const https = require('https');
const [port, ms] = process.argv.slice(1);
const timeout = Math.min(Number(ms), 2147483647);
const agent = new https.Agent({ keepAlive: true, maxSockets: 1, ca: require('fs').readFileSync(0) });
const get = () => new Promise((ok, fail) => https.get(
  { host: '127.0.0.1', servername: 'localhost', headers: { Host: 'localhost' },
    port, agent, timeout, ALPNProtocols: ['http/1.1'] },
  r => { let s = ''; const from = r.socket.localPort; r.on('data', d => s += d); r.on('end', () => ok([s, from])); }
).on('timeout', function () { this.destroy(new Error('request timed out')); }).on('error', fail));
(async () => {
  const [a, b] = [await get(), await get()];
  if (a[1] !== b[1]) throw new Error('connection was not reused');
  process.stdout.write(b[0]);
  agent.destroy();
})().catch(e => { console.error(e); process.exit(1); });"#;
        let out = exchange(
            node.command()
                .args(["-e", script])
                .arg(server.addr.port().to_string())
                .arg(patience().as_millis().to_string()),
            ca.as_bytes(),
            // Two sequential requests plus startup and teardown.
            patience() * 3,
        )
        .unwrap();
        out.success().unwrap();
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("sni=localhost alpn=http/1.1"),
            "wrong HTTPS response: {}",
            out.summary()
        );
        server.finish();
    }
}

#[test]
fn identities_from_openssl() {
    let Some(openssl) = straumr_test_support::test_peer("openssl") else {
        return;
    };
    let scratch = straumr_test_support::Scratch::new("server-identity");
    let path = scratch.path().join("identity-key.pem");
    for kind in ["P-256", "rsa:2048"] {
        let mut req = openssl.command();
        req.args(["req", "-x509", "-nodes", "-subj", "/CN=localhost"])
            .args(["-addext", "subjectAltName=DNS:localhost", "-keyout"])
            .arg(&path)
            .arg("-newkey");
        let tool = if kind == "P-256" {
            req.args(["ec", "-pkeyopt", "ec_paramgen_curve:P-256"]);
            "ec"
        } else {
            req.arg(kind);
            "rsa"
        };
        let cert = openssl_pem(&mut req).unwrap();
        let pkcs8 = std::fs::read_to_string(&path).unwrap();
        let mut convert = openssl.command();
        convert.args([tool, "-in"]).arg(&path);
        if tool == "rsa" {
            convert.arg("-traditional");
        }
        let forms = [pkcs8, openssl_pem(&mut convert).unwrap()];
        assert!(forms[1].contains(&format!("{} PRIVATE", tool.to_uppercase())));
        for key in forms {
            let id = Identity::from_pem(&cert, &key).unwrap();
            let server = start(
                Kind::Blocking,
                Acceptor::new(id.clone()).unwrap(),
                BEYOND,
                8,
            );
            ask(&mut connect(server.addr, trust(&id)).unwrap());
            server.finish();
            let chain = format!("{cert}{}", identity().certificate_pem());
            let two = Identity::from_pem(&chain, &key).unwrap().certificate_pem();
            assert_eq!(two.matches("BEGIN CERTIFICATE").count(), 2);
            assert!(Identity::from_pem(&identity().certificate_pem(), &key).is_err());
            assert!(Identity::from_pem("", &key).is_err());
            assert!(Identity::from_pem(&cert[..cert.len() / 2], &key).is_err());
        }
        assert!(Identity::from_pem(&cert, &cert).is_err());
    }
}

#[test]
fn stalled_peer_is_stopped_and_reaped() {
    let Some(node) = straumr_test_support::test_peer("node") else {
        return;
    };
    // This peer never exits on its own. The deadline is under test here.
    let result = exchange(
        node.command().args(["-e", "setInterval(() => {}, 1000)"]),
        &[],
        Duration::from_millis(50),
    );
    assert!(matches!(result, Err(error) if error.kind() == ErrorKind::TimedOut));
}

#[test]
fn failed_pem_command_keeps_both_pipes_private() {
    let Some(node) = straumr_test_support::test_peer("node") else {
        return;
    };
    let script = r#"
const fs = require('fs');
fs.writeSync(1, 'SENTINEL');
fs.writeSync(2, 'SENTINEL');
process.exit(7);"#;
    let error = openssl_pem(node.command().args(["--no-warnings", "-e", script])).unwrap_err();
    assert!(error.contains("stdout 8 bytes") && error.contains("stderr 8 bytes"));
    assert!(!error.contains("SENTINEL"));
}

// Apple filesystems can reject invalid UTF-8 before OpenSSL sees the path.
#[cfg(all(unix, not(target_vendor = "apple")))]
#[test]
fn openssl_reads_a_ca_under_a_non_utf8_directory() {
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt};

    let Some(openssl) = straumr_test_support::test_peer("openssl") else {
        return;
    };
    let scratch = straumr_test_support::Scratch::new("server-ca");
    let root = scratch.path().join(OsStr::from_bytes(b"ca-\xff"));
    std::fs::create_dir(&root).unwrap();
    let id = identity();
    let ca = pem_file(&root, "localhost", &id);
    let cert = openssl_pem(openssl.command().args(["x509", "-in"]).arg(ca)).unwrap();
    assert_eq!(cert.trim(), id.certificate_pem().trim());
}
