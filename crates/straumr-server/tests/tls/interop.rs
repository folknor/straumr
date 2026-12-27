use super::*;

fn pem_file(scratch: &straumr_test_support::Scratch, name: &str, id: &Identity) -> String {
    let path = scratch
        .path()
        .join(format!("{name}.pem"))
        .into_os_string()
        .into_string()
        .unwrap();
    std::fs::write(&path, id.certificate_pem()).unwrap();
    path
}

#[test]
fn openssl_s_client() {
    let Some(openssl) = straumr_test_support::test_peer("openssl") else {
        return;
    };
    for kind in ALL {
        let id = identity();
        let scratch = straumr_test_support::Scratch::new("server-ca");
        let ca = pem_file(&scratch, &format!("s-client-{kind:?}"), &id);
        let server = start(kind, Acceptor::new(id).unwrap(), BEYOND, 8);
        let run = |version: &str, alpn: &str, input: &[u8]| {
            let mut child = openssl
                .command()
                .args(["s_client", "-connect", &server.addr.to_string()])
                .args(["-CAfile", &ca, "-verify_return_error"])
                .args(["-servername", "localhost", "-verify_hostname", "localhost"])
                .args([version, "-alpn", alpn, "-ign_eof"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            drop(child.stdin.take().unwrap().write_all(input));
            let out = child.wait_with_output().unwrap();
            let text = String::from_utf8_lossy(&[out.stdout, out.stderr].concat()).into_owned();
            (out.status.success(), text)
        };
        for (flag, version) in [("-tls1_2", "TLSv1_2"), ("-tls1_3", "TLSv1_3")] {
            let web = kind != Kind::Blocking && flag == "-tls1_3";
            // It has no HTTP/2 to go on with, and is served what it says.
            let offer = if web { "http/1.1" } else { "h2,http/1.1" };
            let (ok, text) = run(flag, offer, LAST);
            assert!(ok, "{text}");
            let body = format!("sni=localhost alpn=http/1.1 certs=0 {version}");
            assert!(text.contains(&body), "{text}");
            assert!(text.contains("Verify return code: 0 (ok)"), "{text}");
            assert!(!text.contains("unexpected eof"), "{text}");

            let (ok, text) = run(flag, "h2", LAST);
            if web {
                assert!(text.contains("ALPN protocol: h2"), "{text}");
                continue;
            }
            assert!(!ok && !text.contains("HTTP/1.1 200"), "{text}");
            if kind != Kind::Tokio {
                assert!(text.contains("no application protocol"), "{text}");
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
        let scratch = straumr_test_support::Scratch::new("server-ca");
        let ca = pem_file(&scratch, &format!("node-{kind:?}"), &id);
        let server = start(kind, Acceptor::new(id).unwrap(), BEYOND, 8);
        let script = r#"
const https = require('https');
const [port, ca] = process.argv.slice(1);
const agent = new https.Agent({ keepAlive: true, maxSockets: 1, ca: require('fs').readFileSync(ca) });
const get = () => new Promise((ok, fail) => https.get(
  { host: 'localhost', family: 4, port, agent, timeout: 4000, ALPNProtocols: ['http/1.1'] },
  r => { let s = ''; const from = r.socket.localPort; r.on('data', d => s += d); r.on('end', () => ok([s, from])); }
).on('error', fail));
(async () => {
  const [a, b] = [await get(), await get()];
  if (a[1] !== b[1]) throw new Error('connection was not reused');
  process.stdout.write(b[0]);
  agent.destroy();
})().catch(e => { console.error(e); process.exit(1); });"#;
        let out = node
            .command()
            .args(["-e", script, &server.addr.port().to_string(), &ca])
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        let body = String::from_utf8(out.stdout).unwrap();
        assert!(body.contains("sni=localhost alpn=http/1.1"), "{body}");
        server.finish();
    }
}

#[test]
fn identities_from_openssl() {
    let Some(openssl) = straumr_test_support::test_peer("openssl") else {
        return;
    };
    let openssl = |args: &[&str]| {
        let out = openssl.command().args(args).output().unwrap();
        assert!(out.status.success(), "{out:?}");
        String::from_utf8(out.stdout).unwrap()
    };
    let scratch = straumr_test_support::Scratch::new("server-identity");
    let path = scratch.path().join("identity-key.pem");
    let path = path.to_str().unwrap();
    for kind in ["P-256", "rsa:2048"] {
        let mut args = vec!["req", "-x509", "-nodes", "-subj", "/CN=localhost"];
        args.extend(["-addext", "subjectAltName=DNS:localhost", "-keyout", path]);
        match kind {
            "P-256" => args.extend(["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"]),
            other => args.extend(["-newkey", other]),
        }
        let cert = openssl(&args);
        let pkcs8 = std::fs::read_to_string(path).unwrap();
        let mut forms = vec![pkcs8];
        let tool = if kind == "P-256" { "ec" } else { "rsa" };
        let mut args = vec![tool, "-in", path];
        if tool == "rsa" {
            args.push("-traditional");
        }
        forms.push(openssl(&args));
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
