//! The gate checks the requests with Rust peers in
//! forwarding_and_tunnels_preserve_the_origin_request. Here Node parses the
//! forwarded request, and curl takes each of the same three routes.
use crate::{Evidence, Run};
use std::{
    io::{self, BufRead, BufReader, Error, Read},
    process::{Command, Stdio},
    sync::Arc,
};
use straumr_http::{BlockingClient, Config, Request};
use straumr_proxy::{HttpConnector, ProxyConfig, ProxyConnector, Resolver};
use straumr_test_proxy::{Rules, proxy};
use straumr_test_wait::{child, patience, watched};

pub const CASES: &[(&str, Run)] = &[("proxy.node_forward_and_curl_through_local_routes", run)];

const SERVER: &str = r#"
const http = require('node:http')
const origin = http.createServer((req,res) => {
    res.end(req.headers['proxy-authorization'] ? 'leaked' : req.url)
})
origin.listen(0,'127.0.0.1',()=>{
    const base = 'http://127.0.0.1:'+origin.address().port
    const proxy = http.createServer((req,res)=>{
        if(req.url !== base+'/test?q=1' || req.headers['proxy-authorization'] !== 'Basic dTpw') {
            res.writeHead(407).end()
            return
        }
        http.get(req.url,up=>up.pipe(res))
    })
    proxy.listen(0,'127.0.0.1',()=>console.log(origin.address().port+' '+proxy.address().port))
})
process.stdin.resume()
process.stdin.on('end',()=>process.exit(0))
"#;

fn version(command: &str, prefix: &str) -> io::Result<String> {
    let bytes = child::checked(Command::new(command).arg("--version"), 4096);
    let line = str::from_utf8(&bytes)
        .map_err(Error::other)?
        .lines()
        .next()
        .unwrap_or_default();
    if !line
        .strip_prefix(prefix)
        .is_some_and(|v| v.starts_with(|c: char| c.is_ascii_digit()))
    {
        return Err(Error::other(format!(
            "unexpected {command} version {line:?}"
        )));
    }
    Ok(line.to_owned())
}

fn run() -> io::Result<Evidence> {
    let version = format!(
        "Node {}, {}",
        version("node", "v")?,
        version("curl", "curl ")?
    );
    let mut node = child::Running::spawn(
        Command::new("node")
            .args(["-e", SERVER])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null()),
    )?;
    let stdout = node
        .stdout
        .take()
        .ok_or_else(|| Error::other("missing Node stdout"))?;
    let ports = watched(patience(), move || {
        let mut line = String::new();
        BufReader::new(stdout.take(32)).read_line(&mut line)?;
        Ok::<_, Error>(line)
    })?;
    let (origin, port) = ports
        .trim()
        .split_once(' ')
        .ok_or_else(|| Error::other("missing Node ports"))?;
    let origin = origin.parse::<u16>().map_err(Error::other)?;
    let port = port.parse::<u16>().map_err(Error::other)?;
    let url = format!("http://127.0.0.1:{origin}/test?q=1");
    let (addr, log) = proxy(Rules::default());
    for (route, tunnel) in [
        (format!("http://u:p@127.0.0.1:{port}"), false),
        (format!("http://{addr}"), true),
        (format!("socks5h://{addr}"), true),
    ] {
        let resolver = Resolver::explicit(&ProxyConfig {
            all: route.as_str().into(),
            ..Default::default()
        })
        .map_err(Error::other)?;
        let connector = HttpConnector::new(ProxyConnector::new(resolver));
        let connector = if tunnel {
            connector
        } else {
            connector.forward_http()
        };
        let client = BlockingClient::try_new(Config {
            total_timeout: straumr_base::time::Timeout::After(patience()),
            connector: straumr_base::Shared::new(Arc::new(connector)),
            ..Config::default()
        })
        .map_err(Error::other)?;
        let response = client
            .send(Request::get(&url).build().map_err(Error::other)?)
            .map_err(Error::other)?;
        assert_eq!(response.status, 200);
        assert_eq!(response.text().map_err(Error::other)?, "/test?q=1");
        let mut curl = Command::new("curl");
        curl.args(["-q", "-fsS", "--noproxy", "", "--proxy", &route]);
        if tunnel && route.starts_with("http:") {
            curl.arg("--proxytunnel");
        }
        assert_eq!(child::checked(curl.arg(&url), 4096), b"/test?q=1");
    }
    drop(node.stdin.take());
    if !node.wait(patience())?.success() {
        return Err(Error::other("Node proxy failed"));
    }
    assert_eq!(
        log.lock()
            .map_err(|_| Error::other("proxy log poisoned"))?
            .len(),
        4
    );
    Ok(Evidence {
        version,
        recording: None,
    })
}
