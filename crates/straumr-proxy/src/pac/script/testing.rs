//! Loopback servers and bounded loads shared by script tests.
use super::{
    Runtime, ScriptFailure,
    load::{Loaded, load_source},
};
use crate::error::{PacFailureCause as Cause, PacFetchFailure as Fetch};
use crate::helpers::HelperEnvironment;
use crate::pac_source::PortableSource as Source;
use std::{sync::Arc, time::Duration};
use straumr_base::time::Cutoff;
use straumr_dial::TlsPolicy;
use straumr_test_support::Server;
pub(super) const PAC: &str = "function FindProxyForURL(u, h) { return 'DIRECT'; }";
pub(super) fn plain(status: &str, fields: &str, body: &str) -> Vec<u8> {
    let length = body.len();
    format!("HTTP/1.1 {status}\r\n{fields}Content-Length: {length}\r\n\r\n{body}").into()
}
/// Gives each path its reply and closes, or keeps quiet at `/silent`.
pub(super) fn answering(replies: Vec<(String, Vec<u8>)>) -> Server {
    answering_and(replies, || {})
}
/// `silent` runs once `/silent` was asked for.
pub(super) fn answering_and(
    replies: Vec<(String, Vec<u8>)>,
    silent: impl Fn() + Send + 'static,
) -> Server {
    use std::io::{BufRead, BufReader, Write};
    let mut quiet = Vec::new();
    crate::testing::serve(move |peer| {
        let mut peer = BufReader::new(peer);
        let head: Vec<_> = (&mut peer)
            .lines()
            .map_while(std::result::Result::ok)
            .take_while(|line| !line.is_empty())
            .collect();
        let path = head
            .first()
            .and_then(|line| line.split(' ').nth(1))
            .unwrap_or_default();
        if path == "/silent" {
            quiet.push(peer);
            silent();
        } else if let Some((_, reply)) = replies.iter().find(|(p, _)| p == path) {
            drop(peer.get_mut().write_all(reply));
        }
    })
}
pub(super) fn verdict(loaded: &Loaded) -> String {
    match loaded {
        Loaded::Script(_) => "script".into(),
        Loaded::Absent => "absent".into(),
        Loaded::Unreachable(_) => "unreachable".into(),
        Loaded::Failed(why) => shown(why),
    }
}
/// The reason and its number, without what else an error has to say.
pub(super) fn shown(why: &Cause) -> String {
    match why {
        Cause::Fetch(Fetch::Http(error)) => {
            let after = if error.redirected() {
                " after a redirect"
            } else {
                ""
            };
            format!("Http({:?}){after}", error.kind())
        }
        Cause::Fetch(Fetch::Status(status)) => format!("Status({})", status.as_u16()),
        Cause::Fetch(Fetch::Redirect { status, refusal }) => {
            format!("Redirect({}, {refusal:?})", status.as_u16())
        }
        Cause::Evaluate(ScriptFailure::DoesNotLoad { .. }) => "Evaluate(DoesNotLoad)".into(),
        why => format!("{why:?}"),
    }
}
pub(super) fn load_from(source: &Source, budget: &Cutoff, runtime: &Runtime) -> Loaded {
    let (helpers, tls) = (HelperEnvironment::process(), TlsPolicy::default());
    load_source(source, budget, runtime, &helpers, &tls).loaded
}

pub(super) fn within(time: Duration) -> (Cutoff, Runtime) {
    let runtime = Runtime::default();
    (Cutoff::after(Arc::clone(&runtime.clock), time), runtime)
}
pub(super) const SCRIPT_TIME: Duration = Duration::from_secs(20);
