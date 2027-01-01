use straumr_server::{
    ReceiveError, Response,
    blocking::{Config, Decision, Server},
    tls::{Acceptor, Identity},
};

type HandlerDecision = Decision<fn(Result<Vec<u8>, ReceiveError>) -> Response>;

#[expect(
    clippy::print_stdout,
    reason = "give the client the example server certificate"
)]
fn main() -> std::io::Result<()> {
    let identity = Identity::self_signed_loopback(&["localhost"])?;
    print!("{}", identity.certificate_pem());
    Server::bind("127.0.0.1:8443", Config::default())?
        .with_tls(Acceptor::new(identity)?)
        .serve(|_| -> HandlerDecision {
            Decision::Respond(Response::text(
                straumr_server::FinalStatus::OK,
                "hello over TLS\n",
            ))
        })?;
    Ok(())
}
