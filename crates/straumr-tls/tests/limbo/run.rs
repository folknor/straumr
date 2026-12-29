//! One case, put to the stores and to the verifier. What the comparison could not hand over is
//! told apart from what the verifier refused.
use super::corpus::{Case, Question};
use straumr_crypto::der::{self, pem_decode};
use straumr_tls::{
    signature_registry::{AlgorithmId, SignaturePolicy},
    tls::{
        CertificateError, CertificatePolicy, CertificateReason, CrlStore, Error, ReferenceName,
        RootCertStore, StoreError,
    },
    x509::{Certificate, CrlError, Time, UnsupportedExtension},
};

/// Which part of a case. The numbers count within its list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Input {
    Root(usize),
    Crl(usize),
    Peer,
    Intermediate(usize),
    Name,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Cause {
    /// A store does not load it.
    Store(StoreError),
    /// It is no PEM text of a certificate.
    Pem(der::Error),
    /// It is no name that a server can be asked for.
    Name,
}

/// An input that did not get to the verifier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Failure {
    pub input: Input,
    pub cause: Cause,
}

/// What a case came to.
pub struct Observation {
    /// The bundled and the installed roots load this way too: a refused root is left out, and the
    /// chain is judged on the others.
    pub refused_roots: Vec<Failure>,
    /// There were roots, and all of them were refused.
    pub rootless: bool,
    pub verification: Verification,
}

pub enum Verification {
    /// With what is wrong with the mail addresses of a client, for which the verifier leaves the
    /// certificate to its caller.
    Accepted(Result<(), String>),
    Refused(CertificateError),
    /// These inputs were missing, so the verifier was not asked. There is at least one. To go on
    /// without a CRL would accept what it revokes.
    Blocked(Vec<Failure>),
    /// The verifier did not come to a judgement on the certificate.
    Failed(Error),
}

/// All that one verification takes.
struct Request<'a> {
    policy: CertificatePolicy,
    /// Leaf first.
    chain: Vec<Vec<u8>>,
    question: Asked<'a>,
}

enum Asked<'a> {
    Server(Option<ReferenceName>),
    Client(&'a [String]),
}

/// Looks at `case` at its own time, or at `clock` if it has none.
pub fn observe(case: &Case, clock: &Time) -> Observation {
    let mut roots = RootCertStore::new();
    let mut refused_roots = Vec::new();
    for (index, pem) in case.roots.iter().enumerate() {
        if let Err(error) = roots.add_pem(pem) {
            refused_roots.push(Failure {
                input: Input::Root(index),
                cause: Cause::Store(error),
            });
        }
    }
    Observation {
        rootless: !case.roots.is_empty() && refused_roots.len() == case.roots.len(),
        refused_roots,
        verification: match prepare(case, roots) {
            Ok(request) => request.verify(case.time.as_ref().unwrap_or(clock)),
            Err(failures) => Verification::Blocked(failures),
        },
    }
}

/// Everything the verifier needs, or every reason why it cannot be asked. None hides another.
fn prepare(case: &Case, roots: RootCertStore) -> Result<Request<'_>, Vec<Failure>> {
    let mut failures = Vec::new();
    let mut fail = |input, cause| failures.push(Failure { input, cause });
    let mut crls = CrlStore::new();
    for (index, pem) in case.crls.iter().enumerate() {
        if let Err(error) = crls.add_pem(pem) {
            fail(Input::Crl(index), Cause::Store(error));
        }
    }
    let mut chain = Vec::new();
    let intermediates = case.intermediates.iter().enumerate();
    let intermediates = intermediates.map(|(index, pem)| (Input::Intermediate(index), pem));
    for (input, pem) in [(Input::Peer, &case.peer)].into_iter().chain(intermediates) {
        match pem_decode(pem, "CERTIFICATE") {
            Ok(der) => chain.push(der),
            Err(error) => fail(input, Cause::Pem(error)),
        }
    }
    let question = match &case.question {
        Question::Server(None) => Asked::Server(None),
        Question::Server(Some(name)) => {
            let name = ReferenceName::parse(name).ok();
            if name.is_none() {
                fail(Input::Name, Cause::Name);
            }
            Asked::Server(name)
        }
        Question::Client(mails) => Asked::Client(mails),
    };
    if !failures.is_empty() {
        return Err(failures);
    }
    // Offline path validation also exercises RFC 9881. TLS profiles have their own lists.
    let signatures = SignaturePolicy::modern()
        .permit(AlgorithmId::MlDsa44)
        .permit(AlgorithmId::MlDsa65)
        .permit(AlgorithmId::MlDsa87);
    let Ok(policy) = CertificatePolicy::new(roots)
        .with_crls(crls)
        .with_signature_policy(signatures)
    else {
        panic!("the Limbo signature policy must be valid")
    };
    Ok(Request {
        policy,
        chain,
        question,
    })
}

impl Request<'_> {
    fn verify(&self, time: &Time) -> Verification {
        let Self { policy, chain, .. } = self;
        let answer = match &self.question {
            Asked::Server(Some(name)) => policy.verify_server_chain(chain, name, time),
            Asked::Server(None) => policy.verify_server_path(chain, time),
            Asked::Client(_) => policy.verify_client_chain(chain, time),
        };
        match (answer, &self.question) {
            (Ok(()), Asked::Client(mails)) => Verification::Accepted(certified(&chain[0], mails)),
            (Ok(()), Asked::Server(_)) => Verification::Accepted(Ok(())),
            (Err(Error::Certificate(refusal)), _) => Verification::Refused(refusal),
            (Err(error), _) => Verification::Failed(error),
        }
    }
}

/// Whether the certificate has each of these addresses.
fn certified(leaf: &[u8], mails: &[String]) -> Result<(), String> {
    let leaf = Certificate::parse_der(leaf)
        .map_err(|error| format!("the certificate it accepted is then refused: {error:?}"))?;
    let found = leaf
        .subject_alt_emails()
        .map_err(|error| format!("its mail addresses cannot be read: {error:?}"))?;
    let missing: Vec<_> = mails.iter().filter(|mail| !found.contains(mail)).collect();
    if missing.is_empty() {
        Ok(())
    } else {
        Err(format!("it does not certify {missing:?}"))
    }
}

/// A refusal that says that the verifier gave up, or that is about something no case has: it
/// is no answer to the question of the case.
pub fn is_no_answer(reason: &CertificateReason) -> bool {
    use straumr_tls::x509::Error::{DocumentLimit, ExtensionLimit, LimitExceeded, UnsupportedName};
    match reason {
        CertificateReason::Limit(_)
        | CertificateReason::PathDepth
        | CertificateReason::Malformed(
            None
            | Some(LimitExceeded(_) | ExtensionLimit(..) | DocumentLimit { .. } | UnsupportedName),
        )
        | CertificateReason::OcspResponse(_)
        | CertificateReason::StapledCrl(_)
        | CertificateReason::Missing
        | CertificateReason::Verifier { .. } => true,
        CertificateReason::RejectedIssuerCandidate(reason) => is_no_answer(reason),
        _ => false,
    }
}

/// The identifier that `Debug` leaves out of a refusal, to print with it.
pub fn identifier(reason: &CertificateReason) -> String {
    match reason {
        CertificateReason::UnsupportedCritical(extension) => shown(extension),
        CertificateReason::RejectedIssuerCandidate(reason) => identifier(reason),
        _ => String::new(),
    }
}

impl Failure {
    /// As [`identifier`], for an input.
    pub fn identifier(&self) -> String {
        match &self.cause {
            Cause::Store(
                StoreError::UnsupportedCritical(extension)
                | StoreError::Crl(
                    CrlError::UnsupportedExtension(extension)
                    | CrlError::UnsupportedEntryExtension(_, extension),
                ),
            ) => shown(extension),
            _ => String::new(),
        }
    }
}

fn shown(extension: &UnsupportedExtension) -> String {
    format!(" {}", extension.oid())
}
