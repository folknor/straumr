//! `x509-parse`: reading certificates, CRLs and OCSP responses without any check
//! of a signature.

use crate::common::{Args, Failure, Markers, Outcome, Phases, Report, read_fixture};
use std::fmt::Debug;
use std::hint::black_box;
use straumr_tls::x509::{Certificate, CertificateRevocationList, OcspResponse};

/// Reads one object and says how many things of the kind that the case is about
/// it had in it.
type Reader = fn(&[u8]) -> Result<usize, Failure>;

const CASES: &[(&str, Reader)] = &[
    ("cert-leaf", decode),
    ("cert-leaf-many", decode),
    ("cert-issuer-p384", decode),
    ("cert-issuer-rsa", decode),
    ("cert-leaf-read", read),
    ("cert-leaf-many-read", read),
    ("crl", crl),
    ("ocsp", ocsp),
    ("ocsp-delegated", ocsp_delegated),
];

pub fn parse(args: &mut Args, report: &mut Report, markers: &Markers) -> Outcome {
    let mut phases = Phases::start(markers);
    let names: Vec<_> = CASES.iter().map(|(name, _)| *name).collect();
    let case = args.choice("case", &names)?;
    let input = read_fixture(&args.path("input")?)?;
    let count = args.u64("count")?;
    let reader = CASES
        .iter()
        .find(|(name, _)| *name == case)
        .map(|(_, reader)| *reader)
        .ok_or("no such case")?;
    let items = reader(&input)?;
    if items == 0 {
        return Err(format!("{case}: there is nothing in it"));
    }

    phases.open_window();
    for i in 0..count {
        let found = reader(black_box(&input))?;
        if found != items {
            return Err(format!("call {i}: {found} items, and {items} before"));
        }
    }
    phases.close_window();
    phases.finish(report);
    report.put("count", count);
    report.put("case", case);
    report.put("input_bytes", input.len());
    report.put("items", items);
    Ok(())
}

fn failed(error: impl Debug) -> Failure {
    format!("not read: {error:?}")
}

/// The strict decode, of all that a path search needs, the key included. It
/// copies the DER into the certificate it returns. Counts nothing.
fn decode(der: &[u8]) -> Result<usize, Failure> {
    let certificate = Certificate::parse_der(der).map_err(failed)?;
    Ok(black_box(&certificate).to_der().len())
}

/// What an application asks a certificate for, each with a method of its own.
/// Counts the extensions.
fn read(der: &[u8]) -> Result<usize, Failure> {
    let cert = Certificate::from_der(der.to_vec()).map_err(failed)?;
    black_box(cert.serial_number().map_err(failed)?);
    black_box(cert.issuer().map_err(failed)?);
    black_box(cert.subject().map_err(failed)?);
    black_box(cert.validity().map_err(failed)?);
    black_box(cert.signature_algorithm().map_err(failed)?);
    black_box(cert.subject_alt_names().map_err(failed)?);
    black_box(cert.ca_status().map_err(failed)?);
    black_box(cert.key_usage().map_err(failed)?);
    black_box(cert.extended_key_usages().map_err(failed)?);
    black_box(cert.subject_key_identifier().map_err(failed)?);
    black_box(cert.certificate_policies().map_err(failed)?);
    Ok(black_box(cert.extensions().map_err(failed)?).len())
}

/// Counts the entries.
fn crl(der: &[u8]) -> Result<usize, Failure> {
    let list = CertificateRevocationList::from_der(der.to_vec()).map_err(failed)?;
    Ok(black_box(list.entries().map_err(failed)?).len())
}

/// Counts the single responses.
fn ocsp(der: &[u8]) -> Result<usize, Failure> {
    let response = OcspResponse::from_der(der.to_vec()).map_err(failed)?;
    read_response(&response)
}

fn read_response(response: &OcspResponse) -> Result<usize, Failure> {
    black_box(response.response_status().map_err(failed)?);
    black_box(response.produced_at().map_err(failed)?);
    black_box(response.signature_algorithm().map_err(failed)?);
    Ok(black_box(response.responses().map_err(failed)?).len())
}

/// The same, and the certificate that the responder sent along.
fn ocsp_delegated(der: &[u8]) -> Result<usize, Failure> {
    let response = OcspResponse::from_der(der.to_vec()).map_err(failed)?;
    let responder = response
        .delegated_responder_cert()
        .map_err(failed)?
        .ok_or("the response has no certificate")?;
    decode(responder.to_der())?;
    read_response(&response)
}
