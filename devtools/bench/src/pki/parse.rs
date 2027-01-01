//! `x509-parse`: reading certificates, CRLs and OCSP responses without any check
//! of a signature.

use crate::common::{Args, Failure, Report};
use std::fmt::Debug;
use std::hint::black_box;
use straumr_bench::figure::field;
use straumr_pki::x509::{Certificate, CertificateRevocationList, OcspResponse};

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

pub fn parse(
    args: &mut Args,
    report: &mut Report,
    setup: straumr_bench::window::Setup,
) -> straumr_bench::window::Completed {
    let names: Vec<_> = CASES.iter().map(|(name, _)| *name).collect();
    let case = args.choice("case", &names)?;
    use straumr_bench::fixture::Fixture;
    let input = if case == "crl" {
        Fixture::Revocations
    } else {
        Fixture::Object
    }
    .read(&args.path("input")?)?;
    let count = args.u64("count")?;
    args.finish()?;
    let reader = CASES
        .iter()
        .find(|(name, _)| *name == case)
        .map(|(_, reader)| *reader)
        .ok_or("no such case")?;
    let items = reader(&input)?;
    if items == 0 {
        return Err(format!("{case}: there is nothing in it").into());
    }

    let measuring = setup.open();
    for i in 0..count {
        let found = reader(black_box(&input))?;
        if found != items {
            return Err(format!("call {i}: {found} items, and {items} before").into());
        }
    }
    let measured = measuring.close();
    let finished = measured.finish(report);
    report.measure(field::COUNT, count);
    report.describe(field::CASE, case);
    report.measure(field::INPUT_BYTES, input.len());
    report.measure(field::ITEMS, items);
    Ok(finished)
}

fn failed(error: impl Debug) -> Failure {
    format!("not read: {error:?}").into()
}

/// The strict decode, of all that a path search needs, the key included. It
/// copies the DER into the certificate it returns. Counts nothing.
fn decode(der: &[u8]) -> Result<usize, Failure> {
    let certificate = Certificate::from_der((der).to_vec()).map_err(failed)?;
    Ok(black_box(&certificate).to_der().len())
}

/// What an application asks a certificate for, each with a method of its own.
/// Counts the extensions.
fn read(der: &[u8]) -> Result<usize, Failure> {
    let cert = Certificate::from_der(der.to_vec()).map_err(failed)?;
    black_box(cert.serial_number());
    black_box(cert.issuer());
    black_box(cert.subject());
    black_box(cert.validity());
    black_box(cert.signature_algorithm());
    black_box(cert.subject_alt_names());
    black_box(cert.ca_status());
    black_box(cert.key_usage());
    black_box(cert.extended_key_usages());
    black_box(cert.subject_key_identifier()).map_err(failed)?;
    black_box(cert.certificate_policies());
    Ok(black_box(cert.extensions()).len())
}

/// Counts the entries.
fn crl(der: &[u8]) -> Result<usize, Failure> {
    let list = CertificateRevocationList::from_der(der.to_vec()).map_err(failed)?;
    Ok(black_box(list.entries()).len())
}

/// Counts the single responses.
fn ocsp(der: &[u8]) -> Result<usize, Failure> {
    let response = OcspResponse::from_der(der.to_vec()).map_err(failed)?;
    read_response(&response)
}

fn read_response(response: &OcspResponse) -> Result<usize, Failure> {
    black_box(response.produced_at());
    black_box(response.signature_algorithm());
    Ok(black_box(response.responses()).len())
}

/// The same, and the certificate that the responder sent along.
fn ocsp_delegated(der: &[u8]) -> Result<usize, Failure> {
    let response = OcspResponse::from_der(der.to_vec()).map_err(failed)?;
    let responder = response
        .delegated_responder_cert()
        .ok_or("the response has no certificate")?;
    core::hint::black_box(responder.decoded_key());
    read_response(&response)
}
