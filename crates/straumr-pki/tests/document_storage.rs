//! Requested heap bytes on the parsing thread, including one copy of the DER.
//! No signature verification. The replacement layouts are projections, not RSS.
//! Run with brokkr test document_storage_at_limits -p straumr-pki --debug --sweep all.
use std::ops::Range;
use straumr_crypto::{algorithm_oid, der::*};
use straumr_pki::x509::{
    CertificateRevocationList, DistinguishedName, Error, Name, OcspCertStatus, OcspResponse,
    OcspSingleResponse, ParseBudget, RevocationReason, RevokedCertificate, SctList, Time, oid,
};
use straumr_test_base::{Counting, Measured, measure};

#[global_allocator]
static GLOBAL: Counting = Counting;

// Each range refers to validated contents in the same immutable document. The
// name retains its RDN ordinal, OID range, value start/body/end and value kind.
type Attribute = (u32, Range<u32>, [u32; 3], bool);
type Revoked = (Range<u32>, Time, Option<RevocationReason>);
type Status = (
    [Range<u32>; 4],
    OcspCertStatus,
    Time,
    Option<Time>,
    Result<Option<SctList>, Error>,
);

#[expect(clippy::print_stdout, reason = "report document storage measurements")]
fn report(kind: &str, rows: usize, bytes: usize, m: Measured, before: usize, after: usize) {
    let retained = usize::try_from(m.net_bytes).unwrap();
    assert!(retained >= bytes + before);
    println!(
        "{kind} rows={rows} der={bytes} retained={retained} peak={} allocation_requests={} projected={}",
        m.peak_bytes,
        m.requests(),
        retained - before + after
    );
}

fn signature() -> Vec<u8> {
    encode_sequence(&encode_oid(algorithm_oid::ECDSA_WITH_SHA256))
}

fn date() -> Vec<u8> {
    encode_tlv(tag::Tag::GENERALIZED_TIME, b"20260101000000Z")
}

fn crl(budget: ParseBudget) {
    let n = budget.records;
    let time = date();
    let mut entries = Vec::with_capacity(n * 26);
    for serial in 1..=n {
        let mut entry = encode_integer(&serial.to_be_bytes());
        entry.extend_from_slice(&time);
        entries.extend(encode_sequence(&entry));
    }
    let mut tbs = signature();
    tbs.extend(DistinguishedName::common_name("issuer").to_der());
    tbs.extend(time);
    tbs.extend(encode_sequence(&entries));
    drop(entries);
    let mut body = encode_sequence(&tbs);
    drop(tbs);
    body.extend(signature());
    body.extend(encode_bit_string(&[1]));
    let der = encode_sequence(&body);
    drop(body);
    let (list, m) =
        measure(|| CertificateRevocationList::from_der_with_budget(der.clone(), budget).unwrap());
    assert_eq!(list.entries().len(), n);
    for i in [0, n / 2, n - 1] {
        assert!(list.contains_serial(&list.entries()[i].serial));
    }
    let entry = size_of::<RevokedCertificate>();
    report(
        "CRL index only",
        n,
        der.len(),
        m,
        n * size_of::<usize>(),
        n * size_of::<u32>(),
    );
    report(
        "CRL ranges and index",
        n,
        der.len(),
        m,
        n * (entry + size_of::<usize>()),
        n * (size_of::<Revoked>() + size_of::<u32>()),
    );
}

fn ocsp(hash_len: usize) {
    let budget = ParseBudget::STANDARD;
    let oid_len = algorithm_oid::ID_SHA1.body().len();
    let mut id = encode_sequence(&encode_oid(algorithm_oid::ID_SHA1));
    for _ in 0..2 {
        id.extend(encode_octet_string(&vec![0; hash_len]));
    }
    id.extend(encode_integer(&[1]));
    let mut single = encode_sequence(&id);
    single.extend(encode_tlv(tag::Tag::primitive::<0>(), &[]));
    single.extend(date());
    let row = encode_sequence(&single);
    let response = |n| {
        let mut data = encode_context::<2>(&encode_octet_string(&[1; 20]));
        data.extend(date());
        data.extend(encode_sequence(&row.repeat(n)));
        let mut basic = encode_sequence(&data);
        basic.extend(signature());
        basic.extend(encode_bit_string(&[1]));
        let mut bytes = encode_oid(oid::ID_PKIX_OCSP_BASIC);
        bytes.extend(encode_octet_string(&encode_sequence(&basic)));
        let mut answer = encode_enumerated(SmallCode::new(0).unwrap());
        answer.extend(encode_context::<0>(&encode_sequence(&bytes)));
        encode_sequence(&answer)
    };
    // Above 64 KiB every enclosing length has the same width up to the limit.
    let overhead = response(4096).len() - 4096 * row.len();
    let n = budget.records.min((budget.bytes - overhead) / row.len());
    let der = response(n);
    assert!(n == budget.records || der.len() + row.len() > budget.bytes);
    let (parsed, m) = measure(|| OcspResponse::from_der(der.clone()).unwrap());
    assert_eq!(parsed.responses().len(), n);
    let slots = n.next_power_of_two();
    report(
        if hash_len == 0 {
            "OCSP dense"
        } else {
            "OCSP SHA-1"
        },
        n,
        der.len(),
        m,
        slots * size_of::<OcspSingleResponse>() + n * (oid_len + 2 * hash_len),
        slots * size_of::<Status>(),
    );
}

fn name() {
    let sample = DistinguishedName::common_name("issuer").to_der();
    let rdn = Reader::only_sequence(&sample).unwrap().remaining();
    let n = (ParseBudget::STANDARD.bytes - 5) / rdn.len();
    let der = encode_sequence(&rdn.repeat(n));
    let (name, m) = measure(|| Name::from_der(&der).unwrap());
    assert_eq!(name.attributes().count(), n);
    // Only the two Arc headers, DER and attribute array with its OID copies
    // remain. Preserve both headers in the projection.
    let fixed = 4 * size_of::<usize>() + der.len();
    let old = usize::try_from(m.net_bytes).unwrap() - fixed;
    report("Name", n, der.len(), m, old, n * size_of::<Attribute>());
}

#[test]
#[ignore = "allocates lists at the document limits"]
fn document_storage_at_limits() {
    crl(ParseBudget::STANDARD);
    crl(ParseBudget::LARGE_CRL);
    ocsp(20);
    ocsp(0);
    name();
}
