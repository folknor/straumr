//! What `openssl verify` says of one certificate. Its exit code does not tell: 2 is that of a
//! certificate it refuses, and also of a file that it cannot read.

// The number of an error (`X509_V_ERR_*`), and the certificate it is about, counted from the leaf.
use straumr_test_pki::Fault;

#[derive(Debug, PartialEq, Eq)]
pub enum Answer {
    Verified,
    /// It can name several faults, and goes on after some of them.
    Refused(Vec<Fault>),
}

impl Answer {
    /// Whether it refuses for `fault`, and names nothing else than that and `besides`.
    pub fn refuses_for(&self, fault: Fault, besides: &[Fault]) -> bool {
        match self {
            Self::Verified => false,
            Self::Refused(faults) => {
                let known = |named: &Fault| *named == fault || besides.contains(named);
                faults.contains(&fault) && faults.iter().all(known)
            }
        }
    }
}

/// `X509_V_ERR_CERT_SIGNATURE_FAILURE`
const SIGNATURE_FAILURE: u32 = 7;

/// Reads all that a run over the one file `leaf` left behind. Whatever is not a complete answer
/// is an error, and so is an answer with something beside it that nobody knows. `code` is `None`
/// if a signal ended it.
pub fn answer(code: Option<i32>, stdout: &str, stderr: &str, leaf: &str) -> Result<Answer, String> {
    let read = match code {
        Some(0) => verified(stdout, stderr, leaf),
        Some(2) => refused(stdout, stderr, leaf),
        _ => Err("it did not get to an answer".into()),
    };
    read.map_err(|why| format!("openssl verify: {why}: exit {code:?}\n{stdout}{stderr}"))
}

fn verified(stdout: &str, stderr: &str, leaf: &str) -> Result<Answer, String> {
    let said: Vec<_> = stdout.lines().collect();
    if said == [format!("{leaf}: OK")] && stderr.is_empty() {
        Ok(Answer::Verified)
    } else {
        Err("it ended well and says something else".into())
    }
}

/// Before each fault it prints the subject of the certificate, at the end that the verification
/// failed, and after that the error stack of the library.
fn refused(stdout: &str, stderr: &str, leaf: &str) -> Result<Answer, String> {
    if !stdout.is_empty() {
        return Err("it failed and has output".into());
    }
    let end = format!("error {leaf}: verification failed");
    let mut faults = Vec::new();
    let mut lines = stderr.lines();
    loop {
        let line = lines.next();
        let line = line.ok_or("it does not say that the verification failed")?;
        if line == end {
            break;
        }
        if !is_subject(line) {
            return Err(format!("unexpected line {line:?}"));
        }
        let line = lines.next().ok_or("nothing follows a subject")?;
        faults.push(fault(line).ok_or_else(|| format!("unexpected line {line:?}"))?);
    }
    if faults.is_empty() {
        return Err("it does not say why".into());
    }
    // Only the check of a signature is up to the part of the library that has such a stack.
    let stack = faults
        .iter()
        .any(|(number, _)| *number == SIGNATURE_FAILURE);
    match lines.find(|line| !(stack && is_error_stack(line))) {
        Some(line) => Err(format!("unexpected line {line:?} after the end")),
        None => Ok(Answer::Refused(faults)),
    }
}

/// `error 10 at 0 depth lookup: certificate has expired`
fn fault(line: &str) -> Option<Fault> {
    let (number, rest) = line.strip_prefix("error ")?.split_once(" at ")?;
    let (depth, text) = rest.split_once(" depth lookup: ")?;
    if text.is_empty() {
        return None;
    }
    Some((decimal(number)?, decimal(depth)?))
}

/// Digits alone, where `parse` would also take a sign.
fn decimal(text: &str) -> Option<u32> {
    let digits = text.bytes().all(|byte| byte.is_ascii_digit());
    digits.then(|| text.parse().ok())?
}

/// `CN=Issuer`, as all names of the tests are.
fn is_subject(line: &str) -> bool {
    line.strip_prefix("CN=")
        .is_some_and(|name| !name.is_empty())
}

/// `40F7CD4A407F0000:error:030000EA:library:function:reason:file:line:details`
fn is_error_stack(line: &str) -> bool {
    let hex = |text: &str| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_hexdigit());
    let fields: Vec<_> = line.splitn(9, ':').collect();
    matches!(
        fields.as_slice(),
        [thread, "error", code, library, _, reason, _, line, _]
            if hex(thread) && code.len() == 8 && hex(code)
                && !library.is_empty() && !reason.is_empty() && decimal(line).is_some()
    )
}

#[cfg(test)]
const EXPIRED: &str = "\
CN=Issuer
error 10 at 1 depth lookup: certificate has expired
CN=unused
error 10 at 0 depth lookup: certificate has expired
error leaf.pem: verification failed
";
#[cfg(test)]
const SIGNATURE: &str = "\
CN=unused
error 7 at 0 depth lookup: certificate signature failure
error leaf.pem: verification failed
40F7CD4A407F0000:error:030000EA:digital envelope routines:EVP_DigestVerifyFinal:provider signature failure:../crypto/evp/m_sigver.c:707:ECDSA digest_verify_final:
40F7CD4A407F0000:error:06880006:asn1 encoding routines:ASN1_item_verify_ctx:EVP lib:../crypto/asn1/a_verify.c:219:
";

/// The texts are those of OpenSSL 3.6.
#[test]
fn a_complete_answer_of_openssl_is_read() {
    let read = |code, stdout, stderr| answer(Some(code), stdout, stderr, "leaf.pem");
    assert_eq!(read(0, "leaf.pem: OK\n", ""), Ok(Answer::Verified));
    assert_eq!(read(0, "leaf.pem: OK\r\n", ""), Ok(Answer::Verified));
    let expired = Answer::Refused(vec![(10, 1), (10, 0)]);
    assert_eq!(read(2, "", EXPIRED), Ok(expired));
    assert_eq!(read(2, "", SIGNATURE), Ok(Answer::Refused(vec![(7, 0)])));
}

/// Each of these ends without success, and none is a refusal.
#[test]
fn a_failure_of_openssl_is_no_refusal() {
    for (code, stderr) in [
        (
            Some(2),
            "Could not open file or uri for loading certificate file from leaf.pem: No such file or directory\n",
        ),
        (Some(2), "Could not find certificate file from leaf.pem\n"),
        (
            Some(1),
            "Could not find untrusted certificates from issuer.pem\n",
        ),
        (
            Some(1),
            "verify: Unknown option: -nonsense\nverify: Use -help for summary.\n",
        ),
        (
            Some(2),
            "error leaf.pem: X.509 store context allocation failed\n",
        ),
        (Some(2), "error leaf.pem: verification failed\n"),
        (Some(2), ""),
        // A complete refusal in the wrong company.
        (None, EXPIRED),
        (Some(0), EXPIRED),
        (Some(1), EXPIRED),
    ] {
        let read = answer(code, "", stderr, "leaf.pem");
        assert!(read.is_err(), "{code:?} {stderr}: {read:?}");
    }
}

#[test]
fn an_answer_of_openssl_with_more_beside_it_is_refused() {
    let read = |stdout: &str, stderr: &str| answer(Some(2), stdout, stderr, "leaf.pem");
    let end = "error leaf.pem: verification failed\n";
    let tool = "Could not find certificate file from other.pem\n";
    for stderr in [
        format!("{tool}{SIGNATURE}"),
        format!("{SIGNATURE}{tool}"),
        format!("{EXPIRED}{end}"),
        format!("{EXPIRED}{EXPIRED}"),
        EXPIRED.replace("leaf.pem", "other.pem"),
        EXPIRED.replace(end, ""),
        EXPIRED.replace("error 10 at 0", "error 4294967296 at 0"),
        EXPIRED.replace("error 10 at 0", "error 10 at -1"),
        EXPIRED.replace("error 10 at 0", "error ten at 0"),
        EXPIRED.replace("error 10 at 0", "error +10 at 0"),
        EXPIRED.replace("error 10 at 0", "error 10 at +0"),
        EXPIRED.replace("error 10 at 0", "error  at 0"),
        EXPIRED.replace("CN=unused\n", ""),
        format!("{SIGNATURE}A:error:\n"),
        format!("{SIGNATURE}B:error:Could not load issuer.pem\n"),
        // The stack of a signature, after something else.
        SIGNATURE.replace("error 7 at 0", "error 10 at 0"),
        EXPIRED.replace("error 10 at 0", "[CRL path] error 10 at 0"),
        EXPIRED.replace("CN=unused", tool.trim_end()),
        EXPIRED.replace("CN=unused\n", "CN=unused\nCN=unused\n"),
    ] {
        assert!(read("", &stderr).is_err(), "{stderr}");
    }
    assert!(read("leaf.pem: OK\n", EXPIRED).is_err());
    for (stdout, stderr) in [
        ("", ""),
        ("other.pem: OK\n", ""),
        ("leaf.pem: OK\nleaf.pem: OK\n", ""),
        ("leaf.pem: OK\n", tool),
    ] {
        let read = answer(Some(0), stdout, stderr, "leaf.pem");
        assert!(read.is_err(), "{stdout}{stderr}");
    }
}

#[test]
fn a_refusal_counts_for_its_own_reason_alone() {
    let named = |faults: &[Fault]| Answer::Refused(faults.to_vec());
    let expired = |answer: Answer| answer.refuses_for((10, 0), &[(10, 1)]);
    assert!(expired(named(&[(10, 0)])));
    assert!(expired(named(&[(10, 1), (10, 0)])));
    assert!(!expired(named(&[(10, 1)])));
    assert!(!expired(named(&[(10, 0), (62, 0)])));
    assert!(!expired(named(&[(62, 0)])));
    assert!(!expired(Answer::Verified));
}
