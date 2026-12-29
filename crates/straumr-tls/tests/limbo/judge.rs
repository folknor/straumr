//! Holds what the cases came to against the corpus and against the ledgers. Every row of a
//! ledger has to be met as well, so that none outlives what it was written for.
use super::{
    corpus::{Entry, Expected, hex},
    run::{Cause, Failure, Input, Observation, Verification, identifier, is_no_answer, observe},
};
use std::collections::BTreeSet;
use straumr_crypto::hash::sha256;
use straumr_tls::{tls::CertificateReason, x509::Time};

/// What is known about single cases, by their IDs, and about all refusals together.
pub struct Ledger<'a> {
    /// Where the verifier and the corpus differ, and what the verifier says.
    pub policy: Vec<(&'a str, Expected)>,
    /// Inputs that do not get to the verifier.
    pub inputs: Vec<(&'a str, Failure)>,
    /// Cases that ask for a depth, which the verifier is not told.
    pub depths: Vec<(&'a str, u64)>,
    /// Cases with one right answer: `None` accepts, and a refusal has a reason and a position.
    pub answers: Vec<(&'a str, Option<Refusal>)>,
    /// How many cases the verifier refuses for which reason and at which position, those with a
    /// row in `answers` included.
    pub census: Vec<(usize, Refusal)>,
    /// See `Pin::excepted`.
    pub excepted: &'a str,
}

pub type Refusal = (CertificateReason, Option<usize>);

/// Rows that are used up as cases meet them.
struct Rows<R> {
    left: Vec<R>,
}

impl<R: PartialEq + std::fmt::Debug> Rows<R> {
    fn new(what: &str, rows: &[R], findings: &mut Vec<String>) -> Self
    where
        R: Clone,
    {
        for (index, row) in rows.iter().enumerate() {
            if rows[..index].contains(row) {
                findings.push(format!("{what}: the row is there twice: {row:?}"));
            }
        }
        Self {
            left: rows.to_vec(),
        }
    }

    fn take(&mut self, row: &R) -> bool {
        let found = self.left.iter().position(|left| left == row);
        found.map(|index| self.left.remove(index)).is_some()
    }

    fn end(self, what: &str, findings: &mut Vec<String>) {
        for row in self.left {
            findings.push(format!("{what}: no case meets the row {row:?}"));
        }
    }
}

pub struct Report {
    pub summary: String,
    /// All that somebody has to look into. Empty is a pass.
    pub findings: Vec<String>,
}

pub fn compare(entries: &[Entry<'_>], clock: &Time, ledger: &Ledger<'_>) -> Report {
    let mut findings = Vec::new();
    let mut policy = Rows::new("divergences", &ledger.policy, &mut findings);
    let mut inputs = Rows::new("inputs", &ledger.inputs, &mut findings);
    let mut depths = Rows::new("depths", &ledger.depths, &mut findings);
    let mut answers = Rows::new("answers", &ledger.answers, &mut findings);
    let mut census: Vec<(usize, Refusal, &str)> = Vec::new();
    let (mut accepts, mut rejects, mut blocked, mut failed, mut rootless) = (0, 0, 0, 0, 0);
    for Entry { case, .. } in entries {
        let id = case.id.as_str();
        let mut found = |what: String| findings.push(format!("{id}: {what} ({})", case.about));
        if let Some(depth) = case.depth
            && !depths.take(&(id, depth))
        {
            found(format!("asks for a depth of {depth}, which is ignored"));
        }
        let Observation {
            refused_roots,
            rootless: without,
            verification,
        } = observe(case, clock);
        let failures = match &verification {
            Verification::Blocked(failures) => failures.as_slice(),
            _ => &[],
        };
        for failure in refused_roots.iter().chain(failures) {
            if !inputs.take(&(id, failure.clone())) {
                let extension = failure.identifier();
                found(format!("an input is refused: {failure:?}{extension}"));
            }
        }
        let (verdict, refusal) = match verification {
            Verification::Accepted(certified) => {
                if let Err(problem) = certified {
                    found(format!("the verifier accepts, but {problem}"));
                }
                (Expected::Success, None)
            }
            Verification::Refused(error) => {
                if error.ocsp_position().is_some() {
                    found("a refusal for an OCSP response, and there is none".into());
                }
                let refusal = (error.reason().clone(), error.position().map(|i| i.0));
                match census.iter_mut().find(|(_, seen, _)| *seen == refusal) {
                    Some((count, ..)) => *count += 1,
                    None => census.push((1, refusal.clone(), id)),
                }
                (Expected::Failure, Some(refusal))
            }
            // It has no verdict, so it is neither an agreement nor a divergence.
            Verification::Blocked(_) => {
                blocked += 1;
                if case.expected == Expected::Success {
                    found("ought to be accepted, and the verifier could not be asked".into());
                }
                continue;
            }
            Verification::Failed(error) => {
                failed += 1;
                found(format!("the verifier failed: {error:?}"));
                continue;
            }
        };
        rootless += usize::from(without);
        let known = ledger.answers.iter().any(|(known, _)| *known == id);
        let said = refusal
            .as_ref()
            .map(|(reason, position)| format!("{reason:?}{} at {position:?}", identifier(reason)));
        let gave_up = matches!(&refusal, Some((reason, _)) if is_no_answer(reason));
        if known && !answers.take(&(id, refusal)) {
            found(format!(
                "another answer than the one it has a row for: {said:?}"
            ));
        } else if !known && gave_up {
            found(format!("the refusal is no answer to the case: {said:?}"));
        }
        if verdict != case.expected {
            match verdict {
                Expected::Success => accepts += 1,
                Expected::Failure => rejects += 1,
            }
            if !policy.take(&(id, verdict)) {
                found(format!(
                    "{verdict:?} instead of {:?}: {said:?}",
                    case.expected
                ));
            }
        }
    }
    policy.end("divergences", &mut findings);
    inputs.end("inputs", &mut findings);
    depths.end("depths", &mut findings);
    answers.end("answers", &mut findings);
    compare_census(&census, &ledger.census, &mut findings);
    compare_excepted(entries, ledger, &mut findings);
    Report {
        summary: format!(
            "{} cases, {accepts} extra accepts, {rejects} extra rejects, {blocked} not put to the \
             verifier, {failed} failures of it, {rootless} judged without any of their roots",
            entries.len()
        ),
        findings,
    }
}

fn compare_census(
    seen: &[(usize, Refusal, &str)],
    ledger: &[(usize, Refusal)],
    findings: &mut Vec<String>,
) {
    for (index, (_, refusal)) in ledger.iter().enumerate() {
        if ledger[..index].iter().any(|(_, other)| other == refusal) {
            findings.push(format!("refusals: the row is there twice: {refusal:?}"));
        }
        if !seen.iter().any(|(_, other, _)| other == refusal) {
            findings.push(format!("refusals: none any more is {refusal:?}"));
        }
    }
    for (count, refusal, first) in seen {
        let row = ledger.iter().find(|(_, other)| other == refusal);
        let known = row.map_or(0, |(count, _)| *count);
        if *count != known {
            let extension = identifier(&refusal.0);
            findings.push(format!(
                "refusals: {count} instead of {known} are {refusal:?}{extension}, the first {first}"
            ));
        }
    }
}

/// A row is an opinion on a case as somebody read it. If the text of the case is another, the
/// row says nothing, whatever the ID.
fn compare_excepted(entries: &[Entry<'_>], ledger: &Ledger<'_>, findings: &mut Vec<String>) {
    let mut ids = BTreeSet::new();
    ids.extend(ledger.policy.iter().map(|(id, _)| *id));
    ids.extend(ledger.inputs.iter().map(|(id, _)| *id));
    ids.extend(ledger.depths.iter().map(|(id, _)| *id));
    ids.extend(ledger.answers.iter().map(|(id, _)| *id));
    let mut texts = String::new();
    for entry in entries {
        if ids.contains(entry.case.id.as_str()) {
            texts.push_str(entry.text);
            texts.push('\n');
        }
    }
    let digest = hex(&sha256(texts.as_bytes()));
    if digest != ledger.excepted {
        findings.push(format!(
            "the cases that have rows are not those the rows were written for: their SHA-256 is \
             {digest} instead of {}. Read them again: {ids:?}",
            ledger.excepted
        ));
    }
}

/// Reads `limbo-policy.txt`: what the verifier says, the case, and why that is right.
pub fn read_policy(text: &str) -> Vec<(&str, Expected)> {
    let mut rows: Vec<(&str, Expected)> = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let mut fields = line.splitn(3, ' ');
        let row = (fields.next(), fields.next(), fields.next());
        let row = match row {
            (Some("accept"), Some(id), Some(why)) => (id, Expected::Success, why),
            (Some("reject"), Some(id), Some(why)) => (id, Expected::Failure, why),
            _ => ("", Expected::Failure, ""),
        };
        let (id, verdict, why) = row;
        let sound = !id.is_empty() && !why.trim().is_empty();
        let twice = rows.iter().any(|(other, _)| *other == id);
        assert!(
            sound && !twice,
            "invalid or repeated line {} of limbo-policy.txt: {line}",
            index + 1
        );
        rows.push((id, verdict));
    }
    rows
}

/// A row for a refused input.
pub fn input(id: &str, input: Input, cause: Cause) -> (&str, Failure) {
    (id, Failure { input, cause })
}
