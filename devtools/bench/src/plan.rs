//! Read the complete invocation before any setup. Keep paths as OS strings.
//! The executable checks identities against the actual private key material.
use crate::common::{Args, Outcome, Report};
use crate::common::{Origin, Unit};
use std::collections::BTreeMap;
use straumr_crypto::ec::CurveId;
use straumr_crypto::keys::{AnyPublicKey, PrivateKeyReadOptions};
use straumr_crypto::mldsa::ParameterSet;

#[path = "generated/plan.rs"]
mod schema;

#[derive(Clone, Copy)]
enum Domain {
    Path,
    Integer(u64, u64, Unit),
    Choice(&'static [&'static str]),
}

struct Plan<'a> {
    args: &'a Args,
    extra: Vec<&'static str>,
    words: BTreeMap<&'static str, String>,
    numbers: BTreeMap<&'static str, (u64, Unit)>,
}

impl Plan<'_> {
    fn read(&mut self, key: &'static str, domain: Domain, optional: bool) -> Outcome {
        let Some(raw) = self.args.forwarded(key) else {
            return if optional {
                Ok(())
            } else {
                Err(format!("--{key} is required").into())
            };
        };
        if matches!(domain, Domain::Path) {
            return Ok(());
        }
        let text = raw
            .into_string()
            .map_err(|_| format!("--{key} must be Unicode"))?;
        match domain {
            Domain::Integer(min, max, unit) => {
                let n = text.parse::<u64>().map_err(|e| format!("--{key}: {e}"))?;
                if !(min..=max).contains(&n) || n.to_string() != text {
                    return Err(
                        format!("--{key}: expected {min} to {max}, no leading zeros").into(),
                    );
                }
                self.numbers.insert(key, (n, unit));
            }
            Domain::Choice(values) => {
                if !values.contains(&text.as_str()) {
                    return Err(format!("--{key} {text:?}: expected one of {values:?}").into());
                }
                self.words.insert(key, text);
            }
            Domain::Path => {}
        }
        Ok(())
    }

    fn identity(&mut self, name: &'static str, key: &str) -> Outcome {
        let path = self
            .args
            .forwarded(key)
            .ok_or_else(|| format!("missing --{key}"))?;
        let loaded = PrivateKeyReadOptions::new()
            .read_der(&crate::fixture::Fixture::Object.read(path.as_ref())?)
            .map_err(|e| crate::common::Class::Fixture.error(format!("--{key}: {e:?}")))?;
        self.words.insert(name, key_name(&loaded.key.public_key()));
        Ok(())
    }

    fn number(&self, key: &str) -> u128 {
        u128::from(self.numbers.get(key).map_or(0, |&(n, _)| n))
    }

    fn word(&self, key: &str) -> &str {
        self.words.get(key).map_or("", String::as_str)
    }
}

pub fn preflight(name: &str, args: &mut Args, report: &mut Report) -> Outcome {
    validate(name, args, report).map_err(|reason| {
        if reason.class == crate::common::Class::Workload {
            args.reject(reason.to_string())
        } else {
            reason
        }
    })
}

pub fn validate(name: &str, args: &Args, report: &mut Report) -> Outcome {
    let mut plan = Plan {
        args,
        words: BTreeMap::new(),
        extra: Vec::new(),
        numbers: BTreeMap::new(),
    };
    let required: &'static [&'static str] = schema::read(name, args, &mut plan)?;
    if !required.is_empty() {
        report.require(required);
        report.require(&plan.extra);
        for (key, value) in plan.words {
            report.label(
                &format!("asked_{}", key.replace('-', "_")),
                Origin::Asked,
                value,
            );
        }
        for (key, (n, unit)) in plan.numbers {
            report.number(
                &format!("asked_{}", key.replace('-', "_")),
                Origin::Asked,
                unit,
                n,
            );
        }
    }
    Ok(())
}

pub fn key_name(key: &AnyPublicKey) -> String {
    match key {
        AnyPublicKey::Rsa(key) => format!("rsa{}", key.modulus().bit_len()),
        AnyPublicKey::Ecdsa(key) => match key.curve() {
            CurveId::P256 => "ecdsa-p256".to_owned(),
            CurveId::P384 => "ecdsa-p384".to_owned(),
            CurveId::P521 => "ecdsa-p521".to_owned(),
        },
        AnyPublicKey::MlDsa(key) => match key.parameter_set() {
            ParameterSet::MlDsa44 => "mldsa44".to_owned(),
            ParameterSet::MlDsa65 => "mldsa65".to_owned(),
            ParameterSet::MlDsa87 => "mldsa87".to_owned(),
        },
        AnyPublicKey::RsaPss(..) | AnyPublicKey::X25519(_) => "other".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(name: &str, words: &str) -> Outcome {
        let args = Args::parse(
            &words
                .split_ascii_whitespace()
                .map(Into::into)
                .collect::<Vec<_>>(),
        )?;
        validate(name, &args, &mut Report::default())
    }

    #[test]
    fn burst_rejects_ambiguous_pauses_before_setup() {
        let run = |ms| {
            check(
                "http-burst",
                &format!(
                    "--root r --leaf l --key missing --protocol h1 --tls no --driver blocking --callers 1 --idle 1 --streams 1 --bursts 1 --pause-ms {ms}"
                ),
            )
        };
        for ms in [800, 1000, 1200] {
            assert!(run(ms).unwrap_err().to_string().contains("ambiguous"));
        }
        assert!(run(50001).unwrap_err().to_string().contains("50000"));
    }

    #[test]
    fn handshake_uses_the_identity_of_the_key() {
        let run = |curve| {
            let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join(format!("fixtures/tls/ecdsa-{curve}/leaf-key.p8"));
            let mut words: Vec<std::ffi::OsString> =
                "--root r --leaf l --order aes-first --count 1 --key"
                    .split_ascii_whitespace()
                    .map(Into::into)
                    .collect();
            words.push(path.into_os_string());
            validate(
                "tls-handshake",
                &Args::parse(&words).unwrap(),
                &mut Report::default(),
            )
        };
        run("p256").unwrap();
        assert!(run("p384").unwrap_err().to_string().contains("ecdsa-p256"));
    }

    #[test]
    fn reject_unplanned_work() {
        check("server-cancel", "--count 100000").unwrap();
        for word in ["0", "01", "100001", "1 --unknown yes"] {
            assert!(check("server-cancel", &format!("--count {word}")).is_err());
        }
        let run = |fields| {
            check(
                "http-reply",
                &format!(
                    "--driver tokio-current --reply buffered --depth 64 --fields {fields} --requests 1000"
                ),
            )
        };
        run(7).unwrap();
        assert!(run(8).is_err());
    }
}

#[test]
fn observation_bounds_are_usage_errors() {
    for value in [0, 1, 600, 601, u64::MAX] {
        let text = format!("--seconds {value} --connections 1 --protocol h1 --deadline no");
        let mut args =
            Args::parse(&text.split_whitespace().map(Into::into).collect::<Vec<_>>()).unwrap();
        let result = preflight("http-idle", &mut args, &mut Report::default());
        if matches!(value, 1 | 600) {
            result.unwrap();
            assert_eq!(args.u64("seconds").unwrap(), value);
        } else {
            assert!(result.is_err());
            assert_eq!(args.failure_code(), 2.into());
        }
    }
}
