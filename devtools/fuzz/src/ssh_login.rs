//! Decode the same payload under each legal reply interpretation.
use straumr_fuzz_engine::{Marks, Seed, Target};
use straumr_ssh::{
    login::{Expect, Method, Reply, decode},
    settings::Scheme,
};

fn run(payload: &[u8], marks: &mut Marks) {
    for state in [
        Expect::BannerOnly,
        Expect::Response(Method::Password),
        Expect::Response(Method::NoCredentials),
        Expect::Response(Method::PublicKey(Scheme::P384)),
        Expect::SuccessOnly,
    ] {
        let Ok(reply) = decode(payload, state) else {
            continue;
        };
        if state == Expect::SuccessOnly {
            assert_eq!(payload, [52]);
        }
        if state == Expect::BannerOnly {
            assert!(matches!(reply, Reply::Banner(_)));
        }
        match reply {
            Reply::Success => assert_eq!(payload, [52]),
            Reply::Failure { methods, partial } => {
                assert!(!methods.split(',').any(|m| m == "none"));
                assert!(!partial || state != Expect::Response(Method::NoCredentials));
                marks.reached("failure");
            }
            Reply::Extensions(_) => marks.reached("extensions"),
            Reply::PasswordChangeRequired => {
                assert!(state == Expect::Response(Method::Password));
                marks.reached("change");
            }
            Reply::Banner(b) => {
                assert_eq!(b.message.len() + b.language.len() + 9, payload.len());
                marks.reached("banner");
            }
        }
        let mut extra = payload.to_vec();
        extra.push(0);
        assert!(decode(&extra, state).is_err());
    }
}
pub const TARGETS: &[Target] = &[Target {
    name: "ssh_login",
    run,
    words: &[
        b"password",
        b"publickey",
        b"server-sig-algs",
        b"none",
        b"\0\0\0\x01",
    ],
    seeds: || {
        vec![
            Seed::new("banner", b"5\0\0\0\x02hi\0\0\0\x02en", &["banner"]),
            Seed::new("expired", b"<\0\0\0\x01?\0\0\0\0", &["change"]),
            Seed::new("partial", b"3\0\0\0\x08password\x01", &["failure"]),
            Seed::new(
                "late",
                b"\x07\0\0\0\x01\0\0\0\x0fserver-sig-algs\0\0\0\x0crsa-sha2-256",
                &["extensions"],
            ),
            Seed::new("success", b"4", &[]),
        ]
    },
    mutate: None,
}];
