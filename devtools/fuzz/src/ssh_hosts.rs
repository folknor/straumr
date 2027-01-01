use crate::ssh_key::{host, rsa};
use straumr_base::base64;
use straumr_fuzz_engine::{Marks, Seed, Target};
use straumr_ssh::trust::{HostStore, TrustError};

fn run(data: &[u8], marks: &mut Marks) {
    let Ok(store) = HostStore::new().import_known_hosts(data) else {
        return;
    };
    let Ok(trust) = store.freeze() else { return };
    marks.reached("import");
    match trust.resolve(&host()) {
        Ok(c) => {
            marks.reached("candidate");
            assert!(c.schemes().next().is_some());
        }
        Err(TrustError::Revoked) => marks.reached("revoked"),
        _ => {}
    }
}
pub const TARGETS: &[Target] = &[Target {
    name: "ssh_hosts",
    run,
    words: &[
        b"@revoked ",
        b"@cert-authority ",
        b"|1|",
        b"!host.example",
        b"*,",
        b"[host.example]:22",
    ],
    seeds: || {
        let blob = base64::encode(&rsa(false));
        let pin = format!("*.example,!x.example ssh-rsa {blob}\n");
        let hash = "|1|AAECAwQFBgcICQoLDA0ODxAREhM=|IZ1zV0swCfFUvwvqRtiJbYJ0/LA=";
        vec![
            Seed::new("wildcard", pin.as_bytes(), &["candidate", "import"]),
            Seed::new(
                "hash",
                format!("{pin}@revoked {hash} ssh-rsa {blob}"),
                &["import", "revoked"],
            ),
            Seed::new(
                "excluded",
                format!("*,!host.example ssh-rsa {blob}"),
                &["import"],
            ),
            Seed::new("bad line", format!("{pin}@revoked * ssh-rsa !!!"), &[]),
        ]
    },
    mutate: None,
}];
