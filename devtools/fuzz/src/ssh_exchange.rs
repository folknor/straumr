//! Feed arbitrary server wire bytes, preserving the suffix across output turns.
use crate::ssh_key::{host, rsa};
use std::num::NonZeroUsize;
use straumr_fuzz_engine::{Marks, Seed, Target};
use straumr_ssh::{
    exchange::{Error, Exchange, Turn},
    packet::Marked,
    trust::{HostStore, PublicKey, Scope},
    wire::{Writer, clear},
};
use straumr_test_crypto::drbg;
use straumr_test_support::HandClock;

fn run(mut wire: &[u8], marks: &mut Marks) {
    let mut store = HostStore::new();
    let pin = PublicKey::parse(&rsa(false)).unwrap();
    store.pin(Scope::any(), pin.clone()).unwrap();
    let trust = store.freeze().unwrap();
    let mut x = Exchange::start(&trust, &host(), HandClock::new().time()).unwrap();
    let mut rng = drbg(b"ssh", b"wire");
    let mut sent = 0;
    loop {
        straumr_fuzz_engine::turn();
        match x.turn(NonZeroUsize::MAX).unwrap() {
            Turn::Write(w) => {
                sent += 1;
                match sent {
                    2 => marks.reached("identified"),
                    3 => marks.reached("negotiated"),
                    _ => {}
                }
                let n = w.wire().len();
                assert_eq!(w.settle(n).unwrap(), 0);
            }
            Turn::Input => {
                let Some(read) = Marked::new(wire, ()) else {
                    assert_eq!(x.input_ended(), Err(Error::Truncated));
                    break;
                };
                let Ok(n) = x.input(&read, &mut rng) else {
                    break;
                };
                assert!(n > 0);
                wire = &wire[n..];
            }
            Turn::Accepted(e) => {
                assert_eq!(e.host.blob(), pin.blob());
                return;
            }
        }
    }
    assert!(matches!(x.turn(NonZeroUsize::MAX), Err(Error::Closed)));
}
fn seeds() -> Vec<Seed> {
    let mut rng = drbg(b"server", b"wire");
    let mut offer = Writer::new(512).unwrap();
    offer.byte(20).unwrap();
    offer.raw(&[1; 16]).unwrap();
    for list in [
        "mlkem768x25519-sha256,kex-strict-s-v00@openssh.com",
        "rsa-sha2-512",
        "aes128-gcm@openssh.com",
        "aes256-gcm@openssh.com",
        "mac",
        "mac",
        "none",
        "none",
        "",
        "",
    ] {
        offer.names(list).unwrap();
    }
    offer.boolean(false).unwrap();
    offer.uint32(0).unwrap();
    let mut wire = b"SSH-2.0-peer\r\n".to_vec();
    let id = Seed::new("identification", wire.as_slice(), &["identified"]);
    wire.extend(clear::encode(&offer.finish(), &mut rng).unwrap());
    wire.extend(clear::encode(&[31], &mut rng).unwrap());
    vec![
        id,
        Seed::new("short reply", wire, &["identified", "negotiated"]),
    ]
}
pub const TARGETS: &[Target] = &[Target {
    name: "ssh_exchange",
    run,
    words: &[
        b"kex-strict-s-v00@openssh.com",
        b"mlkem768x25519-sha256",
        b"rsa-sha2-512",
    ],
    seeds,
    mutate: None,
}];
