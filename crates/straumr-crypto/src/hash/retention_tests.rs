//! A state goes on with the kernel that it was made with, whatever the CPU would be
//! answered to have later, and asks nothing more.
use super::{Digest, Hmac, HmacKey, PreparedHmac, Sha1, Sha256, Sha384, Sha512, selected};
use crate::cpu::levels::{LEVELS, Level};
use crate::cpu::observed::runs::snapshot::during;
use crate::cpu::observed::{questions, with_level};
use crate::kernels::Selection;
use alloc::vec::Vec;

/// Everything that continues from a state made before. No more than one block is
/// compressed at a time, so that SHA-512 has one kernel throughout. The message ends
/// where its padding needs a second block.
struct States<D: Digest> {
    begun: D,
    mac: Hmac<D>,
    prepared: PreparedHmac<D>,
}

impl<D: Digest> States<D> {
    const MESSAGE: [u8; 250] = [0x5a; 250];

    fn message() -> &'static [u8] {
        &Self::MESSAGE[..2 * D::BLOCK_LEN - 6]
    }

    fn new() -> Self {
        let key = || HmacKey::new(b"key");
        let (mut begun, mut mac) = (D::new(), Hmac::new(key()));
        begun.update(&Self::message()[..5]);
        mac.update(&Self::message()[..5]);
        Self {
            begun,
            mac,
            prepared: PreparedHmac::new(key()),
        }
    }

    fn finish(&self) -> Vec<Vec<u8>> {
        let rest = &Self::message()[5..];
        let mut digest = self.begun.clone();
        let mut mac = self.mac.clone();
        let mut started = self.prepared.start();
        for byte in rest.chunks(1) {
            digest.update(byte);
            mac.update(byte);
            started.update(byte);
        }
        let mut u = started.finalize().into_secret();
        let mut acc = u.clone();
        self.prepared.iterate_xor(&mut u, &mut acc, 3);
        [
            digest.finalize().as_ref(),
            mac.finalize().as_ref(),
            self.mac.mac_parts(&[&rest[..9]]).as_ref(),
            self.prepared.mac_parts(&[b"short"]).as_ref(),
            (*u).as_ref(),
            (*acc).as_ref(),
        ]
        .map(<[u8]>::to_vec)
        .into()
    }
}

fn check<D: Digest>(name: &str, selected: fn() -> Selection) {
    let want = with_level(Level::PORTABLE, || States::<D>::new().finish());
    for made in LEVELS {
        let (kernel, states) = with_level(*made, || (selected(), States::<D>::new()));
        for used in LEVELS {
            let what = format_args!("{name} made at {} and used at {}", made.name, used.name);
            with_level(*used, || {
                let before = questions();
                let (got, ran) = during(|| states.finish());
                assert_eq!(questions(), before, "{what}: asked again");
                assert!(got == want, "{what}: another result");
                let ran: Vec<_> = ran.keys().map(|k| Selection::Kernel(k.isa)).collect();
                match kernel {
                    Selection::Kernel(_) => assert_eq!(ran, [kernel], "{what}"),
                    _ => assert!(ran.is_empty(), "{what}: {ran:?}"),
                }
            });
        }
    }
}

#[test]
fn a_state_keeps_its_kernel() {
    check::<Sha1>("SHA-1", selected::sha1);
    check::<Sha256>("SHA-256", selected::sha256);
    check::<Sha384>("SHA-384", || selected::sha512(1));
    check::<Sha512>("SHA-512", || selected::sha512(1));
}

/// The proof that a state holds is that of its best kernel, whatever it was last used
/// for: after a single block of SHA-512 the long runs still get theirs.
#[test]
fn a_short_run_does_not_narrow_the_state() {
    for level in LEVELS {
        with_level(*level, || {
            let long = selected::sha512(4);
            let mut state = Sha512::new();
            state.update(&[1; 128]);
            let ((), ran) = during(|| state.update(&[2; 512]));
            let ran: Vec<_> = ran.keys().map(|k| Selection::Kernel(k.isa)).collect();
            match long {
                Selection::Kernel(_) => assert_eq!(ran, [long], "{}", level.name),
                _ => assert!(ran.is_empty(), "{}: {ran:?}", level.name),
            }
        });
    }
}
