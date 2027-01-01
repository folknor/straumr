//! `chacha20poly1305`: the AEAD over messages of one size, or its cipher or its
//! authenticator alone. A TLS record shows only what all of it costs together with the
//! record layer.

use crate::common::{Args, Markers, Outcome, Report};
#[cfg(straumr_bench)]
use straumr_bench::figure::field;

/// The parts are reached through `straumr_crypto::bench`, which other builds do not have.
#[cfg(not(straumr_bench))]
pub fn run(_args: &mut Args, _report: &mut Report, _markers: &Markers) -> Outcome {
    Err("this build is without straumr_bench".to_owned())
}

#[cfg(straumr_bench)]
pub fn run(args: &mut Args, report: &mut Report, markers: &Markers) -> Outcome {
    use super::{filler, put_kernels, seed, to_usize};
    use crate::common::Phases;
    use std::hint::black_box;
    use straumr_base::wipe::Zeroizing;
    use straumr_crypto::bench::ChaChaPoly1305Parts;
    use straumr_crypto::cipher::{Aead, AeadKey, Nonce96};

    /// What a TLS 1.3 record has for associated data: its header.
    const AAD: [u8; 5] = [23, 3, 3, 0, 0];

    let part = args.string("part")?;
    let message_bytes = args.u64("message")?;
    let bytes = args.u64("bytes")?;
    args.finish()?;
    let messages = bytes / message_bytes;
    let len = to_usize(args, "message", message_bytes)?;
    let mut phases = Phases::start(markers);
    let nonce = |i: u64| {
        let mut nonce = [0; 12];
        nonce[4..].copy_from_slice(&i.to_be_bytes());
        Nonce96(nonce)
    };
    let parts = ChaChaPoly1305Parts::new(&Zeroizing::new([7; 32]));
    let aead = Aead::new(&AeadKey::chacha20_poly1305(Zeroizing::new([7; 32])));
    let mut buffer: Vec<u8> = (0..len).map(filler).collect();
    // The AEAD encrypts as the cipher alone does, outside the window.
    let mut sealed = buffer.clone();
    aead.seal_with_nonce(
        straumr_crypto::cipher::SealNonce(nonce(0).0),
        &AAD,
        &mut sealed,
    )
    .map_err(|e| format!("seal: {e:?}"))?;
    let mut encrypted = buffer.clone();
    parts.chacha20(nonce(0), &mut encrypted);
    if sealed != encrypted {
        return Err("the cipher alone gave another ciphertext than the AEAD".to_owned());
    }
    let [chacha20, poly1305] = ChaChaPoly1305Parts::kernels(len);
    report.describe(field::PART, part.as_str());
    report.measure(field::MESSAGE, message_bytes);
    report.describe(field::CHACHA20_AT_SIZE, chacha20);
    report.describe(field::POLY1305_AT_SIZE, poly1305);
    put_kernels(report);

    let mut fold = 0u8;
    phases.open_window();
    match part.as_str() {
        "chacha20" => {
            for i in 0..messages {
                parts.chacha20(nonce(i), black_box(&mut buffer));
            }
        }
        "poly1305" => {
            for i in 0..messages {
                fold ^= parts.poly1305(&seed(9, i), black_box(&buffer))[0];
            }
        }
        _ => {
            for i in 0..messages {
                let tag = aead
                    .seal_with_nonce(
                        straumr_crypto::cipher::SealNonce(nonce(i).0),
                        &AAD,
                        black_box(&mut buffer),
                    )
                    .map_err(|e| format!("seal: {e:?}"))?;
                fold ^= tag.0[0];
            }
        }
    }
    phases.close_window();
    report.measure(field::ASKED_BYTES, bytes);
    report.measure(field::DERIVED_MESSAGES, messages);
    report.measure(field::FOLD, black_box(fold ^ buffer[0]));
    phases.finish(report);
    Ok(())
}
