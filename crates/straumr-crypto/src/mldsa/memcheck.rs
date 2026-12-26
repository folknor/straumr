//! Linux x86-64 test instrumentation, adapted from purecrypto's Valgrind
//! client requests. Only the standalone, ignored test launches a checker.
use super::*;
use core::hint::black_box;
use std::io::{Read, Write};
use std::process::Stdio;

#[inline(never)]
fn request(code: usize, ptr: usize, len: usize) -> usize {
    let args = [code, ptr, len, 0, 0, 0];
    let mut result = 0;
    // SAFETY: the rotations add up to two full turns and xchg is a no-op.
    // Memcheck recognizes this sequence and reads the live six-word array
    // in rax. It updates shadow state only, never the referenced data.
    #[allow(unsafe_code)]
    unsafe {
        core::arch::asm!(
            "rol rdi, 3","rol rdi, 13","rol rdi, 61","rol rdi, 51","xchg rbx, rbx",
            in("rax") args.as_ptr(),inout("rdx") result,out("rdi") _,options(nostack)
        );
    }
    result
}

pub(super) fn mark<T: ?Sized>(value: &T, defined: bool) {
    let code = 0x4d43_0001 + usize::from(defined);
    request(
        code,
        core::ptr::from_ref(value).cast::<u8>() as usize,
        core::mem::size_of_val(value),
    );
}

std::thread_local! {
    static ATTEMPTS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

pub(super) fn record(rejected: bool) {
    if rejected {
        ATTEMPTS.set(ATTEMPTS.get() + 1);
    }
}

fn exercise() {
    for set in [
        ParameterSet::MlDsa44,
        ParameterSet::MlDsa65,
        ParameterSet::MlDsa87,
    ] {
        let sk = PrivateKey::from_seed(set, &[42; 32]);
        mark(&sk.0.expanded[32..64], false);
        for v in [&sk.0.s1, &sk.0.s2, &sk.0.t0] {
            mark(&v[..], false);
        }
        let mut first = false;
        let mut retried = false;
        for i in 0..32 {
            ATTEMPTS.set(0);
            let rnd = [i; 32];
            mark(&rnd, false);
            let mu = sk.public_key().representative(&[], b"test").unwrap();
            let sig = sk.sign_mu(&mu, &rnd).unwrap();
            sk.public_key().verify(b"test", &sig).unwrap();
            first |= ATTEMPTS.get() == 0;
            retried |= ATTEMPTS.get() >= 2;
            if first && retried {
                break;
            }
        }
        assert!(first && retried, "{set:?}");
    }
}

#[test]
#[ignore = "requires Valgrind Memcheck and a release build"]
fn signing_trace() {
    // An extra exact libtest filter tags the child even if the checker
    // is missing, so it can never recursively start another Valgrind.
    const CHILD: &str = "mldsa::memcheck::under_valgrind";
    if std::env::args_os().any(|s| s == CHILD) {
        let mut mode = [0; 2];
        std::io::stdin().read_exact(&mut mode[..1]).unwrap();
        assert_eq!(std::io::stdin().read(&mut mode[1..]).unwrap(), 0);
        assert_ne!(request(0x1001, 0, 0), 0, "expected Valgrind");
        let value = black_box(1usize);
        mark(&value, false);
        match mode[0] {
            b'b' => {
                if *black_box(&value) != 0 {
                    black_box(42);
                }
            }
            b'a' => {
                let bytes = black_box([0u8; 256]);
                black_box(bytes[*black_box(&value) & 255]);
            }
            b's' => exercise(),
            _ => panic!(),
        }
        return;
    }
    assert!(!black_box(cfg!(debug_assertions)), "run with --release");
    for (mode, expected) in [
        ("branch", "Conditional jump"),
        ("address", "Use of uninitialised value"),
        ("sign", ""),
    ] {
        let mut child = straumr_test_support::require_peer("valgrind")
            .args(["--tool=memcheck", "--quiet", "--error-exitcode=97"])
            .arg(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "mldsa::memcheck::signing_trace",
                "--nocapture",
                CHILD,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env("LC_ALL", "C")
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(&mode.as_bytes()[..1])
            .unwrap();
        let output = child.wait_with_output().unwrap();
        let stderr = std::string::String::from_utf8_lossy(&output.stderr);
        let stdout = std::string::String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("1 passed"), "{mode}: {stdout} {stderr}");
        assert_eq!(
            output.status.code(),
            Some(if mode == "sign" { 0 } else { 97 }),
            "{mode}: {stderr}"
        );
        assert!(stderr.contains(expected), "{mode}: {stderr}");
    }
}
