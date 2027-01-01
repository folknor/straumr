//! Checks with Valgrind Memcheck that secrets steer neither branches nor addresses.
//!
//! Memcheck tracks which bits of memory and registers were never initialized,
//! through every computation, and reports a conditional jump or an address that
//! depends on one. So a test marks its secrets as uninitialized ([`hide`]) and runs
//! the operation, and `ct::declassify` takes the marks off what the operation may
//! give away ([`reveal`]). The client requests are adapted from purecrypto.
//!
//! The tests are ignored and started by hand, in a release build. They are the
//! modules called `memcheck`, one for each family of algorithms, beside what that
//! family has to say: which values are secret, and where it can be seen ([`hidden`])
//! that the marks went into the result. Without that, a test that lost them on the
//! way would pass.
//!
//! What passes is the machine code of this test build, on the paths that were taken,
//! with the CPU features there are, up to those of Haswell or of the lower level that
//! `STRAUMR_TEST_CPU` names. A level that has more is refused. Memcheck does not object
//! to a conditional move or to an instruction whose time depends on its operands.
use crate::rng::{CryptoRng, RngCore, RngError};
use core::cell::Cell;
use std::string::String;
use straumr_test_support::child;

const RUNNING_ON_VALGRIND: usize = 0x1001;
const MAKE_MEM_UNDEFINED: usize = 0x4d43_0001;
const MAKE_MEM_DEFINED: usize = 0x4d43_0002;
const GET_VBITS: usize = 0x4d43_0008;

/// A client request: the sequence of instructions does nothing on a CPU and calls
/// Valgrind under it. The result is 0 on a CPU.
///
/// The arguments are the addresses of places that the request may write, for all the
/// compiler knows, so it reads them again afterwards. That takes an address with leave
/// to write to, and an `asm!` block without `nomem` or `readonly`.
#[inline(never)]
fn request(code: usize, a: usize, b: usize, c: usize) -> usize {
    let args = [code, a, b, c, 0, 0];
    let mut result = 0;
    // SAFETY: the rotations add up to two full turns and xchg is a no-op.
    // Memcheck recognizes this sequence and reads the live six-word array in rax.
    // `hide` and `reveal` change shadow state only. GET_VBITS writes `c` bytes at
    // `b`, which `hidden` points at a live buffer of that length.
    #[allow(unsafe_code)]
    unsafe {
        core::arch::asm!(
            "rol rdi, 3","rol rdi, 13","rol rdi, 61","rol rdi, 51","xchg rbx, rbx",
            in("rax") args.as_ptr(),inout("rdx") result,out("rdi") _,options(nostack)
        );
    }
    result
}

fn mark<T: ?Sized>(value: &mut T, code: usize) {
    let len = size_of_val(value);
    let place = core::ptr::from_mut(value).cast::<u8>();
    request(code, place.expose_provenance(), len, 0);
}

/// Marks the bytes of `value` as secret. As with `ct::declassify_mut`, of a `Vec`
/// pass the slice.
pub(crate) fn hide<T: ?Sized>(value: &mut T) {
    mark(value, MAKE_MEM_UNDEFINED);
}

std::thread_local! {
    static RELEASED: Cell<(usize, [usize; 2])> = const { Cell::new((0, [0; 2])) };
}

/// Takes the marks off again.
pub(crate) fn reveal<T: ?Sized>(value: &mut T) {
    let secret = hidden_at(core::ptr::from_ref(value).cast(), size_of_val(value));
    let (count, [_, last]) = RELEASED.get();
    RELEASED.set((count + 1, [last, secret]));
    mark(value, MAKE_MEM_DEFINED);
}

/// The last two releases made by this call, in order. Earlier releases
/// include verdicts and retries, whose number depends on the operation.
pub(crate) fn released<T>(operation: impl FnOnce() -> T) -> (T, usize, [usize; 2]) {
    let before = RELEASED.get().0;
    let result = operation();
    let (after, mut lengths) = RELEASED.get();
    let count = after - before;
    lengths[..2usize.saturating_sub(count)].fill(0);
    (result, count, lengths)
}

#[test]
fn releases_belong_to_one_operation() {
    let mut byte = 1u8;
    let (_, count, _) = released(|| {
        reveal(&mut byte);
        reveal(&mut byte);
    });
    assert_eq!(count, 2);
    assert_eq!(released(|| ()), ((), 0, [0, 0]));
    assert_eq!(released(|| reveal(&mut byte)).1, 1);
}

/// How many of `bytes` have a bit that depends on a secret. None do outside Valgrind.
pub(crate) fn hidden(bytes: &[u8]) -> usize {
    hidden_at(bytes.as_ptr(), bytes.len())
}

fn hidden_at(place: *const u8, len: usize) -> usize {
    let from = place.expose_provenance();
    let mut count = 0;
    for start in (0..len).step_by(256) {
        let mut bits = [0u8; 256];
        let to = bits.as_mut_ptr().expose_provenance();
        match request(GET_VBITS, from + start, to, 256.min(len - start)) {
            0 => return 0,
            answer => assert_eq!(answer, 1, "Memcheck knows these bytes"),
        }
        count += bits.iter().filter(|&&bits| bits != 0).count();
    }
    count
}

/// Whether all of `bytes` depend on a secret.
pub(crate) fn all_hidden(bytes: &[u8]) -> bool {
    !bytes.is_empty() && hidden(bytes) == bytes.len()
}

/// A random source whose draws are secret.
pub(crate) struct HiddenRng<R>(pub(crate) R);

impl<R: RngCore> RngCore for HiddenRng<R> {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
        self.0.try_fill_bytes(dest)?;
        hide(dest);
        Ok(())
    }
}
impl<R: CryptoRng> CryptoRng for HiddenRng<R> {}

/// Runs `suite` under Memcheck, which must have nothing to report. Call it from a test
/// with a closure, and with nothing before it.
pub(crate) fn check<F: Fn()>(test: &str, suite: F) {
    launch(test, suite, None);
}

/// The same for a `suite` that Memcheck must report `expected` about.
pub(crate) fn check_reports<F: Fn()>(test: &str, expected: &str, suite: F) {
    launch(test, suite, Some(expected));
}

/// Runs the calling test again in a child process under Valgrind, and `suite` there.
fn launch<F: Fn()>(test: &str, suite: F, expected: Option<&str>) {
    const REPORT: i32 = 97;
    if child::enter(test, "memcheck") {
        let running = request(RUNNING_ON_VALGRIND, 0, 0, 0);
        assert_ne!(running, 0, "expected Valgrind");
        suite();
        child::complete(test, "memcheck");
        return;
    }
    assert!(
        !core::hint::black_box(cfg!(debug_assertions)),
        "run with --release"
    );
    // An instruction that Valgrind does not know can be anywhere in a build for a later CPU.
    let beyond = crate::cpu::observed::compiled_beyond_sandy_bridge();
    assert!(
        beyond.is_empty(),
        "compiled with {beyond:?}: use --sweep crypto-baseline-cpu"
    );
    let mut valgrind = straumr_test_support::HostTool::Valgrind.command();
    // Valgrind 3.27 reports SHA and VAES as the CPU has them, and stops at the first
    // such instruction. Up to this level it has all of them.
    crate::cpu::process::hold_child(&mut valgrind, crate::cpu::levels::Level::HASWELL);
    valgrind
        .args(["--tool=memcheck", "--quiet"])
        .arg(std::format!("--error-exitcode={REPORT}"))
        .arg(std::env::current_exe().unwrap())
        .arg("--ignored")
        .env("LC_ALL", "C");
    child::select(&mut valgrind, test, "memcheck");
    // Software instrumentation can take many times a normal test's patience.
    let limit = straumr_test_support::patience() * 12;
    let output = child::observe(
        &mut valgrind,
        test,
        "memcheck",
        limit,
        child::Ends::Completes,
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    // The levels that ran, and what Memcheck reported.
    std::eprintln!("{test}:\n{stderr}");
    let code = if expected.is_some() { REPORT } else { 0 };
    assert_eq!(output.status.code(), Some(code), "{test}");
    assert!(stderr.contains(expected.unwrap_or("")), "{test}");
}

/// That the instrument works: it reports what it should, and `ct::declassify` ends
/// that for the value it is given and no other.
mod instrument {
    use super::*;
    use crate::ct::{declassify, declassify_mut};
    use core::hint::black_box;

    fn secret(value: usize) -> usize {
        let mut value = value;
        hide(&mut value);
        value
    }

    fn branch(on: usize) {
        if on != 0 {
            black_box(42);
        }
    }

    fn look_up(at: usize) {
        let bytes = black_box([0u8; 256]);
        black_box(bytes[at & 255]);
    }

    #[test]
    #[ignore = "requires Valgrind Memcheck and a release build"]
    fn a_branch_on_a_secret_is_reported() {
        check_reports(
            "memcheck::instrument::a_branch_on_a_secret_is_reported",
            "Conditional jump",
            || branch(secret(1)),
        );
    }

    #[test]
    #[ignore = "requires Valgrind Memcheck and a release build"]
    fn an_address_from_a_secret_is_reported() {
        check_reports(
            "memcheck::instrument::an_address_from_a_secret_is_reported",
            "Use of uninitialised value",
            || look_up(secret(1)),
        );
    }

    /// The one that was handed in, though the one that came back is public.
    #[test]
    #[ignore = "requires Valgrind Memcheck and a release build"]
    fn a_copy_made_before_the_release_is_still_secret() {
        check_reports(
            "memcheck::instrument::a_copy_made_before_the_release_is_still_secret",
            "Conditional jump",
            || {
                let value = secret(1);
                branch(declassify(value));
                branch(value);
            },
        );
    }

    #[test]
    #[ignore = "requires Valgrind Memcheck and a release build"]
    fn a_released_value_is_public_and_its_neighbours_are_not() {
        check(
            "memcheck::instrument::a_released_value_is_public_and_its_neighbours_are_not",
            || {
                let value = declassify(secret(1));
                branch(value);
                look_up(value);

                let mut bytes = [7u8; 600];
                assert_eq!(hidden(&bytes), 0);
                hide(&mut bytes);
                assert!(all_hidden(&bytes));
                let (_, count, lengths) = released(|| declassify_mut(&mut bytes[100..400]));
                assert!(all_hidden(&bytes[..100]) && all_hidden(&bytes[400..]));
                assert_eq!(hidden(&bytes[100..400]), 0);
                assert_eq!((count, lengths), (1, [0, 300]));
                for &byte in &bytes[100..400] {
                    branch(byte.into());
                }
            },
        );
    }
}
