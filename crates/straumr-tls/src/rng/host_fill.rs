//! Chunked, fail-closed filling from a host entropy import - the browser /
//! generic-host `straumr_tls.random_get` backend in [`wasm`](super::wasm).
//!
//! The import returns a status, and a nonzero one is reported as such. But
//! glue can also report success having done nothing - a `try`/`catch`
//! swallowing the `SecurityError` `crypto.getRandomValues` raises on a
//! non-secure origin and returning `0` anyway, an early return at the
//! 65536-byte chunk boundary, a Node shim that forgets to write back - and
//! would hand back whatever was already in linear memory (zeros, for a
//! fresh allocation). Every sibling backend fails closed, so this one must
//! too.
//!
//! Each call requests at most 65536 bytes and reserves the last 16 as a
//! guard. We fill the buffer with a sentinel first and require the guard
//! to change. For a host writing a contiguous prefix this proves that it
//! wrote every byte we return. A partial write inside the guard is harmless.
//! We also reject constant fills. These checks cannot prove that the host
//! wrote every interior byte or that its output is random.
//!
//! The logic is pure so it can be unit-tested natively with mock hosts; the
//! module is compiled on the wasm target that uses it and under `test`.
#![allow(
    clippy::cast_possible_truncation,
    reason = "limb, lane and byte arithmetic: each truncation takes the low bits on purpose"
)]

use super::Unwritten;

/// Largest request handed to the host in one call. Equals the per-call cap
/// of `crypto.getRandomValues`, so glue need not chunk on its side.
pub(super) const MAX_CHUNK: usize = 65536;

/// A genuine random draw matches a full sentinel window with probability
/// 2^-128. Keep at least this many bytes on each side of the split so both
/// the guard and the output can be checked even for one-byte draws.
const TAIL_WINDOW: usize = 16;
const MIN_CHUNK: usize = 2 * TAIL_WINDOW;

/// Position-dependent pattern written before the host call.
#[inline]
fn sentinel(i: usize) -> u8 {
    0xA5 ^ (i as u8)
}

/// Overwrites `chunk` with the sentinel pattern ahead of the host call.
fn poison(chunk: &mut [u8]) {
    for (i, b) in chunk.iter_mut().enumerate() {
        *b = sentinel(i);
    }
}

/// The host must overwrite the output and reach the trailing guard.
fn check(chunk: &[u8]) -> Result<(), Unwritten> {
    let (output, guard) = chunk.split_at(chunk.len() - TAIL_WINDOW);
    if output.iter().enumerate().all(|(i, &b)| b == sentinel(i)) {
        return Err(Unwritten::Unchanged);
    }
    if guard
        .iter()
        .enumerate()
        .all(|(i, &b)| b == sentinel(output.len() + i))
    {
        return Err(Unwritten::UnchangedTail);
    }
    if output.iter().all(|&b| b == 0) {
        return Err(Unwritten::AllZero);
    }
    // A nonzero memset overwrites the sentinel too. Look at the output alone:
    // one that stops inside the guard leaves the request as a whole mixed. The
    // output is at least a full window, whatever the caller needs, so a random
    // draw is constant with probability 2^-120 at most.
    if output.iter().all(|&b| b == output[0]) {
        return Err(Unwritten::Constant);
    }
    Ok(())
}

/// Why a host fill failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum FillError {
    /// The host reported this nonzero status.
    Host(i32),
    /// The host reported success but did not write the bytes (see [`check`]).
    Unwritten(Unwritten),
}

/// Fills `dest` through `host`, which returns the import's status (`0` for
/// success). The first failure stops the fill.
pub(super) fn try_fill_chunked(
    mut dest: &mut [u8],
    mut host: impl FnMut(&mut [u8]) -> i32,
) -> Result<(), FillError> {
    // Draw large chunks in place. The next draw overwrites the guard
    // before any of those bytes can be returned to the caller.
    const SCRATCH: usize = 256;
    while dest.len() > SCRATCH {
        let len = dest.len().min(MAX_CHUNK);
        fill_one(&mut dest[..len], &mut host)?;
        dest = &mut dest[len - TAIL_WINDOW..];
    }
    if !dest.is_empty() {
        let mut scratch = crate::Zeroizing::new([0; SCRATCH + TAIL_WINDOW]);
        let len = (dest.len() + TAIL_WINDOW).max(MIN_CHUNK);
        fill_one(&mut scratch[..len], &mut host)?;
        dest.copy_from_slice(&scratch[..dest.len()]);
    }
    Ok(())
}

/// A host that always reports success, for the write checks.
#[cfg(test)]
fn fill_chunked(dest: &mut [u8], mut host: impl FnMut(&mut [u8])) -> Result<(), FillError> {
    try_fill_chunked(dest, |chunk| {
        host(chunk);
        0
    })
}

fn fill_one(chunk: &mut [u8], host: &mut impl FnMut(&mut [u8]) -> i32) -> Result<(), FillError> {
    debug_assert!((MIN_CHUNK..=MAX_CHUNK).contains(&chunk.len()));
    poison(chunk);
    match host(chunk) {
        0 => check(chunk).map_err(FillError::Unwritten),
        status => Err(FillError::Host(status)),
    }
}

// The mock host records every request length in a `Vec`, and two of the cases
// need buffers larger than `MAX_CHUNK` (64 KiB) to cross a chunk boundary at
// all, so the tests - not the module under test - need a heap.
#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;

    /// A deterministic stand-in for a working host CSPRNG (xorshift32).
    struct MockHost {
        state: u32,
        /// Sizes of every request received, in order.
        requests: Vec<usize>,
    }

    impl MockHost {
        fn new() -> Self {
            MockHost {
                state: 0x1234_5678,
                requests: Vec::new(),
            }
        }
        fn next(&mut self) -> u8 {
            let mut x = self.state;
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            self.state = x;
            x as u8
        }
        /// Writes the first `n` bytes of `buf` (the rest is left as-is).
        fn write_prefix(&mut self, buf: &mut [u8], n: usize) {
            for b in &mut buf[..n] {
                *b = self.next();
            }
        }
    }

    fn holds_sentinel(chunk: &[u8]) -> bool {
        chunk.iter().enumerate().all(|(i, &b)| b == sentinel(i))
    }

    #[test]
    fn honest_host_fills_every_chunk() {
        // Three chunks: two full ones and a short tail, so both the chunk
        // boundaries and the final partial request are exercised.
        let len = 2 * MAX_CHUNK + 100;
        let mut dest = vec![0u8; len];
        let mut host = MockHost::new();
        fill_chunked(&mut dest, |chunk| {
            host.requests.push(chunk.len());
            let n = chunk.len();
            host.write_prefix(chunk, n);
        })
        .unwrap();
        assert_eq!(host.requests, [MAX_CHUNK, MAX_CHUNK, 100 + 3 * TAIL_WINDOW]);
        // No chunk still carries the sentinel; in particular the tail of
        // every chunk was written.
        for chunk in dest.chunks(MAX_CHUNK) {
            assert!(!holds_sentinel(chunk));
            assert!(!holds_sentinel(&chunk[chunk.len() - TAIL_WINDOW..]));
        }
    }

    /// Short requests use one full window plus a guard. The host sees
    /// `MIN_CHUNK` bytes and `dest` gets the prefix of what it wrote.
    #[test]
    fn short_requests_draw_a_full_window() {
        for len in 1..TAIL_WINDOW {
            let mut dest = vec![0u8; len];
            let mut calls = 0;
            let mut host = MockHost::new();
            let mut expect = MockHost::new();
            fill_chunked(&mut dest, |chunk| {
                calls += 1;
                assert_eq!(chunk.len(), MIN_CHUNK, "len {len}");
                let n = chunk.len();
                host.write_prefix(chunk, n);
            })
            .unwrap();
            assert_eq!(calls, 1, "len {len}");
            let mut want = vec![0u8; len];
            expect.write_prefix(&mut want, len);
            assert_eq!(dest, want, "len {len}");
        }
    }

    /// Regression: a one-byte draw whose value happens to equal the sentinel
    /// byte used to be rejected as "wrote nothing" - an honest host tripped it
    /// once in 256 calls. Padding the request to a full window makes such a
    /// coincidence 2^-128 instead.
    #[test]
    fn short_draw_equal_to_the_sentinel_is_accepted() {
        for len in 1..TAIL_WINDOW {
            let mut dest = vec![0u8; len];
            let mut host = MockHost::new();
            fill_chunked(&mut dest, |chunk| {
                // Exactly the bytes `check` would have refused had the request
                // been `len` bytes long, followed by genuine-looking output.
                for (i, b) in chunk[..len].iter_mut().enumerate() {
                    *b = sentinel(i);
                }
                let n = chunk.len();
                host.write_prefix(&mut chunk[len..], n - len);
            })
            .unwrap();
            assert!(holds_sentinel(&dest), "len {len}");
        }
    }

    /// The final draw replaces the previous guard and supplies the tail.
    #[test]
    fn trailing_short_chunk_draws_a_full_window() {
        let mut dest = vec![0u8; MAX_CHUNK + 3];
        let mut host = MockHost::new();
        fill_chunked(&mut dest, |chunk| {
            host.requests.push(chunk.len());
            let n = chunk.len();
            host.write_prefix(chunk, n);
        })
        .unwrap();
        assert_eq!(host.requests, [MAX_CHUNK, 2 * TAIL_WINDOW + 3]);
        assert!(!holds_sentinel(&dest[MAX_CHUNK..]));
    }

    /// The regression this module exists for: glue that fills the first
    /// 65536-byte request and then stops used to pass a whole-buffer
    /// "did anything change?" check, leaving the tail as the sentinel.
    #[test]
    fn host_that_stops_after_first_chunk_is_rejected() {
        let mut dest = vec![0u8; MAX_CHUNK + 100];
        let mut host = MockHost::new();
        let mut served = 0usize;
        let result = fill_chunked(&mut dest, |chunk| {
            if served == 0 {
                let n = chunk.len();
                host.write_prefix(chunk, n);
            }
            served += chunk.len();
        });
        assert_eq!(result, Err(FillError::Unwritten(Unwritten::Unchanged)));
    }

    /// A host that writes only half a request never reaches the guard.
    #[test]
    fn host_that_writes_a_partial_chunk_is_rejected() {
        let mut dest = vec![0u8; 4096];
        let mut host = MockHost::new();
        let result = fill_chunked(&mut dest, |chunk| {
            let n = chunk.len() / 2;
            host.write_prefix(chunk, n);
        });
        assert_eq!(result, Err(FillError::Unwritten(Unwritten::UnchangedTail)));
    }

    #[test]
    fn request_boundary_never_returns_an_unwritten_suffix() {
        for len in [1, 15, 16, 17, 32, 256, 257, MAX_CHUNK, MAX_CHUNK + 1] {
            for missing in 1..=TAIL_WINDOW {
                let mut dest = vec![0; len];
                let mut expected = Vec::new();
                let result = fill_chunked(&mut dest, |chunk| {
                    let n = chunk.len() - missing;
                    for (i, b) in chunk[..n].iter_mut().enumerate() {
                        *b = sentinel(i) ^ 0xff;
                    }
                    expected.extend_from_slice(&chunk[..chunk.len() - TAIL_WINDOW]);
                });
                if missing == TAIL_WINDOW {
                    assert_eq!(result, Err(FillError::Unwritten(Unwritten::UnchangedTail)));
                } else {
                    result.unwrap();
                    assert_eq!(dest, expected[..len], "{len} bytes, {missing} missing");
                }
            }
        }
    }

    #[test]
    fn host_that_writes_nothing_is_rejected() {
        let mut dest = [0u8; 32];
        let result = fill_chunked(&mut dest, |_| {});
        assert_eq!(result, Err(FillError::Unwritten(Unwritten::Unchanged)));
    }

    #[test]
    fn host_that_memsets_a_nonzero_constant_is_rejected() {
        for len in [1, 32, MAX_CHUNK] {
            let mut dest = vec![0; len];
            let result = fill_chunked(&mut dest, |chunk| chunk.fill(0x55));
            assert_eq!(result, Err(FillError::Unwritten(Unwritten::Constant)));
        }
    }

    /// A constant fill that stops short, but inside the guard, covers every
    /// byte the caller would get. It is as predictable as a complete one.
    #[test]
    fn host_that_memsets_up_to_the_guard_is_rejected() {
        // Neither byte is the sentinel where a guard below begins, or the
        // guard would rightly count as unchanged.
        for (byte, sign) in [(0x5a, Unwritten::Constant), (0, Unwritten::AllZero)] {
            for len in [1, 16, 32, 257, MAX_CHUNK] {
                for missing in 1..TAIL_WINDOW {
                    let mut dest = vec![0; len];
                    let result = fill_chunked(&mut dest, |chunk| {
                        let end = chunk.len() - missing;
                        chunk[..end].fill(byte);
                    });
                    assert_eq!(
                        result,
                        Err(FillError::Unwritten(sign)),
                        "{len} bytes of {byte:#x}, {missing} missing"
                    );
                }
            }
        }
    }

    #[test]
    fn host_that_zeroes_is_rejected() {
        let mut dest = [0u8; 32];
        let result = fill_chunked(&mut dest, |chunk| chunk.fill(0));
        assert_eq!(result, Err(FillError::Unwritten(Unwritten::AllZero)));
    }

    /// A short request is padded to the full window before the host call, so
    /// a host that zeroes the buffer is caught there too: an honest 16-byte
    /// draw is all-zero with probability 2^-128.
    #[test]
    fn short_all_zero_draw_is_rejected() {
        let mut dest = [0u8; 8];
        let result = fill_chunked(&mut dest, |chunk| chunk.fill(0));
        assert_eq!(result, Err(FillError::Unwritten(Unwritten::AllZero)));
    }

    /// A nonzero status is reported as the host's error, at the first
    /// chunk that returns it, without the write checks running.
    #[test]
    fn host_status_is_reported() {
        let mut dest = vec![0u8; MAX_CHUNK + 100];
        let mut calls = 0;
        let mut host = MockHost::new();
        let result = try_fill_chunked(&mut dest, |chunk| {
            calls += 1;
            if calls == 1 {
                let n = chunk.len();
                host.write_prefix(chunk, n);
                0
            } else {
                -7
            }
        });
        assert_eq!(result, Err(FillError::Host(-7)));
        assert_eq!(calls, 2);
        assert_eq!(
            try_fill_chunked(&mut [0u8; 4], |_| 3),
            Err(FillError::Host(3))
        );
    }

    #[test]
    fn check_reports_each_failure_class() {
        let mut buf = [0u8; 64];
        poison(&mut buf);
        assert_eq!(check(&buf), Err(Unwritten::Unchanged));

        let mut host = MockHost::new();
        host.write_prefix(&mut buf, 40);
        assert_eq!(check(&buf), Err(Unwritten::UnchangedTail));

        host.write_prefix(&mut buf, 64);
        assert_eq!(check(&buf), Ok(()));

        buf.fill(0);
        assert_eq!(check(&buf), Err(Unwritten::AllZero));
    }
}
