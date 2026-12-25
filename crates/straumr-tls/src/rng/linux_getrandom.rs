//! Linux `getrandom(2)` via raw syscall - no `libc` dependency.
//!
//! On a supported Linux architecture, [`OsRng`](super::OsRng) prefers
//! `getrandom(2)` over reading `/dev/urandom`. The two relevant differences
//! versus `/dev/urandom`:
//!
//! * **Early-boot blocking.** `getrandom(2)` with `flags = 0` blocks until
//!   the kernel CSPRNG is initialised (RDRAND-seeded or sufficient entropy
//!   harvested). `/dev/urandom` returns bytes from a not-yet-seeded pool, so
//!   the fallback has to wait on `/dev/random` before its first use.
//! * **No file descriptor.** Saves one open fd per process and one
//!   read-from-`/dev/urandom` VFS traversal per call.
//!
//! Architectures supported: x86_64, aarch64, armv7 (EABI, both ARM and Thumb
//! instruction sets) and riscv64. The arms of the `cfg_select!` below are the
//! only list of them. On any other Linux arch [`getrandom_syscall`] answers
//! `ENOSYS` without a call, as an old kernel does, so [`try_getrandom`]
//! returns `Err(NotImplemented)` and the caller falls back to `/dev/urandom`.
//! The 32-bit-pointer ABIs of the 64-bit architectures (x86_64 x32, aarch64
//! ILP32) are deliberately treated as unsupported: there a `*mut u8`/`usize`
//! operand fills only the low half of the 64-bit argument register, leaving
//! the upper bits the kernel reads undefined (and x32 also needs a different
//! syscall number), so they take the `/dev/urandom` fallback too.
//! On kernels older than 3.17 the syscall returns `ENOSYS`; the caller falls
//! back transparently.
//!
//! On armv7 the syscall number lives in `r7`, which is also the Thumb frame
//! pointer and therefore reserved by LLVM - naming it as an `asm!` operand is a
//! hard compile error on any Thumb-mode target (`thumbv7neon-unknown-linux-*`).
//! [`getrandom_syscall`] saves and restores it around the trap instead.
//!
//! The syscall is interrupted by signals (`EINTR`) and may return fewer
//! bytes than requested for `len > 256`; [`try_getrandom`] handles both by
//! looping.

#![allow(unsafe_code)]

const ENOSYS: i32 = 38;
const EINTR: i32 = 4;

/// Reasons [`try_getrandom`] can fail. The caller (in `super::OsRng`)
/// distinguishes between `NotImplemented` (definitely fall back to
/// `/dev/urandom`) and `Other` or `BadCount` (the syscall failed for a reason that
/// is reported as an error, because falling back to `/dev/urandom` would hide a
/// kernel-level entropy failure).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Error {
    /// The kernel doesn't have `getrandom(2)` (Linux < 3.17 → ENOSYS) or we
    /// were built for an unsupported architecture.
    NotImplemented,
    /// Any other error (EFAULT, EAGAIN with GRND_NONBLOCK - we don't pass
    /// that flag - etc.). Treated as fatal by the caller.
    Other(i32),
    /// The syscall returned an unrepresentable errno or an impossible count:
    /// 0 for a non-empty request, or more than was asked for. `getrandom(2)`
    /// never does either (it blocks, writes 1..=len bytes, or fails), so it
    /// is treated as a kernel-level failure rather than retried - retrying
    /// a 0 would spin forever on a broken kernel/sandbox shim. Treated as
    /// fatal by the caller.
    BadCount,
}

/// Fills `buf` with kernel CSPRNG bytes via `getrandom(2)`. Loops on short
/// reads (rare; only for `buf.len() > 256`) and on `EINTR`. Returns
/// `Err(NotImplemented)` on `ENOSYS` so the caller can fall back.
pub(super) fn try_getrandom(buf: &mut [u8]) -> Result<(), Error> {
    fill_with(buf, |ptr, len| {
        // SAFETY: `ptr`/`len` describe the unfilled tail of `buf`, a valid,
        // uniquely-borrowed range; the kernel writes at most `len` bytes
        // into it.
        unsafe {
            getrandom_syscall(
                ptr, len, 0, // flags = 0 - block until seeded, read from urandom pool.
            )
        }
    })
}

/// The retry loop behind [`try_getrandom`], parameterised over the raw
/// syscall so the error handling can be unit-tested without a kernel.
/// `syscall(ptr, len)` must follow the `getrandom(2)` ABI: the number of
/// bytes written, or `-errno`.
fn fill_with(
    buf: &mut [u8],
    mut syscall: impl FnMut(*mut u8, usize) -> isize,
) -> Result<(), Error> {
    let mut filled = 0usize;
    while filled < buf.len() {
        let remaining = buf.len() - filled;
        let ret = syscall(buf[filled..].as_mut_ptr(), remaining);
        if ret < 0 {
            let Some(errno) = ret.checked_neg().and_then(|n| i32::try_from(n).ok()) else {
                return Err(Error::BadCount);
            };
            if errno == EINTR {
                continue;
            }
            if errno == ENOSYS {
                return Err(Error::NotImplemented);
            }
            return Err(Error::Other(errno));
        }
        // `getrandom(2)` returns 0 only for a zero-length request, and we
        // entered the loop with `remaining > 0`. A 0 here means the kernel
        // (or a seccomp/ptrace shim standing in for it) is misbehaving;
        // fail closed instead of spinning on it forever. A count beyond the
        // request is equally impossible and equally untrustworthy.
        let count = ret.unsigned_abs();
        if count == 0 || count > remaining {
            return Err(Error::BadCount);
        }
        filled += count;
    }
    Ok(())
}

// Each arm has the call of one architecture, and whether it is one, which the
// tests ask.
core::cfg_select! {
    all(not(miri), target_arch = "x86_64", target_pointer_width = "64") => {
        #[cfg(test)]
        const DIRECT: bool = true;

        /// x86_64: `syscall` instruction, syscall number 318, args in rdi/rsi/rdx,
        /// return in rax. `syscall` clobbers rcx (return address) and r11 (rflags).
        ///
        /// # Safety
        /// Provide exclusive write access to `len` bytes at `buf` until return.
        unsafe fn getrandom_syscall(buf: *mut u8, len: usize, flags: u32) -> isize {
            let ret: isize;
            // SAFETY: the registers above pass the caller's writable range and flags.
            // Linux writes at most len bytes synchronously. The trap returns in the
            // first output register and the assembly accounts for its clobbers.
            unsafe {
                core::arch::asm!(
                    "syscall",
                    inlateout("rax") 318isize => ret,
                    in("rdi") buf,
                    in("rsi") len,
                    in("rdx") flags as usize,
                    lateout("rcx") _,
                    lateout("r11") _,
                    options(nostack, preserves_flags),
                );
            }
            ret
        }
    }
    all(not(miri), target_arch = "aarch64", target_pointer_width = "64") => {
        #[cfg(test)]
        const DIRECT: bool = true;

        /// aarch64: `svc #0` instruction, syscall number 278 (asm-generic), args in
        /// x0/x1/x2, syscall number in x8, return in x0.
        ///
        /// # Safety
        /// Provide exclusive write access to `len` bytes at `buf` until return.
        unsafe fn getrandom_syscall(buf: *mut u8, len: usize, flags: u32) -> isize {
            let ret: isize;
            // SAFETY: the registers above pass the caller's writable range and flags.
            // Linux writes at most len bytes synchronously. The trap returns in the
            // first output register and the assembly accounts for its clobbers.
            unsafe {
                core::arch::asm!(
                    "svc #0",
                    in("x8") 278isize,
                    inlateout("x0") buf as isize => ret,
                    in("x1") len,
                    in("x2") flags as usize,
                    options(nostack, preserves_flags),
                );
            }
            ret
        }
    }
    all(not(miri), target_arch = "arm") => {
        #[cfg(test)]
        const DIRECT: bool = true;

        /// armv7 (32-bit EABI): `svc #0`, syscall number 384, args in r0/r1/r2,
        /// syscall number in r7, return in r0.
        ///
        /// `r7` is the ARM/Thumb frame pointer and LLVM reserves it, so it cannot be
        /// named as an `asm!` operand - `in("r7")` is rejected outright with *"the
        /// frame pointer (r7) cannot be used as an operand for inline asm"*. The
        /// portable workaround (the same one `rustix`/`linux-raw-sys` use for this
        /// exact register) is to let the register allocator pick a scratch register,
        /// save `r7` into it, load the syscall number, trap, and restore `r7` - all
        /// within one `asm!` block so nothing observes the clobbered frame pointer.
        ///
        /// # Safety
        /// Provide exclusive write access to `len` bytes at `buf` until return.
        unsafe fn getrandom_syscall(buf: *mut u8, len: usize, flags: u32) -> isize {
            let ret: isize;
            // SAFETY: the registers above pass the caller's writable range and flags.
            // Linux writes at most len bytes synchronously. The trap returns in the
            // first output register and the assembly accounts for its clobbers.
            unsafe {
                core::arch::asm!(
                    "mov {tmp}, r7",
                    "mov r7, {nr}",
                    "svc #0",
                    "mov r7, {tmp}",
                    tmp = out(reg) _,
                    nr = in(reg) 384isize,
                    inlateout("r0") buf as isize => ret,
                    in("r1") len,
                    in("r2") flags as usize,
                    options(nostack, preserves_flags),
                );
            }
            ret
        }
    }
    all(not(miri), target_arch = "riscv64") => {
        #[cfg(test)]
        const DIRECT: bool = true;

        /// riscv64: `ecall` instruction, syscall number 278 (asm-generic), args in
        /// a0/a1/a2, syscall number in a7, return in a0.
        ///
        /// # Safety
        /// Provide exclusive write access to `len` bytes at `buf` until return.
        unsafe fn getrandom_syscall(buf: *mut u8, len: usize, flags: u32) -> isize {
            let ret: isize;
            // SAFETY: the registers above pass the caller's writable range and flags.
            // Linux writes at most len bytes synchronously. The trap returns in the
            // first output register and the assembly accounts for its clobbers.
            unsafe {
                core::arch::asm!(
                    "ecall",
                    in("a7") 278isize,
                    inlateout("a0") buf as isize => ret,
                    in("a1") len,
                    in("a2") flags as usize,
                    options(nostack, preserves_flags),
                );
            }
            ret
        }
    }
    _ => {
        #[cfg(test)]
        const DIRECT: bool = false;

        /// Every other architecture (e.g. mips64, powerpc64, s390x, and the
        /// 32-bit-pointer x32 / aarch64-ILP32 ABIs), and **Miri**, which cannot
        /// run `asm!` but can read `/dev/urandom` under
        /// `-Zmiri-disable-isolation`. The buffer is not touched.
        ///
        /// # Safety
        /// No preconditions on this fallback. The direct backends require
        /// exclusive write access to the requested range.
        unsafe fn getrandom_syscall(_buf: *mut u8, _len: usize, _flags: u32) -> isize {
            -isize::try_from(ENOSYS).unwrap()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Where the call is made directly, `getrandom(2)` should succeed and fill
    /// the buffer with apparently-random bytes. Elsewhere it is reported as
    /// missing.
    #[test]
    fn fills_a_small_buffer() {
        let mut buf = [0u8; 32];
        if !DIRECT {
            assert_eq!(try_getrandom(&mut buf), Err(Error::NotImplemented));
            return;
        }
        try_getrandom(&mut buf).expect("getrandom should succeed on a supported Linux arch");
        // Vanishingly unlikely to be all-zero from a 256-bit kernel read.
        assert!(buf.iter().any(|&b| b != 0));
    }

    /// Exercise the short-read loop with a length over the kernel's
    /// no-short-read bound (256 bytes per current Linux). The function
    /// should still return a fully-filled buffer.
    #[test]
    fn fills_a_large_buffer() {
        if !DIRECT {
            return;
        }
        // Box the buffer to avoid a 4 KiB stack frame.
        let mut buf: alloc::boxed::Box<[u8; 4096]> = alloc::boxed::Box::new([0u8; 4096]);
        try_getrandom(&mut buf[..]).expect("getrandom should succeed");
        // At least 90% of bytes should be non-zero on a healthy kernel.
        let nonzero = buf.iter().filter(|&&b| b != 0).count();
        assert!(
            nonzero > 4096 * 9 / 10,
            "suspiciously many zeros: {nonzero}/4096"
        );
    }

    /// Regression for the retry loop: a syscall that returns 0 for a
    /// non-empty request used to be added to `filled` (no progress) and
    /// retried forever. It must fail closed instead.
    #[test]
    fn zero_return_fails_closed_instead_of_spinning() {
        let mut buf = [0u8; 32];
        let mut calls = 0;
        let r = fill_with(&mut buf, |_, _| {
            calls += 1;
            0
        });
        assert_eq!(r, Err(Error::BadCount));
        assert_eq!(calls, 1);

        let r = fill_with(&mut buf, |_, _| isize::MIN);
        assert_eq!(r, Err(Error::BadCount));

        // A count beyond the request is rejected the same way.
        let mut buf = [0u8; 32];
        let r = fill_with(&mut buf, |_, len| isize::try_from(len).unwrap() + 1);
        assert_eq!(r, Err(Error::BadCount));
    }

    /// The loop still handles the documented cases: EINTR is retried, short
    /// reads are resumed at the right offset, ENOSYS maps to
    /// `NotImplemented`, and any other errno is `Other`.
    #[test]
    fn eintr_and_short_reads_are_resumed() {
        let mut buf = [0u8; 10];
        let mut step = 0;
        let r = fill_with(&mut buf, |ptr, len| {
            step += 1;
            match step {
                1 => -4, // EINTR: retry
                2 => {
                    // Short read of 4 bytes.
                    assert_eq!(len, 10);
                    // SAFETY: test-only mock honouring the callee contract.
                    unsafe { core::ptr::write_bytes(ptr, 0xAA, 4) };
                    4
                }
                _ => {
                    assert_eq!(len, 6);
                    // SAFETY: as above.
                    unsafe { core::ptr::write_bytes(ptr, 0xBB, 6) };
                    6
                }
            }
        });
        assert_eq!(r, Ok(()));
        assert_eq!(&buf[..4], &[0xAA; 4]);
        assert_eq!(&buf[4..], &[0xBB; 6]);

        let mut buf = [0u8; 8];
        assert_eq!(fill_with(&mut buf, |_, _| -38), Err(Error::NotImplemented));
        assert_eq!(fill_with(&mut buf, |_, _| -14), Err(Error::Other(14)));
        // Zero-length requests never call the syscall.
        assert_eq!(fill_with(&mut [], |_, _| panic!("called")), Ok(()));
    }
}
