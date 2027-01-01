//! Independent SHAKE streams, run several at a time where the CPU can. The callers say what
//! each stream absorbs and where its output goes. How many run together is decided here alone.
use super::ExtendableOutput;
use super::XofReader;
use super::keccak::Parameters;
#[cfg(target_arch = "x86_64")]
use super::keccak_batch::{KeccakXn, LANES, LANES8, Permute};
#[cfg(target_arch = "x86_64")]
use crate::cpu::{Avx2, Avx512f};
use crate::kernels::Selection;
use core::ops::ControlFlow;
use straumr_base::wipe::Zeroizing;

/// The sinks held at a time. Every width divides it, so that the groups change nothing about
/// which streams run together.
const GROUP: usize = 8;

/// A stream that wants more output: its place in the whole request, and its sink.
type Slot<S> = Option<(usize, S)>;

#[cfg(any(test, target_arch = "x86_64"))]
#[derive(Debug, PartialEq)]
enum Batch<E, F> {
    Eight(E),
    Four(F),
    One,
}

/// The kernel for the next of `left` streams. It takes as many of them as it has lanes. If
/// there are fewer, the other lanes idle: the round functions have about as many instructions
/// for eight lanes of AVX-512 as for four of AVX2, and for those fewer than for two scalar
/// states. That is a choice by counting, not by measuring.
#[cfg(any(test, target_arch = "x86_64"))]
fn choose<E, F>(left: usize, eight: Option<E>, four: Option<F>) -> Batch<E, F> {
    match (left, eight, four) {
        (5.., Some(kernel), _) => Batch::Eight(kernel),
        (2.., _, Some(kernel)) => Batch::Four(kernel),
        _ => Batch::One,
    }
}

/// Runs one SHAKE stream for each sink. `input` writes the message of the stream at an index,
/// and the sink gets the blocks of its output in order until it breaks. Streams that run
/// together squeeze until the last of them has finished, so the time shows when that is.
///
/// Messages and blocks are wiped here. A sink is moved, so it should refer to its secrets and
/// not hold them.
pub(crate) fn squeeze_each<X, const N: usize, const RATE: usize, S>(
    input: impl Fn(usize, &mut [u8; N]),
    sinks: impl Iterator<Item = S>,
) where
    X: ExtendableOutput + Parameters<RATE>,
    S: FnMut(&[u8; RATE]) -> ControlFlow<()>,
{
    const { assert!(N < RATE) };
    #[cfg(target_arch = "x86_64")]
    let (eight, four) = (Avx512f::get(), Avx2::get());
    let mut sinks = sinks.enumerate();
    loop {
        let mut slots: [Slot<S>; GROUP] = core::array::from_fn(|_| None);
        let mut filled = 0;
        while filled < GROUP {
            let Some(sink) = sinks.next() else { break };
            slots[filled] = Some(sink);
            filled += 1;
        }
        let mut rest = &mut slots[..filled];
        while !rest.is_empty() {
            #[cfg(target_arch = "x86_64")]
            let taken = match choose(rest.len(), eight, four) {
                Batch::Eight(kernel) => parallel::<X, _, LANES8, N, RATE, S>(kernel, &input, rest),
                Batch::Four(kernel) => parallel::<X, _, LANES, N, RATE, S>(kernel, &input, rest),
                Batch::One => scalar::<X, N, RATE, S>(&input, rest),
            };
            #[cfg(not(target_arch = "x86_64"))]
            let taken = scalar::<X, N, RATE, S>(&input, rest);
            rest = &mut rest[taken..];
        }
        if filled < GROUP {
            return;
        }
    }
}

/// Fills each output from a SHAKE stream of its own. Only the lengths, which are public, say
/// how much is squeezed.
pub(crate) fn fill_each<'a, X, const N: usize, const RATE: usize>(
    input: impl Fn(usize, &mut [u8; N]),
    outs: impl Iterator<Item = &'a mut [u8]>,
) where
    X: ExtendableOutput + Parameters<RATE>,
{
    squeeze_each::<X, N, RATE, _>(
        input,
        outs.map(|out| {
            assert!(!out.is_empty(), "a stream without output");
            let mut rest = out;
            move |block: &[u8; RATE]| {
                let count = rest.len().min(RATE);
                let (now, later) = core::mem::take(&mut rest).split_at_mut(count);
                now.copy_from_slice(&block[..count]);
                rest = later;
                if rest.is_empty() {
                    ControlFlow::Break(())
                } else {
                    ControlFlow::Continue(())
                }
            }
        }),
    );
}

/// Hands every unfinished stream its block, and drops the sinks that have enough.
fn feed<const RATE: usize, S: FnMut(&[u8; RATE]) -> ControlFlow<()>>(
    slots: &mut [Slot<S>],
    blocks: &[[u8; RATE]],
) {
    for (slot, block) in slots.iter_mut().zip(blocks) {
        if let Some((_, sink)) = slot
            && sink(block).is_break()
        {
            *slot = None;
        }
    }
}

/// Runs the first streams to their end on the lanes of `kernel` and returns how many it took.
#[cfg(target_arch = "x86_64")]
fn parallel<X, K, const L: usize, const N: usize, const RATE: usize, S>(
    kernel: K,
    input: &impl Fn(usize, &mut [u8; N]),
    slots: &mut [Slot<S>],
) -> usize
where
    X: Parameters<RATE>,
    K: Permute<L>,
    S: FnMut(&[u8; RATE]) -> ControlFlow<()>,
{
    const { assert!(GROUP.is_multiple_of(L)) };
    let count = slots.len().min(L);
    let slots = &mut slots[..count];
    let mut messages = Zeroizing::new([[0; N]; L]);
    for (message, slot) in messages.iter_mut().zip(slots.iter()) {
        if let Some((at, _)) = slot {
            input(*at, message);
        }
    }
    let mut sponge = KeccakXn::<K, L, RATE>::new(kernel);
    sponge.absorb::<X, N>(&messages);
    let mut blocks = Zeroizing::new([[0; RATE]; L]);
    while slots.iter().any(Option::is_some) {
        sponge.squeeze_blocks(&mut blocks);
        feed(slots, &blocks[..]);
    }
    count
}

/// Runs the first stream to its end and returns how many it took.
fn scalar<X, const N: usize, const RATE: usize, S>(
    input: &impl Fn(usize, &mut [u8; N]),
    slots: &mut [Slot<S>],
) -> usize
where
    X: ExtendableOutput,
    S: FnMut(&[u8; RATE]) -> ControlFlow<()>,
{
    let slots = &mut slots[..1];
    let mut message = Zeroizing::new([0; N]);
    if let Some((at, _)) = &slots[0] {
        input(*at, &mut message);
    }
    let mut sponge = X::new();
    sponge.update(&message[..]);
    let mut reader = sponge.finalize_xof();
    let mut block = Zeroizing::new([[0; RATE]]);
    while slots[0].is_some() {
        reader.read(&mut block[0]);
        feed(slots, &block[..]);
    }
    1
}

/// What a full group of streams runs on. Shorter jobs can take a mix of widths.
pub(crate) fn widest() -> Selection {
    #[cfg(target_arch = "x86_64")]
    match choose(GROUP, Avx512f::get(), Avx2::get()) {
        Batch::Eight(isa) => return Selection::of(Some(isa)),
        Batch::Four(isa) => return Selection::of(Some(isa)),
        Batch::One => {}
    }
    Selection::Portable
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::cpu::observed::{Coverage, at_every_level};
    use crate::hash::{Shake128, Shake256};
    use core::cell::RefCell;
    use std::vec::Vec;

    /// Fails unless the suite had enough streams for both kernels.
    pub(crate) fn expect_both_widths(ran: &Coverage) {
        #[cfg(target_arch = "x86_64")]
        ran.expect(
            crate::cpu::levels::Level::HASWELL,
            crate::cpu::observed::Kernel::KECCAK_BATCH_AVX2_KECCAK_P_X4,
        )
        .expect(
            crate::cpu::levels::Level::AVX512F_ONLY,
            crate::cpu::observed::Kernel::KECCAK_BATCH_AVX512_KECCAK_P_X8,
        );
        #[cfg(not(target_arch = "x86_64"))]
        let _ = ran;
    }

    #[test]
    fn the_next_kernel_holds_what_is_left() {
        for left in 0..20 {
            assert_eq!(choose::<(), ()>(left, None, None), Batch::One, "{left}");
            let avx2 = choose::<(), _>(left, None, Some(()));
            let avx512 = choose(left, Some(()), Some(()));
            let expected = match left {
                0 | 1 => (Batch::One, Batch::One),
                2..=4 => (Batch::Four(()), Batch::Four(())),
                _ => (Batch::Four(()), Batch::Eight(())),
            };
            assert_eq!((avx2, avx512), expected, "{left}");
        }
    }

    /// The runner goes by that choice, also for a request that does not fill the lanes.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn a_short_request_runs_in_a_batch() {
        use crate::cpu::levels::Level;
        use crate::cpu::observed::Kernel;
        let run = |count: usize| {
            at_every_level("a short request", || {
                let mut outs = [[0; 8]; 8];
                fill_each::<Shake128, 34, 168>(
                    message,
                    outs[..count].iter_mut().map(|out| &mut out[..]),
                );
            })
        };
        for count in 2..=4 {
            for level in [Level::HASWELL, Level::AVX512F_ONLY] {
                run(count).expect(level, Kernel::KECCAK_BATCH_AVX2_KECCAK_P_X4);
            }
        }
        for count in 5..=8 {
            run(count)
                .expect(Level::HASWELL, Kernel::KECCAK_BATCH_AVX2_KECCAK_P_X4)
                .expect(Level::AVX512F_ONLY, Kernel::KECCAK_BATCH_AVX512_KECCAK_P_X8);
        }
    }

    /// An iterator may go on after it has said that it ends. Nobody asks it again.
    #[test]
    fn the_first_end_of_the_sinks_is_final() {
        for count in [0, 3, 8, 11, 16] {
            let (mut asked, mut ran) = (0, RefCell::new(0));
            squeeze_each::<Shake128, 34, 168, _>(
                message,
                core::iter::from_fn(|| {
                    assert!(asked <= count, "asked after the end");
                    asked += 1;
                    let ran = &ran;
                    (asked <= count).then_some(move |_: &[u8; 168]| {
                        *ran.borrow_mut() += 1;
                        ControlFlow::Break(())
                    })
                }),
            );
            assert_eq!(*ran.get_mut(), count);
        }
    }

    fn message<const N: usize>(at: usize, out: &mut [u8; N]) {
        out.fill(0xa5);
        out[N - 1] = u8::try_from(at).unwrap();
    }

    fn reference<X: ExtendableOutput, const N: usize>(at: usize, len: usize) -> Vec<u8> {
        let mut input = [0; N];
        message(at, &mut input);
        let mut out = alloc::vec![0; len];
        X::xof(&input, &mut out);
        out
    }

    /// Streams that finish out of order get their own blocks and no more than they asked for.
    fn check_squeeze<X, const N: usize, const RATE: usize>()
    where
        X: ExtendableOutput + Parameters<RATE>,
    {
        let wanted = |at: usize| 1 + at * 5 % 4;
        for count in 0..=17 {
            let absorbed = RefCell::new(Vec::new());
            let mut outs = alloc::vec![Vec::new(); count];
            squeeze_each::<X, N, RATE, _>(
                |at, out| {
                    absorbed.borrow_mut().push(at);
                    message(at, out);
                },
                outs.iter_mut().enumerate().map(|(at, out)| {
                    move |block: &[u8; RATE]| {
                        out.extend_from_slice(block);
                        if out.len() < wanted(at) * RATE {
                            ControlFlow::Continue(())
                        } else {
                            ControlFlow::Break(())
                        }
                    }
                }),
            );
            assert_eq!(absorbed.into_inner(), (0..count).collect::<Vec<_>>());
            for (at, out) in outs.iter().enumerate() {
                assert_eq!(
                    *out,
                    reference::<X, N>(at, wanted(at) * RATE),
                    "stream {at} of {count}"
                );
            }
        }
    }

    fn check_fill<X, const N: usize, const RATE: usize>()
    where
        X: ExtendableOutput + Parameters<RATE>,
    {
        let lengths = [1, RATE - 1, RATE, RATE + 1, 576, 640, 128, 2 * RATE, 3];
        for count in 0..=lengths.len() {
            let mut outs: Vec<_> = lengths[..count]
                .iter()
                .map(|&len| alloc::vec![0; len])
                .collect();
            fill_each::<X, N, RATE>(message, outs.iter_mut().map(|out| &mut out[..]));
            for (at, out) in outs.iter().enumerate() {
                assert_eq!(
                    *out,
                    reference::<X, N>(at, lengths[at]),
                    "stream {at} of {count}"
                );
            }
        }
    }

    #[test]
    fn every_stream_gets_its_own_output() {
        for suite in [
            check_squeeze::<Shake128, 34, 168>,
            check_squeeze::<Shake256, 66, 136>,
            check_fill::<Shake128, 34, 168>,
            check_fill::<Shake256, 33, 136>,
        ] {
            expect_both_widths(&at_every_level("SHAKE streams", suite));
        }
    }
}
