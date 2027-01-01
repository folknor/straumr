//! A small coverage-guided fuzzer: mutate an input from the corpus, run it,
//! and keep it when it reached an edge, or an order of magnitude of visits to
//! one, that no input did before. The counters are LLVM's (see a fuzz
//! package's `.cargo/config.toml`); every instrumented module hands its own
//! to `__sanitizer_cov_8bit_counters_init` before `main`.
//!
//! Shared by every fuzz package in the tree: libFuzzer and honggfuzz are
//! C and C++, so this does their part in Rust. [`main`] is the command line
//! each package's binary hands its targets to. Run `minimise TARGET` with
//! the same instrumented binary to prune redundant files in corpus/TARGET.
//! Keep external writers out during the pass. The CLI serializes mutations
//! and minimisation per package. Stored inputs must be regular files up to
//! 16 MiB, at most 65,536 per target directory and 256 MiB combined. The
//! minimiser charges stored hit lists against the same byte budget.
//! Only the observed edge buckets
//! of disk inputs count, and all files are replayed before deletion starts.
//!
//! A target that refuses every input at the door passes as well as one that reads them, and
//! edges do not tell the two apart. So a target says by [`Marks`] how far an input got, and
//! each [`Seed`] states the marks that it reaches. They are checked before every run and,
//! by [`smoke`], in the tests.
//!
//! Work without an end is found by [`turn`], which every loop of a target calls. The tests in
//! `tests/inventory` hold the targets to that, and to a list of all readers in the published
//! crates.
//!
//! `target` has what a package writes, `execution` runs one input and judges it, `coverage` counts,
//! `mutation` makes new inputs, `corpus` keeps and prunes them, `run` puts these together, and `cli`
//! talks. `watchdog` supervises each worker from a separate process. [`wire`] is a stream for targets that need one.

mod cli;
mod corpus;
mod coverage;
mod execution;
mod mutation;
mod run;
mod target;
mod watchdog;
// The shared test line and the fuzz drivers both need the transport.
// Its calls to the host announce real deferrals and output losses to
// those drivers. Moving it to a third crate would retain those hooks.
pub mod wire;

pub use cli::main;
pub use execution::{INPUT_LIMIT, TURN_LIMIT, turn};
pub use mutation::{MAX_INPUT, Rng, edit};
pub use run::smoke;
pub use target::{Marks, Mutate, Seed, Target};
