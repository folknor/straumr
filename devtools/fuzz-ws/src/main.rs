//! `straumr-ws-fuzz run TARGET SECONDS [SEED]`, or `replay TARGET FILE`.
//!
//! The HTTP client pump and pool also use the shared line here. This
//! package has no dependency on the server or SFTP, so their changes
//! leave the logged passes for these drivers reusable.
//!
//! Each module has its targets in a slice `TARGETS`, with their properties, words and seeds beside
//! them, and here they are only put together. [`frames`], [`heads`] and [`url`] take the engine by
//! itself. The others run the drivers over [`mod@line`], which goes by the wire of the shared engine.

mod drivers;
mod frames;
mod heads;
mod line;
mod losses;
mod openings;
mod pool;
mod pump;
mod url;

use std::{io, path::Path};

use straumr_fuzz_engine::Target;

fn targets() -> Vec<Target> {
    [
        frames::TARGETS,
        heads::TARGETS,
        url::TARGETS,
        drivers::TARGETS,
        openings::TARGETS,
        pump::TARGETS,
        pool::TARGETS,
        losses::TARGETS,
    ]
    .concat()
}

fn main() -> io::Result<()> {
    straumr_fuzz_engine::main(&targets(), Path::new(env!("CARGO_MANIFEST_DIR")))
}

#[test]
fn seeds_and_regressions() -> io::Result<()> {
    straumr_fuzz_engine::smoke(
        "seeds_and_regressions",
        &targets(),
        Path::new(env!("CARGO_MANIFEST_DIR")),
        include_str!("../milestones.txt"),
        include_str!("../regressions.txt"),
    )
}
