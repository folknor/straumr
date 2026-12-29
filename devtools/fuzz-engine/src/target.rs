//! What a target is, and what it says of an input.

use std::{
    collections::{BTreeSet, HashSet},
    io,
};

use crate::mutation::Rng;

/// What one input arrived at. A target reports a mark after it has checked what the mark
/// stands for, and only for something that a target reading nothing could not say.
#[derive(Debug, Default)]
pub struct Marks(pub(crate) BTreeSet<&'static str>);

impl Marks {
    /// The input got as far as `mark`. Twice is the same as once.
    pub fn reached(&mut self, mark: &'static str) {
        let _new = self.0.insert(mark);
    }
}

/// An input that a target is known to read, built in and the same in every run.
pub struct Seed {
    pub(crate) name: &'static str,
    pub(crate) input: Vec<u8>,
    pub(crate) reaches: &'static [&'static str],
}

impl Seed {
    /// `input` reaches the marks in `reaches`, all of them and no others. There can be none,
    /// for an input that is refused on purpose.
    pub fn new(
        name: &'static str,
        input: impl Into<Vec<u8>>,
        reaches: &'static [&'static str],
    ) -> Self {
        Self {
            name,
            input: input.into(),
            reaches,
        }
    }

    /// The marks it states.
    pub fn reaches(&self) -> &'static [&'static str] {
        self.reaches
    }
}

/// Changes an input in place. The second one is from the same corpus, to take pieces from.
pub type Mutate = fn(&mut Vec<u8>, &[u8], &mut Rng);

/// One property to run inputs against.
#[derive(Clone, Copy)]
pub struct Target {
    pub name: &'static str,
    /// Must not panic, whatever the input. All workers, including those of
    /// transitive executors, must be scoped and joined before returning.
    pub run: fn(&[u8], &mut Marks),
    /// What mutation splices in.
    pub words: &'static [&'static [u8]],
    /// Every mark of the target is one that a seed states. An input that reaches another
    /// fails the run, so nobody adds a mark without an input that shows it.
    pub seeds: fn() -> Vec<Seed>,
    /// Makes about half of the inputs, for a format that changes to single bytes hardly ever
    /// leave readable.
    pub mutate: Option<Mutate>,
}

// The CLI and the regression directories both identify a target by name alone.
pub(crate) fn check_targets(targets: &[Target]) -> io::Result<()> {
    if targets.is_empty() {
        return Err(io::Error::other("no fuzz targets"));
    }
    let mut names = HashSet::new();
    for target in targets {
        if matches!(target.name, "" | "minimise" | "replay")
            || !target
                .name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Err(io::Error::other(format!(
                "invalid target name {:?}",
                target.name
            )));
        }
        if !names.insert(target.name) {
            let name = target.name;
            return Err(io::Error::other(format!("duplicate target {name}")));
        }
    }
    Ok(())
}
