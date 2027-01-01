//! What a target is, and what it says of an input.

use std::{
    collections::{BTreeSet, HashSet},
    io,
};

use crate::mutation::{MAX_INPUT, Rng};

// One implementation can serve targets with different vocabularies
// (the four handshake engines, for example). A union enum would still
// need the exact per-target witnesses. Keep the independent milestone
// list and reject an unstated mark even on a branch no seed reached.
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
    pub(crate) name: String,
    pub(crate) input: Vec<u8>,
    pub(crate) reaches: &'static [&'static str],
}

impl Seed {
    /// `input` reaches the marks in `reaches`, all of them and no others. There can be none,
    /// for an input that is refused on purpose.
    pub fn new(
        name: impl Into<String>,
        input: impl Into<Vec<u8>>,
        reaches: &'static [&'static str],
    ) -> Self {
        let seed = Self {
            name: name.into(),
            input: input.into(),
            reaches,
        };
        seed.check_length().expect("invalid built-in seed");
        seed
    }

    fn check_length(&self) -> io::Result<()> {
        if self.input.len() > MAX_INPUT {
            return Err(io::Error::other(format!(
                "seed {} has {} bytes, mutation limit is {MAX_INPUT}",
                self.name,
                self.input.len()
            )));
        }
        Ok(())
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
pub(crate) fn valid_name(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

pub(crate) fn check_names(targets: &[Target]) -> io::Result<()> {
    if targets.is_empty() {
        return Err(io::Error::other("no fuzz targets"));
    }
    let mut names = HashSet::new();
    for target in targets {
        if !valid_name(target.name) {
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

impl Target {
    // Validate the same inputs the worker will use. Constructing unrelated
    // targets' seeds can require recording entire TLS conversations.
    pub(crate) fn checked_seeds(&self) -> io::Result<Vec<Seed>> {
        let seeds = (self.seeds)();
        let mut names = HashSet::new();
        for seed in &seeds {
            seed.check_length()?;
            if !names.insert(&seed.name) {
                return Err(io::Error::other(format!(
                    "{}: duplicate seed {}",
                    self.name, seed.name
                )));
            }
        }
        Ok(seeds)
    }
}

pub(crate) fn check_targets(targets: &[Target]) -> io::Result<Vec<(&Target, Vec<Seed>)>> {
    check_names(targets)?;
    targets
        .iter()
        .map(|target| Ok((target, target.checked_seeds()?)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[should_panic(expected = "mutation limit")]
    fn a_seed_must_fit_a_mutation() {
        let _seed = Seed::new("long", vec![0; MAX_INPUT + 1], &[]);
    }

    #[test]
    fn inventory_checks_names_and_lengths_within_each_target() {
        let target = Target {
            name: "a",
            run: |_, _| {},
            words: &[],
            seeds: || vec![Seed::new("same", vec![0; MAX_INPUT], &[])],
            mutate: None,
        };
        check_targets(&[
            target,
            Target {
                name: "b",
                ..target
            },
        ])
        .unwrap();
        let duplicate = Target {
            seeds: || vec![Seed::new("same", [], &[]), Seed::new("same", [1], &[])],
            ..target
        };
        assert!(check_targets(&[duplicate]).is_err());
        let long = Target {
            seeds: || {
                let mut seed = Seed::new("long", [], &[]);
                seed.input.resize(MAX_INPUT + 1, 0);
                vec![seed]
            },
            ..target
        };
        assert!(check_targets(&[long]).is_err());
    }
}
