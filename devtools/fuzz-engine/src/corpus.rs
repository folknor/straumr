//! The files of a package: `corpus/TARGET`, `artifacts/TARGET` and `regressions/TARGET`.

use std::{cmp::Reverse, fs, io, path::Path};

use crate::{
    coverage::{Counters, hits},
    execution::{check_seeds, run_other},
    target::Target,
};

pub(crate) fn save(directory: &Path, input: &[u8]) -> io::Result<String> {
    fs::create_dir_all(directory)?;
    let hash = input.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, &b| {
        (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
    });
    let path = directory.join(format!("{hash:016x}"));
    fs::write(&path, input)?;
    Ok(path.display().to_string())
}

pub(crate) fn inputs(directory: &Path) -> io::Result<Vec<fs::DirEntry>> {
    let entries = match fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut files = entries.collect::<io::Result<Vec<_>>>()?;
    files.sort_by_key(fs::DirEntry::file_name);
    Ok(files)
}

// Drop larger files first when all their edge buckets still have witnesses.
// This yields an inclusion-minimal cover. Finding a minimum cover is exponential.
fn redundant(features: &[Vec<(usize, u8)>], edges: usize) -> Vec<usize> {
    let mut counts = vec![[0usize; 8]; edges];
    for &(edge, bit) in features.iter().flatten() {
        counts[edge][bit.trailing_zeros() as usize] += 1;
    }
    let mut remove = Vec::new();
    for (index, hits) in features.iter().enumerate() {
        if hits
            .iter()
            .all(|&(edge, bit)| counts[edge][bit.trailing_zeros() as usize] > 1)
        {
            for &(edge, bit) in hits {
                counts[edge][bit.trailing_zeros() as usize] -= 1;
            }
            remove.push(index);
        }
    }
    remove
}

/// What a pass over a corpus came to.
pub(crate) struct Minimised {
    pub(crate) removed: usize,
    pub(crate) of: usize,
}

/// Prunes the corpus of `target`. All files are run before the first is removed.
pub(crate) fn minimise(root: &Path, target: &Target) -> io::Result<Minimised> {
    let mut counters = Counters::new();
    let stated = check_seeds(target, &(target.seeds)())?;
    let files = inputs(&root.join("corpus").join(target.name))?;
    let mut features = Vec::new();
    for file in &files {
        let path = file.path();
        let input = fs::read(&path)?;
        let (_, counts) = counters
            .around(|| run_other(target, &stated, &input))
            .map_err(|failed| io::Error::other(format!("{path:?} {failed}")))?;
        let mut seen = Vec::new();
        hits(counts, |edge, bit| seen.push((edge, bit)));
        features.push((input.len(), path, seen));
    }
    // It is stable, so files of one size stay in the order of their names.
    features.sort_by_key(|&(size, ..)| Reverse(size));
    let (paths, features): (Vec<_>, Vec<_>) = features
        .into_iter()
        .map(|(_, path, seen)| (path, seen))
        .unzip();
    let remove = redundant(&features, counters.edges());
    for &i in &remove {
        fs::remove_file(&paths[i])?;
    }
    Ok(Minimised {
        removed: remove.len(),
        of: files.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_one_witness_per_edge_and_bucket() {
        let hits = [
            vec![(0, 1), (1, 2)],
            vec![(0, 1)],
            vec![(1, 2)],
            vec![(1, 4)],
            vec![],
            vec![(0, 1)],
        ];
        assert_eq!(redundant(&hits, 2), [0, 1, 4]);
    }
}
