//! The files of a package: `corpus/TARGET`, `artifacts/TARGET` and `regressions/TARGET`.

use std::{
    cmp::Reverse,
    fs,
    io::{self, Read as _, Write as _},
    path::Path,
};

use crate::{
    coverage::{Counters, hits},
    execution::{RunError, check_seeds, measured},
    target::Target,
    watchdog::Watch,
};

// Stored regressions may deliberately exceed the mutation limit. Bound the
// largest file and aggregate separately, including zero-length entries.
const FILE_LIMIT: u64 = 16 << 20;
pub(crate) const BYTE_LIMIT: usize = 256 << 20;
pub(crate) const ENTRY_LIMIT: usize = 65_536;

pub(crate) fn read(path: &Path) -> io::Result<Vec<u8>> {
    let load = || {
        let metadata = fs::symlink_metadata(path)?;
        if !metadata.is_file() || metadata.len() > FILE_LIMIT {
            return Err(io::Error::other(
                "expected a regular input of at most 16 MiB",
            ));
        }
        let mut input = Vec::new();
        fs::File::open(path)?
            .take(FILE_LIMIT + 1)
            .read_to_end(&mut input)?;
        if input.len() as u64 > FILE_LIMIT {
            return Err(io::Error::other("input grew beyond 16 MiB"));
        }
        Ok(input)
    };
    load().map_err(|e| io::Error::other(format!("read {}: {e}", path.display())))
}

pub(crate) fn charge(left: &mut usize, bytes: usize, path: &Path) -> io::Result<()> {
    *left = left
        .checked_sub(bytes)
        .ok_or_else(|| io::Error::other(format!("{}: corpus budget exhausted", path.display())))?;
    Ok(())
}

pub(crate) fn guard(root: &Path) -> io::Result<fs::File> {
    let dir = root.join("corpus");
    fs::create_dir_all(&dir)?;
    let file = fs::OpenOptions::new()
        // Windows needs write access for locking an append-only handle.
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join(".lock"))?;
    file.lock()?;
    Ok(file)
}

pub(crate) fn save(directory: &Path, input: &[u8]) -> io::Result<String> {
    fs::create_dir_all(directory)?;
    let hash = input.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, &b| {
        (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
    });
    let path = directory.join(format!("{hash:016x}"));
    publish(&path, input)
        .map_err(|e| io::Error::other(format!("publish {}: {e}", path.display())))?;
    Ok(path.display().to_string())
}

// Stage beside the target directory, so even a process killed mid-write
// cannot leave a truncated replay input. A hard link never replaces a file.
fn publish(path: &Path, input: &[u8]) -> io::Result<()> {
    let parent = path
        .parent()
        .and_then(Path::parent)
        .ok_or_else(|| io::Error::other("missing target directory"))?;
    // Staging must be on the destination filesystem for the hard link.
    let staging = parent.join(format!(
        ".saving-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let mut file = fs::File::create_new(&staging)?;
    let result = (|| {
        file.write_all(input)?;
        drop(file);
        match fs::hard_link(&staging, path) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                if read(path)? != input {
                    return Err(io::Error::other("input name collision"));
                }
                Ok(())
            }
            other => other,
        }
    })();
    let cleanup = fs::remove_file(staging);
    result.and(cleanup)
}

pub(crate) fn inputs(directory: &Path) -> io::Result<Vec<fs::DirEntry>> {
    let entries = match fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut files = entries
        .take(ENTRY_LIMIT + 1)
        .collect::<io::Result<Vec<_>>>()?;
    if files.len() > ENTRY_LIMIT {
        return Err(io::Error::other(format!(
            "{}: too many entries",
            directory.display()
        )));
    }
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
pub(crate) fn minimise(
    watch: &mut Watch,
    root: &Path,
    target: &Target,
) -> Result<Minimised, RunError> {
    let mut counters = Counters::new()?;
    let stated = check_seeds(watch, target, &target.checked_seeds()?)?;
    let files = inputs(&root.join("corpus").join(target.name))?;
    let mut features = Vec::new();
    let mut remaining = BYTE_LIMIT;
    for file in &files {
        let path = file.path();
        let input = read(&path)?;
        charge(&mut remaining, input.len(), &path)?;
        let (_, counts) = measured(watch, &mut counters, target, &stated, &input)?
            .map_err(|failed| RunError::Finding(format!("{path:?} {failed}")))?;
        let mut seen = Vec::new();
        let capacity = remaining / size_of::<(usize, u8)>();
        hits(counts, |edge, bit| {
            if seen.len() <= capacity {
                seen.push((edge, bit));
            }
        });
        charge(
            &mut remaining,
            std::mem::size_of_val(seen.as_slice()),
            &path,
        )?;
        features.push((input.len(), (path, input), seen));
    }
    // It is stable, so files of one size stay in the order of their names.
    features.sort_by_key(|&(size, ..)| Reverse(size));
    let (paths, features): (Vec<_>, Vec<_>) = features
        .into_iter()
        .map(|(_, path, seen)| (path, seen))
        .unzip();
    let remove = redundant(&features, counters.edges());
    for &i in &remove {
        let (path, original) = &paths[i];
        if read(path)? != *original {
            return Err(io::Error::other(format!(
                "{} changed during minimisation",
                path.display()
            ))
            .into());
        }
        fs::remove_file(path)
            .map_err(|e| io::Error::other(format!("remove {}: {e}", path.display())))?;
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
    fn stored_inputs_are_bounded_and_never_replaced() {
        let root = straumr_test_base::Scratch::new("corpus");
        let dir = root.path().join("t");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("one");
        publish(&path, b"a").unwrap();
        publish(&path, b"a").unwrap();
        assert!(publish(&path, b"b").is_err());
        assert_eq!(read(&path).unwrap(), b"a");
        assert!(read(&dir).is_err());
        fs::File::create(dir.join("big"))
            .unwrap()
            .set_len(FILE_LIMIT + 1)
            .unwrap();
        assert!(
            read(&dir.join("big"))
                .unwrap_err()
                .to_string()
                .contains("big")
        );
        assert!(
            charge(&mut 1, 2, &path)
                .unwrap_err()
                .to_string()
                .contains("one")
        );
    }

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
