//! Brokkr starts the supervisor. Only its child executes targets or reads coverage.
//! Reuse one private file per worker. The first word is zero between calls and
//! a different sequence number for each input, even for identical bytes.
//! Polling can delay intervention by one tick. The worker still measures the
//! call itself, so a slow return between polls cannot pass.

use std::{
    env,
    fs::{self, File},
    io::{self, Read as _, Seek as _, SeekFrom, Write as _},
    path::Path,
    process::{Child, Command},
    thread,
    time::{Duration, Instant},
};

use crate::{INPUT_LIMIT, corpus::save, target::Target};

const WORKER: &str = "STRAUMR_FUZZ_CHECKPOINT";
const TICK: Duration = Duration::from_millis(50);

pub(crate) struct Watch {
    pub(crate) now: fn() -> Instant,
    file: Option<File>,
    sequence: u64,
    buffer: Vec<u8>,
}

impl Default for Watch {
    fn default() -> Self {
        Self {
            now: Instant::now,
            file: None,
            sequence: 0,
            buffer: Vec::new(),
        }
    }
}

impl Watch {
    // Publish outside the coverage window. The worker finishes writing the
    // whole frame before entering even a seed, and retires it on return.
    pub(crate) fn input<T>(
        &mut self,
        target: &Target,
        seed: bool,
        input: &[u8],
        run: impl FnOnce() -> T,
    ) -> io::Result<T> {
        let Some(file) = &mut self.file else {
            return Ok(run());
        };
        self.sequence += 1;
        let frame = &mut self.buffer;
        frame.clear();
        frame.push(u8::from(seed));
        frame.extend((input.len() as u64).to_le_bytes());
        frame.extend(target.name.as_bytes());
        frame.push(0);
        frame.extend(input);
        // Clearing the previous sequence left the cursor just after it.
        // Publish last so a partial write can never masquerade as an input.
        file.write_all(frame)?;
        file.rewind()?;
        file.write_all(&self.sequence.to_le_bytes())?;
        let result = run();
        file.rewind()?;
        file.write_all(&0u64.to_le_bytes())?;
        Ok(result)
    }
}

/// Re-execute the same binary with a private checkpoint, including in libtest.
/// Only the worker calls the supplied function.
pub(crate) fn supervise(
    root: &Path,
    args: &[&str],
    timed: Option<(&str, u64)>,
    run: impl FnOnce(&mut Watch) -> io::Result<()>,
) -> io::Result<()> {
    if let Some(path) = env::var_os(WORKER) {
        let mut file = File::options().write(true).open(path)?;
        file.seek(SeekFrom::Start(8))?;
        let mut watch = Watch {
            file: Some(file),
            ..Watch::default()
        };
        run(&mut watch)?;
        // A libtest filter matching zero tests also exits successfully.
        let mut file = watch
            .file
            .take()
            .ok_or_else(|| io::Error::other("missing worker checkpoint"))?;
        file.rewind()?;
        return file.write_all(&u64::MAX.to_le_bytes());
    }
    let mut command = Command::new(env::current_exe()?);
    command.args(args);
    launch(root, &mut command, timed, INPUT_LIMIT)
}

fn launch(
    root: &Path,
    command: &mut Command,
    timed: Option<(&str, u64)>,
    limit: Duration,
) -> io::Result<()> {
    let dir = root.join("artifacts");
    fs::create_dir_all(&dir)?;
    let path = dir.join(format!(
        ".worker-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let mut file = File::create_new(&path)?;
    let result = (|| {
        file.write_all(&0u64.to_le_bytes())?;
        let mut child = command.env(WORKER, &path).spawn()?;
        let result = monitor(&mut child, &mut file, &dir, timed, limit, Instant::now);
        if result.is_err() {
            // A read error must not leave the worker running either.
            let _kill = child.kill();
            let _wait = child.wait();
        }
        result
    })();
    drop(file);
    let cleanup = fs::remove_file(path);
    result.and(cleanup)
}

fn sequence(file: &mut File) -> io::Result<u64> {
    let mut word = [0; 8];
    file.rewind()?;
    file.read_exact(&mut word)?;
    Ok(u64::from_le_bytes(word))
}

fn monitor(
    child: &mut Child,
    file: &mut File,
    dir: &Path,
    timed: Option<(&str, u64)>,
    limit: Duration,
    now: impl Fn() -> Instant,
) -> io::Result<()> {
    let mut last = 0;
    let mut since = now();
    loop {
        if let Some(status) = child.try_wait()? {
            return if status.success() && sequence(file)? == u64::MAX {
                Ok(())
            } else {
                Err(io::Error::other(format!("worker stopped ({status})")))
            };
        }
        let current = sequence(file)?;
        if current != last {
            last = current;
            since = now();
        } else if current != 0 && current != u64::MAX && now().duration_since(since) > limit {
            child.kill()?;
            child.wait()?;
            // Never attribute the timeout to a successor that raced the kill.
            if sequence(file)? != current {
                return Err(io::Error::other("worker advanced during timeout"));
            }
            return timeout(file, dir, timed, limit);
        }
        thread::sleep(TICK);
    }
}

fn timeout(
    file: &mut File,
    dir: &Path,
    timed: Option<(&str, u64)>,
    limit: Duration,
) -> io::Result<()> {
    let mut seed_check = [0];
    file.read_exact(&mut seed_check)?;
    let mut length = [0; 8];
    file.read_exact(&mut length)?;
    let len = usize::try_from(u64::from_le_bytes(length)).map_err(io::Error::other)?;
    let mut rest = Vec::new();
    file.read_to_end(&mut rest)?;
    let mut fields = rest.splitn(2, |b| *b == 0);
    let name = fields.next().unwrap_or_default();
    let bytes = fields
        .next()
        .ok_or_else(|| io::Error::other("missing checkpoint name"))?;
    let name = std::str::from_utf8(name).map_err(io::Error::other)?;
    let input = bytes
        .get(..len)
        .ok_or_else(|| io::Error::other("short checkpoint"))?;
    let saved = match save(&dir.join(name), input) {
        Ok(path) => format!("input in {path}"),
        Err(error) => format!("could not save input: {error}"),
    };
    let message = format!("{name}: watchdog stopped worker after {limit:?}, {saved}");
    if let Some((target, seed)) = timed {
        crate::cli::terminal(
            target,
            seed,
            if seed_check[0] == 1 {
                "seeds"
            } else {
                "failed"
            },
            &message,
        );
    }
    Err(io::Error::other(message))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Seed, execution::check_seeds};

    #[test]
    fn wedged_seed_is_reaped_and_saved() {
        if env::var_os(WORKER).is_some() {
            let target = Target {
                name: "wedged",
                run: |input, marks| {
                    if input == [0, 42] {
                        loop {
                            thread::park();
                        }
                    }
                    marks.reached("read");
                },
                words: &[],
                seeds: || {
                    vec![
                        Seed::new("first", [1; 512], &["read"]),
                        Seed::new("stuck", [0, 42], &[]),
                    ]
                },
                mutate: None,
            };
            supervise(Path::new("."), &[], None, |watch| {
                check_seeds(watch, &target, &(target.seeds)()).map(|_| ())
            })
            .unwrap();
            return;
        }
        let root = straumr_test_support::Scratch::new("watchdog");
        let mut command = Command::new(env::current_exe().unwrap());
        command.args([
            "--exact",
            "watchdog::tests::wedged_seed_is_reaped_and_saved",
        ]);
        let error =
            launch(root.path(), &mut command, None, Duration::from_millis(100)).unwrap_err();
        assert!(
            error.to_string().contains("watchdog stopped worker"),
            "{error}"
        );
        let dir = root.path().join("artifacts");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        let path = fs::read_dir(dir.join("wedged"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        assert_eq!(fs::read(path).unwrap(), [0, 42]);
    }
}
