//! Resolve local names and check files before rendering an SSH command.
use super::*;
pub(super) fn search_dirs(path: &OsStr) -> impl Iterator<Item = PathBuf> + '_ {
    // Windows skips empty PATH entries. Unix searches the current directory.
    std::env::split_paths(path).filter(|dir| !cfg!(windows) || !dir.as_os_str().is_empty())
}

/// Which directory a relative setting counts from. What a path means is not decided here.
pub(super) struct Paths {
    pub(super) base: Option<Anchor>,
    /// The directory of the child, or else that of this process once something asked for it.
    pub(super) cwd: Option<Anchor>,
}

impl Paths {
    pub(super) fn new(base: Option<&Path>, cwd: Option<&Path>) -> Result<Self, InvalidConfig> {
        let anchor = |path: Option<&Path>, setting| {
            path.map(Anchor::new)
                .transpose()
                .map_err(|fault| InvalidConfig::misplaced(setting, fault))
        };
        Ok(Self {
            base: anchor(base, Setting::BaseDirectory)?,
            cwd: anchor(cwd, Setting::WorkingDirectory)?,
        })
    }

    pub(super) fn resolve_program(
        &mut self,
        program: Option<&Path>,
        search: Option<&OsStr>,
    ) -> Result<ResolvedProgram, InvalidConfig> {
        let setting = Setting::Program;
        let program = if let Some(program) = program {
            program
        } else {
            // On Windows a root without a drive depends on the current drive.
            #[cfg(unix)]
            {
                let usual = Path::new("/usr/bin/ssh");
                let usual = self.absolute(usual, setting)?;
                if executable(&usual, setting).is_ok() {
                    return Ok(ResolvedProgram(usual));
                }
            }
            Path::new("ssh")
        };
        if program.as_os_str().is_empty() {
            return Err(InvalidConfig::new(setting, SettingFault::Empty));
        }
        // Only a bare name is searched for, which `/`, `..` and `name/` are not.
        if program.file_name() != Some(program.as_os_str()) {
            let path = self.absolute(program, setting)?;
            executable(&path, setting)?;
            return Ok(ResolvedProgram(path));
        }
        let mut file = PathBuf::from(program);
        if cfg!(windows) && file.extension().is_none() {
            file.set_extension("exe");
        }
        let mut failure = InvalidConfig::new(setting, SettingFault::ProgramNotFound);
        if let Some(search) = search {
            for (index, dir) in search_dirs(search).enumerate() {
                let candidate = self
                    .in_child(&dir.join(&file), setting)
                    .and_then(|candidate| {
                        executable(&candidate, setting)?;
                        Ok(ResolvedProgram(candidate))
                    });
                match candidate {
                    Ok(found) => return Ok(found),
                    Err(reason) => {
                        failure.record_candidate(crate::model::CandidateIndex::new(index), reason);
                    }
                }
            }
        }
        Err(failure)
    }
}

pub(super) fn executable(path: &LocalPath, setting: Setting) -> Result<(), InvalidConfig> {
    let path = path.as_ref();
    let metadata = path
        .metadata()
        .map_err(|source| InvalidConfig::unreadable(setting, source))?;
    if !metadata.is_file() {
        return Err(InvalidConfig::new(setting, SettingFault::NotAFile));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o111 == 0 {
            return Err(InvalidConfig::new(setting, SettingFault::NotExecutable));
        }
        // An execute bit for somebody else does not make this a PATH hit.
        // Where the kernel lacks effective-ID checks, keep the mode check.
        #[cfg(not(any(
            target_os = "android",
            target_os = "espidf",
            target_os = "horizon",
            target_os = "vita"
        )))]
        {
            use rustix::fs::{Access, AtFlags, CWD, accessat};
            use rustix::io::Errno;
            match accessat(CWD, path, Access::EXEC_OK, AtFlags::EACCESS) {
                Ok(()) | Err(Errno::NOSYS | Errno::OPNOTSUPP) => {}
                Err(Errno::ACCESS) => {
                    return Err(InvalidConfig::new(setting, SettingFault::NotExecutable));
                }
                Err(e) => return Err(InvalidConfig::unreadable(setting, e.into())),
            }
        }
    }
    Ok(())
}

pub(super) fn printenv_program(paths: &mut Paths) -> Result<LocalPath, InvalidConfig> {
    // The stock Windows OpenSSH installation has no printenv. Require a
    // caller-selected helper there instead of using an arbitrary PATH entry.
    let mut failure = required(Setting::Askpass, RequiredBy::NoBuiltInAskpass);
    if cfg!(unix) {
        for (index, path) in ["/usr/bin/printenv", "/bin/printenv"]
            .into_iter()
            .map(Path::new)
            .enumerate()
        {
            let found = paths.absolute(path, Setting::Askpass).and_then(|path| {
                executable(&path, Setting::Askpass)?;
                Ok(path)
            });
            match found {
                Ok(path) => return Ok(path),
                Err(reason) => {
                    failure.record_candidate(crate::model::CandidateIndex::new(index), reason);
                }
            }
        }
    }
    Err(failure)
}

impl Paths {
    /// An absolute path cannot start with `-` or `~`, or be the word `none`.
    pub(super) fn absolute(
        &mut self,
        path: &Path,
        setting: Setting,
    ) -> Result<LocalPath, InvalidConfig> {
        Self::place(path, setting, self.base.as_ref(), &mut self.cwd)
    }

    /// As [`Paths::absolute`], for an entry of `PATH`, which `base` does not reach.
    fn in_child(&mut self, path: &Path, setting: Setting) -> Result<LocalPath, InvalidConfig> {
        Self::place(path, setting, None, &mut self.cwd)
    }

    fn place(
        path: &Path,
        setting: Setting,
        base: Option<&Anchor>,
        cwd: &mut Option<Anchor>,
    ) -> Result<LocalPath, InvalidConfig> {
        bind(path, move || match (base, cwd) {
            (Some(dir), _) => Ok(dir),
            (None, Some(dir)) => Ok(dir),
            (None, slot @ None) => Ok(slot.insert(Anchor::current()?)),
        })
        .map_err(|fault| InvalidConfig::misplaced(setting, fault))
    }
}

/// Check now what `ssh` would only mention in passing.
pub(super) fn readable(path: LocalPath, setting: Setting) -> Result<Readable, InvalidConfig> {
    match crate::local::open_regular(path.as_ref(), std::fs::OpenOptions::new().read(true)) {
        Ok(Some(_)) => Ok(Readable(path)),
        Ok(None) => Err(InvalidConfig::new(setting, SettingFault::NotAFile)),
        Err(source) => Err(InvalidConfig::unreadable(setting, source)),
    }
}

pub(super) fn text(path: &Path, setting: Setting) -> Result<&str, InvalidConfig> {
    path.to_str()
        .ok_or_else(|| InvalidConfig::new(setting, SettingFault::NotUtf8))
}

// A preparation-time check. The child opens this path again.
pub(super) struct Readable(pub(super) LocalPath);
pub(super) struct Word(pub(super) String);

/// A path as one word for the option parser, safe from its expansions.
pub(super) fn quote(path: &Path, setting: Setting) -> Result<Word, InvalidConfig> {
    let path = text(path, setting)?;
    if path.contains(|c: char| c.is_control()) || path.contains("${") {
        return Err(InvalidConfig::new(setting, SettingFault::UnquotablePath));
    }
    let mut quoted = String::from("\"");
    for c in path.chars() {
        match c {
            '"' | '\\' => quoted.extend(['\\', c]),
            '%' => quoted.push_str("%%"),
            _ => quoted.push(c),
        }
    }
    quoted.push('"');
    Ok(Word(quoted))
}
