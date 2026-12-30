//! Resolve local names and check files before rendering an SSH command.
use super::*;
pub(super) fn search_dirs(path: &OsStr) -> impl Iterator<Item = PathBuf> + '_ {
    // Windows skips empty PATH entries. Unix searches the current directory.
    std::env::split_paths(path).filter(|dir| !cfg!(windows) || !dir.as_os_str().is_empty())
}

pub(super) struct Paths<'a> {
    pub(super) base: Option<&'a Path>,
    pub(super) cwd: Option<PathBuf>,
}

impl<'a> Paths<'a> {
    pub(super) fn new(base: Option<&'a Path>) -> Result<Self> {
        if base.is_some_and(|path| !path.is_absolute()) {
            return Err(Error::config(
                Setting::BaseDirectory,
                SettingFault::RelativePath,
            ));
        }
        Ok(Self { base, cwd: None })
    }

    pub(super) fn resolve_program(
        &mut self,
        program: Option<&Path>,
        search: Option<&OsStr>,
    ) -> Result<ResolvedProgram> {
        let setting = Setting::Program;
        let program = if let Some(program) = program {
            program
        } else {
            // On Windows a root without a drive depends on the current drive.
            #[cfg(unix)]
            {
                let usual = Path::new("/usr/bin/ssh");
                if executable(usual, setting).is_ok() {
                    return Ok(ResolvedProgram(usual.to_owned()));
                }
            }
            Path::new("ssh")
        };
        if program.as_os_str().is_empty() {
            return Err(Error::config(setting, SettingFault::Empty));
        }
        // Only a bare name is searched for, which `/`, `..` and `name/` are not.
        if program.file_name() != Some(program.as_os_str()) {
            let path = self.absolute(program, setting)?;
            executable(&path, setting)?;
            return Ok(ResolvedProgram(path));
        }
        let mut failure = Error::config(setting, SettingFault::ProgramNotFound);
        if let Some(search) = search {
            for (index, dir) in search_dirs(search).enumerate() {
                let candidate =
                    self.resolve(&dir.join(program), setting, None)
                        .and_then(|mut candidate| {
                            if cfg!(windows) && candidate.extension().is_none() {
                                candidate.set_extension("exe");
                            }
                            executable(&candidate, setting)?;
                            Ok(ResolvedProgram(candidate))
                        });
                match candidate {
                    Ok(found) => return Ok(found),
                    Err(Error::InvalidConfig(reason)) => {
                        failure.record_candidate(crate::model::CandidateIndex::new(index), reason);
                    }
                    Err(error) => return Err(error),
                }
            }
        }
        Err(failure)
    }
}

pub(super) fn executable(path: &Path, setting: Setting) -> Result<()> {
    let metadata = path
        .metadata()
        .map_err(|source| Error::unreadable(setting, source))?;
    if !metadata.is_file() {
        return Err(Error::config(setting, SettingFault::NotAFile));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o111 == 0 {
            return Err(Error::config(setting, SettingFault::NotExecutable));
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
                    return Err(Error::config(setting, SettingFault::NotExecutable));
                }
                Err(e) => return Err(Error::unreadable(setting, e.into())),
            }
        }
    }
    Ok(())
}

pub(super) fn printenv_program() -> Result<&'static Path> {
    // The stock Windows OpenSSH installation has no printenv. Require a
    // caller-selected helper there instead of using an arbitrary PATH entry.
    let mut failure = required(Setting::Askpass, RequiredBy::NoBuiltInAskpass);
    if cfg!(unix) {
        for (index, path) in ["/usr/bin/printenv", "/bin/printenv"]
            .into_iter()
            .map(Path::new)
            .enumerate()
        {
            match executable(path, Setting::Askpass) {
                Ok(()) => return Ok(path),
                Err(Error::InvalidConfig(reason)) => {
                    failure.record_candidate(crate::model::CandidateIndex::new(index), reason);
                }
                Err(error) => return Err(error),
            }
        }
    }
    Err(failure)
}

impl Paths<'_> {
    /// An absolute path cannot start with `-` or `~`, or be the word `none`.
    pub(super) fn absolute(&mut self, path: &Path, setting: Setting) -> Result<PathBuf> {
        self.resolve(path, setting, self.base)
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "capture the working directory once for relative settings and PATH"
    )]
    pub(super) fn resolve(
        &mut self,
        path: &Path,
        setting: Setting,
        base: Option<&Path>,
    ) -> Result<PathBuf> {
        let joined;
        let path = if path.is_absolute() || path.as_os_str().is_empty() {
            path
        } else {
            #[cfg(windows)]
            if matches!(
                path.components().next(),
                Some(std::path::Component::Prefix(_))
            ) {
                return Err(Error::config(setting, SettingFault::RelativePath));
            }
            let dir = if let Some(base) = base {
                base
            } else {
                match &mut self.cwd {
                    Some(dir) => dir.as_path(),
                    slot @ None => slot
                        .insert(std::env::current_dir().map_err(|e| Error::unresolved(setting, e))?)
                        .as_path(),
                }
            };
            joined = dir.join(path);
            &joined
        };
        let mut absolute =
            std::path::absolute(path).map_err(|source| Error::unresolved(setting, source))?;
        // `file/.` names no file. The standard library drops the dot, but keeps a
        // slash, which says the same.
        if path.as_os_str().as_encoded_bytes().ends_with(b"/.") {
            absolute.push("");
        }
        Ok(absolute)
    }

    /// Check now what `ssh` would only mention in passing.
    pub(super) fn readable(&mut self, path: &Path, setting: Setting) -> Result<Readable> {
        let path = self.absolute(path, setting)?;
        let unreadable = |source| Error::unreadable(setting, source);
        match crate::local::open_regular(&path, std::fs::OpenOptions::new().read(true)) {
            Ok(Some(_)) => Ok(Readable(path)),
            Ok(None) => Err(Error::config(setting, SettingFault::NotAFile)),
            Err(source) => Err(unreadable(source)),
        }
    }
}

pub(super) fn text(path: &Path, setting: Setting) -> Result<&str> {
    path.to_str()
        .ok_or_else(|| Error::config(setting, SettingFault::NotUtf8))
}

// A preparation-time check. The child opens this path again.
pub(super) struct Readable(pub(super) PathBuf);
pub(super) struct Word(pub(super) String);

/// A path as one word for the option parser, safe from its expansions.
pub(super) fn quote(path: &Path, setting: Setting) -> Result<Word> {
    let path = text(path, setting)?;
    if path.contains(|c: char| c.is_control()) || path.contains("${") {
        return Err(Error::config(setting, SettingFault::UnquotablePath));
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
