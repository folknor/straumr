//! `proxy-settings --answer gnome|first|last|none|idle --profiles N --linger-ms
//! N --reads N`: the settings of a GNOME desktop, read again and again through
//! `Resolver::settings`.
//!
//! `gsettings` and `nmcli` are shell scripts of ours, in the one directory of
//! the process's `PATH`. Who has the answer:
//!
//! * `gnome`: `gsettings`, with manual proxies. `nmcli` has nothing to add.
//! * `first`: every one of N active profiles of NetworkManager names a PAC
//!   script, each another, and the first has to win.
//! * `last`: only the last one does.
//! * `none`: N profiles without a proxy.
//! * `idle`: no active profile.
//!
//! No script is fetched: the settings only name it. Every reading is checked.
//!
//! The helpers start no program for their answer, so a reading costs the process
//! starts and what the reader does around them. With `--linger-ms` each closes
//! its output and stays that long, as `sleep`. `overhead_ms_per_start` is what a
//! start takes beyond that, which is where the wait for a helper's end shows.
//! Each notes what it was asked in a file, from which the starts are counted.
//! A question that they do not know, or profiles in another order than they were
//! listed in, fails the run.

use crate::common::Unit;
use crate::common::{Args, Failure, Outcome, Report};
use std::fmt::Write as _;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;
use straumr_bench::figure::field;
use straumr_proxy::{Origin, PacSource, Resolver, Route, SystemSettings, Target, WithCauses};

/// Readings of setup.
const WARMUP: u64 = 5;

/// The one directory of `PATH`, below the scratch one.
use straumr_bench::mount::HELPERS;
/// What the helpers note: a word for each start.
const STARTS: &str = "starts";
/// The kinds of start. `other` is a question that they do not know.
const KINDS: [&str; 5] = ["gsettings", "active", "methods", "profile", "other"];

fn id(n: u64) -> String {
    format!("6ba7b810-9dad-11d1-80b4-{n:012}")
}
fn script_url(n: u64) -> String {
    format!("http://127.0.0.1:9/{}.pac", id(n))
}

/// The helpers' text for one arrangement.
struct Fakes<'a> {
    shell: String,
    sleep: String,
    answer: &'a str,
    /// Active profiles.
    profiles: u64,
    linger: Duration,
    /// Where starts are noted.
    starts: String,
}

impl Fakes<'_> {
    fn frame(&self, body: &str) -> Result<String, Failure> {
        let end = if self.linger.is_zero() {
            String::new()
        } else {
            // `PATH` has nothing but these scripts.
            format!(
                "exec >&- 2>&-\nexec '{}' {:.3}\n",
                self.sleep,
                self.linger.as_secs_f64()
            )
        };
        if self.starts.contains('\'') {
            return Err("the scratch directory has a quote in its name"
                .to_owned()
                .into());
        }
        Ok(format!(
            "#!{}\nnote() {{ printf '%s\\n' \"$1\" >>'{}'; }}\nother() {{ note other; exit 2; }}\n{body}{end}",
            self.shell, self.starts
        ))
    }

    fn gsettings(&self) -> Result<String, Failure> {
        let mode = if self.answer == "gnome" {
            "manual"
        } else {
            "none"
        };
        let port = if self.answer == "gnome" { 3128 } else { 0 };
        self.frame(&format!(
            "[ \"$*\" = 'list-recursively org.gnome.system.proxy' ] || other\n\
             note gsettings\n\
             printf '%s\\n' \"org.gnome.system.proxy autoconfig-url ''\" \
             \"org.gnome.system.proxy ignore-hosts ['localhost', '127.0.0.0/8', '::1']\" \
             \"org.gnome.system.proxy mode '{mode}'\" \
             \"org.gnome.system.proxy use-same-proxy true\" \
             \"org.gnome.system.proxy.ftp host ''\" \
             \"org.gnome.system.proxy.ftp port 0\" \
             \"org.gnome.system.proxy.http authentication-password ''\" \
             \"org.gnome.system.proxy.http authentication-user ''\" \
             \"org.gnome.system.proxy.http enabled false\" \
             \"org.gnome.system.proxy.http host '127.0.0.1'\" \
             \"org.gnome.system.proxy.http port {port}\" \
             \"org.gnome.system.proxy.http use-authentication false\" \
             \"org.gnome.system.proxy.https host ''\" \
             \"org.gnome.system.proxy.https port 0\" \
             \"org.gnome.system.proxy.socks host ''\" \
             \"org.gnome.system.proxy.socks port 0\"\n"
        ))
    }

    /// Answers for one profile or for several at once, with the fields asked
    /// for, a blank line between two profiles and the colons of values escaped,
    /// as the real one does.
    fn nmcli(&self) -> Result<String, Failure> {
        let mut ids = String::new();
        for n in 1..=self.profiles {
            write!(ids, " {}", id(n)).map_err(|e| e.to_string())?;
        }
        let eligible = match self.answer {
            "first" => "*".to_owned(),
            "last" => id(self.profiles),
            "gnome" | "none" | "idle" => "-".to_owned(),
            _ => return Err("unknown settings answer".into()),
        };
        self.frame(&format!(
            "ids='{ids}'\n\
             [ \"$1 $3 $4\" = '-g connection show' ] || other\n\
             fields=$2\n\
             shift 4\n\
             if [ \"$fields $*\" = 'UUID --active' ]; then\n\
             note active\n\
             for id in $ids; do printf '%s\\n' \"$id\"; done\n\
             else\n\
             case $fields in\n\
             proxy.method) ;;\n\
             proxy.method,proxy.pac-url,proxy.pac-script) ;;\n\
             *) other ;;\n\
             esac\n\
             asked= separate=\n\
             while [ $# -gt 0 ]; do\n\
             [ \"$1\" = uuid ] || other\n\
             id=$2\n\
             shift 2\n\
             asked=\"$asked $id\"\n\
             case $id in {eligible}) method=auto url=\"http\\\\://127.0.0.1\\\\:9/$id.pac\" ;; *) method=none url= ;; esac\n\
             printf %s \"$separate\"\n\
             separate='\n'\n\
             case $fields in\n\
             proxy.method) printf '%s\\n' \"$method\" ;;\n\
             *) printf '%s\\n%s\\n\\n' \"$method\" \"$url\" ;;\n\
             esac\n\
             done\n\
             case \"$ids \" in *\"$asked \"*) ;; *) other ;; esac\n\
             if [ \"$asked\" = \"$ids\" ] && [ \"$fields\" = proxy.method ]; then note methods; else note profile; fi\n\
             fi\n"
        ))
    }
}

fn install(dir: &Path, name: &str, text: &str) -> Outcome {
    let path = dir.join(name);
    straumr_bench::scratch::write_new(&path, text.as_bytes())
        .and_then(|()| std::fs::set_permissions(&path, PermissionsExt::from_mode(0o700)))
        .map_err(|e| format!("{}: {e}", path.display()).into())
}

/// How often each kind of start was noted.
fn starts(path: &str) -> Result<[u64; 5], Failure> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let mut counts = [0; 5];
    for word in text.lines() {
        let kind = KINDS.iter().position(|kind| *kind == word);
        counts[kind.ok_or_else(|| format!("a helper noted {word:?}"))?] += 1;
    }
    Ok(counts)
}

/// What every reading has to say.
fn is_expected(answer: &str, profiles: u64, target: &Target, read: &SystemSettings) -> bool {
    let Ok(rules) = read.rules() else {
        return false;
    };
    let winner = match answer {
        "first" => 1,
        "last" => profiles,
        "gnome" | "none" | "idle" => {
            let routes = read.manual(target);
            let proxied = routes.is_ok_and(|routes| matches!(routes[..], [Route::Proxy(_)]));
            return rules.origin == Origin::Gnome
                && !rules.uses_pac()
                && proxied == (answer == "gnome");
        }
        _ => return false,
    };
    rules.origin == Origin::NetworkManager
        && !rules.auto_detect()
        && matches!(&rules.pac, Some(PacSource::Location(url)) if **url == script_url(winner))
}

pub fn run(
    args: &mut Args,
    report: &mut Report,
    setup: straumr_bench::window::Setup,
) -> straumr_bench::window::Completed {
    let answer = args.string("answer")?;
    let profiles = args.u64("profiles")?;
    let linger = args.u64("linger-ms")?;
    let reads = args.u64("reads")?;

    let scratch = args.mounted()?;

    let shell = args.string("helper-shell")?;
    let sleep = args.string("helper-sleep")?;
    args.finish()?;
    let dir = scratch.join(HELPERS);
    let log = scratch.join(STARTS);
    straumr_bench::scratch::write_new(&log, b"").map_err(|e| format!("{}: {e}", log.display()))?;
    let noted = log
        .to_str()
        .ok_or("non-Unicode helper log path")?
        .to_owned();
    let fakes = Fakes {
        shell,
        sleep,
        answer: &answer,
        profiles: if answer == "idle" { 0 } else { profiles },
        linger: Duration::from_millis(linger),
        starts: noted.clone(),
    };
    install(&dir, "gsettings", &fakes.gsettings()?)?;
    install(&dir, "nmcli", &fakes.nmcli()?)?;
    let empty = scratch.join("home").display().to_string();
    let resolver = Resolver::builder()
        .environment([
            ("XDG_CURRENT_DESKTOP", "GNOME"),
            ("XDG_CONFIG_DIRS", &*empty),
            ("XDG_CONFIG_HOME", &*empty),
        ])
        .refresh(straumr_base::time::Timeout::After(Duration::ZERO))
        .build();
    let target = Target::parse("http://far.example/").map_err(|e| e.to_string())?;
    let read = || -> Outcome {
        let straumr_proxy::SettingsSnapshot::Present(settings) = resolver
            .settings()
            .map_err(|e| format!("reading the settings: {}", WithCauses(&e)))?
        else {
            return Err("there are no settings".to_owned().into());
        };
        if !is_expected(&answer, profiles, &target, &settings) {
            return Err(format!("other settings than arranged: {settings:?}").into());
        }
        Ok(())
    };
    // One will do where most of it is waiting.
    for _ in 0..if linger == 0 { WARMUP } else { 1 } {
        read()?;
    }
    let before = starts(&noted)?;

    let measuring = setup.open();
    for _ in 0..reads {
        read()?;
    }
    let measured = measuring.close();
    let window = measured.duration();

    let after = starts(&noted)?;
    let finished = measured.finish(report);
    let mut all = 0;
    for (kind, (after, before)) in KINDS.iter().zip(after.iter().zip(before)) {
        let count = after - before;
        all += count;
        report.number(
            &format!("starts_{kind}"),
            crate::common::Origin::Observed,
            Unit::Count,
            count,
        );
    }
    if after[KINDS.len() - 1] > 0 {
        return Err("a helper was asked something that it does not know"
            .to_owned()
            .into());
    }
    if all < reads {
        return Err(format!("{reads} readings with {all} starts").into());
    }
    report.describe(field::ANSWER, answer);
    report.measure(field::PROFILES, profiles);
    report.measure(field::LINGER_MS, linger);
    report.measure(field::READS, reads);
    report.measure(field::STARTS, all);
    let per = |n: f64, of: u64| n / of as f64;
    report.measure(field::STARTS_PER_READ, per(all as f64, reads));
    let ms = window.as_secs_f64() * 1e3;
    report.measure(field::MS_PER_READ, per(ms, reads));
    report.measure(
        field::OVERHEAD_MS_PER_START,
        per(ms - (linger * all) as f64, all),
    );
    Ok(finished)
}
