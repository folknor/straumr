//! What `ssh` says about the login, among all that comes over its standard error.
//!
//! Others write there too: the `ssh` of a jump host, a `ProxyCommand`, the server
//! with its banner and its questions, and after the login the remote command. So
//! no sentence counts for its wording. `LogVerbose` makes `ssh` put the place in its
//! source and its process ID before what it says there, and every verdict needs a line
//! with the process ID of the `ssh` that was started here. Once `ssh` was seen to say
//! that the login succeeded there is none, so a remote command that runs an `ssh` of
//! its own cannot be mistaken for this one.
//!
//! Where that mark is missing there is no verdict, only a connection that failed:
//! Older clients (see `SshConfig`) omit the ID, a script that runs `ssh` as a child has
//! another one, and `ssh` cuts the mark off after 127 bytes. Since 10.0 the program's
//! path is in it, and a long one can use them up. (A version in this file says since when
//! the log has a form. Those that are required are at `SshConfig`.)
//!
//! An own log file with `-E` would keep the texts apart as well. But OpenSSH closes
//! every descriptor it inherits, so it takes a path that `ssh` can open too. That
//! needs a place to write, a file there can be filled by the server, and on Windows
//! nobody can read it while `ssh` runs.

use crate::HostKeyPolicy;
use crate::limits::LINE_MAX;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum ConfigSource {
    Isolated,
    Files,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Marking {
    Enabled,
    Disabled,
}

enum Marks {
    Disabled,
    Unseen(crate::process::ProcessId),
    Seen(crate::process::ProcessId),
}
use crate::options::RejectedOption;

/// The functions of OpenSSH that are made to mark what they say, and their files.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Place {
    Verify,
    UserAuth,
    Login,
    Fatal,
    Weak,
    Check,
}

impl Place {
    fn origin(self) -> (&'static str, &'static str) {
        match self {
            Self::Verify => ("sshconnect2.c", "verify_host_key_callback"),
            Self::UserAuth => ("sshconnect2.c", "userauth"),
            Self::Login => ("sshconnect2.c", "ssh_userauth2"),
            Self::Fatal => ("packet.c", "sshpkt_vfatal"),
            Self::Weak => ("sshconnect.c", "warn_nonpq_kex"),
            Self::Check => ("sshconnect.c", "check_host_key"),
        }
    }

    fn selected(keys: HostKeyPolicy) -> impl Iterator<Item = Self> {
        [
            Self::Verify,
            Self::UserAuth,
            Self::Login,
            Self::Fatal,
            Self::Weak,
            Self::Check,
        ]
        .into_iter()
        .filter(move |place| keys == HostKeyPolicy::AcceptNew || *place != Self::Check)
    }
}

/// The value of `LogVerbose` that [`Login`] needs. `ssh` takes only the first one it
/// is given, so it is a single list.
///
/// The file is left out, since a compiler can put a long path there, which `ssh`
/// cuts.
pub(crate) fn log_verbose(keys: HostKeyPolicy) -> String {
    Place::selected(keys)
        .map(|place| format!("*:{}():*", place.origin().1))
        .collect::<Vec<_>>()
        .join(",")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// `ssh` refused the server's host key.
    HostKey,
    /// The login failed.
    Denied,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    LoggingIn,
    LoggedIn,
    Refused(Verdict),
}

/// Evidence available for attributing login diagnostics to the launched SSH process.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum LoginMarks {
    /// A percent sign in the resolved program path precludes safe marking.
    Disabled,
    /// No matching line yet. Even a current client can fail before emitting one.
    Unseen,
    /// At least one recognised line bore the expected process ID.
    Seen,
}

/// A reason a diagnostic line could not establish an SSH verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoginGap {
    /// A line exceeded the parser's length bound.
    Overlong,
    /// A complete line within the bound was not UTF-8.
    InvalidText,
    /// A line lacked a recognized source and process mark.
    Unrecognized,
    /// Collection stopped in the middle of a line.
    Unfinished,
}

/// Reasons encountered while reading shared stderr.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LoginEvidence(u8);
impl LoginEvidence {
    fn record(&mut self, gap: LoginGap) {
        self.0 |= 1 << gap as u8;
    }
    /// Was this reason encountered?
    pub fn contains(self, gap: LoginGap) -> bool {
        self.0 & (1 << gap as u8) != 0
    }
}

#[derive(Debug, Clone)]
pub(crate) struct LoginReport {
    pub(crate) marks: LoginMarks,
    pub(crate) evidence: LoginEvidence,
    pub(crate) hint: Option<RejectedOption>,
    pub(crate) verdict: Option<Verdict>,
}

/// Reads standard error of `ssh` as it comes, a line at a time, whatever part of it
/// is kept for the caller.
pub(crate) struct Login {
    /// Without it nothing is evidence.
    marks: Marks,
    evidence: LoginEvidence,
    pub(crate) hint: Option<RejectedOption>,
    config: ConfigSource,
    phase: Phase,
    /// The beginning of a line.
    pending: Vec<u8>,
    /// Whether what came before `pending` in its line was too long.
    overlong: bool,
    /// Whom the last line said to have refused more attempts.
    refused_by: Option<String>,
    keys: HostKeyPolicy,
    new_host_key: Notice,
    weak_key_exchange: Notice,
}

pub(crate) enum LoginEvent {
    NewHostKey,
    WeakKeyExchange,
}

/// Something that `ssh` says and that is told as an event, once.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Notice {
    Awaited,
    Seen,
    Told,
}

impl Notice {
    fn see(&mut self) {
        if *self == Self::Awaited {
            *self = Self::Seen;
        }
    }

    fn take(&mut self) -> bool {
        let seen = *self == Self::Seen;
        if seen {
            *self = Self::Told;
        }
        seen
    }
}

pub(crate) struct Plan {
    pub(crate) keys: HostKeyPolicy,
    pub(crate) marking: Marking,
    pub(crate) config: ConfigSource,
}

impl Plan {
    pub(crate) fn bind(self, pid: crate::process::ProcessId) -> Login {
        Login {
            evidence: LoginEvidence::default(),
            marks: match self.marking {
                Marking::Enabled => Marks::Unseen(pid),
                Marking::Disabled => Marks::Disabled,
            },
            hint: None,
            config: self.config,
            keys: self.keys,
            phase: Phase::LoggingIn,
            pending: Vec::new(),
            overlong: false,
            refused_by: None,
            new_host_key: Notice::Awaited,
            weak_key_exchange: Notice::Awaited,
        }
    }

    pub(crate) fn marked(keys: HostKeyPolicy) -> Self {
        Self {
            keys,
            config: ConfigSource::Isolated,
            marking: Marking::Enabled,
        }
    }
}

/// Replay marked stderr through the same reader as an isolated connection.
/// Used by the workspace conformance tests.
#[doc(hidden)]
pub fn read_login<'a>(
    pid: u32,
    keys: HostKeyPolicy,
    parts: impl IntoIterator<Item = &'a [u8]>,
) -> (LoginMarks, Option<crate::ErrorKind>) {
    let mut login = Plan::marked(keys).bind(crate::process::ProcessId(pid));
    for part in parts {
        drop(login.read(part));
    }
    let kind = login.verdict().map(|verdict| match verdict {
        Verdict::HostKey => crate::ErrorKind::HostKey,
        Verdict::Denied => crate::ErrorKind::Authentication,
    });
    (login.marks(), kind)
}

impl Login {
    pub(crate) fn marks(&self) -> LoginMarks {
        match self.marks {
            Marks::Disabled => LoginMarks::Disabled,
            Marks::Unseen(_) => LoginMarks::Unseen,
            Marks::Seen(_) => LoginMarks::Seen,
        }
    }

    pub(crate) fn evidence(&self) -> LoginEvidence {
        let mut evidence = self.evidence;
        if self.overlong || !self.pending.is_empty() {
            evidence.record(LoginGap::Unfinished);
        }
        evidence
    }

    pub(crate) fn report(&self) -> LoginReport {
        LoginReport {
            marks: self.marks(),
            evidence: self.evidence(),
            hint: self.hint,
            verdict: self.verdict(),
        }
    }

    pub(crate) fn verdict(&self) -> Option<Verdict> {
        match self.phase {
            Phase::Refused(verdict) => Some(verdict),
            Phase::LoggingIn | Phase::LoggedIn => None,
        }
    }

    /// Take each event at most once, even across successive reads.
    pub(crate) fn take_events(&mut self) -> [Option<LoginEvent>; 2] {
        [
            self.new_host_key.take().then_some(LoginEvent::NewHostKey),
            self.weak_key_exchange
                .take()
                .then_some(LoginEvent::WeakKeyExchange),
        ]
    }

    /// The beginning of a line whose end has not come.
    pub(crate) fn pending(&self) -> &[u8] {
        &self.pending
    }

    /// Take what was read, and return what of it is worth showing: whole lines,
    /// without the marks and without what `ssh` says only because of them.
    pub(crate) fn read(&mut self, bytes: &[u8]) -> Vec<u8> {
        let mut shown = Vec::with_capacity(bytes.len());
        for part in bytes.split_inclusive(|&byte| byte == b'\n') {
            self.pending.extend_from_slice(part);
            if part.ends_with(b"\n") {
                let mut line = std::mem::take(&mut self.pending);
                if std::mem::take(&mut self.overlong) || line.len() > LINE_MAX {
                    self.evidence.record(LoginGap::Overlong);
                    self.refused_by = None;
                    shown.extend_from_slice(&line);
                } else {
                    self.read_line(&line, &mut shown);
                }
                line.clear();
                self.pending = line;
            } else if self.pending.len() > LINE_MAX {
                self.evidence.record(LoginGap::Overlong);
                self.overlong = true;
                shown.append(&mut self.pending);
            }
        }
        shown
    }

    fn read_line(&mut self, line: &[u8], shown: &mut Vec<u8>) {
        let refused_by = self.refused_by.take();
        let text = std::str::from_utf8(line).unwrap_or_else(|_| {
            self.evidence.record(LoginGap::InvalidText);
            ""
        });
        let content = text.trim_end_matches(['\r', '\n']);
        let marked = match self.marks {
            Marks::Disabled => None,
            Marks::Unseen(pid) | Marks::Seen(pid) => {
                Said::parse(content, pid, self.keys).map(|said| (pid, said))
            }
        };
        let Some((pid, said)) = marked else {
            self.evidence.record(LoginGap::Unrecognized);
            // Option parsing precedes login and has no PID mark. Never use
            // this text for a verdict or to infer the installed version.
            if self.phase == Phase::LoggingIn && self.hint.is_none() {
                let diagnostic = content
                    .strip_prefix("command-line: line 0: ")
                    .or_else(|| content.strip_prefix("command-line: "))
                    .unwrap_or(content);
                if let Some(option) = diagnostic.strip_prefix("Bad configuration option: ") {
                    self.hint = RejectedOption::hint(option, self.config);
                }
            }
            if self.phase == Phase::LoggingIn && is_cut_success(content) {
                self.phase = Phase::LoggedIn;
            }
            self.refused_by = too_many_attempts(content).map(str::to_owned);
            shown.extend_from_slice(line);
            return;
        };
        self.marks = Marks::Seen(pid);
        let logged_in =
            said.function == Place::Login && said.message.starts_with("Authenticated to ");
        if said.debug || logged_in {
            if logged_in && self.phase == Phase::LoggingIn {
                self.phase = Phase::LoggedIn;
            }
            return;
        }
        if self.phase == Phase::LoggingIn {
            if said.function == Place::Weak {
                // Whatever the words. They are said only because of the mark, and in front of
                // the reason of a failure they would look like it.
                self.weak_key_exchange.see();
                return;
            }
            self.judge(&said, refused_by.as_deref());
        }
        shown.extend_from_slice(said.message.as_bytes());
        shown.extend_from_slice(&line[content.len()..]);
    }

    fn judge(&mut self, said: &Said<'_>, refused_by: Option<&str>) {
        let verdict = match said.function {
            Place::Verify => Verdict::HostKey,
            // The methods behind it are the server's text.
            Place::UserAuth if said.message.contains(": Permission denied (") => Verdict::Denied,
            // The two lines are about the same peer, and nothing of `ssh` comes
            // between them. An `ssh` for a jump host that is refused like this ends,
            // and then this one says that its connection was closed.
            Place::Fatal
                if refused_by.is_some()
                    && said.message.strip_prefix("Disconnected from ") == refused_by =>
            {
                Verdict::Denied
            }
            Place::Check => {
                if said.message.starts_with("Warning: Permanently added '")
                    && said.message.ends_with("to the list of known hosts.")
                {
                    self.new_host_key.see();
                }
                return;
            }
            Place::UserAuth | Place::Fatal | Place::Login | Place::Weak => return,
        };
        self.phase = Phase::Refused(verdict);
    }
}

/// The peer in the line that says that a server wants no more attempts, as `sshd`
/// does when an agent has many keys. That line cannot be marked without a lot of
/// others from the same function, but the one that follows it is.
fn too_many_attempts(line: &str) -> Option<&str> {
    line.strip_prefix("Received disconnect from ")?
        .strip_suffix(":2: Too many authentication failures")
}

/// Whether the login succeeded, in a line whose mark is cut off before the ID. A mark
/// for the end of the connection is shorter and can still be whole, so without this
/// it could count as a refusal. If another `ssh` wrote the line, all that is lost is a
/// verdict.
fn is_cut_success(line: &str) -> bool {
    line.split_once(&format!(":{}():", Place::Login.origin().1))
        .is_some_and(|(_, rest)| rest.contains(": Authenticated to ") && first_id(rest).is_none())
}

/// The ID that ends a mark, with what is before and behind it.
fn first_id(rest: &str) -> Option<(&str, &str, &str)> {
    rest.match_indices("pid=").find_map(|(at, name)| {
        let (id, message) = rest[at + name.len()..].split_once("): ")?;
        id.bytes()
            .all(|b| b.is_ascii_digit())
            .then_some((&rest[..at], id, message))
    })
}

/// A line that the `ssh` started here has marked.
struct Said<'a> {
    function: Place,
    debug: bool,
    message: &'a str,
}

impl<'a> Said<'a> {
    /// OpenSSH log.c sshlogv: `file:function():line (pid=1): `, since 10.0 with
    /// `bin=program, ` in front of the ID, and do_log puts the level before that if it
    /// is one for debugging.
    fn parse(line: &'a str, pid: crate::process::ProcessId, keys: HostKeyPolicy) -> Option<Self> {
        let marked = ["debug1: ", "debug2: ", "debug3: "]
            .iter()
            .find_map(|level| line.strip_prefix(level));
        let (place, rest) = marked.unwrap_or(line).split_once("():")?;
        let (file, function) = place.rsplit_once(':')?;
        let function = Place::selected(keys).find(|place| place.origin().1 == function)?;
        let expected = function.origin().0;
        // The compiler for Windows can put a path there.
        let known = if cfg!(windows) {
            !file.is_empty() && !file.contains(char::is_whitespace)
        } else {
            file == expected
        };
        let (number, rest) = rest.split_once(" (")?;
        if !known || number.is_empty() || !number.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        // The first ID ends the mark, whose ever it is.
        let (program, id, message) = first_id(rest)?;
        // Behind a mark that was cut off, it is that of another line.
        let whole = program.is_empty()
            || program.starts_with("bin=") && program.ends_with(", ") && !program.contains("():");
        (whole && id == pid.0.to_string()).then_some(Self {
            function,
            debug: marked.is_some(),
            message,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PID: u32 = 4711;
    const TOO_MANY: &str =
        "Received disconnect from 10.0.0.1 port 22:2: Too many authentication failures\r\n";

    #[test]
    fn unmarked_option_hints_are_never_verdicts() {
        for (option, hint, version) in [
            ("permitremoteopen", RejectedOption::PermitRemoteOpen, (8, 5)),
            ("stdinnull", RejectedOption::StdinNull, (8, 7)),
            ("LogVerbose", RejectedOption::LogVerbose, (8, 5)),
        ] {
            let mut reader = Plan {
                keys: HostKeyPolicy::Strict,
                config: ConfigSource::Files,
                marking: Marking::Disabled,
            }
            .bind(crate::process::ProcessId(PID));

            let text = format!("command-line: line 0: Bad configuration option: {option}");
            for byte in text.as_bytes() {
                reader.read(&[*byte]);
            }
            assert_eq!(reader.hint, None);
            reader.read(b"\r\n");
            assert_eq!(reader.hint, Some(hint));
            assert_eq!(hint.required_version(), version);
            reader
                .read(format!("{}Host key verification failed.\n", marks(KEY, PID)[0]).as_bytes());
            assert_eq!(reader.marks(), LoginMarks::Disabled);
            assert_eq!(reader.verdict(), None);
        }
        let mut reader = login();
        reader.read(b"Bad configuration option: stdinnull\n");
        assert_eq!(reader.hint, None);
        assert_eq!(reader.marks(), LoginMarks::Unseen);
        reader.read(format!("{}Authenticated to h\n", marks(SUCCESS, PID)[0]).as_bytes());
        reader.read(b"Bad configuration option: permitremoteopen\n");
        assert_eq!(reader.marks(), LoginMarks::Seen);
        assert_eq!(reader.hint, None);
    }

    #[test]
    fn skipped_lines_and_pending_marks_are_evidence_only() {
        for chunk in [1, 3, 127, LINE_MAX] {
            let mut parser = login();
            let mut text = vec![b'x'; LINE_MAX + 1];
            text.extend_from_slice(b"\n\xff\nunknown\n");
            text.extend_from_slice(
                format!("{}Host key verification failed.", marks(KEY, PID)[0]).as_bytes(),
            );
            for part in text.chunks(chunk) {
                parser.read(part);
            }
            for gap in [
                LoginGap::Overlong,
                LoginGap::InvalidText,
                LoginGap::Unrecognized,
                LoginGap::Unfinished,
            ] {
                assert!(parser.evidence().contains(gap));
            }
            assert_eq!(parser.verdict(), None);
            parser.read(b"\n");
            assert!(!parser.evidence().contains(LoginGap::Unfinished));
            assert_eq!(parser.verdict(), Some(Verdict::HostKey));
        }
    }

    fn login() -> Login {
        crate::login::Plan::marked(crate::HostKeyPolicy::AcceptNew)
            .bind(crate::process::ProcessId(PID))
    }

    /// As OpenSSH 8.7 and as 10.0 mark it.
    fn marks(place: &str, pid: u32) -> [String; 2] {
        [
            format!("{place}:104 (pid={pid}): "),
            format!("{place}:104 (bin=/a (b)/ssh, pid={pid}): "),
        ]
    }

    fn verdict(text: &str) -> Option<Verdict> {
        let mut login = login();
        login.read(text.as_bytes());
        login.verdict()
    }

    const KEY: &str = "sshconnect2.c:verify_host_key_callback()";
    const DENIAL: &str = "sshconnect2.c:userauth()";
    const SUCCESS: &str = "sshconnect2.c:ssh_userauth2()";
    const END: &str = "packet.c:sshpkt_vfatal()";
    const NEW_KEY: &str = "sshconnect.c:check_host_key()";

    fn refusals() -> Vec<(&'static str, String, Verdict)> {
        let mut all = Vec::new();
        for (place, message, verdict) in [
            (KEY, "Host key verification failed.", Verdict::HostKey),
            (
                KEY,
                "Bad server host key: Invalid key length",
                Verdict::HostKey,
            ),
            (
                KEY,
                "Server host key ssh-rsa not in HostKeyAlgorithms",
                Verdict::HostKey,
            ),
            (
                DENIAL,
                "a: b@h: Permission denied (publickey).",
                Verdict::Denied,
            ),
            (
                DENIAL,
                "u@h: Permission denied (publickey,cut-o",
                Verdict::Denied,
            ),
        ] {
            all.push((place, format!("{message}\r\n"), verdict));
        }
        all
    }

    #[test]
    fn a_marked_refusal_is_told_and_shown_without_the_mark() {
        for (place, message, expected) in refusals() {
            for mark in marks(place, PID) {
                let text = format!("before\n{mark}{message}after");
                // However it is cut up.
                for size in [1, 7, text.len()] {
                    let mut login = login();
                    let mut shown = Vec::new();
                    for part in text.as_bytes().chunks(size) {
                        shown.extend(login.read(part));
                    }
                    shown.extend_from_slice(login.pending());
                    assert_eq!(login.verdict(), Some(expected), "{text}");
                    assert_eq!(
                        String::from_utf8(shown).unwrap(),
                        format!("before\n{message}after")
                    );
                }
            }
        }
    }

    #[test]
    fn what_others_say_is_no_verdict() {
        for (place, message, _) in refusals() {
            let mut others = vec![
                message.clone(),
                // OpenSSH 8.5, and a mark that was cut.
                format!("{place}:104: {message}"),
                format!("{place}:104 (bin=/a/very/long/path/to/ssh: {message}"),
                format!("{place}:104 (bin=/ssh, pid=47: {message}"),
                format!("{place}:104 (x, pid={PID}): {message}"),
                format!("{place}:x (pid={PID}): {message}"),
                format!("sshconnect2.c:other():104 (pid={PID}): {message}"),
            ];
            // Another `ssh`, and another text in front of the mark or behind it.
            for pid in [471, 14711, 47111] {
                others.extend(marks(place, pid).map(|mark| format!("{mark}{message}")));
            }
            for mark in marks(place, PID) {
                others.push(format!("connecting {mark}{message}"));
                // Glued to the line of another `ssh`, and to one that was cut.
                let end = message.trim_end();
                others.push(format!("{}{end}{mark}{message}", marks(place, 42)[1]));
                others.push(format!("{place}:104 (bin=/long: {end}{mark}{message}"));
                others.push(format!("{}{mark}{message}", "x".repeat(LINE_MAX)));
                others.push(format!("{mark}{}{message}", "x".repeat(LINE_MAX)));
            }
            for text in others {
                let mut login = login();
                assert_eq!(login.read(text.as_bytes()), text.as_bytes());
                assert_eq!(login.verdict(), None, "{text}");
            }
        }
        // Said in the right place, but about something else.
        let debug = format!("debug2: {}we did not send a packet", marks(DENIAL, PID)[0]);
        assert_eq!(verdict(&format!("{debug}\r\n")), None);
        // A line with an unrelated PID is never evidence.
        let mut unknown = crate::login::Plan::marked(crate::HostKeyPolicy::AcceptNew)
            .bind(crate::process::ProcessId(PID));
        unknown.read(format!("{}Host key verification failed.\n", marks(KEY, 0)[0]).as_bytes());
        assert_eq!(unknown.verdict(), None);
    }

    #[test]
    fn nothing_is_about_the_login_after_it() {
        for (place, message, _) in refusals() {
            for (success, refusal) in marks(SUCCESS, PID).iter().zip(marks(place, PID)) {
                let text = format!(
                    "{success}Authenticated to h ([::1]:22) using \"none\".\r\n{refusal}{message}"
                );
                let mut login = login();
                assert_eq!(login.read(text.as_bytes()), message.as_bytes());
                assert_eq!(login.verdict(), None, "{text}");
            }
        }
        let [success, _] = marks(SUCCESS, PID);
        let [end, _] = marks(END, PID);
        let text = format!(
            "{success}Authenticated to h (via proxy).\r\n{TOO_MANY}\
             {end}Disconnected from 10.0.0.1 port 22\r\n"
        );
        assert_eq!(verdict(&text), None);
        // Nor where only the longer mark for the success is cut off.
        let ended = format!("{TOO_MANY}{end}Disconnected from 10.0.0.1 port 22\r\n");
        let cut = format!("{SUCCESS}:104 (bin=/long/ssh, pid=47: Authenticated to h.\r\n");
        assert_eq!(verdict(&format!("{cut}{ended}")), None);
        let other = format!("{}Authenticated to h.\r\n", marks(SUCCESS, 1)[1]);
        assert_eq!(verdict(&format!("{other}{ended}")), Some(Verdict::Denied));
        // And what was decided stays.
        let [key, _] = marks(KEY, PID);
        let text = format!(
            "{key}Host key verification failed.\r\n{success}Authenticated to h.\r\n\
             {}u@h: Permission denied (x).\r\n",
            marks(DENIAL, PID)[0]
        );
        assert_eq!(verdict(&text), Some(Verdict::HostKey));
    }

    #[test]
    fn too_many_attempts_need_the_end_of_the_same_connection() {
        for end in marks(END, PID) {
            let ended = format!("{end}Disconnected from 10.0.0.1 port 22\r\n");
            assert_eq!(
                verdict(&format!("{TOO_MANY}{ended}")),
                Some(Verdict::Denied)
            );
            for text in [
                TOO_MANY.to_owned(),
                ended.clone(),
                format!("{TOO_MANY}between\r\n{ended}"),
                format!("{TOO_MANY}{end}Disconnected from 10.0.0.2 port 22\r\n"),
                // As when the `ssh` for the jump host was refused.
                format!("{TOO_MANY}{end}Connection closed by UNKNOWN port 65535\r\n"),
                format!("{}{ended}", TOO_MANY.replace(":2:", ":11:")),
            ] {
                assert_eq!(verdict(&text), None, "{text}");
            }
        }
    }

    #[test]
    fn a_new_host_key_is_noticed_once() {
        let added = "Warning: Permanently added 'h' (ED25519) to the list of known hosts.\r\n";
        for mark in marks(NEW_KEY, PID) {
            let mut login = login();
            login.read(format!("{mark}{added}").as_bytes());
            assert_eq!(login.verdict(), None);
            assert!(login.new_host_key.take());
            assert!(!login.new_host_key.take());
            login.read(format!("{mark}{added}").as_bytes());
            assert!(!login.new_host_key.take());
            let mut unasked = crate::login::Plan::marked(crate::HostKeyPolicy::Strict)
                .bind(crate::process::ProcessId(PID));

            let line = format!("{mark}{added}");
            assert_eq!(unasked.read(line.as_bytes()), line.as_bytes());
            assert_eq!(unasked.marks(), LoginMarks::Unseen);
            assert!(!unasked.new_host_key.take());
        }
        for other in [
            added.to_owned(),
            format!("{}{added}", marks(NEW_KEY, 1)[0]),
            format!("{}{added}", marks(DENIAL, PID)[0]),
            format!(
                "{}Host 'h' is known and matches the key.\n",
                marks(NEW_KEY, PID)[0]
            ),
        ] {
            let mut login = login();
            login.read(other.as_bytes());
            assert!(!login.new_host_key.take(), "{other}");
        }
    }

    const WEAK_KEX: &str = "sshconnect.c:warn_nonpq_kex()";

    #[test]
    fn a_warning_of_the_key_exchange_is_noticed_once_and_not_shown() {
        let warning = "** WARNING: connection is not using a post-quantum key exchange algorithm.";
        for [weak, new, success] in [0, 1]
            .map(|form| [WEAK_KEX, NEW_KEY, SUCCESS].map(|place| marks(place, PID)[form].clone()))
        {
            let lines = format!("{weak}{warning}\r\n{weak}** Other words.\r\n");
            let mut reader = login();
            // Both notices in one read.
            let added = "Warning: Permanently added 'h' (ED25519) to the list of known hosts.\r\n";
            let shown = reader.read(format!("{new}{added}{lines}after\n").as_bytes());
            assert_eq!(String::from_utf8(shown).unwrap(), format!("{added}after\n"));
            assert!(reader.new_host_key.take());
            assert!(reader.weak_key_exchange.take());
            assert_eq!(reader.read(lines.as_bytes()), b"");
            assert!(!reader.new_host_key.take());
            assert!(!reader.weak_key_exchange.take());
            assert_eq!(reader.verdict(), None);

            // Nobody else's, and nothing after the login.
            for other in [
                format!("{warning}\r\n"),
                format!("{}{warning}\r\n", marks(WEAK_KEX, 1)[1]),
                format!("{}{warning}\r\n", marks(NEW_KEY, PID)[1]),
                format!("debug1: {weak}{warning}\r\nafter\r\n"),
                format!("{success}Authenticated to h.\r\n{lines}"),
            ] {
                let mut reader = login();
                assert!(!reader.read(other.as_bytes()).is_empty());
                assert!(!reader.weak_key_exchange.take(), "{other}");
            }
        }
    }

    /// OpenSSH 10.7 writes four bytes for one that it escapes, of up to 1023.
    #[test]
    fn a_line_of_the_longest_size_is_read() {
        let [mark, _] = marks(DENIAL, PID);
        let name = "\\303\\251".repeat(450);
        let line = format!("{mark}{name}@h: Permission denied (x).\r\n");
        assert!(line.len() > 3600);
        assert_eq!(verdict(&line), Some(Verdict::Denied));
        let refusal = |length: usize| {
            let end = ": Permission denied (x).\r\n";
            let room = length - mark.len() - end.len();
            let line = format!(
                "{mark}{}{}{end}",
                "\\303".repeat(room / 4),
                "u".repeat(room % 4)
            );
            assert_eq!(line.len(), length);
            line
        };
        for (length, expected) in [(LINE_MAX, Some(Verdict::Denied)), (LINE_MAX + 1, None)] {
            let line = refusal(length);
            for size in [1, crate::limits::STDERR_BUFFER, length] {
                let mut login = login();
                let mut shown = Vec::new();
                for part in line.as_bytes().chunks(size) {
                    shown.extend(login.read(part));
                }
                assert_eq!(login.verdict(), expected, "{length} in pieces of {size}");
                assert_eq!(shown.starts_with(mark.as_bytes()), expected.is_none());
                login.read(refusal(200).as_bytes());
                assert_eq!(login.verdict(), Some(Verdict::Denied));
            }
        }
    }

    /// What `ssh` says only because it was asked for marks is not shown.
    #[test]
    fn debugging_is_dropped_and_a_long_line_is_not() {
        let [mark, _] = marks(DENIAL, PID);
        let long = "x".repeat(3 * LINE_MAX);
        let text = format!("debug2: {mark}we sent a packet\r\ndebug2: other\r\n{long}\n");
        let mut login = login();
        let shown = login.read(text.as_bytes());
        assert_eq!(
            String::from_utf8(shown).unwrap(),
            format!("debug2: other\r\n{long}\n")
        );
        for _ in 0..3 {
            login.read(long.as_bytes());
            assert!(login.pending().len() <= LINE_MAX);
        }
        // The end of such a line is not a line.
        let end = format!("{mark}u@h: Permission denied (x).\r\n");
        assert_eq!(login.read(end.as_bytes()), end.as_bytes());
        assert_eq!(login.verdict(), None);
        login.read(end.as_bytes());
        assert_eq!(login.verdict(), Some(Verdict::Denied));
    }

    #[test]
    fn every_selected_place_accepts_only_the_bound_process() {
        for keys in [HostKeyPolicy::Strict, HostKeyPolicy::AcceptNew] {
            for place in Place::selected(keys) {
                let (source, function) = place.origin();
                let label = format!("{source}:{function}()");
                for mark in marks(&label, PID) {
                    let line = format!("{mark}test");
                    assert!(
                        Said::parse(&line, crate::process::ProcessId(PID), keys)
                            .unwrap()
                            .function
                            == place
                    );
                    assert!(Said::parse(&line, crate::process::ProcessId(PID + 1), keys).is_none());
                }
            }
        }
    }

    #[test]
    fn the_option_is_one_list() {
        assert_eq!(
            log_verbose(HostKeyPolicy::Strict),
            "*:verify_host_key_callback():*,*:userauth():*,*:ssh_userauth2():*,\
             *:sshpkt_vfatal():*,*:warn_nonpq_kex():*"
        );
        assert!(log_verbose(HostKeyPolicy::AcceptNew).ends_with(",*:check_host_key():*"));
    }
}
