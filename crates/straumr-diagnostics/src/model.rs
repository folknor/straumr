//! Vocabulary shared by event components. No dispatch or runtime dependencies.
use crate::{ProxyHelperQuery, SessionId, allocate};

/// Severity of a diagnostic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    Debug,
    Warn,
    Error,
}
impl Level {
    pub(crate) const ALL: &'static [Self] = &[Self::Debug, Self::Warn, Self::Error];
}

/// One launch attempt, stable across delayed reap reports and PID reuse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HelperInvocation {
    pub query: ProxyHelperQuery,
    pub number: std::num::NonZeroU64,
}
impl HelperInvocation {
    pub fn new(query: ProxyHelperQuery) -> Self {
        static LAST: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        Self {
            query,
            number: allocate(&LAST),
        }
    }
}

/// What a process was started for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProcessOwner {
    /// The SFTP session with this number, which mostly speaks through `ssh`.
    SftpSession(SessionId),
    /// Reading proxy settings, by a program such as `gsettings`.
    ProxyHelper(HelperInvocation),
}

/// A step in ending a process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProcessStopOp {
    /// Killing it.
    Kill,
    /// Finding out that it has ended.
    Reap,
}

impl std::fmt::Display for ProcessStopOp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Kill => "killing the process",
            Self::Reap => "reaping the process",
        })
    }
}

macro_rules! prefix {
    () => {
        "straumr-"
    };
}

const PREFIX: &str = prefix!();

/// Linux keeps this many bytes of a name, and `ps`, `top` and debuggers show no more.
const SHOWN: usize = 15;

macro_rules! roles {
    ($($role:ident => $name:literal),+) => {
        /// A process-wide thread role. Only HTTP pumps carry a connection number.
        #[derive(Clone,Copy,Debug,PartialEq,Eq)]
        pub enum ThreadRole { Http(crate::ConnectionId), $($role),+ }
        impl ThreadRole {
            /// Prefix of numbered HTTP pump names.
            pub const HTTP_PREFIX: &'static str = concat!(prefix!(), "http-");

            /// The name given to the thread builder, including the HTTP connection number.
            pub fn thread_name(self) -> std::borrow::Cow<'static, str> {
                match self {
                    Self::Http(id) => format!("{}{id}", Self::HTTP_PREFIX).into(),
                    $(Self::$role => concat!(prefix!(), $name).into()),+
                }
            }

            pub const fn name(self)->&'static str {
                match self { Self::Http(_)=>"http", $(Self::$role=>$name),+ }
            }
        }
        const _: () = {
            let names=["http",$($name),+];
            let mut i=0;
            while i<names.len() {
                let name=names[i].as_bytes();
                assert!(name.len()+PREFIX.len()<=SHOWN);
                let mut k=0;
                while k<name.len(){assert!(name[k]!=0);k+=1;}
                let mut j=0;
                while j<i {
                    let other=names[j].as_bytes();
                    let mut n=0;
                    while n<name.len() && n<other.len() && name[n]==other[n]{n+=1;}
                    assert!(n!=name.len() || n!=other.len());
                    j+=1;
                }
                i+=1;
            }
        };
    }
}
roles!(Read=>"read",Write=>"write",Stderr=>"stderr",Intr=>"intr",Timer=>"timer",Reaper=>"reaper",Report=>"report",Stub=>"stub",Verify=>"verify",Worker=>"worker",Aside=>"aside",Lookup=>"lookup",Poll=>"poll",Pac=>"pac",Offload=>"offload",TlsJob=>"tls-job");
