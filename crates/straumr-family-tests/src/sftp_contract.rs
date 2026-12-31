//! Shared by the SFTP process tests and their peer.
use std::{ffi::OsString, io, net::SocketAddr, process::Command, time::Duration};

use straumr_sftp::proto::{MAX_PACKET, kinds};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Callback {
    pub addr: SocketAddr,
    pub pause: Duration,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Invocation {
    pub role: Role,
    pub life: Duration,
}

fn millis(d: Duration) -> String {
    let n = u64::try_from(d.as_millis()).unwrap();
    assert_eq!(d, Duration::from_millis(n));
    n.to_string()
}

macro_rules! roles {
    ($($plain:ident),+ ; $($with:ident),+) => {
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub enum Role { $($plain,)+ $($with(Callback),)+ }

        impl Invocation {
            fn arguments(self) -> Vec<OsString> {
                let (name, callback) = match self.role {
                    $(Role::$plain => (stringify!($plain), None),)+
                    $(Role::$with(line) => (stringify!($with), Some(line)),)+
                };
                assert!(!self.life.is_zero());
                let mut args = vec![name.into(), millis(self.life).into()];
                if let Some(line) = callback {
                    args.extend([OsString::from(line.addr.to_string()), millis(line.pause).into()]);
                }
                args
            }

            pub fn parse(mut args: impl Iterator<Item = OsString>) -> Option<Self> {
                let name = args.next()?;
                let life = Duration::from_millis(args.next()?.to_str()?.parse().ok()?);
                let role = match name.to_str()? {
                    $(stringify!($plain) => Role::$plain,)+
                    $(stringify!($with) => Role::$with(Callback {
                        addr: args.next()?.to_str()?.parse().ok()?,
                        pause: Duration::from_millis(args.next()?.to_str()?.parse().ok()?),
                    }),)+
                    _ => return None,
                };
                (!life.is_zero() && args.next().is_none()).then_some(Self {role, life})
            }

            pub fn command(self, program: impl AsRef<std::ffi::OsStr>) -> Command {
                let mut command = Command::new(program);
                command.args(self.arguments());
                command
            }
        }

        #[test]
        fn sftp_peer_roles_round_trip() {
            let line = Callback { addr: "[::1]:2345".parse().unwrap(), pause: Duration::from_millis(17) };
            for role in [$(Role::$plain,)+ $(Role::$with(line),)+] {
                let call = Invocation { role, life: Duration::from_millis(123) };
                let mut args = call.arguments();
                assert_eq!(Invocation::parse(args.clone().into_iter()), Some(call));
                args.push("extra".into());
                assert_eq!(Invocation::parse(args.into_iter()), None);
            }
        }
    };
}

roles!(Fail, Flood, Chatty, Babble, Silent; Bequeath, Late, Parent, Heir);

/// What the heir says if nobody has the other end of its stderr any more.
pub const CLOSED: &str = "closed";
pub const FAILURE: &str = "went wrong";
pub const LATE: &str = "late";
pub const FINAL: &str = "final";
pub const STILL_HERE: &str = "still here";
pub const EXIT: u8 = 7;
pub const CHUNKS: usize = 500;
pub const WIDTH: usize = 1000;
pub const VERSION: &[u8; 9] = &[0, 0, 0, 5, kinds::VERSION, 0, 0, 0, 3];

/// A request body starts with the kind and a version or request ID.
pub fn request_length(prefix: [u8; 4]) -> io::Result<usize> {
    let size = u32::from_be_bytes(prefix) as usize;
    if !(5..=MAX_PACKET).contains(&size) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid SFTP packet length",
        ));
    }
    Ok(size)
}
