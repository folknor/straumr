//! Shared by the SFTP process tests and their peer.
macro_rules! roles {
    ($($role:ident),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub enum Role { $($role),+ }

        impl Role {
            pub fn argument(self) -> &'static str {
                match self { $(Self::$role => stringify!($role)),+ }
            }

            pub fn parse(name: &str) -> Option<Self> {
                match name {
                    $(stringify!($role) => Some(Self::$role),)+
                    _ => None,
                }
            }
        }

        #[test]
        fn sftp_peer_roles_round_trip() {
            $(assert_eq!(Role::parse(Role::$role.argument()), Some(Role::$role));)+
            assert_eq!(Role::parse("unknown"), None);
        }
    };
}

roles!(
    Fail, Flood, Chatty, Bequeath, Late, Babble, Silent, Parent, Heir
);

/// What the heir says if nobody has the other end of its stderr any more.
pub const CLOSED: &str = "closed";
pub const FAILURE: &str = "went wrong";
pub const LATE: &str = "late";
pub const FINAL: &str = "final";
pub const STILL_HERE: &str = "still here";
pub const EXIT: u8 = 7;
pub const CHUNKS: usize = 500;
pub const WIDTH: usize = 1000;
pub const VERSION: &[u8; 9] = &[0, 0, 0, 5, 2, 0, 0, 0, 3];
