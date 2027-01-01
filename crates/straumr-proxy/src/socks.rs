// What a SOCKS proxy answers when it does not connect. The two versions of the
// protocol give the same numbers different meanings.
use std::fmt;

/// Why a SOCKS proxy did not connect, by the version it was asked in.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum SocksReply {
    /// SOCKS 4 and 4a.
    V4(Socks4Reply),
    /// SOCKS 5, in answer to the request to connect.
    V5(Socks5Reply),
}

impl SocksReply {
    /// 4 or 5.
    pub fn version(self) -> u8 {
        match self {
            Self::V4(_) => 4,
            Self::V5(_) => 5,
        }
    }
    /// The byte that the proxy sent.
    pub fn code(self) -> u8 {
        match self {
            Self::V4(reply) => reply.code(),
            Self::V5(reply) => reply.code(),
        }
    }
}

impl fmt::Display for SocksReply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SOCKS {} code {}", self.version(), self.code())?;
        let meaning = match self {
            Self::V4(reply) => reply.meaning(),
            Self::V5(reply) => reply.meaning(),
        };
        meaning.map_or(Ok(()), |meaning| write!(f, ", {meaning}"))
    }
}

/// The codes of one version, each with its meaning.
macro_rules! replies {
    ($(#[$meta:meta])* $name:ident ($success:literal) { $($(#[$vmeta:meta])* $variant:ident = $code:literal, $text:literal;)* }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
        pub struct $name(u8);
        impl $name {
            $($(#[$vmeta])* pub const $variant: Self = Self($code);)*
            /// The refusal represented by this reply, or `None` for success.
            pub fn refusal(code: u8) -> Option<Self> {
                (code != $success).then_some(Self(code))
            }
            /// The byte that the proxy sent.
            pub fn code(self) -> u8 { self.0 }
            #[deny(unreachable_patterns)]
            fn meaning(self) -> Option<&'static str> {
                match self.0 {
                    $success => unreachable!("success cannot be a refusal"),
                    $($code => Some($text),)*
                    _ => None,
                }
            }
        }
    };
}

replies! {
    /// A refusal over SOCKS 4. [`REJECTED`](Self::REJECTED) stands for nearly all of
    /// them, whatever the reason.
    Socks4Reply(90) {
        REJECTED = 91, "request rejected or failed";
        IDENT_UNAVAILABLE = 92, "no identd on this host";
        IDENT_MISMATCH = 93, "identd names another user";
    }
}

replies! {
    /// A refusal over SOCKS 5, from RFC 1928.
    Socks5Reply(0) {
        GENERAL_FAILURE = 1, "general failure";
        NOT_ALLOWED = 2, "not allowed by the rules";
        NETWORK_UNREACHABLE = 3, "network unreachable";
        HOST_UNREACHABLE = 4, "host unreachable";
        CONNECTION_REFUSED = 5, "connection refused";
        TTL_EXPIRED = 6, "TTL expired";
        COMMAND_UNSUPPORTED = 7, "command not supported";
        ADDRESS_TYPE_UNSUPPORTED = 8, "address type not supported";
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_code_means_what_its_version_says() {
        for code in 0..=u8::MAX {
            let four = Socks4Reply::refusal(code);
            let five = Socks5Reply::refusal(code);
            assert_eq!(four.is_none(), code == 90);
            assert_eq!(five.is_none(), code == 0);
            for (version, refusal, known) in [
                (4, four.map(SocksReply::V4), (91..=93).contains(&code)),
                (5, five.map(SocksReply::V5), (1..=8).contains(&code)),
            ] {
                if let Some(reply) = refusal {
                    assert_eq!((reply.version(), reply.code()), (version, code));
                    assert_eq!(reply.to_string().contains(','), known);
                }
            }
        }
        assert_eq!(
            Socks5Reply::refusal(5),
            Some(Socks5Reply::CONNECTION_REFUSED)
        );
        assert_eq!(Socks4Reply::refusal(91), Some(Socks4Reply::REJECTED));
    }
}
