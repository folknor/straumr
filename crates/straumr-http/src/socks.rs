//! What a SOCKS proxy answers when it does not connect. The two versions of the
//! protocol give the same numbers different meanings.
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
    ($(#[$meta:meta])* $name:ident { $($(#[$vmeta:meta])* $variant:ident = $code:literal, $text:literal;)* }) => {
        $(#[$meta])*
        #[non_exhaustive]
        #[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
        pub enum $name {
            $($(#[$vmeta])* $variant,)*
            /// A code that the protocol does not define.
            Other(u8),
        }
        impl $name {
            /// The byte that the proxy sent.
            pub fn code(self) -> u8 {
                match self {
                    $(Self::$variant => $code,)*
                    Self::Other(code) => code,
                }
            }
            fn meaning(self) -> Option<&'static str> {
                match self {
                    $(Self::$variant => Some($text),)*
                    Self::Other(_) => None,
                }
            }
        }
        impl From<u8> for $name {
            fn from(code: u8) -> Self {
                match code {
                    $($code => Self::$variant,)*
                    code => Self::Other(code),
                }
            }
        }
    };
}

replies! {
    /// A refusal over SOCKS 4. [`Rejected`](Self::Rejected) stands for nearly all of
    /// them, whatever the reason.
    Socks4Reply {
        Rejected = 91, "request rejected or failed";
        IdentUnavailable = 92, "no identd on this host";
        IdentMismatch = 93, "identd names another user";
    }
}

replies! {
    /// A refusal over SOCKS 5, from RFC 1928.
    Socks5Reply {
        GeneralFailure = 1, "general failure";
        NotAllowed = 2, "not allowed by the rules";
        NetworkUnreachable = 3, "network unreachable";
        HostUnreachable = 4, "host unreachable";
        ConnectionRefused = 5, "connection refused";
        TtlExpired = 6, "TTL expired";
        CommandUnsupported = 7, "command not supported";
        AddressTypeUnsupported = 8, "address type not supported";
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_code_means_what_its_version_says() {
        for code in 0..=u8::MAX {
            let four = SocksReply::V4(code.into());
            let five = SocksReply::V5(code.into());
            assert_eq!((four.version(), four.code()), (4, code));
            assert_eq!((five.version(), five.code()), (5, code));
            let known = |reply: SocksReply| reply.to_string().contains(',');
            assert_eq!(known(four), (91..=93).contains(&code));
            assert_eq!(known(five), (1..=8).contains(&code));
        }
        assert_eq!(Socks4Reply::from(3), Socks4Reply::Other(3));
        assert_eq!(Socks5Reply::from(91), Socks5Reply::Other(91));
    }
}
