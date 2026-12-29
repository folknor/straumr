//! Alert framing and inbound semantics (RFC 5246 §7.2, RFC 8446 §6).

use crate::tls::{Alert, AlertDescription, AlertLevel, Error, RecordRule};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum InboundAlertPolicy {
    Tls12,
    Tls13,
    /// Before a version is chosen, by a server without a hello and by a client that offers
    /// both. There are two rules and nothing to tell which holds, so it goes on only where
    /// both do.
    Unversioned,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum AlertAction {
    Continue,
    Close,
    Fatal(AlertDescription),
}

impl AlertLevel {
    pub(crate) fn decode(byte: u8) -> Result<Self, Error> {
        match byte {
            level if level == Self::Warning as u8 => Ok(Self::Warning),
            level if level == Self::Fatal as u8 => Ok(Self::Fatal),
            _ => Err(RecordRule::AlertLevel.into()),
        }
    }
}

impl Alert {
    pub(crate) fn warning(description: AlertDescription) -> Self {
        Self {
            level: AlertLevel::Warning,
            description,
        }
    }

    pub(crate) fn fatal(description: AlertDescription) -> Self {
        Self {
            level: AlertLevel::Fatal,
            description,
        }
    }

    pub(crate) fn encode(self) -> [u8; 2] {
        [self.level as u8, self.description.as_u8()]
    }

    pub(crate) fn decode(body: &[u8]) -> Result<Self, Error> {
        let &[level, description] = body else {
            return Err(RecordRule::AlertLength.into());
        };
        Ok(Self {
            level: AlertLevel::decode(level)?,
            description: AlertDescription::from_u8(description),
        })
    }
}

impl InboundAlertPolicy {
    pub(crate) fn classify(self, alert: Alert, handshake_completed: bool) -> AlertAction {
        if self == Self::Unversioned {
            let goes_on = |version: Self| {
                version.classify(alert, handshake_completed) == AlertAction::Continue
            };
            return if goes_on(Self::Tls12) && goes_on(Self::Tls13) {
                AlertAction::Continue
            } else {
                AlertAction::Fatal(alert.description)
            };
        }
        // TLS 1.2 fatal alerts always abort. In TLS 1.3 the description
        // alone determines severity once the wire fields have decoded.
        if self == Self::Tls12 && alert.level == AlertLevel::Fatal {
            return AlertAction::Fatal(alert.description);
        }
        match alert.description {
            AlertDescription::UserCanceled => AlertAction::Continue,
            AlertDescription::NoRenegotiation if self == Self::Tls12 => AlertAction::Continue,
            // A peer that closed before authentication never completed
            // the handshake. Never present that as a clean end of data.
            AlertDescription::CloseNotify if handshake_completed => AlertAction::Close,
            other => AlertAction::Fatal(other),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Alert, AlertAction::*, AlertDescription::*, InboundAlertPolicy::*, RecordRule};

    #[test]
    fn only_two_octets_and_defined_levels_decode() {
        for body in [&[][..], &[1], &[1, 0, 0]] {
            assert_eq!(Alert::decode(body), Err(RecordRule::AlertLength.into()));
        }
        for byte in 0..=255 {
            if !matches!(byte, 1 | 2) {
                let refused = Err(RecordRule::AlertLevel.into());
                assert_eq!(Alert::decode(&[byte, 90]), refused);
                // The length comes first.
                let refused = Err(RecordRule::AlertLength.into());
                assert_eq!(Alert::decode(&[byte]), refused);
            }
            for level in [1, 2] {
                let body = [level, byte];
                assert_eq!(Alert::decode(&body).unwrap().encode(), body);
            }
        }
    }

    /// Of all the alerts there are, one is nothing to both versions.
    #[test]
    fn only_a_cancellation_by_warning_precedes_a_hello() {
        for code in 0..=255 {
            let desc = crate::tls::AlertDescription::from_u8(code);
            for alert in [Alert::warning(desc), Alert::fatal(desc)] {
                let expected = if alert == Alert::warning(UserCanceled) {
                    Continue
                } else {
                    Fatal(desc)
                };
                assert_eq!(Unversioned.classify(alert, false), expected, "{alert:?}");
            }
        }
    }

    #[test]
    fn severity_and_closure_depend_on_version_and_authentication() {
        for desc in [UserCanceled, NoRenegotiation] {
            assert_eq!(Tls12.classify(Alert::warning(desc), false), Continue);
            assert_eq!(Tls12.classify(Alert::fatal(desc), true), Fatal(desc));
        }
        for alert in [Alert::warning, Alert::fatal] {
            assert_eq!(Tls13.classify(alert(UserCanceled), false), Continue);
            assert_eq!(
                Tls13.classify(alert(NoRenegotiation), true),
                Fatal(NoRenegotiation)
            );
            assert_eq!(Tls13.classify(alert(CloseNotify), true), Close);
            for policy in [Tls12, Tls13] {
                assert_eq!(
                    policy.classify(alert(CloseNotify), false),
                    Fatal(CloseNotify)
                );
                for desc in [BadRecordMac, crate::tls::AlertDescription::from_u8(255)] {
                    assert_eq!(policy.classify(alert(desc), true), Fatal(desc));
                }
            }
        }
        assert_eq!(Tls12.classify(Alert::warning(CloseNotify), true), Close);
        assert_eq!(
            Tls12.classify(Alert::fatal(CloseNotify), true),
            Fatal(CloseNotify)
        );
    }
}
