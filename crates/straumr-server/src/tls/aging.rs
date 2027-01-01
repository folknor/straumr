//! A certificate that is served out of its time. Clients see that and the server does not, so
//! an operator hears of it here.
use crate::model::ServerIdentityStage as Stage;
use crate::telemetry::Event;
use std::sync::atomic::{AtomicU8, Ordering};
use straumr_base::panics::contain;
use straumr_base::time::{UnixSecond, WallClock};
use straumr_diagnostics::report;
use straumr_pki::x509::Validity;

/// Local warning history is independent of the diagnostics vocabulary.
enum Warning {
    Early,
    Ending,
    Expired,
}
impl Warning {
    fn report(self) -> (u8, Stage) {
        match self {
            Self::Early => (1, Stage::NotYetValid),
            Self::Ending => (2, Stage::Ending),
            Self::Expired => (4, Stage::Expired),
        }
    }
}

/// The time of the leaf that an acceptor serves, and what has been told of it. It lasts for as
/// long as that leaf is served, whatever else is replaced.
///
/// Only the leaf counts. A certificate above it that is over can be one that clients do
/// without, sent for the sake of old ones.
pub(super) struct Aging {
    pub(super) generation: straumr_base::ids::IdentityGeneration,
    validity: Validity,
    /// A bit for each [`Warning`]. The clock can be set, and go back.
    told: AtomicU8,
}

impl Aging {
    pub fn of(validity: Validity) -> Self {
        Self {
            generation: straumr_base::ids::IdentityGeneration::next(),
            validity,
            told: AtomicU8::new(0),
        }
    }

    /// Tell what is new. The clock is the application's, and is asked only for this here. So
    /// it is not asked if nobody would hear, and its panic is no failure of whoever serves.
    pub fn look(&self, clock: &dyn WallClock) {
        if !Event::identity_enabled() {
            return;
        }
        let mut now = None;
        contain(|| now = straumr_base::time::unix(clock));
        if let Some(event) = now.and_then(|now| self.news(now.second())) {
            // diagnostics only: an acceptor can be that of several servers, or of none.
            report!(event);
        }
    }

    fn news(&self, now: UnixSecond) -> Option<Event> {
        let validity = &self.validity;
        let (stage, not_before, not_after) = stage(validity, now)?;
        let (bit, stage) = stage.report();
        let told = self.told.fetch_or(bit, Ordering::Relaxed);
        (told & bit == 0).then_some(Event::ServerIdentityAges {
            generation: self.generation,
            stage,
            not_before,
            not_after,
        })
    }
}

/// Both ends belong to it, as for whoever verifies it.
fn stage(validity: &Validity, now: UnixSecond) -> Option<(Warning, UnixSecond, UnixSecond)> {
    use straumr_pki::x509::{Time, ValidityError};
    let not_before = validity.not_before().unix_second();
    let not_after = validity.not_after().unix_second();
    let stage = match validity.check(&Time::from_unix(now)) {
        Err(ValidityError::Expired) => Warning::Expired,
        Err(ValidityError::NotYetValid) => Warning::Early,
        Ok(()) => {
            // Only an ordered interval can contain now.
            let (left, whole) = (not_after.since(now)?, not_after.since(not_before)?);
            let part = crate::tuning::certificate::WARNING_DIVISOR;
            if u128::from(left.as_secs()) * part >= u128::from(whole.as_secs()) {
                return None;
            }
            Warning::Ending
        }
    };
    Some((stage, not_before, not_after))
}

#[cfg(test)]
mod tests {
    use super::*;
    use straumr_pki::x509::Time;

    #[test]
    fn settings_certificate_warning() {
        use crate::tuning::certificate::WARNING_DIVISOR;
        assert_eq!(WARNING_DIVISOR, 10);
        straumr_test_support::guide::contains_in(
            straumr_test_support::guide::GUIDE,
            "`ServerIdentityAges`, at `Warn`",
            "less than a tenth of its time left",
        );
        assert!(include_str!("../model.rs").contains("Less than a tenth of it is left"));
    }

    fn aging(from: i64, to: i64) -> Aging {
        let [from, to] = [from, to].map(|at| Time::from_unix(UnixSecond::new(at)));
        Aging::of(Validity::new(from, to).unwrap())
    }

    fn stages(aging: &Aging, times: &[i64]) -> Vec<Option<Stage>> {
        let news = times
            .iter()
            .map(|&now| match aging.news(UnixSecond::new(now))? {
                Event::ServerIdentityAges { stage, .. } => Some(stage),
                other => panic!("{other:?}"),
            });
        news.collect()
    }

    #[test]
    fn each_stage_is_told_once_and_at_its_boundary() {
        let year = aging(1000, 2000);
        let (early, ending, over) = (
            Some(Stage::NotYetValid),
            Some(Stage::Ending),
            Some(Stage::Expired),
        );
        assert_eq!(
            stages(&year, &[999, 0, 1000, 1900, 1901, 2000, 2001, 9999]),
            [early, None, None, None, ending, None, over, None]
        );
        // The clock was set back, and nothing is new.
        assert_eq!(stages(&year, &[1950, 999, 2001]), [None, None, None]);
        // Whoever finds it over does not hear that it will be.
        let late = aging(1000, 2000);
        assert_ne!(year.generation, late.generation);
        assert_eq!(stages(&late, &[2001, 2001]), [over, None]);
    }

    #[test]
    fn pre_epoch_dates_count_towards_the_whole_interval() {
        let start = Time::utc_checked(1969, 12, 31, 23, 58, 20).unwrap();
        let end = Time::utc_checked(1969, 12, 31, 23, 59, 59).unwrap();
        let past = Aging::of(Validity::new(start, end).unwrap());
        assert!(matches!(
            past.news(UnixSecond::EPOCH),
            Some(Event::ServerIdentityAges {
                stage: Stage::Expired,
                not_before,
                not_after,
                ..
            }) if (not_before.get(), not_after.get()) == (-100, -1)
        ));
        let across =
            Aging::of(Validity::new(start, Time::from_unix(UnixSecond::new(100))).unwrap());
        assert_eq!(stages(&across, &[80, 85]), [None, Some(Stage::Ending)]);
    }

    #[test]
    fn a_short_time_is_not_rounded_away() {
        assert_eq!(
            stages(&aging(100, 109), &[108, 109]),
            [None, Some(Stage::Ending)]
        );
        // It is valid for a single second, and has nothing left of it.
        assert_eq!(
            stages(&aging(100, 100), &[100, 101]),
            [None, Some(Stage::Expired)]
        );
    }
}
