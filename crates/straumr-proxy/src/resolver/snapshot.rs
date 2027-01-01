//! Settings as they were read at one time, and the stages to go through before their manual
//! proxies.
use super::issue::ConfigIssue;
use crate::error::{LookupError as Error, LookupResult as Result, PacDiscovery, PacFailureCause};
use crate::model::{DiscoveryAction as Action, DiscoveryCause as Why, DiscoveryStage as At};
use crate::pac::{Engine, Generation, Pac};
use crate::pac_source::{Backend, BoundSource, PacSource, ScriptKind, Source};
use crate::proxy::Route;
use crate::routing::Origin;
use crate::system::{Discovery, SystemSettings};
use crate::target::Target;
use crate::work::{Allowance, Runner};
use std::sync::Arc;

/// What happens when a PAC script named by the system cannot be reached.
/// A script that runs and fails is an error either way, and so is a failure
/// that does not say whether one ran, such as the end of the time for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PacFailure {
    /// Use the manual proxies, or go direct, as browsers do. The usual cause
    /// is a laptop away from the network it was set up for.
    #[default]
    NextSource,
    /// Fail. Choose this where going around the proxy must not happen.
    /// On Windows this also blocks fallback when WinHTTP reports a download
    /// failure for a missing script path (HTTP 404).
    Error,
}

pub(super) struct Snapshot {
    pub settings: Arc<SystemSettings>,
    pub stages: Vec<Stage>,
}
impl Snapshot {
    pub fn new(settings: SystemSettings, failure: PacFailure) -> Arc<Self> {
        let mut stages = Vec::new();
        if let Ok(rules) = settings.rules() {
            let search = match &rules.discovery {
                Discovery::Off => None,
                Discovery::Search => Some(Ok(Source::Detect)),
                Discovery::Found(url) => Some(Ok(Source::Apple(url.clone()))),
                Discovery::Unreadable => Some(Err(Fault::Detected)),
            };
            if let Some(search) = search {
                stages.push(Stage {
                    program: search.map(BoundSource::bind),
                    next: Next::Search,
                    generation: Default::default(),
                });
            }
            if let Some(pac) = &rules.pac {
                stages.push(Stage::named(pac.clone(), Some((rules.origin, failure))));
            }
        }
        Arc::new(Self {
            settings: Arc::new(settings),
            stages,
        })
    }
    /// Whether the target goes direct before any stage is asked.
    pub fn excepts(&self, target: &Target) -> bool {
        (self.settings.rules()).is_ok_and(|rules| rules.excepts_from_script(target))
    }
}

#[derive(Debug)]
enum Next {
    Search,
    System(PacFailure),
    Required,
}
#[derive(Debug, Copy, Clone)]
enum Fault {
    Unreadable(crate::routing::SystemProblem),
    Location(Backend),
    Detected,
    TooLong,
}
impl Fault {
    fn error(self) -> Error {
        match self {
            Self::Unreadable(p) => Error::InvalidSystemSettings(p),
            Self::Location(Backend::Missing) => Error::MissingEngine,
            Self::Location(Backend::Portable) => PacDiscovery::Named.failure(
                PacFailureCause::Fetch(crate::error::PacFetchFailure::Location),
            ),
            Self::Location(Backend::WinHttp | Backend::CfNetwork) => PacDiscovery::Named.failure(
                PacFailureCause::Native(crate::error::NativePacFailure::ScriptLocation),
            ),
            Self::Detected => PacDiscovery::Wpad(None).failure(PacFailureCause::Native(
                crate::error::NativePacFailure::ScriptLocation,
            )),
            Self::TooLong => PacDiscovery::Inline.failure(PacFailureCause::Evaluate(
                crate::error::ScriptFailure::TooLong,
            )),
        }
    }
}
pub(super) struct Stage {
    program: std::result::Result<BoundSource, Fault>,
    next: Next,
    generation: Generation,
}
impl std::fmt::Debug for Stage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut stage = f.debug_struct("Stage");
        match &self.program {
            Ok(p) => stage
                .field("script", p.source())
                .field("engine", &p.backend()),
            Err(fault) => stage.field("fault", fault),
        };
        stage.field("next", &self.next).finish()
    }
}
impl Stage {
    pub fn named(pac: PacSource, system: Option<(Origin, PacFailure)>) -> Self {
        let program = match pac {
            PacSource::Location(url) => Ok(Source::Location(url)),
            PacSource::Text(text) => Ok(Source::Text(text)),
            PacSource::InvalidLocation => Err(Fault::Location(ScriptKind::Location.backend())),
            PacSource::TooLong => Err(Fault::TooLong),
            PacSource::Unreadable => Err(Fault::Unreadable(crate::routing::SystemProblem::new(
                system.map_or(Origin::Application, |s| s.0),
                crate::routing::SettingField::Pac,
            ))),
        }
        .map(BoundSource::bind);
        Self {
            program,
            next: system.map_or(Next::Required, |(_, failure)| Next::System(failure)),
            generation: Default::default(),
        }
    }
    pub fn automatic(&self) -> bool {
        matches!(self.next, Next::Search)
    }
    pub fn inspect(&self, issues: &mut Vec<ConfigIssue>) {
        use ConfigIssue::*;
        let missing = match &self.program {
            Ok(p) => p.backend() == Backend::Missing,
            Err(fault) => {
                issues.push(match fault {
                    Fault::Unreadable(p) => Unreadable(*p),
                    Fault::TooLong => InlineScriptTooLong,
                    Fault::Location(_) => InvalidPacLocation,
                    Fault::Detected => InvalidPacLocation,
                });
                matches!(fault, Fault::Location(Backend::Missing))
            }
        };
        if missing && !issues.contains(&MissingPacEngine) {
            issues.push(MissingPacEngine);
        }
    }
    pub fn usage(&self) -> Option<Usage> {
        let p = self.program.as_ref().ok()?;
        Some(Usage {
            backend: p.backend(),
            kind: p.source().kind(),
            web: match p.source() {
                Source::Text(_) => false,
                Source::Location(url) => url.web(),
                Source::Detect => true,
                Source::Apple(url) => url.web(),
            },
            system: !matches!(self.next, Next::Required),
        })
    }
}
pub(super) struct Usage {
    pub backend: Backend,
    pub kind: ScriptKind,
    pub web: bool,
    pub system: bool,
}
impl Usage {
    #[cfg(any(test, feature = "pac"))]
    pub fn fetches(&self) -> bool {
        self.backend == Backend::Portable && self.web
    }
    pub fn fallback(&self) -> bool {
        self.system
            && self.kind == ScriptKind::Location
            && match self.backend {
                Backend::Missing => false,
                Backend::Portable => self.web,
                Backend::WinHttp | Backend::CfNetwork => true,
            }
    }
}

/// Asks one stage after the other, then the manual proxies.
pub(super) async fn run(
    engine: Option<&Engine>,
    stages: &[Stage],
    settings: Option<&SystemSettings>,
    target: &Target,
    runner: &Runner,
    time: &mut Allowance,
) -> Result<Vec<Route>> {
    let origin = settings.map(|s| s.origin().into());
    let mut remaining = stages.iter().peekable();
    while let Some(stage) = remaining.next() {
        let p = stage.program.as_ref().map_err(|f| f.error())?;
        let (at, action) = match stage.next {
            Next::Search => (
                At::Automatic,
                if remaining.peek().is_some() {
                    Action::TryNamed
                } else {
                    Action::UseManualSettings
                },
            ),
            Next::System(PacFailure::NextSource) => (At::Named, Action::UseManualSettings),
            Next::Required | Next::System(PacFailure::Error) => (At::Named, Action::Fail),
        };
        if p.backend() == Backend::Missing {
            if !stage.automatic() {
                return Err(Error::MissingEngine);
            }
            stage
                .generation
                .tell(origin, at, None, Why::MissingEngine, action);
            continue;
        }
        match engine
            .ok_or(Error::MissingEngine)?
            .evaluate(p, target, runner, time)
            .await?
        {
            Pac::Routes(routes) => return Ok(routes),
            Pac::Unreachable(why, load) => {
                if action == Action::Fail {
                    return Err(p.source().failure(PacFailureCause::Unreachable(why)));
                }
                stage.generation.for_failure(&why, &load).tell(
                    origin,
                    at,
                    None,
                    why.diagnostic(),
                    action,
                );
            }
            Pac::Absent(load) => {
                if !stage.automatic() {
                    return Err(Error::NamedSearch);
                }
                match load.missed {
                    Some((stage, index)) => {
                        load.tell(origin, stage, Some(index), Why::Unreachable, action);
                    }
                    None => load.tell(origin, at, None, Why::Empty, action),
                }
            }
        }
    }
    settings
        .ok_or(Error::MissingEngine)?
        .rules()
        .map_err(Error::InvalidSystemSettings)?
        .after_environment(target)
}
