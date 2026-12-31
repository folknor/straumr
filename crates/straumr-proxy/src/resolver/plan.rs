//! The stages before manual routing. A live source has a stable set of possible
//! engines for pooling, and an immutable plan for each successful read.
use super::*;
use crate::model::{DiscoveryAction as Action, DiscoveryCause as Why, DiscoveryStage as At};
use crate::{
    Discovery, Origin, PacDiscovery, PacFailureCause,
    pac::{Generation, Program},
};

pub(super) enum Plan {
    Fixed(std::result::Result<Vec<Route>, crate::InvalidInput>),
    Table(Box<Table>),
    Pac(Stage),
    System(Box<System>),
}
pub(super) struct System {
    pub bypass: Bypass,
    pub source: Settings,
}
pub(super) enum Settings {
    Fixed(Arc<Snapshot>),
    Live {
        reader: Arc<Live>,
        read: crate::locks::SettingsLock<Arc<SettingsRead>>,
        news: Arc<News>,
    },
}
pub(super) enum Live {
    Desktop {
        #[cfg(all(unix, not(target_os = "macos")))]
        environment: crate::input::DesktopEnvironment,
        #[cfg(all(unix, not(target_os = "macos")))]
        helpers: HelperEnvironment,
    },
    Reader(Arc<SettingsReader>),
}
impl Live {
    pub fn read(&self, end: &Cutoff) -> Result<Option<SystemSettings>> {
        match self {
            Self::Reader(reader) => reader(end),
            #[cfg(all(unix, not(target_os = "macos")))]
            Self::Desktop {
                environment,
                helpers,
            } => crate::system::read_posix(end, environment, helpers),
            #[cfg(not(all(unix, not(target_os = "macos"))))]
            Self::Desktop {} => SystemSettings::read(end),
        }
    }
}
impl System {
    pub fn given(&self) -> Option<&Snapshot> {
        match &self.source {
            Settings::Fixed(s) => Some(s),
            Settings::Live { .. } => None,
        }
    }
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
                #[cfg(any(test, target_os = "macos"))]
                Discovery::Found(url) => Some(Ok(Source::Apple(url.clone()))),
                #[cfg(any(test, target_os = "macos"))]
                Discovery::Unreadable => Some(Err(Fault::Detected)),
            };
            if let Some(search) = search {
                stages.push(Stage {
                    program: search.map(Program::bind),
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
    Unreadable(crate::SystemProblem),
    Location(Backend),
    #[cfg(any(test, target_os = "macos"))]
    Detected,
    TooLong,
}
impl Fault {
    fn error(self) -> Error {
        match self {
            Self::Unreadable(p) => Error::InvalidSystemSettings(p),
            Self::Location(Backend::Missing) => Error::MissingEngine,
            Self::Location(Backend::Portable) => PacDiscovery::Named
                .failure(PacFailureCause::Fetch(crate::PacFetchFailure::Location)),
            Self::Location(Backend::WinHttp | Backend::CfNetwork) => PacDiscovery::Named.failure(
                PacFailureCause::Native(crate::NativePacFailure::ScriptLocation),
            ),
            #[cfg(any(test, target_os = "macos"))]
            Self::Detected => PacDiscovery::Wpad(None).failure(PacFailureCause::Native(
                crate::NativePacFailure::ScriptLocation,
            )),
            Self::TooLong => PacDiscovery::Inline
                .failure(PacFailureCause::Evaluate(crate::ScriptFailure::TooLong)),
        }
    }
}
pub(super) struct Stage {
    program: std::result::Result<Program, Fault>,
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
            PacSource::Unreadable => Err(Fault::Unreadable(crate::SystemProblem::new(
                system.map_or(Origin::Application, |s| s.0),
                crate::SettingField::Pac,
            ))),
        }
        .map(Program::bind);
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
                    #[cfg(any(test, target_os = "macos"))]
                    Fault::Detected => InvalidPacLocation,
                });
                matches!(fault, Fault::Location(Backend::Missing))
            }
        };
        if missing && !issues.contains(&MissingPacEngine) {
            issues.push(MissingPacEngine);
        }
    }
    fn usage(&self) -> Option<Usage> {
        let p = self.program.as_ref().ok()?;
        Some(Usage {
            backend: p.backend(),
            kind: p.source().kind(),
            web: match p.source() {
                Source::Text(_) => false,
                Source::Location(url) => url.web(),
                Source::Detect => true,
                #[cfg(any(test, target_os = "macos"))]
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
impl Plan {
    /// None if the target goes direct whatever a script or a later read says.
    /// The exceptions of settings that are read again can change, so those are
    /// left to the lookup.
    pub fn for_target(&self, target: &Target) -> Option<&Self> {
        match self {
            Self::System(system)
                if system.bypass.matches(target)
                    || system.given().is_some_and(|s| s.excepts(target)) =>
            {
                None
            }
            _ => Some(self),
        }
    }
    pub fn live(&self) -> Option<&Live> {
        if let Self::System(s) = self
            && let Settings::Live { reader, .. } = &s.source
        {
            Some(reader)
        } else {
            None
        }
    }
    pub fn uses(&self) -> impl Iterator<Item = Usage> + '_ {
        let stages = match self {
            Self::Pac(stage) => std::slice::from_ref(stage),
            Self::System(s) => s.given().map_or(&[][..], |s| s.stages.as_slice()),
            Self::Table(_) | Self::Fixed(_) => &[],
        };
        let live = self.live().is_some();
        stages.iter().filter_map(Stage::usage).chain(
            [ScriptKind::Text, ScriptKind::Location, ScriptKind::Detect]
                .into_iter()
                .filter(move |_| live)
                .map(|kind| Usage {
                    kind,
                    backend: kind.backend(),
                    web: kind != ScriptKind::Text,
                    system: true,
                }),
        )
    }
    pub fn runs(&self) -> bool {
        self.uses().any(|u| u.backend != Backend::Missing)
    }
    #[cfg(feature = "pac")]
    pub fn web(&self) -> bool {
        self.uses().any(|u| u.fetches())
    }
    pub fn helpers(&self) -> bool {
        cfg!(all(unix, not(target_os = "macos")))
            && (matches!(self.live(), Some(Live::Desktop { .. }))
                || self
                    .uses()
                    .any(|u| u.backend == Backend::Portable && u.kind == ScriptKind::Detect))
    }
}
impl Inner {
    pub(super) async fn execute(
        &self,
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
            match self
                .engine
                .as_ref()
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
                #[cfg(all(feature = "pac", any(test, not(any(windows, target_os = "macos")))))]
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
}
