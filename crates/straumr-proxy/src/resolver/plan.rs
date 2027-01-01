//! Where the routes of a resolver come from. A live source has a stable set of possible
//! engines for pooling, and an immutable snapshot for each successful read.
use super::{
    config::Table,
    news::News,
    snapshot::{Snapshot, Stage, Usage},
    store::{SettingsRead, SettingsReader},
};
use crate::bypass::Bypass;
use crate::error::LookupResult as Result;
use crate::helpers::HelperEnvironment;
use crate::pac_source::{Backend, ScriptKind};
use crate::proxy::Route;
use crate::system::{DesktopReader, SystemSettings};
use crate::target::Target;
use std::sync::Arc;
use straumr_base::time::Cutoff;

pub(super) enum Plan {
    Fixed(std::result::Result<Vec<Route>, crate::error::InvalidInput>),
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
    Desktop(DesktopReader),
    Reader(straumr_base::Shared<SettingsReader>),
}
impl Live {
    pub fn read(&self, end: &Cutoff) -> Result<Option<SystemSettings>> {
        match self {
            Self::Reader(reader) => reader(end),
            Self::Desktop(reader) => reader.read(end),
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
        HelperEnvironment::USED
            && (matches!(self.live(), Some(Live::Desktop(_)))
                || self
                    .uses()
                    .any(|u| u.backend == Backend::Portable && u.kind == ScriptKind::Detect))
    }
}
