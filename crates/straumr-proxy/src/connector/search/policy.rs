//! Resolver precedence and budgets. Only the scheduler owns futures and alarms.
use super::Start;
use crate::connector::{
    attempt::{RoutePlan, Share},
    choice::RouteCandidate,
};
use crate::error::{ConnectError, FailedRoute, RouteError as Error};
use std::sync::Arc;

pub(super) struct Allocation<'a> {
    pub plan: RoutePlan,
    pub candidate: RouteCandidate<'a>,
    pub order: Start,
    pub share: Option<Share>,
}
pub(super) struct Policy<'a> {
    waiting: Vec<RouteCandidate<'a>>,
    count: usize,
    begun: usize,
    tried: Vec<(Start, FailedRoute)>,
    pub decided: Option<Start>,
}
impl<'a> Policy<'a> {
    pub fn new(order: Vec<RouteCandidate<'a>>) -> Self {
        Self {
            count: order.len(),
            waiting: order,
            begun: 0,
            tried: Vec::new(),
            decided: None,
        }
    }
    pub fn failed_count(&self) -> usize {
        self.tried.len()
    }
    pub fn pending(&self) -> bool {
        !self.waiting.is_empty()
    }
    pub fn stop_at(&self, limit: &RoutePlan, now: straumr_base::time::Reading) -> RoutePlan {
        limit.share(now, self.count)
    }
    pub fn next(&mut self) -> Option<(Start, RouteCandidate<'a>)> {
        if !self.pending() {
            return None;
        }
        let order = Start(self.begun);
        self.begun += 1;
        Some((order, self.waiting.remove(0)))
    }
    pub fn allocate(
        &mut self,
        limit: &RoutePlan,
        now: straumr_base::time::Reading,
    ) -> Option<Allocation<'a>> {
        let plan = match self.decided {
            Some(_) => self.stop_at(limit, now),
            None => limit.whole(),
        };
        let end = plan.end.end();
        if end.passed(now)? || !self.pending() {
            return None;
        }
        let left = self.waiting.len();
        let share = (left > 1 && self.decided.is_none()).then(|| Share::at(end, now, left));
        let (order, candidate) = self.next()?;
        Some(Allocation {
            plan,
            candidate,
            order,
            share,
        })
    }
    pub fn unstarted(&mut self, candidate: RouteCandidate<'a>) {
        if self.decided.is_some() {
            self.waiting.clear();
        } else {
            self.waiting.insert(0, candidate);
        }
    }
    pub fn decide(&mut self, index: usize, order: Start, error: &Error) {
        // A timeout on the shortened deadline cannot displace a verdict.
        if self.decided.is_none() || !matches!(error, Error::Timeout { .. }) {
            self.decided = Some(order);
        }
        self.waiting.retain(|other| other.index() < index);
    }
    pub fn won(&mut self, order: Start) {
        self.decided = Some(order);
        self.waiting.clear();
    }
    pub fn record(&mut self, order: Start, failure: FailedRoute) {
        self.tried.push((order, failure));
    }
    pub fn final_failure(&mut self) -> Option<ConnectError> {
        self.tried.sort_by_key(|(order, _)| *order);
        let last = self.tried.len().checked_sub(1)?;
        let index = self
            .tried
            .iter()
            .position(|(order, _)| Some(*order) == self.decided)
            .unwrap_or(last);
        let (_, failed) = self.tried.remove(index);
        Some(ConnectError::new(
            crate::error::ConnectFailure::Route(failed),
            Arc::new(self.failures()),
        ))
    }
    pub fn failures(&mut self) -> Vec<FailedRoute> {
        self.tried.sort_by_key(|(order, _)| *order);
        self.tried.drain(..).map(|(_, failed)| failed).collect()
    }
}
