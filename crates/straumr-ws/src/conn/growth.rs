use crate::{WsError, memory::replacement, tuning::AHEAD_FACTOR};
/// What a frame still claims after the bytes being added: `ahead` more
/// payload bytes, and whether it is the message's final frame; `floor` is
/// the input buffer's size, room a claim may take before more has arrived.
#[derive(Clone, Copy)]
pub(super) struct Claim {
    pub(super) ahead: usize,
    pub(super) last: bool,
    pub(super) floor: usize,
    /// Capacity worth keeping for repeated delivery into caller buffers.
    pub(super) reuse: usize,
}

/// Reassembly grows only on payload, never on a header alone. Look ahead
/// within the current frame by up to AHEAD_FACTOR times the bytes received
/// (at least the input window). For a final frame, aim to reach its end
/// on the next growth without paying for a larger intermediate copy and
/// wipe. Reusable buffers may double beyond that end up to the retention
/// limit. All requests stay within the message budget.
///
/// While replacing a buffer at most half the budget, the two allocations
/// together cost at most 1.5 budgets. A larger buffer inherited from a
/// previous delivery or an exact fallback need not meet that peak bound.
fn room(
    capacity: usize,
    len: usize,
    need: usize,
    max_message: u64,
    claim: Claim,
) -> Result<Vec<u8>, WsError> {
    let budget = usize::try_from(max_message).unwrap_or(usize::MAX);
    let wanted = len.saturating_add(need);
    let claimed = wanted.saturating_add(claim.ahead);
    let ahead = wanted.saturating_mul(AHEAD_FACTOR).max(claim.floor);
    let doubled = capacity.saturating_mul(2);
    let target = if claim.last {
        let end = if claimed <= ahead {
            claimed
        } else {
            // When this much fills, the next growth can afford the rest.
            let next = claimed.div_ceil(AHEAD_FACTOR);
            let step = if next <= ahead {
                next.max(claim.floor)
            } else {
                ahead
            };
            doubled.max(step).min(budget / 2)
        };
        end.max(doubled.min(claim.reuse)).min(budget)
    } else {
        let target = doubled.max(ahead.min(claimed));
        if target > budget / 2 { budget } else { target }
    }
    .max(wanted);
    replacement(wanted, target).map_err(|_| WsError::AllocationFailed)
}

impl crate::memory::WipedVec {
    pub(super) fn grow(
        &mut self,
        need: usize,
        max_message: u64,
        claim: Claim,
    ) -> Result<(), WsError> {
        if self.capacity() - self.len() < need {
            self.move_to(room(self.capacity(), self.len(), need, max_message, claim)?);
        }
        Ok(())
    }
}

impl crate::memory::WipedText {
    pub(super) fn grow(
        &mut self,
        need: usize,
        max_message: u64,
        claim: Claim,
    ) -> Result<(), WsError> {
        if self.capacity() - self.len() < need {
            let bytes = room(self.capacity(), self.len(), need, max_message, claim)?;
            let mut next = Self::default();
            next.reuse(bytes);
            // budget: capacity: room includes the current text
            next.push_str(self);
            *self = next;
        }
        Ok(())
    }
}
