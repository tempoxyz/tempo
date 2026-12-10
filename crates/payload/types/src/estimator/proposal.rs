//! Prepared proposal work allowance and return pacing.

use std::time::Duration;

/// A prepared proposal's local work allowance and optional pacing.
/// Required payload work may finish after the allowance.
#[derive(Debug)]
pub struct ProposalBudget {
    return_budget: Duration,
    pace_return: bool,
    /// None in fixed-reservation mode, which records every returned proposal.
    overrun_tolerance: Option<Duration>,
}

impl ProposalBudget {
    pub(super) fn new(
        target_block_time: Duration,
        network_reservation: Duration,
        preparation: Duration,
        pace_return: bool,
        overrun_tolerance: Option<Duration>,
    ) -> Self {
        debug_assert!(network_reservation < target_block_time);
        Self {
            return_budget: (target_block_time - network_reservation)
                .min(target_block_time.saturating_sub(preparation)),
            pace_return,
            overrun_tolerance,
        }
    }

    /// Local work allowance starting when the header's proposal window opens.
    /// Preparation caps the allowance at one target interval after proposal entry.
    pub fn return_budget(&self) -> Duration {
        self.return_budget
    }

    /// Pacing offset from the start of the header's proposal window, reserving
    /// time for replay. Returns `None` with adaptive byte budgeting so any
    /// unused time goes to the handoff instead of a pacing sleep.
    pub fn paced_return_after(&self, validation_latency: Duration) -> Option<Duration> {
        self.pace_return
            .then(|| self.return_budget.saturating_sub(validation_latency))
    }

    pub(super) fn overran(&self, elapsed: Duration) -> bool {
        self.overrun_tolerance
            .is_some_and(|tolerance| elapsed > self.return_budget.saturating_add(tolerance))
    }
}
