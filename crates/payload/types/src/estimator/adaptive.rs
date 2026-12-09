//! Proposer-only byte budget learned from the header interval and post-return work.

use std::time::Duration;

const INITIAL_BYTES: usize = 1024 * 1024;
const MIN_BYTES: usize = 128 * 1024;
const SAMPLE_COUNT: usize = 8;
const PROBE_HEADROOM: Duration = Duration::from_millis(15);
// Leave room for timer wakeup and millisecond header timestamp rounding.
const PACING_SLACK: Duration = Duration::from_millis(5);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Sample {
    bytes: usize,
    handoff: Duration,
}

/// Immutable snapshot shared by the transaction cutoff and proposal pacing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ByteBudget {
    pub(super) limit: usize,
    pub(super) network_floor: Duration,
    samples: [Option<Sample>; SAMPLE_COUNT],
}

impl ByteBudget {
    /// Use the nearest measured size at or above this one. Beyond the measurements,
    /// probe only as far as the byte limit allows, without extrapolating latency.
    pub(super) fn additional_handoff(&self, bytes: usize) -> Duration {
        let mut upper: Option<Sample> = None;
        let mut largest: Option<Sample> = None;
        for &sample in self.samples.iter().flatten() {
            if largest.is_none_or(|s| (sample.bytes, sample.handoff) > (s.bytes, s.handoff)) {
                largest = Some(sample);
            }
            if sample.bytes >= bytes
                && upper.is_none_or(|s| {
                    sample.bytes < s.bytes
                        || (sample.bytes == s.bytes && sample.handoff > s.handoff)
                })
            {
                upper = Some(sample);
            }
        }
        upper.or(largest).map_or(Duration::ZERO, |s| {
            s.handoff
                .saturating_add(PACING_SLACK)
                .saturating_sub(self.network_floor)
        })
    }
}

#[derive(Debug)]
pub(super) struct AdaptiveBlockBudget {
    pub(super) plan: ByteBudget,
    next_sample: usize,
    max_bytes: usize,
    target: Duration,
    headroom: u8,
    misses: u8,
}

impl AdaptiveBlockBudget {
    pub(super) fn new(max_bytes: usize, target: Duration, network_floor: Duration) -> Self {
        Self {
            plan: ByteBudget {
                limit: INITIAL_BYTES.min(max_bytes),
                network_floor,
                samples: [None; SAMPLE_COUNT],
            },
            next_sample: 0,
            max_bytes,
            target,
            headroom: 0,
            misses: 0,
        }
    }

    pub(super) fn observe(
        &mut self,
        bytes: usize,
        build: Duration,
        handoff: Duration,
        interval: Duration,
    ) {
        self.plan.samples[self.next_sample] = Some(Sample { bytes, handoff });
        self.next_sample = (self.next_sample + 1) % SAMPLE_COUNT;
        // Ignore delayed feedback from before a cut, allowing for small differences
        // between the pre-seal estimate and sealed size.
        if bytes > self.plan.limit.saturating_add(self.plan.limit / 100) {
            return;
        }
        if interval > self.target {
            self.headroom = 0;
            self.misses += 1;
            if self.misses == 2 {
                self.missed_view();
            }
        } else {
            self.misses = 0;
            // Intentional pacing sleep is not work, and an undersized proposal only
            // establishes capacity at its observed size.
            if bytes >= self.plan.limit - self.plan.limit / 8
                && build.saturating_add(handoff) <= self.target.saturating_sub(PROBE_HEADROOM)
            {
                self.headroom += 1;
                if self.headroom == 3 {
                    self.plan.limit = self
                        .plan
                        .limit
                        .saturating_add(self.plan.limit / 4)
                        .min(self.max_bytes);
                    self.headroom = 0;
                }
            } else {
                self.headroom = 0;
            }
        }
    }

    pub(super) fn missed_view(&mut self) {
        self.plan.limit = (self.plan.limit / 2).max(MIN_BYTES.min(self.max_bytes));
        self.headroom = 0;
        self.misses = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probes_up_after_three_full_blocks_with_headroom() {
        let mut budget = AdaptiveBlockBudget::new(
            2 * INITIAL_BYTES,
            Duration::from_millis(550),
            Duration::from_millis(50),
        );
        let work = Duration::from_millis(150);
        let handoff = Duration::from_millis(200);
        let interval = Duration::from_millis(545);
        for _ in 0..2 {
            budget.observe(INITIAL_BYTES, work, handoff, interval);
            assert_eq!(budget.plan.limit, INITIAL_BYTES);
        }
        budget.observe(INITIAL_BYTES, work, handoff, interval);
        assert_eq!(budget.plan.limit, INITIAL_BYTES + INITIAL_BYTES / 4);
        assert_eq!(
            budget.plan.additional_handoff(INITIAL_BYTES),
            Duration::from_millis(155)
        );
    }

    #[test]
    fn cuts_on_repeated_misses_without_charging_build_overrun_as_handoff() {
        let mut budget = AdaptiveBlockBudget::new(
            INITIAL_BYTES,
            Duration::from_millis(550),
            Duration::from_millis(50),
        );
        for _ in 0..2 {
            budget.observe(
                INITIAL_BYTES,
                Duration::from_millis(570),
                Duration::from_millis(80),
                Duration::from_millis(650),
            );
        }
        assert_eq!(budget.plan.limit, INITIAL_BYTES / 2);
        assert_eq!(
            budget.plan.additional_handoff(INITIAL_BYTES),
            Duration::from_millis(35)
        );
        for _ in 0..4 {
            budget.missed_view();
        }
        assert_eq!(budget.plan.limit, MIN_BYTES);
    }

    #[test]
    fn uses_a_smaller_handoff_estimate_for_smaller_blocks() {
        let mut budget = AdaptiveBlockBudget::new(
            INITIAL_BYTES,
            Duration::from_millis(550),
            Duration::from_millis(50),
        );
        budget.observe(
            INITIAL_BYTES,
            Duration::from_millis(200),
            Duration::from_millis(250),
            Duration::from_millis(550),
        );
        budget.observe(
            MIN_BYTES,
            Duration::from_millis(60),
            Duration::from_millis(100),
            Duration::from_millis(550),
        );
        assert_eq!(
            budget.plan.additional_handoff(MIN_BYTES),
            Duration::from_millis(55)
        );
        assert_eq!(
            budget.plan.additional_handoff(INITIAL_BYTES),
            Duration::from_millis(205)
        );
    }
}
