//! Sticky multi-endpoint selection with bounded failure backoff.

use std::time::Duration;

/// Ordered sticky selector over a fixed list of server endpoints.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EndpointSelector {
    len: usize,
    active: usize,
    failures: u32,
}

impl EndpointSelector {
    /// Create a selector for `len` ordered endpoints; zero is allowed but selects nothing.
    pub fn new(len: usize) -> Self {
        Self {
            len,
            active: 0,
            failures: 0,
        }
    }
    /// Index of the current sticky endpoint.
    pub fn active(&self) -> usize {
        self.active
    }
    /// Number of configured endpoints.
    pub fn len(&self) -> usize {
        self.len
    }
    /// Whether no endpoint is configured.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    /// Candidate indices in order: active first, then round-robin through the rest.
    pub fn order(&self) -> Vec<usize> {
        if self.len == 0 {
            return Vec::new();
        }
        let active = self.active.min(self.len - 1);
        (0..self.len)
            .map(|offset| (active + offset) % self.len)
            .collect()
    }
    /// Record a successful request, making `index` sticky and clearing failures.
    pub fn success(&mut self, index: usize) {
        if index < self.len {
            self.active = index;
            self.failures = 0;
        }
    }
    /// Record a retryable failure, advancing round-robin when the active endpoint failed.
    pub fn failure(&mut self, index: usize) {
        if self.len == 0 || index >= self.len {
            return;
        }
        if index == self.active {
            self.active = (index + 1) % self.len;
        }
        self.failures = self.failures.saturating_add(1);
    }
    /// Bounded exponential backoff derived from consecutive failures (0.25s to 4s).
    pub fn backoff(&self) -> Duration {
        let shift = self.failures.min(4);
        Duration::from_millis(250u64.saturating_mul(1u64 << shift))
    }
}

/// Whether an HTTP status is a retryable server failure.
pub fn retryable_status(status: u16) -> bool {
    (500..=599).contains(&status)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// # Panics
    /// Panics when endpoint ordering or active selection differs from the selector contract.
    #[test]
    fn selector_stays_sticky_and_round_robins_on_failure() {
        let mut selector = EndpointSelector::new(3);
        assert_eq!(selector.order(), vec![0, 1, 2], "initial order");
        selector.success(1);
        assert_eq!(selector.active(), 1, "success makes endpoint sticky");
        assert_eq!(selector.order(), vec![1, 2, 0], "round-robin from active");
        selector.failure(1);
        assert_eq!(selector.active(), 2, "failure advances active");
        selector.failure(0);
        assert_eq!(
            selector.active(),
            2,
            "non-active failure leaves sticky active"
        );
        selector.failure(2);
        assert_eq!(selector.active(), 0, "wraps to first endpoint");
        assert_eq!(selector.len(), 3, "length");
        assert!(!selector.is_empty(), "non-empty");
        let empty = EndpointSelector::new(0);
        assert!(empty.is_empty(), "empty selector");
        assert!(empty.order().is_empty(), "empty order");
        let mut empty = empty;
        empty.failure(0);
        empty.success(0);
        assert_eq!(empty.active(), 0, "empty selector ignores updates");
        let mut bounds = EndpointSelector::new(3);
        bounds.success(3);
        assert_eq!(bounds.active(), 0, "out-of-range success ignored");
        bounds.failure(4);
        assert_eq!(
            bounds.backoff(),
            Duration::from_millis(250),
            "out-of-range failure ignored"
        );
    }

    /// # Panics
    /// Panics when an out-of-range active index is not clamped to the last endpoint.
    #[test]
    fn order_clamps_out_of_range_active_index() {
        let forced = EndpointSelector {
            len: 3,
            active: 99,
            failures: 0,
        };
        assert_eq!(
            forced.order(),
            vec![2, 0, 1],
            "out-of-range active clamps to last endpoint"
        );
    }

    /// # Panics
    /// Panics when backoff growth, saturation or status classification changes.
    #[test]
    fn backoff_is_bounded_and_status_classification_is_5xx_only() {
        let mut selector = EndpointSelector::new(1);
        assert_eq!(
            selector.backoff(),
            Duration::from_millis(250),
            "initial backoff"
        );
        for expected in [500u64, 1000, 2000, 4000, 4000, 4000] {
            selector.failure(0);
            assert_eq!(
                selector.backoff(),
                Duration::from_millis(expected),
                "bounded failure backoff"
            );
        }
        selector.success(0);
        assert_eq!(
            selector.backoff(),
            Duration::from_millis(250),
            "success resets backoff"
        );
        assert!(!retryable_status(499), "499 is not retryable");
        assert!(retryable_status(500), "500 is retryable");
        assert!(retryable_status(599), "599 is retryable");
        assert!(!retryable_status(600), "600 is not retryable");
    }
}
