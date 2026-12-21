//! In-process watch event ring cache and wakeup signal shared by stores and API fan-out.
//!
//! The MVCC log remains the source of truth. The hub only carries recent committed
//! events for caught-up watchers; a cursor older than the retained ring is reported as
//! [`RingRead::Lagged`] so the caller replays from the store's log instead.

use std::collections::VecDeque;
use std::fmt;
use std::sync::Arc;

use tokio::sync::{watch, Mutex};

use crate::{EventKind, ResourceVersion, WatchEvent};

/// Result of reading the hub ring from a cursor.
#[non_exhaustive]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RingRead {
    /// Events matching the prefix in revision order and the next cursor.
    Events(Vec<WatchEvent>, ResourceVersion),
    /// The ring no longer holds every event after the cursor; replay from storage.
    Lagged,
}

struct Ring {
    capacity: usize,
    events: VecDeque<WatchEvent>,
    newest: ResourceVersion,
    floor: ResourceVersion,
}

struct Inner {
    state: Mutex<Ring>,
    changed: watch::Sender<ResourceVersion>,
}

/// Bounded recent-event cache and revision wakeup signal.
#[derive(Clone)]
pub struct WatchHub {
    inner: Arc<Inner>,
}

impl fmt::Debug for WatchHub {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WatchHub").finish_non_exhaustive()
    }
}

impl WatchHub {
    /// Create a hub retaining at most `capacity` events (minimum one).
    pub fn new(capacity: usize) -> Self {
        let (changed, _) = watch::channel(0);
        Self {
            inner: Arc::new(Inner {
                state: Mutex::new(Ring {
                    capacity: capacity.max(1),
                    events: VecDeque::new(),
                    newest: 0,
                    floor: 0,
                }),
                changed,
            }),
        }
    }

    /// Publish one committed local event; returns whether it advanced the hub.
    ///
    /// Duplicate or older revisions are ignored. A revision gap clears the ring so
    /// watchers between the gap fall back to the durable log.
    pub async fn publish(&self, event: WatchEvent) -> bool {
        if event.kind == EventKind::Bookmark {
            return false;
        }
        let mut state = self.inner.state.lock().await;
        if event.revision <= state.newest {
            return false;
        }
        if event.revision > state.newest.saturating_add(1) {
            state.events.clear();
            state.floor = event.revision.saturating_sub(1);
        }
        if state.events.len() >= state.capacity {
            if let Some(evicted) = state.events.pop_front() {
                state.floor = state.floor.max(evicted.revision);
            }
        }
        let revision = event.revision;
        state.newest = revision;
        state.events.push_back(event);
        drop(state);
        self.inner.changed.send_replace(revision);
        true
    }

    /// Advance the hub to a revision without supplying an event (seed or remote notify).
    ///
    /// The ring is cleared and cursors before `revision` are reported lagged so they
    /// replay from the durable log; cursors at or after `revision` remain caught up.
    pub async fn notify_revision(&self, revision: ResourceVersion) {
        let mut state = self.inner.state.lock().await;
        if revision <= state.newest {
            return;
        }
        state.newest = revision;
        state.floor = revision;
        state.events.clear();
        drop(state);
        self.inner.changed.send_replace(revision);
    }

    /// Subscribe to hub revision wakeups.
    pub fn subscribe(&self) -> watch::Receiver<ResourceVersion> {
        self.inner.changed.subscribe()
    }

    /// Record a durable compaction floor; older cursors must replay from storage.
    pub async fn set_floor(&self, revision: ResourceVersion) {
        let mut state = self.inner.state.lock().await;
        state.floor = state.floor.max(revision);
    }

    /// Wait until the hub advances past `cursor`, or return immediately if it already has.
    pub async fn wait_for_change(&self, cursor: ResourceVersion) {
        let mut receiver = self.inner.changed.subscribe();
        if *receiver.borrow_and_update() > cursor {
            return;
        }
        drop(receiver.changed().await);
    }

    /// Return the newest revision the hub has observed.
    pub async fn current_revision(&self) -> ResourceVersion {
        self.inner.state.lock().await.newest
    }

    /// Read retained events after `cursor` matching `prefix`, without touching storage.
    pub async fn read_from(&self, prefix: &str, cursor: ResourceVersion) -> RingRead {
        let state = self.inner.state.lock().await;
        if cursor < state.floor {
            return RingRead::Lagged;
        }
        if cursor >= state.newest {
            return RingRead::Events(Vec::new(), state.newest.max(cursor));
        }
        let events = state
            .events
            .iter()
            .filter(|event| event.revision > cursor && event_matches(event, prefix))
            .cloned()
            .collect();
        RingRead::Events(events, state.newest)
    }
}

fn event_matches(event: &WatchEvent, prefix: &str) -> bool {
    event
        .object
        .as_ref()
        .or(event.previous.as_ref())
        .is_some_and(|object| object.key.as_str().starts_with(prefix))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{StoreKey, StoredObject};
    use std::time::Duration;

    /// # Panics
    /// Panics only when a checked invariant or test fixture assertion fails.
    fn event(revision: ResourceVersion, name: &str) -> WatchEvent {
        let key = StoreKey::new(format!("/registry/configmaps/default/{name}")).unwrap();
        WatchEvent {
            previous: None,
            kind: EventKind::Added,
            revision,
            object: Some(StoredObject {
                key,
                value: name.as_bytes().to_vec(),
                revision,
            }),
        }
    }

    /// # Panics
    /// Panics when a caught-up or matching ring read differs.
    #[tokio::test]
    async fn read_from_returns_matching_events_and_advances_to_newest() {
        let hub = WatchHub::new(3);
        assert!(hub.publish(event(1, "a")).await);
        assert!(!hub.publish(event(1, "dup")).await);
        assert!(hub.publish(event(2, "b")).await);
        match hub.read_from("/registry/configmaps/", 0).await {
            RingRead::Events(events, next) => {
                assert_eq!(
                    events.iter().map(|e| e.revision).collect::<Vec<_>>(),
                    vec![1, 2]
                );
                assert_eq!(next, 2);
            }
            other => unreachable!("expected events, got {other:?}"),
        }
        match hub.read_from("/registry/pods/", 1).await {
            RingRead::Events(events, next) => {
                assert!(events.is_empty());
                assert_eq!(next, 2);
            }
            other => unreachable!("expected empty events, got {other:?}"),
        }
        assert_eq!(
            hub.read_from("/registry/configmaps/", 2).await,
            RingRead::Events(Vec::new(), 2)
        );
    }

    /// # Panics
    /// Panics when an evicted event does not mark the cursor lagged.
    #[tokio::test]
    async fn ring_eviction_reports_lagged_for_old_cursors_only() {
        let hub = WatchHub::new(2);
        assert!(hub.publish(event(1, "a")).await);
        assert!(hub.publish(event(2, "b")).await);
        assert!(hub.publish(event(3, "c")).await);
        assert_eq!(hub.read_from("/registry/", 0).await, RingRead::Lagged);
        match hub.read_from("/registry/", 1).await {
            RingRead::Events(events, next) => {
                assert_eq!(
                    events.iter().map(|e| e.revision).collect::<Vec<_>>(),
                    vec![2, 3]
                );
                assert_eq!(next, 3);
            }
            other => unreachable!("expected events, got {other:?}"),
        }
    }

    /// # Panics
    /// Panics when duplicate/gap/notify revision transitions misclassify cursors.
    #[tokio::test]
    async fn notify_revision_and_gaps_mark_only_older_cursors_lagged() {
        let hub = WatchHub::new(8);
        hub.notify_revision(5).await;
        assert_eq!(hub.read_from("/registry/", 4).await, RingRead::Lagged);
        assert_eq!(
            hub.read_from("/registry/", 5).await,
            RingRead::Events(Vec::new(), 5)
        );
        hub.notify_revision(4).await;
        assert_eq!(
            hub.read_from("/registry/", 5).await,
            RingRead::Events(Vec::new(), 5)
        );
        assert!(hub.publish(event(7, "gap")).await);
        assert_eq!(hub.read_from("/registry/", 5).await, RingRead::Lagged);
        match hub.read_from("/registry/", 6).await {
            RingRead::Events(events, next) => {
                assert_eq!(events.len(), 1);
                assert_eq!(next, 7);
            }
            other => unreachable!("expected events, got {other:?}"),
        }
        let bookmark = WatchEvent {
            previous: None,
            kind: EventKind::Bookmark,
            revision: 8,
            object: None,
        };
        assert!(!hub.publish(bookmark).await);
    }

    /// # Panics
    /// Panics when wait_for_change misses a wakeup or blocks while already advanced.
    #[tokio::test]
    async fn wait_for_change_wakes_on_publish_and_returns_when_already_advanced() {
        let hub = WatchHub::new(4);
        hub.notify_revision(3).await;
        assert!(
            tokio::time::timeout(Duration::from_millis(50), hub.wait_for_change(2))
                .await
                .is_ok()
        );
        let mut waiter = {
            let hub = hub.clone();
            tokio::spawn(async move { hub.wait_for_change(3).await })
        };
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut waiter)
                .await
                .is_err(),
            "waiting at the current revision must block for a later change"
        );
        assert!(hub.publish(event(4, "wake")).await);
        assert!(tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .is_ok_and(|result| result.is_ok()));
        assert!(!format!("{hub:?}").is_empty());
        let receiver = hub.subscribe();
        assert_eq!(*receiver.borrow(), 4);
        hub.set_floor(4).await;
        assert_eq!(hub.read_from("/registry/", 3).await, RingRead::Lagged);
        assert!(matches!(
            hub.read_from("/registry/", 4).await,
            RingRead::Events(_, _)
        ));
    }
}
