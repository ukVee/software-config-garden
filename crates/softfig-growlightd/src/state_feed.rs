//! The **state feed** (milestone `tui-split-subscribe`, decision D2): publishes
//! [`Event::FleetStatus`] and [`Event::Baton`] onto the hub whenever what they
//! carry changes, so a `subscribe` client never has to poll `status` or `baton`.
//!
//! Change is detected here, on its own thread, rather than in the drive loop:
//! one comparison serves every subscriber, and the loop, admission and usage are
//! left alone. Each tick builds the status reply and publishes it only if it
//! differs from the last one sent, then stats the default runtime baton (mtime,
//! length, inode) and re-reads and publishes it only when the stat moved. With
//! no subscriber the tick does nothing at all, and a quiet fleet publishes
//! nothing, so the feed costs no socket traffic.
//!
//! A subscriber's first frame comes from `subscribe` itself (a snapshot), not
//! from here; the feed only carries the changes after it. The first tick that
//! finds a subscriber publishes once, because it has nothing to compare with
//! yet; that repeats the snapshot, which the frames are designed to tolerate.

use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime};

use softfig_ipc::growlightd::{BatonReply, Event, FleetStatusReply};

use crate::daemon::Daemon;
use crate::hub::EventHub;
use crate::server::{read_runtime_baton, status_reply};
use crate::state::State;

/// How often the feed compares, milliseconds. It bounds how stale a
/// subscriber's header can be, and costs nothing while no one subscribes.
pub const STATE_FEED_MS: u64 = 500;

/// The baton file's identity for change detection: mtime, length, inode.
type BatonStat = (SystemTime, u64, u64);

/// The change detector. The reads are injected into [`StateFeed::tick`], so the
/// unit tests need no daemon.
#[derive(Debug)]
pub struct StateFeed {
    hub: EventHub,
    last_status: Option<FleetStatusReply>,
    last_baton_stat: Option<BatonStat>,
}

impl StateFeed {
    pub fn new(hub: EventHub) -> Self {
        Self {
            hub,
            last_status: None,
            last_baton_stat: None,
        }
    }

    /// One comparison pass; returns how many frames it published. `status` and
    /// `read_baton` are called only when someone is subscribed, and
    /// `read_baton` only when `baton_path`'s stat changed. A baton that can't be
    /// stat'd (absent) counts as its own state, so deleting it publishes the
    /// empty reply once.
    pub fn tick(
        &mut self,
        status: impl FnOnce() -> FleetStatusReply,
        baton_path: &Path,
        read_baton: impl FnOnce() -> BatonReply,
    ) -> usize {
        if self.hub.subscriber_count() == 0 {
            return 0;
        }
        let mut published = 0;
        let status = status();
        if self.last_status.as_ref() != Some(&status) {
            self.hub.publish(Event::FleetStatus {
                status: Box::new(status.clone()),
            });
            self.last_status = Some(status);
            published += 1;
        }
        let stat = baton_stat(baton_path);
        if stat != self.last_baton_stat {
            self.hub.publish(Event::Baton {
                baton: read_baton(),
            });
            self.last_baton_stat = stat;
            published += 1;
        }
        published
    }
}

fn baton_stat(path: &Path) -> Option<BatonStat> {
    let meta = std::fs::metadata(path).ok()?;
    Some((meta.modified().ok()?, meta.len(), meta.ino()))
}

/// Spawn the feed: loop [`StateFeed::tick`] every `interval` until the daemon
/// enters `Stopping`, like [`spawn_bus_tailer`](crate::bus::spawn_bus_tailer).
/// Returns the join handle so `main` can join it on shutdown.
pub fn spawn_state_feed(daemon: Daemon, interval: Duration) -> std::io::Result<JoinHandle<()>> {
    thread::Builder::new()
        .name("growlightd-state-feed".into())
        .spawn(move || {
            let mut feed = StateFeed::new(daemon.hub.clone());
            while daemon.state() != State::Stopping {
                let dir = daemon.runtime_dir();
                feed.tick(
                    || status_reply(&daemon),
                    &dir.join("baton.md"),
                    || read_runtime_baton(&dir, None),
                );
                thread::sleep(interval);
            }
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::GrowlightdConfig;

    fn status_of(daemon: &Daemon) -> FleetStatusReply {
        status_reply(daemon)
    }

    fn drain(sub: &crate::hub::Subscription) -> Vec<Event> {
        std::iter::from_fn(|| sub.try_recv().ok()).collect()
    }

    fn baton(text: &str) -> BatonReply {
        BatonReply {
            agent: None,
            path: "baton.md".into(),
            text: text.into(),
        }
    }

    #[test]
    fn tick_publishes_status_only_when_it_changes() {
        let daemon = Daemon::new(GrowlightdConfig::new(
            "/run/g.sock".into(),
            "/garden".into(),
        ));
        let hub = EventHub::new();
        let sub = hub.subscribe();
        let mut feed = StateFeed::new(hub);
        let tmp = tempfile::tempdir().unwrap();
        let no_baton = tmp.path().join("baton.md");

        // First tick: nothing to compare with, so it publishes.
        assert_eq!(
            feed.tick(|| status_of(&daemon), &no_baton, || unreachable!()),
            1
        );
        assert!(matches!(
            drain(&sub).as_slice(),
            [Event::FleetStatus { .. }]
        ));

        // Unchanged: nothing.
        assert_eq!(
            feed.tick(|| status_of(&daemon), &no_baton, || unreachable!()),
            0
        );
        assert!(drain(&sub).is_empty());

        // Pausing changes the reply: one frame carrying the new state.
        daemon.inner.lock().unwrap().control.pause();
        assert_eq!(
            feed.tick(|| status_of(&daemon), &no_baton, || unreachable!()),
            1
        );
        match drain(&sub).as_slice() {
            [Event::FleetStatus { status }] => assert!(status.paused),
            other => panic!("expected one status frame, got {other:?}"),
        }
    }

    #[test]
    fn tick_publishes_baton_only_when_the_file_stat_changes() {
        let daemon = Daemon::new(GrowlightdConfig::new(
            "/run/g.sock".into(),
            "/garden".into(),
        ));
        let hub = EventHub::new();
        let sub = hub.subscribe();
        let mut feed = StateFeed::new(hub);
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("baton.md");

        // Absent before and after the first tick: only the status frame.
        assert_eq!(
            feed.tick(|| status_of(&daemon), &path, || unreachable!()),
            1
        );
        drain(&sub);

        std::fs::write(&path, "one").unwrap();
        assert_eq!(feed.tick(|| status_of(&daemon), &path, || baton("one")), 1);
        assert_eq!(
            drain(&sub),
            vec![Event::Baton {
                baton: baton("one")
            }]
        );

        // Same file, untouched: the reader is not even called.
        assert_eq!(
            feed.tick(|| status_of(&daemon), &path, || unreachable!()),
            0
        );

        // A different length is a different stat, whatever the mtime granularity.
        std::fs::write(&path, "one two").unwrap();
        assert_eq!(
            feed.tick(|| status_of(&daemon), &path, || baton("one two")),
            1
        );
        assert_eq!(
            drain(&sub),
            vec![Event::Baton {
                baton: baton("one two")
            }]
        );

        // Removing it publishes the empty reply once.
        std::fs::remove_file(&path).unwrap();
        assert_eq!(feed.tick(|| status_of(&daemon), &path, || baton("")), 1);
        assert_eq!(
            feed.tick(|| status_of(&daemon), &path, || unreachable!()),
            0
        );
    }

    #[test]
    fn tick_does_nothing_without_subscribers() {
        let hub = EventHub::new();
        let mut feed = StateFeed::new(hub.clone());
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("baton.md");
        std::fs::write(&path, "x").unwrap();
        // Neither read runs: a quiet TUI-less daemon does no work per tick.
        assert_eq!(feed.tick(|| unreachable!(), &path, || unreachable!()), 0);

        // A subscriber arriving later still gets the first comparison.
        let sub = hub.subscribe();
        let daemon = Daemon::new(GrowlightdConfig::new(
            "/run/g.sock".into(),
            "/garden".into(),
        ));
        assert_eq!(feed.tick(|| status_of(&daemon), &path, || baton("x")), 2);
        assert_eq!(drain(&sub).len(), 2);
    }
}
