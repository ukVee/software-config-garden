//! Admission control over running jobs (pre-merge review M6): at most
//! `max_jobs` jobs run at once; every extra offer queues behind a real
//! `queue_pos` and is rejected `busy-timeout` once its wait exceeds the bound.
//!
//! The running count is the authority for `RunnerCaps.active_jobs`, which the
//! requester uses for least-loaded selection (spec §5.1) — the whole reason a
//! runner advertises how busy it is.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

/// The shared admission state. Owned by [`crate::wire::WireServer`] in an
/// `Arc`, because the reservation must outlive a single connection thread.
pub struct Admission {
    /// Jobs currently running (each holds one [`Slot`]).
    active: AtomicUsize,
    /// Offers currently queued, waiting for a slot.
    waiting: AtomicUsize,
    /// Guards the check-and-increment of `active`/`waiting` and the wait.
    mu: Mutex<()>,
    cv: Condvar,
}

/// A reserved running slot. The job holds it for its whole run; dropping it —
/// on any exit path, error or not — releases the slot so a queued offer can
/// start.
pub struct Slot(Arc<Admission>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.release();
    }
}

impl std::fmt::Debug for Slot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Slot")
    }
}

impl Admission {
    pub fn new() -> Self {
        Self {
            active: AtomicUsize::new(0),
            waiting: AtomicUsize::new(0),
            mu: Mutex::new(()),
            cv: Condvar::new(),
        }
    }

    /// Decide an offer's fate. `Ok(slot)` reserves a slot now (`queue_pos = 0`).
    /// `Err(pos)` means the runner is at capacity and this offer is `pos`th in
    /// line; the caller sends `JobAccept{queue_pos: pos}` and then either
    /// [`wait_slot`](Self::wait_slot) or [`abandon`](Self::abandon).
    pub fn offer(self: &Arc<Self>, max_jobs: u32) -> Result<Slot, usize> {
        let max = max_jobs.max(1) as usize;
        let _g = self.mu.lock().unwrap();
        if self.active.load(Ordering::SeqCst) < max {
            self.active.fetch_add(1, Ordering::SeqCst);
            Ok(Slot(Arc::clone(self)))
        } else {
            Err(self.waiting.fetch_add(1, Ordering::SeqCst) + 1)
        }
    }

    /// A queued offer blocks here until a slot frees. `Some(slot)` reserves the
    /// slot; `None` means the wait outlasted `timeout` (the caller rejects
    /// `busy-timeout`). Consumes this offer's queue position.
    pub fn wait_slot(self: &Arc<Self>, max_jobs: u32, timeout: Duration) -> Option<Slot> {
        let max = max_jobs.max(1) as usize;
        let mut g = self.mu.lock().unwrap();
        loop {
            if self.active.load(Ordering::SeqCst) < max {
                self.active.fetch_add(1, Ordering::SeqCst);
                self.waiting.fetch_sub(1, Ordering::SeqCst);
                return Some(Slot(Arc::clone(self)));
            }
            let (ng, res) = self.cv.wait_timeout(g, timeout).unwrap();
            g = ng;
            if res.timed_out() {
                self.waiting.fetch_sub(1, Ordering::SeqCst);
                return None;
            }
        }
    }

    /// Give back a queue position reserved by [`offer`](Self::offer) when the
    /// offer's connection ends before it can wait (a departed requester).
    pub fn abandon(&self) {
        self.waiting.fetch_sub(1, Ordering::SeqCst);
    }

    /// Release a running slot, waking one queued offer.
    fn release(&self) {
        self.active.fetch_sub(1, Ordering::SeqCst);
        self.cv.notify_one();
    }

    /// The current running count, for `RunnerCaps.active_jobs`.
    pub fn active(&self) -> u32 {
        self.active.load(Ordering::SeqCst) as u32
    }
}

impl Default for Admission {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn holds_at_most_max_jobs_and_queues_the_rest() {
        let a = Arc::new(Admission::new());
        // max_jobs = 2: the first two offers run now, the rest queue with a
        // real (increasing) position.
        let _j1 = a.offer(2).unwrap();
        let _j2 = a.offer(2).unwrap();
        assert_eq!(a.offer(2).unwrap_err(), 1, "third offer is 1st in line");
        assert_eq!(a.offer(2).unwrap_err(), 2, "fourth offer is 2nd in line");
        assert_eq!(a.active(), 2);
    }

    #[test]
    fn a_queued_offer_with_no_freed_slot_times_out() {
        let a = Arc::new(Admission::new());
        let _j1 = a.offer(1).unwrap(); // max_jobs = 1 is now full
        assert_eq!(a.offer(1).unwrap_err(), 1);
        // No slot has freed: the wait times out (the caller rejects busy-timeout).
        assert!(a.wait_slot(1, Duration::from_millis(20)).is_none());
    }

    #[test]
    fn a_queued_offer_waits_and_a_freed_slot_lets_it_start() {
        let a = Arc::new(Admission::new());
        let j1 = a.offer(1).unwrap(); // the only slot, max_jobs = 1
        assert_eq!(a.offer(1).unwrap_err(), 1);

        // Another thread drops the running slot after a delay; the queued
        // offer's wait then returns a fresh slot.
        let dropper = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(40));
            drop(j1);
        });
        let slot = a.wait_slot(1, Duration::from_secs(5)).expect("a slot freed");
        assert_eq!(a.active(), 1, "the new slot is held while it runs");
        drop(slot);
        dropper.join().unwrap();
        assert_eq!(a.active(), 0, "dropping the slot released it");
    }

    #[test]
    fn a_slot_releases_on_drop() {
        let a = Arc::new(Admission::new());
        {
            let _s = a.offer(1).unwrap();
            assert_eq!(a.active(), 1);
        }
        assert_eq!(a.active(), 0, "the slot guard released its reservation");
    }

    #[test]
    fn abandon_returns_a_queue_position_without_a_slot() {
        let a = Arc::new(Admission::new());
        let _j1 = a.offer(1).unwrap();
        assert_eq!(a.offer(1).unwrap_err(), 1);
        a.abandon(); // the requester vanished before waiting
        // The runner is still full (abandon does not free a slot), and the next
        // offer is again 1st in line rather than 2nd.
        assert_eq!(a.active(), 1);
        assert_eq!(a.offer(1).unwrap_err(), 1);
    }

    #[test]
    fn max_jobs_zero_is_clamped_to_one() {
        let a = Arc::new(Admission::new());
        let _j1 = a.offer(0).unwrap();
        assert_eq!(a.offer(0).unwrap_err(), 1, "0 max_jobs still runs one job");
    }
}
