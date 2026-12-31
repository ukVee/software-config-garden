//! Admission control over running jobs (pre-merge review M6): at most
//! `max_jobs` jobs run at once; every extra offer queues behind a real
//! `queue_pos` and is rejected `busy-timeout` once its wait exceeds the bound.
//!
//! The running count is the authority for `RunnerCaps.active_jobs`, which the
//! requester uses for least-loaded selection (spec §5.1) — the whole reason a
//! runner advertises how busy it is.

use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// The shared admission state. Owned by [`crate::wire::WireServer`] in an
/// `Arc`, because the reservation must outlive a single connection thread.
pub struct Admission {
    /// Every change to the counts happens under this lock and is followed by a
    /// `notify_all`, so a waiter cannot miss a wakeup.
    state: Mutex<State>,
    cv: Condvar,
}

#[derive(Default)]
struct State {
    /// Jobs currently running (each holds one [`Slot`]).
    active: usize,
    next_ticket: u64,
    /// The tickets of the queued offers, in arrival order.
    queue: VecDeque<u64>,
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

/// A place in the queue. Dropping it (the requester left, the wait ran out)
/// gives the place up, so the offers behind it move forward.
pub struct Waiting {
    admission: Arc<Admission>,
    ticket: u64,
    position: usize,
}

/// How a queued offer's wait ended.
#[derive(Debug)]
pub enum Waited {
    /// A slot freed and is now held.
    Started(Slot),
    /// The wait outlasted its bound (the caller rejects `busy-timeout`).
    TimedOut,
    /// The caller's check said nobody wants the job any more.
    Abandoned,
}

impl Waiting {
    /// The place in line at the time of the offer, 1 for the next to run.
    pub fn position(&self) -> usize {
        self.position
    }

    /// Block until this offer is first in line and a slot is free, or the wait
    /// outlasts `timeout`. Every `tick` of waiting calls `still_wanted`
    /// (without the lock), and `false` ends the wait.
    pub fn wait(
        self,
        max_jobs: u32,
        timeout: Duration,
        tick: Duration,
        mut still_wanted: impl FnMut() -> bool,
    ) -> Waited {
        let max = max_jobs.max(1) as usize;
        let deadline = Instant::now() + timeout;
        let mut next_tick = Instant::now() + tick;
        let mut st = self.admission.lock();
        loop {
            // Looked at before the deadline, so a slot that frees as the wait
            // runs out is still taken.
            if st.queue.front() == Some(&self.ticket) && st.active < max {
                st.queue.pop_front();
                st.active += 1;
                drop(st);
                // More than one slot may be free (`max_jobs` was raised).
                self.admission.cv.notify_all();
                return Waited::Started(Slot(Arc::clone(&self.admission)));
            }
            let now = Instant::now();
            if now >= deadline {
                drop(st);
                return Waited::TimedOut;
            }
            if now >= next_tick {
                drop(st);
                if !still_wanted() {
                    return Waited::Abandoned;
                }
                next_tick = Instant::now() + tick;
                st = self.admission.lock();
                continue;
            }
            let wake = deadline.min(next_tick);
            st = self.admission.cv.wait_timeout(st, wake - now).unwrap().0;
        }
    }
}

impl Drop for Waiting {
    fn drop(&mut self) {
        self.admission.lock().queue.retain(|t| *t != self.ticket);
        self.admission.cv.notify_all();
    }
}

impl std::fmt::Debug for Waiting {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Waiting({})", self.position)
    }
}

impl Admission {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(State::default()),
            cv: Condvar::new(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    /// Decide an offer's fate. `Ok(slot)` reserves a slot now (`queue_pos = 0`),
    /// which happens only when no earlier offer is waiting. `Err(waiting)` is a
    /// place in line: the caller sends `JobAccept{queue_pos}` and then
    /// [`Waiting::wait`]s.
    pub fn offer(self: &Arc<Self>, max_jobs: u32) -> Result<Slot, Waiting> {
        let max = max_jobs.max(1) as usize;
        let mut st = self.lock();
        if st.active < max && st.queue.is_empty() {
            st.active += 1;
            Ok(Slot(Arc::clone(self)))
        } else {
            let ticket = st.next_ticket;
            st.next_ticket += 1;
            st.queue.push_back(ticket);
            Err(Waiting {
                admission: Arc::clone(self),
                ticket,
                position: st.queue.len(),
            })
        }
    }

    /// Release a running slot and wake the queue.
    fn release(&self) {
        self.lock().active -= 1;
        self.cv.notify_all();
    }

    /// The current running count, for `RunnerCaps.active_jobs`.
    pub fn active(&self) -> u32 {
        self.lock().active as u32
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

    /// Wait without a tick check: `Some` when a slot was taken.
    fn wait(w: Waiting, max_jobs: u32, timeout: Duration) -> Option<Slot> {
        match w.wait(max_jobs, timeout, timeout, || true) {
            Waited::Started(slot) => Some(slot),
            _ => None,
        }
    }

    #[test]
    fn holds_at_most_max_jobs_and_queues_the_rest() {
        let a = Arc::new(Admission::new());
        // max_jobs = 2: the first two offers run now, the rest queue with a
        // real (increasing) position.
        let _j1 = a.offer(2).unwrap();
        let _j2 = a.offer(2).unwrap();
        let w1 = a.offer(2).unwrap_err();
        let w2 = a.offer(2).unwrap_err();
        assert_eq!(w1.position(), 1, "third offer is 1st in line");
        assert_eq!(w2.position(), 2, "fourth offer is 2nd in line");
        assert_eq!(a.active(), 2);
    }

    #[test]
    fn a_queued_offer_with_no_freed_slot_times_out() {
        let a = Arc::new(Admission::new());
        let _j1 = a.offer(1).unwrap(); // max_jobs = 1 is now full
        let w = a.offer(1).unwrap_err();
        // No slot has freed: the wait times out (the caller rejects busy-timeout).
        assert!(wait(w, 1, Duration::from_millis(20)).is_none());
        // The timed-out offer no longer holds a place.
        assert_eq!(a.offer(1).unwrap_err().position(), 1);
    }

    #[test]
    fn a_queued_offer_waits_and_a_freed_slot_lets_it_start() {
        let a = Arc::new(Admission::new());
        let j1 = a.offer(1).unwrap(); // the only slot, max_jobs = 1
        let w = a.offer(1).unwrap_err();

        // Another thread drops the running slot after a delay; the queued
        // offer's wait then returns a fresh slot.
        let dropper = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(40));
            drop(j1);
        });
        let slot = wait(w, 1, Duration::from_secs(5)).expect("a slot freed");
        assert_eq!(a.active(), 1, "the new slot is held while it runs");
        drop(slot);
        dropper.join().unwrap();
        assert_eq!(a.active(), 0, "dropping the slot released it");
    }

    #[test]
    fn a_new_offer_does_not_barge_past_a_queued_one() {
        let a = Arc::new(Admission::new());
        let j1 = a.offer(1).unwrap();
        let w1 = a.offer(1).unwrap_err();
        // The slot frees before the queued offer has woken up.
        drop(j1);
        let late = a.offer(1).expect_err("the queued offer is first");
        assert_eq!(late.position(), 2);
        assert!(wait(w1, 1, Duration::ZERO).is_some());
    }

    #[test]
    fn the_queue_is_served_in_arrival_order() {
        let a = Arc::new(Admission::new());
        let j1 = a.offer(1).unwrap();
        let w1 = a.offer(1).unwrap_err();
        let w2 = a.offer(1).unwrap_err();
        drop(j1);
        assert!(
            wait(w2, 1, Duration::from_millis(20)).is_none(),
            "the second in line must not overtake the first"
        );
        assert!(wait(w1, 1, Duration::ZERO).is_some());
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
    fn dropping_a_queue_place_moves_the_others_forward() {
        let a = Arc::new(Admission::new());
        let j1 = a.offer(1).unwrap();
        let w1 = a.offer(1).unwrap_err();
        let w2 = a.offer(1).unwrap_err();
        drop(w1); // the requester vanished before waiting
        // Giving up a place does not free a slot.
        assert_eq!(a.active(), 1);
        drop(j1);
        assert!(wait(w2, 1, Duration::ZERO).is_some());
    }

    #[test]
    fn a_wait_nobody_wants_ends_and_gives_up_its_place() {
        let a = Arc::new(Admission::new());
        let _j1 = a.offer(1).unwrap();
        let w = a.offer(1).unwrap_err();
        let mut ticks = 0;
        let waited = w.wait(1, Duration::from_secs(5), Duration::from_millis(5), || {
            ticks += 1;
            ticks < 3
        });
        assert!(matches!(waited, Waited::Abandoned), "got {waited:?}");
        assert_eq!(ticks, 3, "checked once per tick until it said no");
        assert_eq!(a.offer(1).unwrap_err().position(), 1);
    }

    #[test]
    fn max_jobs_zero_is_clamped_to_one() {
        let a = Arc::new(Admission::new());
        let _j1 = a.offer(0).unwrap();
        assert_eq!(
            a.offer(0).unwrap_err().position(),
            1,
            "0 max_jobs still runs one job"
        );
    }
}
