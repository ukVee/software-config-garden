//! keeperd's requester-side job table (spec remote-runner §6, §8).
//!
//! The requester keeps the last N jobs **in memory** to spare the tablet's
//! eMMC (the "prefer in-memory" constraint) — no disk by default. Each row
//! holds a bounded per-job log ring (default 4 MiB); `--log-file` on the CLI
//! writes a file only where the caller asks. The runner's own durable
//! `jobs.ndjson` (slice 006) remains the system of record for what the runner
//! has ever executed; this table is the requester's session-scoped view that
//! backs `softfig run ls|show|logs` and (later) `--detach`/`attach`/`cancel`.
//!
//! In-memory by design, like [`crate::daemon::DaemonInner::holders`]: a
//! `daemon cycle` resets it to empty.

use std::collections::VecDeque;

use softfig_ipc::verbs::{
    RunnerJobLogReply, RunnerJobLsReply, RunnerJobShowReply, RunnerJobSummary,
};

/// The default bound on the job table (last N jobs). A config knob can lift
/// this later; the spec only requires it be bounded.
pub const DEFAULT_MAX_JOBS: usize = 128;

/// The default bound on a single job's in-memory log ring (spec §6: ~4 MiB).
pub const LOG_RING_CAP: usize = 4 * 1024 * 1024;

/// The table-wide log byte budget (spec §6 Logs): the sum of every row's ring
/// is capped here, replacing the review's "128 × 4 MiB" worst case with one
/// number. Trimmed oldest-first; job metadata is never dropped for log bytes.
pub const JOB_TABLE_LOG_BUDGET: usize = 32 * 1024 * 1024;

/// The lifecycle-state label for a job still running (no terminal row yet).
pub const STATE_RUNNING: &str = "running";

/// A bounded byte ring for one job's log (stdout/stderr/system bytes in arrival
/// order). Drops the oldest bytes once `cap` is exceeded — never grows past it.
#[derive(Debug, Default, Clone)]
pub struct JobLogRing {
    bytes: Vec<u8>,
    cap: usize,
}

impl JobLogRing {
    pub fn new(cap: usize) -> Self {
        Self {
            bytes: Vec::with_capacity(cap.min(1 << 20)),
            cap,
        }
    }

    /// Append bytes, evicting from the front once over `cap`.
    pub fn append(&mut self, chunk: &[u8]) {
        if self.bytes.len() + chunk.len() <= self.cap {
            self.bytes.extend_from_slice(chunk);
            return;
        }
        // Keep the tail: drop the oldest bytes so the new chunk fits.
        let keep = self.cap.saturating_sub(chunk.len().min(self.cap));
        if keep < self.bytes.len() {
            let start = self.bytes.len() - keep;
            self.bytes.drain(..start);
        }
        let tail = chunk.len().min(self.cap);
        self.bytes.extend_from_slice(&chunk[chunk.len() - tail..]);
    }

    /// Drop the oldest `n` bytes (all of them when `n >= len`), keeping the
    /// tail — the table-wide budget trims the oldest job's ring with this.
    pub fn drop_oldest(&mut self, n: usize) {
        if n >= self.bytes.len() {
            self.bytes.clear();
        } else {
            self.bytes.drain(..n);
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

/// One job row in the requester-side table (spec §6 step 9's requester field
/// set, plus the `where` tag from §9). A row is inserted at start and completed
/// at finish; the log ring accumulates in between.
#[derive(Debug, Clone)]
pub struct RunnerJob {
    pub job_id: String,
    pub requester_device: String,
    pub repo_key: String,
    pub source_id: String,
    pub snapshot_commit: String,
    pub profile: String,
    pub cmd: Vec<String>,
    pub env_names: Vec<String>,
    pub toolchain: String,
    pub cache: String,
    pub where_: String,
    pub endpoint: String,
    pub runner_identity: String,
    pub cancelled: bool,
    pub started_at: i64,
    pub finished_at: Option<i64>,
    pub exit: Option<i32>,
    pub attestation_hash: Option<String>,
    pub attestation: Option<String>,
    pub log: JobLogRing,
}

impl RunnerJob {
    /// The lifecycle state: `running` until a terminal row lands, then
    /// `done`/`failed` from the exit code.
    pub fn state(&self) -> &'static str {
        if self.cancelled {
            return "cancelled";
        }
        match self.exit {
            None => STATE_RUNNING,
            Some(0) => "done",
            Some(_) => "failed",
        }
    }

    pub fn to_summary(&self) -> RunnerJobSummary {
        RunnerJobSummary {
            job_id: self.job_id.clone(),
            started_at: self.started_at,
            finished_at: self.finished_at,
            exit: self.exit,
            where_: self.where_.clone(),
            profile: self.profile.clone(),
            cmd: self.cmd.clone(),
            state: self.state().to_string(),
        }
    }

    pub fn to_show(&self) -> RunnerJobShowReply {
        RunnerJobShowReply {
            job_id: self.job_id.clone(),
            requester_device: self.requester_device.clone(),
            repo_key: self.repo_key.clone(),
            source_id: self.source_id.clone(),
            snapshot_commit: self.snapshot_commit.clone(),
            profile: self.profile.clone(),
            cmd: self.cmd.clone(),
            env_names: self.env_names.clone(),
            toolchain: self.toolchain.clone(),
            cache: self.cache.clone(),
            started_at: self.started_at,
            finished_at: self.finished_at,
            exit: self.exit,
            attestation_hash: self.attestation_hash.clone(),
            attestation: self.attestation.clone(),
            where_: self.where_.clone(),
            state: self.state().to_string(),
            endpoint: self.endpoint.clone(),
            runner_identity: self.runner_identity.clone(),
            log_bytes: self.log.len(),
        }
    }

    pub fn to_log(&self) -> RunnerJobLogReply {
        use base64::Engine as _;
        RunnerJobLogReply {
            job_id: self.job_id.clone(),
            log_base64: base64::engine::general_purpose::STANDARD.encode(self.log.as_bytes()),
        }
    }
}

/// The bounded, in-memory job table (newest first).
#[derive(Debug, Default, Clone)]
pub struct RunnerJobTable {
    jobs: VecDeque<RunnerJob>,
    max_jobs: usize,
    /// The total byte budget across every row's log ring (spec §6).
    log_budget: usize,
}

/// The shortest job-id prefix that `find` accepts.
pub const MIN_ID_PREFIX: usize = 8;

/// Why a job-id lookup did not resolve to one row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FindError {
    NotFound,
    TooShort,
    Ambiguous,
}

impl FindError {
    pub fn message(self, job_id: &str) -> String {
        match self {
            Self::NotFound => format!("no job matches {job_id:?}"),
            Self::TooShort => format!(
                "job id {job_id:?} is too short: give the full id or at least {MIN_ID_PREFIX} characters of it"
            ),
            Self::Ambiguous => {
                format!("job id {job_id:?} matches more than one job: give more of it")
            }
        }
    }
}

impl RunnerJobTable {
    pub fn new(max_jobs: usize) -> Self {
        Self {
            jobs: VecDeque::new(),
            max_jobs,
            log_budget: JOB_TABLE_LOG_BUDGET,
        }
    }

    /// A table with an explicit log budget (tests).
    pub fn with_log_budget(max_jobs: usize, log_budget: usize) -> Self {
        Self {
            jobs: VecDeque::new(),
            max_jobs,
            log_budget,
        }
    }

    /// The sum of every row's log ring, in bytes.
    pub fn total_log_bytes(&self) -> usize {
        self.jobs.iter().map(|j| j.log.len()).sum()
    }

    /// Enforce the table-wide log budget (spec §6): trim the OLDEST job's log
    /// ring first (dropping its oldest bytes). Rows are never dropped here —
    /// the row count is bounded by `max_jobs`, not the log budget — so job
    /// metadata (id, exit, endpoint) survives even when every log is trimmed.
    pub fn enforce_log_budget(&mut self) {
        let mut excess = self.total_log_bytes().saturating_sub(self.log_budget);
        for job in self.jobs.iter_mut().rev() {
            if excess == 0 {
                break;
            }
            let freed = job.log.len().min(excess);
            job.log.drop_oldest(freed);
            excess -= freed;
        }
    }

    /// Insert a row at the front, evicting the oldest beyond `max_jobs`.
    pub fn insert(&mut self, job: RunnerJob) {
        self.jobs.push_front(job);
        while self.jobs.len() > self.max_jobs {
            self.jobs.pop_back();
        }
    }

    /// Find a row by job id: the exact id, else a *unique* prefix of at least
    /// [`MIN_ID_PREFIX`] characters. An empty or short prefix and an ambiguous
    /// one are refused, never resolved to "the newest match" — `cancel` acts on
    /// whatever this returns.
    pub fn find(&self, job_id: &str) -> Result<&RunnerJob, FindError> {
        self.index_of(job_id).map(|i| &self.jobs[i])
    }

    /// The row with exactly this id (an upsert key, never a prefix).
    pub fn find_mut(&mut self, job_id: &str) -> Option<&mut RunnerJob> {
        self.jobs.iter_mut().find(|j| j.job_id == job_id)
    }

    /// Remove the row with exactly this id if it holds no outcome: the attempt
    /// it announced never started on the runner.
    pub fn discard_unstarted(&mut self, job_id: &str) {
        self.jobs
            .retain(|j| j.job_id != job_id || j.exit.is_some() || j.cancelled);
    }

    fn index_of(&self, job_id: &str) -> Result<usize, FindError> {
        let id = job_id.trim().to_lowercase();
        if let Some(i) = self.jobs.iter().position(|j| j.job_id == id) {
            return Ok(i);
        }
        if id.len() < MIN_ID_PREFIX {
            return Err(FindError::TooShort);
        }
        let mut hits = self
            .jobs
            .iter()
            .enumerate()
            .filter(|(_, j)| j.job_id.starts_with(&id));
        match (hits.next(), hits.next()) {
            (None, _) => Err(FindError::NotFound),
            (Some((i, _)), None) => Ok(i),
            (Some(_), Some(_)) => Err(FindError::Ambiguous),
        }
    }

    pub fn ls(&self) -> RunnerJobLsReply {
        RunnerJobLsReply {
            jobs: self.jobs.iter().map(RunnerJob::to_summary).collect(),
        }
    }

    pub fn len(&self) -> usize {
        self.jobs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.jobs.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn job(id: &str) -> RunnerJob {
        RunnerJob {
            job_id: id.to_string(),
            requester_device: "tablet".to_string(),
            repo_key: String::new(),
            source_id: String::new(),
            snapshot_commit: String::new(),
            profile: "gate".to_string(),
            cmd: vec!["cargo".to_string(), "test".to_string()],
            env_names: vec![],
            toolchain: "rust".to_string(),
            cache: "shared".to_string(),
            where_: "remote".to_string(),
            endpoint: String::new(),
            runner_identity: String::new(),
            cancelled: false,
            started_at: 1,
            finished_at: None,
            exit: None,
            attestation_hash: None,
            attestation: None,
            log: JobLogRing::new(LOG_RING_CAP),
        }
    }

    #[test]
    fn discard_removes_only_an_outcomeless_row() {
        let mut t = RunnerJobTable::new(8);
        let mut done = job("bbbbbbbbbbbb");
        done.exit = Some(0);
        let mut cancelled = job("cccccccccccc");
        cancelled.cancelled = true;
        for j in [job("aaaaaaaaaaaa"), done, cancelled] {
            t.insert(j);
        }
        for id in ["aaaaaaaaaaaa", "bbbbbbbbbbbb", "cccccccccccc"] {
            t.discard_unstarted(id);
        }
        assert!(t.find("aaaaaaaaaaaa").is_err());
        assert!(t.find("bbbbbbbbbbbb").is_ok());
        assert!(t.find("cccccccccccc").is_ok());
    }

    #[test]
    fn table_evicts_oldest_beyond_bound() {
        let mut t = RunnerJobTable::new(3);
        for id in ["a", "b", "c", "d"] {
            t.insert(job(id));
        }
        assert_eq!(t.len(), 3);
        let ids: Vec<String> = t.ls().jobs.iter().map(|j| j.job_id.clone()).collect();
        assert_eq!(ids, vec!["d", "c", "b"]);
        assert_eq!(t.find("a").err(), Some(FindError::TooShort));
        assert!(t.find("d").is_ok());
    }

    #[test]
    fn find_matches_by_unique_prefix() {
        let mut t = RunnerJobTable::new(3);
        t.insert(job("0123456789abcdef0123456789abcdef"));
        t.insert(job("fedcba9876543210fedcba9876543210"));
        assert!(t.find("01234567").is_ok());
        assert!(t.find("0123456789abcdef0123456789abcdef").is_ok());
        assert_eq!(t.find("deadbeef").err(), Some(FindError::NotFound));
    }

    #[test]
    fn find_refuses_empty_short_and_ambiguous_prefixes() {
        let mut t = RunnerJobTable::new(3);
        t.insert(job("0123456789abcdef0123456789abcdef"));
        t.insert(job("0123456789abcdef9999999999999999"));
        // `""` used to match every row, newest first.
        assert_eq!(t.find("").err(), Some(FindError::TooShort));
        assert_eq!(t.find("0123").err(), Some(FindError::TooShort));
        assert_eq!(t.find("0123456").err(), Some(FindError::TooShort));
        // Two rows share this prefix: neither wins.
        assert_eq!(t.find("0123456789abcdef").err(), Some(FindError::Ambiguous));
        // A longer prefix disambiguates; the id is matched case-insensitively.
        assert_eq!(
            t.find("0123456789ABCDEF99").unwrap().job_id,
            "0123456789abcdef9999999999999999"
        );
    }

    #[test]
    fn find_mut_is_exact_only() {
        let mut t = RunnerJobTable::new(2);
        t.insert(job("0123456789abcdef0123456789abcdef"));
        assert!(t.find_mut("01234567").is_none());
        assert!(t.find_mut("0123456789abcdef0123456789abcdef").is_some());
    }

    #[test]
    fn log_ring_is_bounded() {
        let mut ring = JobLogRing::new(10);
        ring.append(b"hello"); // 5
        ring.append(b"world"); // 10 total
        assert_eq!(ring.as_bytes(), b"helloworld");
        ring.append(b"!"); // 11 -> drop 1 from front
        assert_eq!(ring.as_bytes(), b"elloworld!");
        ring.append(&[b'x'; 100]); // keep last 10 bytes only
        assert_eq!(ring.as_bytes(), &vec![b'x'; 10][..]);
    }

    #[test]
    fn state_reflects_exit_code() {
        let mut j = job("a");
        assert_eq!(j.state(), "running");
        j.exit = Some(0);
        j.finished_at = Some(2);
        assert_eq!(j.state(), "done");
        j.exit = Some(3);
        assert_eq!(j.state(), "failed");
    }

    #[test]
    fn state_reports_cancelled_over_any_exit() {
        let mut j = job("a");
        j.cancelled = true;
        assert_eq!(j.state(), "cancelled");
        // `cancelled` is terminal and wins over a (stale) exit code.
        j.exit = Some(0);
        assert_eq!(j.state(), "cancelled");
    }

    /// M8: the table-wide budget bounds the SUM of every row's log, trimming
    /// oldest-first, while job rows (metadata) survive — the review's
    /// "128 × 4 MiB" worst case becomes one table-wide number.
    #[test]
    fn table_enforces_a_total_log_byte_budget_without_dropping_rows() {
        let mut t = RunnerJobTable::with_log_budget(128, 1000);
        for id in ["a", "b", "c", "d"] {
            let mut j = job(id);
            j.log.append(&vec![b'x'; 400]);
            t.insert(j);
        }
        t.enforce_log_budget();
        assert!(
            t.total_log_bytes() <= 1000,
            "total {} > budget",
            t.total_log_bytes()
        );
        assert_eq!(t.len(), 4, "rows (metadata) survive log trimming");
        assert_eq!(
            t.find("d").unwrap().log.len(),
            400,
            "newest keeps its full ring"
        );
        assert_eq!(t.find("a").unwrap().log.len(), 0, "oldest is trimmed first");
        assert_eq!(
            t.find("b").unwrap().log.len(),
            200,
            "next-oldest trimmed to fit"
        );
    }
}
