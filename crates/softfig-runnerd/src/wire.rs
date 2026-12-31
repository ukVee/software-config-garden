//! The runner's job listener (spec remote-runner §3.3, §6): one Noise
//! connection per job, requester device key <-> runner key.
//!
//! runnerd binds a TCP listener on its own port and, for each connection, runs
//! the runner handshake ([`softfig_net::runner_responder`] — `XX` on first
//! contact, `IK` on reconnect, discriminated by the first-message length),
//! presenting the delegated runner certificate in the handshake payload. It
//! then verifies the requester (self-attestation binding identity to the
//! handshake static + the `accept.toml` allowlist), advertises [`RunnerCaps`],
//! reads the signed [`JobOffer`], and replies [`JobAccept`] / [`JobReject`]
//! with spec §6's closed reason enum.
//!
//! An accepted offer runs for real: the source step ingests/verifies/
//! materializes inside a sandbox, then the executor runs fetch → run → collect
//! in the job's transient systemd unit. The runner never reads a garden; its
//! trust material is the `cert.toml` + `accept.toml` + `serve.toml` in its own
//! state root.

use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::RecvTimeoutError;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use softfig_net::proto::{
    Frame, JobAccept, JobAttach, JobCancel, JobEvent, JobLog, JobReject, JobResult, RunnerCaps,
    RunnerHandshake, SourceHave, frame,
};
use softfig_net::{HEARTBEAT_DETAIL, HEARTBEAT_INTERVAL, JobState};
use softfig_sandbox::JobContext;

use crate::admission::{Admission, Waited};
use crate::attestation::{
    ArtifactEntry, EnvBinding, ExitInfo, JobAttestation, SignedAttestation, SourceRef,
    ToolchainInfo,
};
use crate::cache;
use crate::cert::{RevocationList, StoredCert, StoredRevocation};
use crate::config::{AcceptConfig, ServeConfig};
use crate::error::{Error, Result};
use crate::etc;
use crate::executor::{self, SandboxBinaries};
use crate::jobs::{JOB_ID_LEN, Job, JobEnd, JobKey, JobRecord, JobTable, append_ndjson};
use crate::keys::RunnerKeys;
use crate::log::{JobLogs, LogSink, for_each_framed_chunk};
use crate::source_step::{self, SourceFail, SourceReport, SourceSpec, SourceStep};
use crate::state::StateRoot;
use crate::systemd::{
    Caps, CapsHit, JobReport, JobSpec, Manager, POWER_SUPPLY_PATH, UnitResult, battery_reject,
    limits_exceed, on_battery, run_unit, stop_orphan_units, stop_unit, unit_name,
};

/// The default hold for a finished job's result + log tail (spec §6 TTL).
const DEFAULT_TTL_SECS: i64 = 24 * 60 * 60;

/// How long an unauthenticated connection may take to finish the handshake and
/// prove who it is before runnerd drops it (M7). A peer that connects and goes
/// quiet would otherwise hold a thread for ever.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

/// The longest an authenticated connection may stall a read or a write: the
/// source transfer, and a requester that stopped reading its log stream.
const IO_TIMEOUT: Duration = Duration::from_secs(120);

/// The longest the source-bundle transfer may take in total (review 063 D6).
/// The per-read [`IO_TIMEOUT`] bounds a silent peer, not one that trickles; this
/// bounds the whole transfer, which holds an admission slot. A policy default:
/// a bundle is the delta against the runner's mirror, so 30 minutes is generous
/// even for a first full sync of a large tree over a slow link.
const TRANSFER_TIMEOUT: Duration = Duration::from_secs(30 * 60);

/// The most connections that may sit in the handshake at once (M7). Past it a
/// new connection is dropped on arrival, so a flood of idle sockets cannot
/// exhaust the runner's threads.
const MAX_UNAUTH_CONNS: usize = 32;

/// The pause after a failed `accept()`, so a persistent error (EMFILE) does not
/// turn the accept loop into a spin.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);

/// How long a queued offer waits for a slot before it is rejected
/// `busy-timeout` (spec §6). A runner at `max_jobs` holds the excess rather
/// than letting them run unbounded (M6).
const BUSY_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// The runner's job listener. Owns its `TcpListener`; the keys, the certificate,
/// the revocations and the `accept.toml` / `serve.toml` configs are reloaded
/// per connection, so a grant / revoke / apply / disable / `rekey` takes effect
/// on the next connection without restarting.
pub struct WireServer {
    listener: TcpListener,
    root: StateRoot,
    sandbox_bins: SandboxBinaries,
    /// Which systemd manager a job's transient unit runs under (spec §7.1
    /// layer 2). `System` in production; `Direct` runs the executor in-process
    /// (tests); `User` is the loopback path.
    manager: Manager,
    /// The sysfs power-supply root for the `on_battery` check (spec §5.2).
    power_supply_path: PathBuf,
    /// The runnerd binary the transient unit re-invokes as its payload
    /// (`--run-job`). Production uses `current_exe`; tests point it at the
    /// built binary.
    runnerd_bin: PathBuf,
    /// The job table (attach/cancel/TTL, spec §6).
    jobs: JobTable,
    /// How long a finished job's result + log tail are held (spec §6 TTL).
    ttl_secs: i64,
    /// The pause between heartbeats while a job runs or an attach waits (M7).
    heartbeat_interval: Duration,
    /// The unauthenticated-connection deadline and cap (M7).
    handshake_timeout: Duration,
    io_timeout: Duration,
    /// Total time bound on the source-bundle transfer (D6).
    transfer_timeout: Duration,
    max_unauth: usize,
    /// Connections currently in the handshake, against `max_unauth`.
    unauth: Arc<AtomicUsize>,
    /// Admission control: how many jobs run at once (M6).
    admission: Arc<Admission>,
    /// How long a queued offer waits for a slot before `busy-timeout` (M6).
    busy_timeout: Duration,
    /// The wall clock the offer freshness check reads (tests pin it).
    clock: fn() -> i64,
}

impl WireServer {
    /// Bind the job listener on `addr`, loading the runner's transport static
    /// and resolving the sandbox helpers from beside the running binary. Fails
    /// if the keys have not been generated (a not-yet-enabled runner).
    /// Production: transient units run under the **system** manager.
    pub fn bind(root: StateRoot, addr: &str) -> Result<Self> {
        let mut s = Self::bind_with_bins(root, addr, SandboxBinaries::next_to_runnerd()?)?;
        s.manager = Manager::System;
        Ok(s)
    }

    /// Bind with explicit sandbox helper paths. Tests use this (they cannot rely
    /// on the install layout); production goes through [`Self::bind`]. Defaults
    /// to [`Manager::Direct`] (the executor runs in-process) so the wire tests
    /// don't need a systemd manager; the transient-unit tests switch it with
    /// [`Self::set_manager`].
    pub fn bind_with_bins(
        root: StateRoot,
        addr: &str,
        sandbox_bins: SandboxBinaries,
    ) -> Result<Self> {
        // Fail fast on a not-yet-enabled runner; the keys themselves are
        // reloaded per connection (a `rekey` swaps them under a live listener).
        RunnerKeys::load(&root.keys_dir())?;
        let listener = TcpListener::bind(addr).map_err(|e| {
            Error::Protocol(format!("could not bind the runner listener on {addr}: {e}"))
        })?;
        Ok(Self {
            listener,
            root,
            sandbox_bins,
            manager: Manager::Direct,
            power_supply_path: PathBuf::from(POWER_SUPPLY_PATH),
            runnerd_bin: std::env::current_exe().unwrap_or_else(|_| "softfig-runnerd".into()),
            jobs: JobTable::new(),
            ttl_secs: DEFAULT_TTL_SECS,
            heartbeat_interval: HEARTBEAT_INTERVAL,
            handshake_timeout: HANDSHAKE_TIMEOUT,
            io_timeout: IO_TIMEOUT,
            transfer_timeout: TRANSFER_TIMEOUT,
            max_unauth: MAX_UNAUTH_CONNS,
            unauth: Arc::new(AtomicUsize::new(0)),
            admission: Arc::new(Admission::new()),
            busy_timeout: BUSY_TIMEOUT,
            clock: now_unix,
        })
    }

    /// Switch the transient-unit manager (tests: [`Manager::User`]).
    pub fn set_manager(&mut self, manager: Manager) {
        self.manager = manager;
    }

    /// Point the power check at a fixture sysfs dir (tests).
    pub fn set_power_supply_path(&mut self, path: PathBuf) {
        self.power_supply_path = path;
    }

    /// Point the transient-unit payload at a specific runnerd binary (tests).
    pub fn set_runnerd_bin(&mut self, bin: PathBuf) {
        self.runnerd_bin = bin;
    }

    /// Point the TTL at a short window (tests). Default 24 h (spec §6).
    /// Replace the wall clock the offer freshness window is judged against.
    pub fn set_clock(&mut self, clock: fn() -> i64) {
        self.clock = clock;
    }

    pub fn set_ttl_secs(&mut self, secs: i64) {
        self.ttl_secs = secs;
    }

    /// Point the heartbeat at a short interval (tests). Default 5 s.
    pub fn set_heartbeat_interval(&mut self, interval: Duration) {
        self.heartbeat_interval = interval;
    }

    /// Set the handshake deadline and the unauthenticated-connection cap (tests).
    pub fn set_handshake_limits(&mut self, timeout: Duration, max_unauth: usize) {
        self.handshake_timeout = timeout;
        self.max_unauth = max_unauth;
    }

    /// Set the total bound on a source-bundle transfer (tests). Default
    /// [`TRANSFER_TIMEOUT`] (30 m).
    pub fn set_transfer_timeout(&mut self, timeout: Duration) {
        self.transfer_timeout = timeout;
    }

    /// Set the queued-offer wait bound (tests). Default [`BUSY_TIMEOUT`] (5 m).
    pub fn set_sandbox_bins(&mut self, bins: SandboxBinaries) {
        self.sandbox_bins = bins;
    }

    pub fn set_busy_timeout(&mut self, timeout: Duration) {
        self.busy_timeout = timeout;
    }

    /// How many jobs hold an admission slot right now (tests assert a failed
    /// transfer gave its slot back).
    pub fn active_jobs(&self) -> u32 {
        self.admission.active()
    }

    /// The bound address (useful for tests and for the mDNS announce).
    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.listener.local_addr()?)
    }

    /// The underlying listener, so tests can bound an accept with
    /// `softfig_net::testing::accept_within`.
    pub fn listener(&self) -> &TcpListener {
        &self.listener
    }

    /// Accept one connection. Exposed so tests can drive the server side
    /// deterministically; production uses [`run`](Self::run).
    pub fn accept(&self) -> Result<TcpStream> {
        Ok(self.listener.accept()?.0)
    }

    /// Run the accept loop, serving each connection on its own thread
    /// (thread-per-connection, matching `softfig-net`'s concurrency model).
    pub fn run(self: Arc<Self>) -> Result<()> {
        self.serve_incoming(
            self.listener.incoming(),
            ACCEPT_BACKOFF,
            &mut std::io::stderr(),
        );
        Ok(())
    }

    /// Serve every connection `incoming` yields. A failed `accept()` (EMFILE, a
    /// connection reset before accept) is logged and skipped: one bad accept
    /// must not end the listener while the process stays up and systemd sees
    /// nothing to restart (M7).
    fn serve_incoming<I>(
        self: &Arc<Self>,
        incoming: I,
        backoff: Duration,
        log: &mut dyn std::io::Write,
    ) where
        I: Iterator<Item = std::io::Result<TcpStream>>,
    {
        for conn in incoming {
            match conn {
                Ok(conn) => {
                    let me = Arc::clone(self);
                    std::thread::spawn(move || {
                        me.serve_logged(conn, &mut std::io::stderr());
                    });
                }
                Err(e) => {
                    let _ = writeln!(log, "softfig-runnerd: accept failed: {e}");
                    std::thread::sleep(backoff);
                }
            }
        }
    }

    /// [`serve_connection`](Self::serve_connection), journaling the error it ends
    /// with (stderr → the unit's journal in production). A refused or broken
    /// connection used to vanish without a trace; the log line is the only
    /// runner-side record of why a job never ran.
    pub fn serve_logged(&self, conn: TcpStream, log: &mut dyn std::io::Write) {
        let peer = conn
            .peer_addr()
            .map(|a| a.to_string())
            .unwrap_or_else(|_| "unknown peer".into());
        if let Err(e) = self.serve_connection(conn) {
            let _ = writeln!(log, "softfig-runnerd: connection from {peer}: {e}");
        }
    }

    /// Serve one connection: handshake, requester verification, caps, offer,
    /// accept/reject, and the job's execution. Errors are per-connection (the
    /// caller drops them); a refused requester sees a `JobReject`, and a failed
    /// handshake / attestation sees the connection close.
    pub fn serve_connection(&self, stream: TcpStream) -> Result<()> {
        // Count this connection against the unauthenticated cap and bound its
        // handshake; both lift once the requester has proven who it is.
        let slot = UnauthSlot::take(&self.unauth, self.max_unauth).ok_or_else(|| {
            Error::Protocol("too many unauthenticated connections; dropped".into())
        })?;
        let ctl = stream.try_clone()?;
        ctl.set_read_timeout(Some(self.handshake_timeout))?;
        ctl.set_write_timeout(Some(self.handshake_timeout))?;
        let _ = softfig_net::enable_keepalive(&ctl);
        // The socket timeouts above bound each read, not the handshake: a peer
        // dripping a byte per interval resets them for ever. This bounds the
        // whole pre-auth phase (review 063 D1b / #193).
        let deadline = ConnDeadline::start(&ctl, self.handshake_timeout);

        let cert = StoredCert::load(&self.root.cert_toml()).map_err(|_| {
            Error::Protocol("runner has no certificate (run `softfig runner enable`)".into())
        })?;
        let keys = RunnerKeys::load(&self.root.keys_dir())?;
        // Fail closed: an unreadable revocation list must not let a revoked
        // certificate through.
        let revocations = RevocationList::load(&self.root.revocations_toml())?;
        let revs = newest_revocations(&revocations);
        let presented = presentable_cert(&cert, &revocations, &keys);
        if presented.is_none() && revs.is_empty() {
            return Err(Error::Protocol(
                "the stored certificate does not match the runner keys (run `softfig runner enable`)"
                    .into(),
            ));
        }
        let handshake = build_runner_handshake(presented, revs)?;

        let mut session =
            softfig_net::runner_responder(stream, keys.transport_secret(), &handshake)?;
        if presented.is_none() {
            // The certificate is revoked (or its keys were replaced): the
            // handshake carried only the revocations, which is all this
            // connection is for. No job is served.
            return Ok(());
        }

        // Verify the requester's identity<->static binding before trusting the
        // claimed device_id for the allowlist + signature checks.
        let device_id = self.verify_requester(&session)?;
        deadline.finish();
        drop(slot);
        ctl.set_read_timeout(Some(self.io_timeout))?;
        ctl.set_write_timeout(Some(self.io_timeout))?;

        let accept = AcceptConfig::load(&self.root.accept_toml())?;
        let serve = ServeConfig::load(&self.root.serve_toml())?;

        // Sweep jobs whose TTL elapsed before serving this connection.
        self.sweep_expired();

        // Advertise capabilities (public), then read the first frame: an offer
        // (a new job) or an attach/cancel for an existing one (spec §6).
        session.send_frame(&Frame::runner_caps(self.runner_caps(&serve)))?;
        let first = session.recv_frame()?;
        match first.kind {
            Some(frame::Kind::JobOffer(offer)) => {
                match self.authorize(
                    &offer,
                    &device_id,
                    session.peer_static(),
                    &accept,
                    &serve,
                    &cert,
                    (self.clock)(),
                ) {
                    None => {
                        // The job's name on this runner (m2). A `job_id` that isn't
                        // 16 bytes drops the connection like any malformed offer,
                        // before anything is accepted or written.
                        let key = JobKey::new(device_id, &offer.job_id)?;
                        // Power state (spec §6 step 1): refuse on battery when the
                        // `[serve]` table says refuse, before any source transfer.
                        let on_batt = on_battery(&self.power_supply_path)?;
                        if let Some(reason) = battery_reject(&serve, on_batt) {
                            session.send_frame(&Frame::job_reject(JobReject {
                                job_id: offer.job_id.clone(),
                                reason: reason.to_u32(),
                            }))?;
                            return Ok(());
                        }
                        // The requested limits must fit within `[serve]` (spec
                        // §6 step 1, reason `limits-exceed`).
                        if let Some(reason) = limits_exceed(&offer, &serve, on_batt) {
                            session.send_frame(&Frame::job_reject(JobReject {
                                job_id: offer.job_id.clone(),
                                reason: reason.to_u32(),
                            }))?;
                            return Ok(());
                        }
                        // The job is registered at accept, before the source step, so
                        // a cancel or attach that lands during ingest finds it (m9)
                        // instead of "no such job" while the job goes on to run. The
                        // registration is also the duplicate check: one `job_id` per
                        // requester, so a replayed signed offer is refused (m1).
                        let job = Arc::new(Job {
                            key,
                            unit: Mutex::new(None),
                            cancelled: AtomicBool::new(false),
                            logs: JobLogs::new(),
                            started_at: now_unix(),
                            finished_at: Mutex::new(None),
                            end: Mutex::new(None),
                        });
                        if !self.jobs.try_insert(job.clone()) {
                            session.send_frame(&Frame::job_reject(JobReject {
                                job_id: offer.job_id.clone(),
                                reason: softfig_net::JobRejectReason::DuplicateJob.to_u32(),
                            }))?;
                            return Ok(());
                        }
                        // From here every way out of the connection leaves the
                        // job with an outcome (D10).
                        let _finished = FinishOnExit(job.clone());
                        // Admission (M6): at most `max_jobs` jobs run; an
                        // offer beyond that queues with a real position and is
                        // rejected `busy-timeout` once its wait outlasts the
                        // bound. The slot guard releases on every exit path.
                        let _slot = match self.admission.offer(serve.max_jobs) {
                            Ok(slot) => {
                                session.send_frame(&Frame::job_accept(JobAccept {
                                    job_id: offer.job_id.clone(),
                                    queue_pos: 0,
                                }))?;
                                slot
                            }
                            Err(waiting) => {
                                let accepted = session.send_frame(&Frame::job_accept(JobAccept {
                                    job_id: offer.job_id.clone(),
                                    queue_pos: waiting.position() as u32,
                                }));
                                if accepted.is_err() {
                                    // The requester left before it could wait;
                                    // dropping `waiting` gives its place up.
                                    return Ok(());
                                }
                                // The requester hears a heartbeat while it is
                                // queued (D5); a failed one means it has left.
                                let waited = waiting.wait(
                                    serve.max_jobs,
                                    self.busy_timeout,
                                    self.heartbeat_interval,
                                    || {
                                        !job.is_cancelled()
                                            && session
                                                .send_frame(&heartbeat_frame(&offer.job_id))
                                                .is_ok()
                                    },
                                );
                                match waited {
                                    Waited::Started(slot) => slot,
                                    Waited::Abandoned => {
                                        let end = if job.is_cancelled() {
                                            JobEnd::Cancelled
                                        } else {
                                            JobEnd::Lost(
                                                "the requester left while the job was queued"
                                                    .into(),
                                            )
                                        };
                                        job.finish(end.clone());
                                        let _ = session.send_frame(&end_frame(&offer.job_id, &end));
                                        return Ok(());
                                    }
                                    Waited::TimedOut => {
                                        self.jobs.remove(&job.key);
                                        job.finish(JobEnd::Reject(
                                            softfig_net::JobRejectReason::BusyTimeout,
                                        ));
                                        let _ = session.send_frame(&Frame::job_reject(JobReject {
                                            job_id: offer.job_id.clone(),
                                            reason: softfig_net::JobRejectReason::BusyTimeout
                                                .to_u32(),
                                        }));
                                        return Ok(());
                                    }
                                }
                            }
                        };
                        self.serve_source(session, &ctl, &offer, &serve, on_batt, job, &cert)?;
                    }
                    Some(reason) => {
                        session.send_frame(&Frame::job_reject(JobReject {
                            job_id: offer.job_id,
                            reason: reason.to_u32(),
                        }))?;
                    }
                }
            }
            Some(frame::Kind::JobAttach(attach)) => {
                self.serve_attach(session, attach, &device_id, &accept, &serve)?;
            }
            Some(frame::Kind::JobCancel(cancel)) => {
                self.serve_cancel(session, cancel, &device_id, &accept, &serve)?;
            }
            _ => {
                return Err(Error::Protocol(
                    "expected JobOffer, JobAttach or JobCancel".into(),
                ));
            }
        }
        Ok(())
    }

    /// Verify the requester's self-attestation (its identity key signed its
    /// handshake static) and return its claimed device id. A failure closes the
    /// connection (the peer cannot prove who it is).
    fn verify_requester(&self, session: &softfig_net::NoiseSession<TcpStream>) -> Result<[u8; 32]> {
        let hello = session.peer_hello();
        let device_id: [u8; 32] = hello
            .device_id
            .as_slice()
            .try_into()
            .map_err(|_| Error::Protocol("requester device_id wrong length".into()))?;
        let attestation: [u8; 64] = hello
            .static_attestation
            .as_slice()
            .try_into()
            .map_err(|_| Error::Protocol("requester attestation wrong length".into()))?;
        if !softfig_net::verify_static_attestation(&device_id, session.peer_static(), &attestation)
        {
            return Err(Error::Protocol(
                "requester attestation does not verify".into(),
            ));
        }
        Ok(device_id)
    }

    /// The allowlist + enabled check shared by offer/attach/cancel (spec §6).
    /// `None` means the requester is granted and the runner is enabled.
    fn granted(
        &self,
        device_id: &[u8; 32],
        peer_static: &[u8; 32],
        accept: &AcceptConfig,
        serve: &ServeConfig,
    ) -> Option<softfig_net::JobRejectReason> {
        if !serve.enabled {
            return Some(softfig_net::JobRejectReason::Disabled);
        }
        let Some(granted) = accept
            .peer
            .iter()
            .find(|p| p.device_id == hex::encode(device_id))
        else {
            return Some(softfig_net::JobRejectReason::NotGranted);
        };
        // The handshake static must be the one `grant` recorded for this identity.
        if hex::decode(&granted.transport_pubkey).ok().as_deref() != Some(peer_static) {
            return Some(softfig_net::JobRejectReason::NotGranted);
        }
        None
    }

    /// Decide accept vs reject for an offer. The order of checks is the closed
    /// reason list: disabled first, then the allowlist (identity + static), then
    /// the offer signature against the granted identity. Past the signature the
    /// offer must be addressed to this runner's certificate (`WrongRunner`) and
    /// be fresh (`StaleOffer`); a duplicate `job_id` is caught at registration.
    #[allow(clippy::too_many_arguments)]
    fn authorize(
        &self,
        offer: &softfig_net::proto::JobOffer,
        device_id: &[u8; 32],
        peer_static: &[u8; 32],
        accept: &AcceptConfig,
        serve: &ServeConfig,
        cert: &StoredCert,
        now: i64,
    ) -> Option<softfig_net::JobRejectReason> {
        if let Some(reason) = self.granted(device_id, peer_static, accept, serve) {
            return Some(reason);
        }
        if !softfig_net::verify_offer_sig(offer, device_id, &offer.signature) {
            return Some(softfig_net::JobRejectReason::NotGranted);
        }
        if hex::encode(&offer.runner_serial) != cert.serial {
            return Some(softfig_net::JobRejectReason::WrongRunner);
        }
        if !softfig_net::offer_is_fresh(offer.requested_at, now) {
            return Some(softfig_net::JobRejectReason::StaleOffer);
        }
        // The offer names the toolchain *kind* it needs (e.g. "rust"); it must
        // be one this runner serves (spec §6 step 1 "it offers the toolchain",
        // reason `toolchain-missing`). An empty kind is an older/ad-hoc offer
        // and is not checked — only the tree's pinned channel is, later.
        if !offer.toolchain.is_empty() && !serve.toolchains.iter().any(|t| t == &offer.toolchain) {
            return Some(softfig_net::JobRejectReason::ToolchainMissing);
        }
        None
    }

    /// Advertise this runner's capabilities (spec §11 frame 300). Placeholder
    /// where the field needs a dependency not yet present; slice 006/007 fill
    /// the real values.
    fn runner_caps(&self, serve: &ServeConfig) -> RunnerCaps {
        let cores = std::thread::available_parallelism()
            .map(|n| n.get() as u32)
            .unwrap_or(0);
        RunnerCaps {
            arch: std::env::consts::ARCH.to_string(),
            triple: host_triple(),
            cores,
            mem_bytes: total_mem_bytes(),
            toolchains: serve.toolchains.clone(),
            max_jobs: serve.max_jobs,
            active_jobs: self.admission.active(),
            power: match on_battery(&self.power_supply_path) {
                Ok(true) => "battery".into(),
                Ok(false) => "ac".into(),
                Err(_) => "unknown".into(),
            },
        }
    }
    /// Serve the source step for an accepted job (spec §4.3): advertise the
    /// have/want tips, read the bundle, ingest + verify (a tree mismatch is a
    /// `source-mismatch` [`JobReject`]), then materialize into the job's scratch
    /// dir. Every `git` call runs inside a `softfig-sandbox` profile
    /// ([`crate::source_step`]), never as a child of runnerd itself (pre-merge
    /// review M1); runnerd only moves the bundle's bytes to a file.
    #[allow(clippy::too_many_arguments)]
    fn prepare_source(
        &self,
        session: &mut softfig_net::NoiseSession<TcpStream>,
        conn: &TcpStream,
        offer: &softfig_net::proto::JobOffer,
        serve: &ServeConfig,
        on_battery: bool,
        key: JobKey,
        job: &Job,
    ) -> Result<SourceOutcome> {
        let source_id = softfig_source::SourceId::decode(&offer.source_id)
            .ok_or_else(|| Error::Protocol("malformed source id in offer".into()))?;
        let repo_key: [u8; 32] = offer
            .repo_key
            .as_slice()
            .try_into()
            .map_err(|_| Error::Protocol("repo_key wrong length".into()))?;
        // M5: the mirror is namespaced by the *session-authenticated* requester,
        // never the offered `repo_key` (spec §4.3/§12 — two requesters never
        // share a mirror, even if B sends A's repo key). `device_hex` is reused
        // for the cache and cargo home below.
        let device_hex = hex::encode(key.device_id());
        let mirror = softfig_source::GitBackend::new(self.root.requester_repos_dir(&device_hex))
            .mirror(&repo_key);

        // The job's scratch dir lives under the state root (never `/tmp`: the
        // unit's `PrivateTmp` hides `/tmp` from its payload, and
        // `ProtectSystem=strict` re-opens only the state root via
        // `ReadWritePaths`). The sandbox profiles need the whole job context to
        // exist before the first git call, so it is built up front.
        let job_dir = key.scratch_dir(&self.root);
        std::fs::create_dir_all(&job_dir)?;
        let src_dir = job_dir.join("src");

        // The shared target-cache root for this (device, repo key). The
        // toolchain-fingerprint subdir is appended once the toolchain is
        // resolved (`execute`), so two toolchains never share a cache (spec
        // §7.3, M5). A fresh cache is job-local and never fingerprinted.
        let target_cache = if offer.cache == "fresh" {
            job_dir.join("fresh-cache")
        } else {
            self.root
                .requester_cache_dir(&device_hex)
                .join(hex::encode(repo_key))
        };

        // A minimal `/etc` (spec §7.1) per job, never the host's: the run etc
        // has no resolver; the fetch step's sibling carries `resolv.conf`.
        let etc_dir = job_dir.join("etc");
        etc::build_minimal_etc(&etc_dir, Path::new("/etc"), false)?;
        etc::build_minimal_etc(&etc::fetch_etc_for(&etc_dir), Path::new("/etc"), true)?;

        let ctx = JobContext {
            src: src_dir,
            target_cache,
            toolchain: self.root.rustup_home(),
            cargo_home: self.root.requester_cargo_home_dir(&device_hex),
            etc: etc_dir,
            scratch_size: executor::parse_size(&serve.scratch_max)?,
        };
        // bwrap binds require the source paths to exist.
        std::fs::create_dir_all(&ctx.src)?;
        std::fs::create_dir_all(&ctx.toolchain)?;
        std::fs::create_dir_all(&ctx.cargo_home)?;
        std::fs::create_dir_all(&ctx.target_cache)?;

        let spec = |step| SourceSpec {
            step,
            ctx: ctx.clone(),
            mirror: mirror.clone(),
            source_id: hex::encode(source_id.encode()),
            snapshot_commit: hex::encode(&offer.snapshot_commit),
            bundle_dir: None,
        };

        let negotiate = spec(SourceStep::Negotiate);
        let have = self.heartbeating(session, &offer.job_id, || {
            self.run_source(negotiate, serve, on_battery, key, &job_dir, job)
        })?;
        if job.is_cancelled() {
            return Ok(SourceOutcome::Cancelled);
        }
        if let Some(fail) = have.error {
            return Err(source_error(fail));
        }
        let decode = |hexes: Vec<String>| -> Result<Vec<Vec<u8>>> {
            hexes
                .iter()
                .map(|h| hex::decode(h).map_err(|e| Error::Protocol(format!("negotiate tip: {e}"))))
                .collect()
        };
        session.send_frame(&Frame::source_have(SourceHave {
            repo_key: offer.repo_key.clone(),
            tips: decode(have.tips)?,
            recent_commits: decode(have.commits)?,
        }))?;

        // Receive the bundle chunks (until the `last` flag) straight into a
        // file the ingest sandbox binds read-only. Writing bytes is not parsing
        // them: nothing here looks inside the bundle. The transfer holds an
        // admission slot, so it is bounded in bytes (the job's scratch bound —
        // the bundle lives in scratch) and in total time, not only per read
        // (review 063 D6). Either failure ends the job, and the slot with it.
        let bundle_dir = job_dir.join("bundle-in");
        std::fs::create_dir_all(&bundle_dir)?;
        {
            let _deadline = ConnDeadline::start(conn, self.transfer_timeout);
            let mut file = std::fs::File::create(bundle_dir.join(source_step::BUNDLE_FILE))?;
            let mut received: u64 = 0;
            loop {
                match session.recv_frame()?.kind {
                    Some(frame::Kind::SourceChunk(c)) => {
                        received = received.saturating_add(c.payload.len() as u64);
                        if received > ctx.scratch_size {
                            return Err(Error::Protocol(format!(
                                "source bundle exceeds the {}-byte scratch bound",
                                ctx.scratch_size
                            )));
                        }
                        std::io::Write::write_all(&mut file, &c.payload)?;
                        if c.last {
                            break;
                        }
                    }
                    _ => {
                        return Err(Error::Protocol(
                            "expected SourceChunk during transfer".into(),
                        ));
                    }
                }
            }
        }

        let mut ingest = spec(SourceStep::Ingest);
        ingest.bundle_dir = Some(bundle_dir.clone());
        let done = self.heartbeating(session, &offer.job_id, || {
            self.run_source(ingest, serve, on_battery, key, &job_dir, job)
        })?;
        // The bundle has served its purpose; do not carry it into the run.
        let _ = std::fs::remove_dir_all(&bundle_dir);
        if job.is_cancelled() {
            return Ok(SourceOutcome::Cancelled);
        }
        match done.error {
            None => Ok(SourceOutcome::Ready(Box::new(Prepared {
                source_id,
                repo_key,
                ctx,
                job_dir,
            }))),
            Some(SourceFail::Mismatch(_)) => {
                session.send_frame(&Frame::job_reject(JobReject {
                    job_id: offer.job_id.clone(),
                    reason: softfig_net::JobRejectReason::SourceMismatch.to_u32(),
                }))?;
                Ok(SourceOutcome::Mismatch)
            }
            Some(fail) => Err(source_error(fail)),
        }
    }

    /// Run `step` on another thread and heartbeat the requester until it ends
    /// (D5): the source steps are quiet and can outlast its read timeout. A
    /// failed send is ignored, because a detached requester leaves once it has
    /// sent the source and the job runs on without it.
    fn heartbeating<T: Send>(
        &self,
        session: &mut softfig_net::NoiseSession<TcpStream>,
        job_id: &[u8],
        step: impl FnOnce() -> T + Send,
    ) -> T {
        std::thread::scope(|scope| {
            // Dropped when the step ends, by return or by panic.
            let (running, ended) = std::sync::mpsc::channel::<()>();
            let worker = scope.spawn(move || {
                let _running = running;
                step()
            });
            while let Err(RecvTimeoutError::Timeout) = ended.recv_timeout(self.heartbeat_interval) {
                let _ = session.send_frame(&heartbeat_frame(job_id));
            }
            worker
                .join()
                .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
        })
    }

    /// Run one source step in a sandbox: in-process for the `Direct` test seam
    /// (still through bwrap), otherwise in a short-lived `<job-unit>-src`
    /// transient unit with the job's identity and caps — the long-lived service
    /// cannot exec bwrap itself (`NoNewPrivileges`), and the step must run
    /// before the job's own unit exists (negotiate precedes the transfer).
    fn run_source(
        &self,
        spec: SourceSpec,
        serve: &ServeConfig,
        on_battery: bool,
        key: JobKey,
        job_dir: &Path,
        job: &Job,
    ) -> Result<SourceReport> {
        if matches!(self.manager, Manager::Direct) {
            return Ok(source_step::run_source_step(&spec, &self.sandbox_bins));
        }
        let step = spec.step.as_str();
        let spec_path = job_dir.join(format!("source-{step}.json"));
        let result_path = job_dir.join(format!("source-{step}.result.json"));
        std::fs::write(&spec_path, serde_json::to_vec(&spec)?)?;

        let unit = format!("{}-src", unit_name(&key));
        // A cancel during the step stops this unit (`serve_cancel` reads `unit`).
        *job.unit.lock().unwrap() = Some(unit.clone());
        if job.is_cancelled() {
            *job.unit.lock().unwrap() = None;
            return Ok(SourceReport::default());
        }
        let caps = Caps::resolve(serve, on_battery)?;
        let payload = vec![
            self.runnerd_bin.display().to_string(),
            "--source-step".to_string(),
            spec_path.display().to_string(),
            result_path.display().to_string(),
        ];
        let run = run_unit(
            self.manager,
            &unit,
            &caps,
            &payload,
            &[self.root.root().to_path_buf()],
        );
        *job.unit.lock().unwrap() = None;
        let (unit_result, _code) = run?;

        if job.is_cancelled() {
            return Ok(SourceReport::default());
        }
        if matches!(unit_result, UnitResult::TimedOut | UnitResult::OomKilled) {
            return Err(Error::Protocol(format!(
                "the {step} step hit its resource cap ({unit_result:?})"
            )));
        }
        let bytes = std::fs::read(&result_path).map_err(|e| {
            Error::Protocol(format!(
                "the {step} step left no report ({unit_result:?}): {e}"
            ))
        })?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    /// Serve the source step for an accepted job (spec §4.3) and run it. Every
    /// error after the offer was accepted ends in a terminal `JobEvent{Lost}`
    /// carrying the reason (B2), so the requester reads "the runner lost the
    /// job" instead of a bare closed connection.
    #[allow(clippy::too_many_arguments)]
    fn serve_source(
        &self,
        mut session: softfig_net::NoiseSession<TcpStream>,
        conn: &TcpStream,
        offer: &softfig_net::proto::JobOffer,
        serve: &ServeConfig,
        on_battery: bool,
        job: Arc<Job>,
        cert: &StoredCert,
    ) -> Result<()> {
        let key = job.key;
        let logs = job.logs.clone();

        let Prepared {
            source_id,
            repo_key,
            mut ctx,
            job_dir,
        } = match self.prepare_source(&mut session, conn, offer, serve, on_battery, key, &job) {
            Ok(SourceOutcome::Ready(p)) => *p,
            Ok(SourceOutcome::Mismatch) => {
                // `prepare_source` already sent the reject itself.
                job.finish(JobEnd::Reject(softfig_net::JobRejectReason::SourceMismatch));
                let _ = std::fs::remove_dir_all(key.scratch_dir(&self.root));
                return Ok(());
            }
            Ok(SourceOutcome::Cancelled) => {
                job.finish(JobEnd::Cancelled);
                let _ = session.send_frame(&end_frame(&offer.job_id, &JobEnd::Cancelled));
                let _ = std::fs::remove_dir_all(key.scratch_dir(&self.root));
                return Ok(());
            }
            Err(e) => {
                job.finish(JobEnd::Lost(e.to_string()));
                let _ = session.send_frame(&lost_event(&offer.job_id, &e));
                let _ = std::fs::remove_dir_all(key.scratch_dir(&self.root));
                return Err(e);
            }
        };
        // From here the job scratch dir is removed exactly once, on every exit
        // path (M6): the run's own cleanup, a failed session split, a cancel
        // during ingest, or a panicking drain thread. The guard makes a leak
        // impossible.
        let _scratch = JobScratch::new(job_dir.clone());

        // A cancel that landed during ingest ends the job before it runs.
        if job.is_cancelled() {
            job.finish(JobEnd::Cancelled);
            let _ = session.send_frame(&end_frame(&offer.job_id, &JobEnd::Cancelled));
            return Ok(());
        }

        // Split the Noise session: the source transfer is done, and from here the
        // runner only sends (live logs, then the result). The drain thread owns
        // the write half and streams `JobLog` frames as the run produces them;
        // it hands the writer back once the job is done.
        let (reader, writer) = session
            .split()
            .map_err(|e| Error::Protocol(format!("session split: {e}")))?;
        drop(reader);

        let done = Arc::new(AtomicBool::new(false));
        let drain_done = Arc::clone(&done);
        let drain_job_id = offer.job_id.clone();
        let rx = logs.subscribe();
        let heartbeat = self.heartbeat_interval;
        let drain = std::thread::spawn(move || {
            let mut w = writer;
            let mut last_sent = Instant::now();
            loop {
                match rx.recv_timeout(Duration::from_millis(50)) {
                    Ok(chunk) => {
                        let f = Frame::job_log(JobLog {
                            job_id: drain_job_id.clone(),
                            seq: chunk.seq,
                            stream: chunk.stream as u32,
                            bytes: chunk.bytes,
                        });
                        if w.send_frame(&f).is_err() {
                            // The requester disconnected mid-run; stop streaming
                            // (the job runs to completion regardless — detach).
                            break;
                        }
                        last_sent = Instant::now();
                    }
                    Err(RecvTimeoutError::Timeout) => {
                        if !drain_done.load(Ordering::SeqCst) && last_sent.elapsed() >= heartbeat {
                            // A quiet job still proves the runner is alive; a
                            // failed send is a departed requester.
                            if w.send_frame(&heartbeat_frame(&drain_job_id)).is_err() {
                                break;
                            }
                            last_sent = Instant::now();
                        }
                        if drain_done.load(Ordering::SeqCst) {
                            // Drain any queued chunks before handing back the writer.
                            while let Ok(chunk) = rx.try_recv() {
                                let f = Frame::job_log(JobLog {
                                    job_id: drain_job_id.clone(),
                                    seq: chunk.seq,
                                    stream: chunk.stream as u32,
                                    bytes: chunk.bytes,
                                });
                                if w.send_frame(&f).is_err() {
                                    break;
                                }
                            }
                            break;
                        }
                    }
                    Err(RecvTimeoutError::Disconnected) => break,
                }
            }
            w
        });

        // Direct mode streams the run step's output live into the sink; the
        // transient-unit path runs in the unit and reads the payload's framed log
        // file back after the unit completes (unit-mode log capture).
        let started_at = now_unix();
        let unit = if matches!(self.manager, Manager::System | Manager::User) {
            let name = unit_name(&key);
            *job.unit.lock().unwrap() = Some(name.clone());
            Some(name)
        } else {
            None
        };
        let run = match self.manager {
            Manager::Direct => self.run_job(
                &mut ctx,
                serve,
                offer,
                on_battery,
                &job_dir,
                Some(&logs.sink()),
                None,
                &job,
            ),
            Manager::System | Manager::User => {
                let r = self.run_job(
                    &mut ctx,
                    serve,
                    offer,
                    on_battery,
                    &job_dir,
                    None,
                    unit.as_deref(),
                    &job,
                );
                // Stream the payload's framed log file back into the shared sink.
                let _ = stream_unit_log(&job_dir, &logs);
                r
            }
        };
        let finished_at = now_unix();

        // Enforce `cache_max`: this job may have grown the target cache, its
        // mirror and its cargo home (spec §7.3). Best-effort — a job that
        // already ran must not be lost because an eviction failed (it is
        // reported to the runner log).
        match executor::parse_size(&serve.cache_max) {
            Ok(max_bytes) => {
                let in_use = self.jobs.busy_requesters(&key);
                if let Err(e) = cache::evict(&self.root, max_bytes, &in_use) {
                    eprintln!("softfig-runnerd: cache eviction failed: {e}");
                }
            }
            Err(e) => eprintln!("softfig-runnerd: cache_max unparsed, skipping eviction: {e}"),
        }

        // Mark the job done and join the drain before sending the result.
        *job.finished_at.lock().unwrap() = Some(finished_at);
        done.store(true, Ordering::SeqCst);
        let writer = match drain.join() {
            Ok(w) => w,
            Err(_) => {
                let e = Error::Protocol("log drain thread panicked".into());
                *job.end.lock().unwrap() = Some(JobEnd::Lost(e.to_string()));
                return Err(e);
            }
        };

        // Every way the run can end becomes a stored `JobEnd` (so an attach
        // never waits on a job that has already stopped) and a terminal frame.
        let (end, failure) = match run {
            Ok((outcome, caps_hit)) => {
                if let Some(hit) = caps_hit {
                    eprintln!(
                        "softfig-runnerd: job {} killed by the {} cap",
                        hex::encode(&offer.job_id),
                        hit.as_str()
                    );
                }
                match self.finish_job(
                    offer,
                    &source_id,
                    &repo_key,
                    &outcome,
                    caps_hit,
                    &key,
                    cert,
                    &logs,
                    &job,
                    started_at,
                    finished_at,
                ) {
                    Ok(result) => (JobEnd::Result(result), None),
                    Err(e) => (JobEnd::Lost(e.to_string()), Some(e)),
                }
            }
            Err(Error::ToolchainMissing(add_cmd)) => {
                // The `JobReject` frame has no message field, so the exact
                // `softfig runner toolchain add <spec>` rides the runner log.
                eprintln!(
                    "softfig-runnerd: job {} rejected (toolchain-missing): {add_cmd}",
                    hex::encode(&offer.job_id)
                );
                (
                    JobEnd::Reject(softfig_net::JobRejectReason::ToolchainMissing),
                    None,
                )
            }
            Err(e) => {
                // The job ran (fetch → run → collect) and then failed: the
                // durable log still records it (spec §6 step 9 — a row for
                // every job that ran, failures after the run included).
                if let Err(log_err) = journal_lost(
                    &self.root,
                    offer,
                    &source_id,
                    &repo_key,
                    &key,
                    &logs,
                    started_at,
                    finished_at,
                ) {
                    eprintln!(
                        "softfig-runnerd: failed to journal lost job {}: {log_err}",
                        hex::encode(&offer.job_id)
                    );
                }
                (JobEnd::Lost(e.to_string()), Some(e))
            }
        };
        *job.end.lock().unwrap() = Some(end.clone());
        let mut w = writer;
        let sent = w.send_frame(&end_frame(&offer.job_id, &end));

        // The per-job scratch is removed by the `JobScratch` guard on return
        // (the shared target cache stays; a fresh cache dies with the job,
        // spec §6 step 8). The job's end + log tail stay in the table for the
        // TTL.
        match failure {
            Some(e) => Err(e),
            None => Ok(sent?),
        }
    }

    /// Build, journal and sign the result for a job whose run completed: the
    /// attestation, the durable `jobs.ndjson` row (spec §6 step 9) and the
    /// `JobResult`. Any failure here is a lost job, reported to the requester.
    #[allow(clippy::too_many_arguments)]
    fn finish_job(
        &self,
        offer: &softfig_net::proto::JobOffer,
        source_id: &softfig_source::SourceId,
        repo_key: &[u8; 32],
        outcome: &executor::RunOutcome,
        caps_hit: Option<CapsHit>,
        key: &JobKey,
        cert: &StoredCert,
        logs: &JobLogs,
        job: &Job,
        started_at: i64,
        finished_at: i64,
    ) -> Result<JobResult> {
        let mut attestation = build_attestation(
            offer,
            source_id,
            repo_key,
            outcome,
            caps_hit,
            key.device_id(),
            cert,
            logs,
            started_at,
            finished_at,
        )?;
        // A cancelled job (unit stopped mid-run) records `cancelled`.
        let cancelled = job.is_cancelled() && !matches!(self.manager, Manager::Direct);
        if cancelled {
            attestation.exit = ExitInfo::reason("cancelled");
        }
        // A signal-killed command has no exit code (the attestation records the
        // signal); the requester gets it the way a shell reports it.
        let exit_code = if cancelled {
            crate::systemd::CANCELLED_EXIT
        } else if let Some(signal) = outcome.signal {
            softfig_net::signal_exit_code(signal)
        } else {
            outcome.exit_code
        };

        // `attestation_hash` is the bare canonical digest, distinct from the
        // signing message.
        let record = record_for(
            offer,
            source_id,
            repo_key,
            key,
            attestation.toolchain.clone(),
            caps_hit,
            attestation.exit.clone(),
            attestation.log_blake3.clone(),
            hex::encode(attestation.hash()?),
            started_at,
            finished_at,
        );
        append_ndjson(&self.root, &record)?;

        // The attest key is read from disk per job; a `rekey` mid-job must not
        // sign under a key the certificate does not name.
        let keys = RunnerKeys::load(&self.root.keys_dir())?;
        if hex::encode(keys.attest_pubkey()) != cert.runner_attest_pubkey {
            return Err(Error::Protocol(
                "the attest key no longer matches the stored certificate (the runner was rekeyed)"
                    .into(),
            ));
        }
        let signature = attestation.sign(keys.attest_signing())?;
        let signed = SignedAttestation {
            attestation,
            signature: hex::encode(signature),
        };
        Ok(JobResult {
            job_id: offer.job_id.clone(),
            exit_code,
            attestation: signed.to_bytes()?,
        })
    }

    /// Run a job's fetch → run → collect: in-process (the `Direct` test seam)
    /// or inside the transient unit (production + loopback).
    #[allow(clippy::too_many_arguments)]
    fn run_job(
        &self,
        ctx: &mut JobContext,
        serve: &ServeConfig,
        offer: &softfig_net::proto::JobOffer,
        on_battery: bool,
        job_dir: &std::path::Path,
        log: Option<&LogSink>,
        unit: Option<&str>,
        job: &Job,
    ) -> Result<(executor::RunOutcome, Option<CapsHit>)> {
        match self.manager {
            Manager::Direct => {
                executor::execute(ctx, serve, offer, &self.sandbox_bins, log).map(|o| (o, None))
            }
            Manager::System | Manager::User => self.run_in_unit(
                ctx,
                serve,
                offer,
                on_battery,
                job_dir,
                unit.expect("the unit name is set in unit mode"),
                job,
            ),
        }
    }

    /// Run the executor inside a `systemd-run` transient unit: serialize the
    /// job spec, re-invoke runnerd with `--run-job`, and read its report.
    #[allow(clippy::too_many_arguments)]
    fn run_in_unit(
        &self,
        ctx: &JobContext,
        serve: &ServeConfig,
        offer: &softfig_net::proto::JobOffer,
        on_battery: bool,
        job_dir: &std::path::Path,
        unit: &str,
        job: &Job,
    ) -> Result<(executor::RunOutcome, Option<CapsHit>)> {
        // A job cancelled before the unit launched never starts.
        if job.is_cancelled() {
            return Ok((
                executor::RunOutcome {
                    exit_code: crate::systemd::CANCELLED_EXIT,
                    ..Default::default()
                },
                None,
            ));
        }

        let spec = JobSpec::from_offer(ctx.clone(), serve.egress.clone(), offer);
        let spec_path = job_dir.join("spec.json");
        let result_path = job_dir.join("result.json");
        std::fs::write(&spec_path, serde_json::to_vec(&spec)?)?;

        let caps = Caps::for_offer(serve, on_battery, &offer.time_max)?;
        let payload = vec![
            self.runnerd_bin.display().to_string(),
            "--run-job".to_string(),
            spec_path.display().to_string(),
            result_path.display().to_string(),
        ];
        let (unit_result, _code) = run_unit(
            self.manager,
            unit,
            &caps,
            &payload,
            &[self.root.root().to_path_buf()],
        )?;

        // A cancelled job (its unit was stopped) has no result file.
        if job.is_cancelled() {
            return Ok((
                executor::RunOutcome {
                    exit_code: crate::systemd::CANCELLED_EXIT,
                    ..Default::default()
                },
                None,
            ));
        }

        // A cap kill leaves no result file: map it to a sentinel exit + CapsHit.
        let caps_hit = match unit_result {
            UnitResult::TimedOut => Some(CapsHit::Time),
            UnitResult::OomKilled => Some(CapsHit::Memory),
            _ => None,
        };
        if let Some(hit) = caps_hit {
            return Ok((
                executor::RunOutcome {
                    exit_code: hit.exit_code(),
                    ..Default::default()
                },
                caps_hit,
            ));
        }

        let report: JobReport = serde_json::from_slice(&std::fs::read(&result_path)?)?;
        if let Some(err) = report.error {
            if let Some(rest) = err.strip_prefix("toolchain-missing:") {
                return Err(Error::ToolchainMissing(rest.trim().to_string()));
            }
            return Err(Error::Protocol(format!("job payload failed: {err}")));
        }
        let outcome = report.outcome.ok_or_else(|| {
            Error::Protocol("job payload returned neither outcome nor error".into())
        })?;
        Ok((outcome, None))
    }

    /// Serve a `JobAttach` (spec §6): resume a detached job's log from `from_seq`
    /// and deliver its result. Authorized to the submitting requester only.
    fn serve_attach(
        &self,
        mut session: softfig_net::NoiseSession<TcpStream>,
        attach: JobAttach,
        device_id: &[u8; 32],
        accept: &AcceptConfig,
        serve: &ServeConfig,
    ) -> Result<()> {
        if let Some(reason) = self.granted(device_id, session.peer_static(), accept, serve) {
            session.send_frame(&Frame::job_reject(JobReject {
                job_id: attach.job_id.clone(),
                reason: reason.to_u32(),
            }))?;
            return Ok(());
        }
        // Keyed by the authenticated requester, so another requester's job
        // (and a malformed id) is simply not found.
        let job = JobKey::new(*device_id, &attach.job_id)
            .ok()
            .and_then(|k| self.jobs.get(&k));
        let Some(job) = job else {
            session.send_frame(&Frame::job_event(JobEvent {
                job_id: attach.job_id.clone(),
                state: JobState::Lost as u32,
                detail: "no such job".into(),
            }))?;
            return Ok(());
        };

        // Replay the retained ring from `from_seq`, then follow live until the
        // result is set (the job completed and stored it).
        let (rx, replay) = job.logs.subscribe_and_replay(attach.from_seq);
        for chunk in replay {
            if session
                .send_frame(&Frame::job_log(JobLog {
                    job_id: attach.job_id.clone(),
                    seq: chunk.seq,
                    stream: chunk.stream as u32,
                    bytes: chunk.bytes,
                }))
                .is_err()
            {
                return Ok(());
            }
        }
        let mut last_sent = Instant::now();
        loop {
            if let Some(end) = job.end.lock().unwrap().clone() {
                session.send_frame(&end_frame(&attach.job_id, &end))?;
                return Ok(());
            }
            match rx.recv_timeout(Duration::from_millis(100)) {
                Ok(chunk) => {
                    if session
                        .send_frame(&Frame::job_log(JobLog {
                            job_id: attach.job_id.clone(),
                            seq: chunk.seq,
                            stream: chunk.stream as u32,
                            bytes: chunk.bytes,
                        }))
                        .is_err()
                    {
                        return Ok(());
                    }
                    last_sent = Instant::now();
                }
                Err(RecvTimeoutError::Timeout) => {}
                // No sender left to wake us: poll `end` at the same pace
                // instead of spinning.
                Err(RecvTimeoutError::Disconnected) => {
                    std::thread::sleep(Duration::from_millis(100))
                }
            }
            // A heartbeat doubles as the departed-client probe: a closed
            // connection fails the send, so an attach to a job that never ends
            // does not hold this thread for ever (M9).
            if last_sent.elapsed() >= self.heartbeat_interval {
                if session
                    .send_frame(&heartbeat_frame(&attach.job_id))
                    .is_err()
                {
                    return Ok(());
                }
                last_sent = Instant::now();
            }
        }
    }

    /// Serve a `JobCancel` (spec §6): mark the job cancelled and stop its
    /// transient unit (killing the whole cgroup).
    fn serve_cancel(
        &self,
        mut session: softfig_net::NoiseSession<TcpStream>,
        cancel: JobCancel,
        device_id: &[u8; 32],
        accept: &AcceptConfig,
        serve: &ServeConfig,
    ) -> Result<()> {
        if let Some(reason) = self.granted(device_id, session.peer_static(), accept, serve) {
            session.send_frame(&Frame::job_reject(JobReject {
                job_id: cancel.job_id.clone(),
                reason: reason.to_u32(),
            }))?;
            return Ok(());
        }
        // Keyed by the authenticated requester, so another requester's job
        // (and a malformed id) is simply not found.
        let job = JobKey::new(*device_id, &cancel.job_id)
            .ok()
            .and_then(|k| self.jobs.get(&k));
        let Some(job) = job else {
            session.send_frame(&Frame::job_event(JobEvent {
                job_id: cancel.job_id.clone(),
                state: JobState::Lost as u32,
                detail: "no such job".into(),
            }))?;
            return Ok(());
        };
        // A job that already ended answers with how it really ended and is left
        // alone: cancelling it must not rewrite its outcome.
        if let Some(end) = job.end.lock().unwrap().clone() {
            session.send_frame(&end_frame(&cancel.job_id, &end))?;
            return Ok(());
        }
        job.cancelled.store(true, Ordering::SeqCst);
        // Written before the unit is stopped: a unit that does not exist yet
        // finds it (D11). No scratch dir means nothing has been launched.
        let marker = job
            .key
            .scratch_dir(&self.root)
            .join(crate::systemd::CANCEL_MARKER);
        let _ = std::fs::write(marker, b"");
        if let Some(unit) = job.unit.lock().unwrap().as_ref() {
            stop_unit(self.manager, unit);
        }
        session.send_frame(&Frame::job_event(JobEvent {
            job_id: cancel.job_id.clone(),
            state: JobState::Cancelled as u32,
            detail: String::new(),
        }))?;
        Ok(())
    }

    /// Remove jobs whose TTL elapsed, plus their scratch dirs.
    fn sweep_expired(&self) {
        let expired = self.jobs.sweep(self.ttl_secs);
        for key in expired {
            let _ = std::fs::remove_dir_all(key.scratch_dir(&self.root));
        }
    }

    /// The boot sweep (M6): clear scratch dirs and stop transient units a
    /// previous runnerd left behind. Called once at startup — before the
    /// listener serves its first connection — when the table is empty, so
    /// every leftover `jobs/` dir and `softfig-runner-*` unit is stale.
    /// Best-effort: a failed sweep must not prevent the listener from binding.
    pub fn sweep_stale(&self) {
        self.sweep_stale_scratch();
        stop_orphan_units(self.manager);
    }

    /// Remove every `jobs/<devicehex>/<jobhex>` dir whose job is not in the
    /// live table (M6). A job that crashed mid-run (or a previous boot) leaves
    /// its scratch behind with no table entry; those dirs are dead weight on
    /// the runner disk and are swept. A dir whose key is still registered —
    /// live, or held for the TTL — is left alone, and any entry that is not a
    /// valid two-level job dir (not hex, or a stray file) is never touched.
    fn sweep_stale_scratch(&self) {
        let jobs = self.root.jobs_dir();
        let Ok(devices) = std::fs::read_dir(&jobs) else {
            return;
        };
        for device in devices.flatten() {
            let Some(device_id) = hex::decode(device.file_name().to_string_lossy().as_bytes())
                .ok()
                .and_then(|v| <[u8; 32]>::try_from(v).ok())
            else {
                // Not a device dir this runner made (wrong length / not hex).
                continue;
            };
            let Ok(entries) = std::fs::read_dir(device.path()) else {
                continue;
            };
            for job in entries.flatten() {
                let Some(job_id) = hex::decode(job.file_name().to_string_lossy().as_bytes())
                    .ok()
                    .and_then(|v| <[u8; JOB_ID_LEN]>::try_from(v).ok())
                else {
                    continue;
                };
                let Ok(key) = JobKey::new(device_id, &job_id) else {
                    continue;
                };
                if self.jobs.get(&key).is_some() {
                    // A live (or TTL-retained) job owns this dir.
                    continue;
                }
                let _ = std::fs::remove_dir_all(job.path());
            }
            // Remove the device dir if the sweep emptied it.
            let _ = std::fs::remove_dir(device.path());
        }
    }
}

/// What the source step hands the run step: the verified source id + repo key
/// and the sandbox context rooted in the job's scratch dir.
/// How the source step ended.
enum SourceOutcome {
    Ready(Box<Prepared>),
    /// The ingested tree did not match the offer; the reject is already sent.
    Mismatch,
    /// A cancel landed during the step.
    Cancelled,
}

/// A failed source step as the error the connection ends with.
fn source_error(fail: SourceFail) -> Error {
    match fail {
        SourceFail::Mismatch(why) | SourceFail::Other(why) => Error::Protocol(why),
    }
}

struct Prepared {
    source_id: softfig_source::SourceId,
    repo_key: [u8; 32],
    ctx: JobContext,
    job_dir: PathBuf,
}

/// Gives a registered job a terminal outcome on drop if nothing else did (D10).
/// The connection thread runs the job to its end, so a job still without one
/// when that thread leaves will never get it: it would never be swept, and an
/// attach would wait on it for ever.
struct FinishOnExit(Arc<Job>);

impl Drop for FinishOnExit {
    fn drop(&mut self) {
        if self.0.end.lock().unwrap().is_none() {
            self.0.finish(JobEnd::Lost(
                "the runner ended the connection before the job finished".into(),
            ));
        }
    }
}

/// Removes a job's scratch dir on drop (M6), so no exit path from
/// [`WireServer::serve_source`] leaves `jobs/<devicehex>/<jobhex>` behind.
/// The run path removes the dir at its end (before the result is delivered);
/// the guard covers the error paths — a failed session split, a panicking
/// drain thread, a cancel during ingest — so the dir is removed exactly once.
struct JobScratch(PathBuf);

impl JobScratch {
    fn new(dir: PathBuf) -> Self {
        Self(dir)
    }
}

impl Drop for JobScratch {
    fn drop(&mut self) {
        // Best-effort, like the rest of the runner's cleanup: a removal failure
        // (already gone, or the runner uid lost a parent's permission) must not
        // turn a finished job into a panic.
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The terminal frame for a runner-side error after the offer was accepted:
/// `JobEvent{Lost}` carrying the reason (the wire has no error frame, and
/// `JobReject`'s reason list is closed).
/// The keep-alive `JobEvent`: a non-terminal `Running` the requester drops.
fn heartbeat_frame(job_id: &[u8]) -> Frame {
    Frame::job_event(JobEvent {
        job_id: job_id.to_vec(),
        state: JobState::Running as u32,
        detail: HEARTBEAT_DETAIL.into(),
    })
}

/// A total deadline on one phase of a connection (the pre-auth handshake, the
/// source transfer). Socket read timeouts are per call, so a peer that sends one
/// byte just inside each interval keeps a blocked read alive indefinitely and
/// pins an unauthenticated or admission slot.
/// A watchdog thread shuts the socket down when the deadline passes before
/// [`finish`](Self::finish) (or drop); the blocked read then fails at once.
struct ConnDeadline {
    state: Arc<(Mutex<bool>, std::sync::Condvar)>,
}

impl ConnDeadline {
    fn start(conn: &TcpStream, limit: Duration) -> Self {
        let state = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
        if let Ok(conn) = conn.try_clone() {
            let state = Arc::clone(&state);
            std::thread::spawn(move || {
                let (done, cv) = &*state;
                let guard = done.lock().unwrap_or_else(|e| e.into_inner());
                let (done, timeout) = cv
                    .wait_timeout_while(guard, limit, |finished| !*finished)
                    .unwrap_or_else(|e| e.into_inner());
                // Decided under the lock, so a `finish()` that won the race
                // is never followed by a shutdown of an authenticated socket.
                if timeout.timed_out() && !*done {
                    let _ = conn.shutdown(std::net::Shutdown::Both);
                }
            });
        }
        Self { state }
    }

    fn finish(&self) {
        let (done, cv) = &*self.state;
        *done.lock().unwrap_or_else(|e| e.into_inner()) = true;
        cv.notify_all();
    }
}

impl Drop for ConnDeadline {
    fn drop(&mut self) {
        self.finish();
    }
}

/// One slot of the unauthenticated-connection budget, held until the requester
/// is verified (or the connection ends).
struct UnauthSlot(Arc<AtomicUsize>);

impl UnauthSlot {
    fn take(count: &Arc<AtomicUsize>, max: usize) -> Option<Self> {
        if count.fetch_add(1, Ordering::SeqCst) >= max {
            count.fetch_sub(1, Ordering::SeqCst);
            return None;
        }
        Some(Self(Arc::clone(count)))
    }
}

impl Drop for UnauthSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn lost_event(job_id: &[u8], err: &Error) -> Frame {
    lost_event_detail(job_id, &err.to_string())
}

fn lost_event_detail(job_id: &[u8], detail: &str) -> Frame {
    Frame::job_event(JobEvent {
        job_id: job_id.to_vec(),
        state: JobState::Lost as u32,
        detail: detail.to_string(),
    })
}

/// The terminal frame for a stored [`JobEnd`].
fn end_frame(job_id: &[u8], end: &JobEnd) -> Frame {
    match end {
        JobEnd::Result(r) => Frame::job_result(r.clone()),
        JobEnd::Reject(reason) => Frame::job_reject(JobReject {
            job_id: job_id.to_vec(),
            reason: reason.to_u32(),
        }),
        JobEnd::Lost(detail) => lost_event_detail(job_id, detail),
        JobEnd::Cancelled => Frame::job_event(JobEvent {
            job_id: job_id.to_vec(),
            state: JobState::Cancelled as u32,
            detail: String::new(),
        }),
    }
}

/// Read the transient unit's framed log file (`job_dir/run.log`) and stream its
/// chunks into `logs` (unit-mode log capture). Best-effort: a missing or empty
/// file (no run step, or a cap-killed payload) is not an error.
fn stream_unit_log(job_dir: &std::path::Path, logs: &JobLogs) -> Result<()> {
    let path = job_dir.join("run.log");
    let mut f = match std::fs::File::open(&path) {
        Ok(f) => f,
        Err(_) => return Ok(()),
    };
    let sink = logs.sink();
    for_each_framed_chunk(&mut f, |stream, bytes| sink.push(stream, &bytes))?;
    Ok(())
}

/// The most revocations one handshake carries (the requester's own cap).
const MAX_PRESENTED_REVOCATIONS: usize = softfig_net::MAX_HANDSHAKE_REVOCATIONS;

/// The newest revocations that fit one handshake.
fn newest_revocations(list: &RevocationList) -> &[StoredRevocation] {
    let from = list.records.len().saturating_sub(MAX_PRESENTED_REVOCATIONS);
    &list.records[from..]
}

/// The certificate the runner may present: not revoked, and naming the keys it
/// holds now. After `rekey` the old certificate fails the key check, so the
/// runner presents only its revocations until the new one is stored.
fn presentable_cert<'a>(
    cert: &'a StoredCert,
    revocations: &RevocationList,
    keys: &RunnerKeys,
) -> Option<&'a StoredCert> {
    let current = cert.runner_transport_pubkey == hex::encode(keys.transport_pubkey())
        && cert.runner_attest_pubkey == hex::encode(keys.attest_pubkey());
    (current && !revocations.contains_serial(&cert.serial)).then_some(cert)
}

/// Build the in-handshake [`RunnerHandshake`]: the stored certificate (hex-string
/// form) plus its signature when it may be presented, and the signed revocations.
fn build_runner_handshake(
    cert: Option<&StoredCert>,
    revocations: &[StoredRevocation],
) -> Result<RunnerHandshake> {
    let (rc, signature) = match cert {
        Some(cert) => (
            Some(softfig_net::proto::RunnerCert {
                device_id: decode_hex(&cert.device_id, "cert device_id")?.to_vec(),
                runner_transport_pubkey: decode_hex(
                    &cert.runner_transport_pubkey,
                    "cert transport key",
                )?
                .to_vec(),
                runner_attest_pubkey: decode_hex(&cert.runner_attest_pubkey, "cert attest key")?
                    .to_vec(),
                serial: decode_hex(&cert.serial, "cert serial")?.to_vec(),
                issued_at: cert.issued_at,
                expires_at: cert.expires_at,
            }),
            decode_hex(&cert.signature, "cert signature")?.to_vec(),
        ),
        None => (None, Vec::new()),
    };
    let revocations = revocations
        .iter()
        .map(|r| {
            crate::daemon::revocation_wire(&r.device_id, &r.serial, &r.signature)
                .map_err(|e| Error::malformed("stored revocation", e))
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(RunnerHandshake {
        cert: rc,
        signature,
        revocations,
    })
}

/// Decode a lowercase-hex field into a byte vector, mapping a malformed or
/// wrong-length value to a `Malformed` error naming the field.
fn decode_hex(s: &str, what: &'static str) -> Result<Vec<u8>> {
    hex::decode(s.trim()).map_err(|e| Error::malformed(what, e.to_string()))
}

/// The current time in Unix seconds (the attestation's `started_at`/`finished_at`).
/// The runner host's target triple (spec §11 frame 300). Assembled from the
/// compile-time target so `RunnerCaps` advertises a real value without running
/// `rustc` per connection; softfig targets Linux, whose Rust triple vendor is
/// always `unknown`.
fn host_triple() -> String {
    let abi = if cfg!(target_env = "musl") {
        "musl"
    } else if cfg!(target_env = "gnu") {
        "gnu"
    } else {
        std::env::consts::OS
    };
    format!(
        "{}-unknown-{}-{}",
        std::env::consts::ARCH,
        std::env::consts::OS,
        abi
    )
}

/// Total RAM from `/proc/meminfo`, in bytes (0 if unreadable).
fn total_mem_bytes() -> u64 {
    let Ok(text) = std::fs::read_to_string("/proc/meminfo") else {
        return 0;
    };
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            let kb: u64 = rest
                .split_whitespace()
                .next()
                .and_then(|n| n.parse().ok())
                .unwrap_or(0);
            return kb * 1024;
        }
    }
    0
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Build the [`JobAttestation`] for a completed job (spec §8): the source id,
/// the offer fields, the toolchain, the sandbox-policy fingerprint, the exit
/// (code / signal / cap reason), the artifacts, and the log hash. The caller
/// signs it with the runner's attest key.
#[allow(clippy::too_many_arguments)]
fn build_attestation(
    offer: &softfig_net::proto::JobOffer,
    source_id: &softfig_source::SourceId,
    repo_key: &[u8; 32],
    outcome: &executor::RunOutcome,
    caps_hit: Option<CapsHit>,
    requester_device: [u8; 32],
    cert: &StoredCert,
    logs: &JobLogs,
    started_at: i64,
    finished_at: i64,
) -> Result<JobAttestation> {
    let mut env: Vec<EnvBinding> = offer
        .env
        .iter()
        .map(|e| EnvBinding {
            name: e.name.clone(),
            value: e.value.clone(),
        })
        .collect();
    env.sort_unstable_by(|a, b| a.name.cmp(&b.name));

    let exit = match caps_hit {
        Some(hit) => ExitInfo::reason(hit.as_str()),
        None => match outcome.signal {
            Some(sig) => ExitInfo::signal(sig),
            None => ExitInfo::code(outcome.exit_code),
        },
    };

    let artifacts = outcome
        .artifacts
        .iter()
        .map(|a| ArtifactEntry {
            path: a.path.clone(),
            size: a.size,
            blake3: a.blake3.clone(),
        })
        .collect();

    Ok(JobAttestation {
        job_id: hex::encode(&offer.job_id),
        requester_device: hex::encode(requester_device),
        runner_device: cert.device_id.clone(),
        runner_cert_serial: cert.serial.clone(),
        source: SourceRef {
            format: source_id.format.as_str().to_string(),
            root: source_id.hex(),
            commit: hex::encode(&offer.snapshot_commit),
        },
        repo_key: hex::encode(repo_key),
        profile: offer.profile.clone(),
        cmd: offer.cmd.clone(),
        env,
        network: offer.network.clone(),
        cache: offer.cache.clone(),
        toolchain: outcome.toolchain.clone(),
        sandbox_policy: outcome.sandbox_policy.clone(),
        exit,
        started_at,
        finished_at,
        artifacts,
        log_blake3: hex::encode(logs.log_blake3()),
    })
}

/// Build the durable `jobs.ndjson` row (spec §6 step 9) shared by the success
/// and lost paths, so a job that ran and then failed is journaled exactly like
/// one that succeeded.
#[allow(clippy::too_many_arguments)]
fn record_for(
    offer: &softfig_net::proto::JobOffer,
    source_id: &softfig_source::SourceId,
    repo_key: &[u8; 32],
    key: &JobKey,
    toolchain: ToolchainInfo,
    caps_hit: Option<CapsHit>,
    exit: ExitInfo,
    log_blake3: String,
    attestation_hash: String,
    started_at: i64,
    finished_at: i64,
) -> JobRecord {
    let mut env_names: Vec<String> = offer.env.iter().map(|e| e.name.clone()).collect();
    env_names.sort_unstable();
    JobRecord {
        job_id: hex::encode(&offer.job_id),
        requester_device: hex::encode(key.device_id()),
        repo_key: hex::encode(repo_key),
        source_id: source_id.hex(),
        snapshot_commit: hex::encode(&offer.snapshot_commit),
        profile: offer.profile.clone(),
        cmd: offer.cmd.clone(),
        env_names,
        toolchain,
        caps_hit: caps_hit.map(|h| h.as_str().to_string()),
        cache_mode: offer.cache.clone(),
        started_at,
        finished_at,
        exit,
        log_blake3,
        attestation_hash,
        where_route: "lan".to_string(),
    }
}

/// Journal a job that ran and then failed (a fetch/run/collect error): the same
/// `jobs.ndjson` row a successful job gets, with a `lost` exit and no
/// attestation hash (spec §6 step 9 — a row for every job that ran).
#[allow(clippy::too_many_arguments)]
fn journal_lost(
    root: &StateRoot,
    offer: &softfig_net::proto::JobOffer,
    source_id: &softfig_source::SourceId,
    repo_key: &[u8; 32],
    key: &JobKey,
    logs: &JobLogs,
    started_at: i64,
    finished_at: i64,
) -> Result<()> {
    append_ndjson(
        root,
        &record_for(
            offer,
            source_id,
            repo_key,
            key,
            ToolchainInfo::default(),
            None,
            ExitInfo::reason("lost"),
            hex::encode(logs.log_blake3()),
            String::new(),
            started_at,
            finished_at,
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cert::StoredCert;
    use crate::state::StateRoot;
    use ed25519_dalek::{Signer, SigningKey};

    fn hex_id(id: &SigningKey) -> String {
        hex::encode(id.verifying_key().to_bytes())
    }

    #[test]
    fn build_handshake_decodes_hex_cert() {
        let id = SigningKey::from_bytes(&[1u8; 32]);
        let cert = StoredCert {
            device_id: hex_id(&id),
            runner_transport_pubkey: "ab".repeat(32),
            runner_attest_pubkey: "cd".repeat(32),
            serial: "ef".repeat(16),
            issued_at: 1_800_000_000,
            expires_at: 1_800_000_000 + softfig_net::RUNNER_MAX_LIFETIME_SECS,
            signature: "11".repeat(64),
        };
        let h = build_runner_handshake(Some(&cert), &[]).unwrap();
        let c = h.cert.unwrap();
        assert_eq!(c.device_id, id.verifying_key().to_bytes().to_vec());
        assert_eq!(c.serial, vec![0xef; 16]);
        assert_eq!(h.signature, vec![0x11; 64]);
    }

    fn stored_revocation(serial: &str) -> StoredRevocation {
        StoredRevocation {
            device_id: "aa".repeat(32),
            serial: serial.repeat(16),
            signature: "11".repeat(64),
            runner_transport_pubkey: None,
            runner_attest_pubkey: None,
        }
    }

    fn cert_for_keys(keys: &RunnerKeys, serial: &str) -> StoredCert {
        StoredCert {
            device_id: "aa".repeat(32),
            runner_transport_pubkey: hex::encode(keys.transport_pubkey()),
            runner_attest_pubkey: hex::encode(keys.attest_pubkey()),
            serial: serial.repeat(16),
            issued_at: 0,
            expires_at: 1,
            signature: "11".repeat(64),
        }
    }

    #[test]
    fn handshake_carries_revocations_and_may_omit_the_cert() {
        let h = build_runner_handshake(None, &[stored_revocation("dd"), stored_revocation("ee")])
            .unwrap();
        assert!(h.cert.is_none());
        assert!(h.signature.is_empty());
        assert_eq!(h.revocations.len(), 2);
        assert_eq!(h.revocations[0].serial, vec![0xdd; 16]);
        assert_eq!(h.revocations[1].signature, vec![0x11; 64]);
    }

    #[test]
    fn presentable_cert_requires_current_keys_and_no_revocation() {
        let keys = RunnerKeys::generate();
        let cert = cert_for_keys(&keys, "dd");
        let none = RevocationList::default();
        assert!(presentable_cert(&cert, &none, &keys).is_some());

        // Revoked serial: withheld.
        let mut revoked = RevocationList::default();
        revoked.add(stored_revocation("dd"));
        assert!(presentable_cert(&cert, &revoked, &keys).is_none());

        // Rekeyed (the stored cert names the old keys): withheld.
        assert!(presentable_cert(&cert, &none, &RunnerKeys::generate()).is_none());
    }

    #[test]
    fn at_most_the_newest_revocations_are_presented() {
        let mut list = RevocationList::default();
        for i in 0..(MAX_PRESENTED_REVOCATIONS + 5) {
            let mut r = stored_revocation("dd");
            r.serial = format!("{i:032x}");
            list.add(r);
        }
        let sent = newest_revocations(&list);
        assert_eq!(sent.len(), MAX_PRESENTED_REVOCATIONS);
        assert_eq!(
            sent.last().unwrap().serial,
            list.records.last().unwrap().serial
        );
        assert_eq!(sent[0].serial, list.records[5].serial);
    }

    #[test]
    fn build_handshake_rejects_malformed_hex() {
        let cert = StoredCert {
            device_id: "zz".repeat(32),
            runner_transport_pubkey: "ab".repeat(32),
            runner_attest_pubkey: "cd".repeat(32),
            serial: "ef".repeat(16),
            issued_at: 0,
            expires_at: 0,
            signature: "11".repeat(64),
        };
        assert!(build_runner_handshake(Some(&cert), &[]).is_err());
    }

    #[test]
    fn bind_generates_address_and_loads_keys() {
        let dir = tempfile::tempdir().unwrap();
        let root = StateRoot::new(dir.path());
        root.ensure_dirs().unwrap();
        RunnerKeys::generate().persist(&root.keys_dir()).unwrap();
        let server = WireServer::bind(root, "127.0.0.1:0").unwrap();
        assert!(server.local_addr().unwrap().port() != 0);
    }

    /// M6: `RunnerCaps` advertises real values, not the slice-003 placeholders.
    #[test]
    fn runner_caps_reports_real_values() {
        let dir = tempfile::tempdir().unwrap();
        let root = StateRoot::new(dir.path());
        root.ensure_dirs().unwrap();
        RunnerKeys::generate().persist(&root.keys_dir()).unwrap();
        let serve = ServeConfig {
            enabled: true,
            max_jobs: 2,
            ..ServeConfig::default()
        };
        serve.save(&root.serve_toml()).unwrap();
        let server = WireServer::bind(root, "127.0.0.1:0").unwrap();

        let caps = server.runner_caps(&serve);
        assert!(!caps.triple.is_empty(), "triple must be real");
        assert!(caps.triple.contains("linux"), "triple: {}", caps.triple);
        assert!(
            caps.mem_bytes > 0,
            "mem_bytes must be read from /proc/meminfo"
        );
        assert_eq!(caps.max_jobs, 2);
        assert_eq!(caps.active_jobs, 0, "no job has been offered yet");
        assert!(matches!(caps.power.as_str(), "ac" | "battery" | "unknown"));
    }

    /// M7: one failed `accept()` (EMFILE) used to end the listener loop with
    /// `conn?` while the process stayed up. Each failure is now logged and the
    /// loop carries on to the next connection.
    #[test]
    fn an_accept_error_is_logged_and_the_loop_continues() {
        let dir = tempfile::tempdir().unwrap();
        let root = StateRoot::new(dir.path());
        root.ensure_dirs().unwrap();
        RunnerKeys::generate().persist(&root.keys_dir()).unwrap();
        let server = Arc::new(WireServer::bind(root, "127.0.0.1:0").unwrap());

        // A real connection sits between two failures: if the loop had stopped
        // at the first error, the second would never be logged.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (conn, _) = listener.accept().unwrap();
        drop(client);
        let emfile = || std::io::Error::from_raw_os_error(libc::EMFILE);
        let incoming = vec![Err(emfile()), Ok(conn), Err(emfile())];

        let mut log = Vec::new();
        server.serve_incoming(incoming.into_iter(), Duration::from_millis(1), &mut log);
        let log = String::from_utf8(log).unwrap();
        assert_eq!(log.matches("accept failed").count(), 2, "log: {log:?}");
    }

    #[test]
    fn authorize_order_and_reasons() {
        let dir = tempfile::tempdir().unwrap();
        let server = {
            let root = StateRoot::new(dir.path());
            root.ensure_dirs().unwrap();
            RunnerKeys::generate().persist(&root.keys_dir()).unwrap();
            WireServer::bind(root, "127.0.0.1:0").unwrap()
        };

        let id = SigningKey::from_bytes(&[2u8; 32]);
        let device_id = id.verifying_key().to_bytes();
        let static_ = [3u8; 32];

        const NOW: i64 = 1_800_000_000;
        let cert = StoredCert {
            device_id: "aa".repeat(32),
            runner_transport_pubkey: "bb".repeat(32),
            runner_attest_pubkey: "cc".repeat(32),
            serial: "dd".repeat(16),
            issued_at: NOW - 60,
            expires_at: NOW + 3600,
            signature: "ee".repeat(64),
        };

        let mut serve = ServeConfig::default(); // enabled: false
        let empty = AcceptConfig::default();
        let mut offer = softfig_net::proto::JobOffer {
            signature: vec![0u8; 64],
            runner_serial: vec![0xdd; 16],
            requested_at: NOW,
            ..Default::default()
        };

        // Disabled wins.
        assert_eq!(
            server.authorize(&offer, &device_id, &static_, &empty, &serve, &cert, NOW),
            Some(softfig_net::JobRejectReason::Disabled)
        );

        serve.enabled = true;
        // Not granted wins when enabled but absent from the allowlist.
        assert_eq!(
            server.authorize(&offer, &device_id, &static_, &empty, &serve, &cert, NOW),
            Some(softfig_net::JobRejectReason::NotGranted)
        );

        // Granted with the right static but an unsigned offer: still refused.
        let mut accept = AcceptConfig::default();
        accept.grant(crate::config::AcceptedPeer {
            device_id: hex::encode(device_id),
            transport_pubkey: hex::encode(static_),
            name: "tablet".into(),
        });
        assert_eq!(
            server.authorize(&offer, &device_id, &static_, &accept, &serve, &cert, NOW),
            Some(softfig_net::JobRejectReason::NotGranted)
        );

        // A valid offer (signed by the granted identity) is accepted.
        let sign = |o: &softfig_net::proto::JobOffer| {
            id.sign(&softfig_net::offer_signing_bytes(o))
                .to_bytes()
                .to_vec()
        };
        offer.signature = sign(&offer);
        assert_eq!(
            server.authorize(&offer, &device_id, &static_, &accept, &serve, &cert, NOW),
            None
        );

        // m1: a correctly signed offer addressed to another runner certificate…
        let mut elsewhere = offer.clone();
        elsewhere.runner_serial = vec![0xee; 16];
        elsewhere.signature = sign(&elsewhere);
        assert_eq!(
            server.authorize(
                &elsewhere, &device_id, &static_, &accept, &serve, &cert, NOW
            ),
            Some(softfig_net::JobRejectReason::WrongRunner)
        );

        // …and one stamped outside the freshness window, either way, is refused.
        for skew in [
            -(softfig_net::OFFER_FRESHNESS_SECS + 1),
            softfig_net::OFFER_FRESHNESS_SECS + 1,
        ] {
            let mut stale = offer.clone();
            stale.requested_at = NOW + skew;
            stale.signature = sign(&stale);
            assert_eq!(
                server.authorize(&stale, &device_id, &static_, &accept, &serve, &cert, NOW),
                Some(softfig_net::JobRejectReason::StaleOffer),
                "skew {skew}"
            );
        }

        // M13: the offer's toolchain *kind* must be one this runner serves
        // (`[serve] toolchains`), matching the spec example `["rust"]`. The
        // tree's pinned channel is checked separately, against the installed
        // toolchains, never against this kind list.
        serve.toolchains = vec!["rust".into()];
        let mut rust_offer = offer.clone();
        rust_offer.toolchain = "rust".into();
        rust_offer.signature = sign(&rust_offer);
        assert_eq!(
            server.authorize(
                &rust_offer,
                &device_id,
                &static_,
                &accept,
                &serve,
                &cert,
                NOW
            ),
            None,
            "a kind the runner serves is accepted"
        );
        let mut go_offer = offer.clone();
        go_offer.toolchain = "go".into();
        go_offer.signature = sign(&go_offer);
        assert_eq!(
            server.authorize(&go_offer, &device_id, &static_, &accept, &serve, &cert, NOW),
            Some(softfig_net::JobRejectReason::ToolchainMissing),
            "a kind the runner does not serve is rejected toolchain-missing"
        );
        // An empty kind (an older offer, or ad-hoc) is not checked.
        assert_eq!(
            server.authorize(&offer, &device_id, &static_, &accept, &serve, &cert, NOW),
            None
        );
    }

    /// M6: the scratch guard removes the job dir when it drops, so a
    /// `serve_source` that returns early (a failed session split, a panicking
    /// drain thread) still cleans up rather than leaking `jobs/<device>/<job>`.
    #[test]
    fn job_scratch_removes_the_dir_on_drop() {
        let dir = tempfile::tempdir().unwrap();
        let job_dir = dir.path().join("jobs").join("aa").join("bb");
        std::fs::create_dir_all(job_dir.join("src")).unwrap();
        std::fs::write(job_dir.join("src/lib.rs"), "fn m() {}").unwrap();
        assert!(job_dir.exists());

        drop(JobScratch::new(job_dir.clone()));
        assert!(
            !job_dir.exists(),
            "the guard removes the scratch dir on drop"
        );
    }

    /// M6: the boot sweep removes `jobs/` scratch whose job is not in the table
    /// (a previous boot's leftovers), leaves a live job's dir alone, and never
    /// touches an entry that is not a valid two-level job dir.
    #[test]
    fn sweep_stale_scratch_removes_stale_dirs_and_keeps_live_jobs() {
        let dir = tempfile::tempdir().unwrap();
        let root = StateRoot::new(dir.path());
        root.ensure_dirs().unwrap();
        RunnerKeys::generate().persist(&root.keys_dir()).unwrap();
        let server = WireServer::bind(root, "127.0.0.1:0").unwrap();

        let device = [0xABu8; 32];
        let live = JobKey::new(device, &[0x01u8; JOB_ID_LEN]).unwrap();
        let stale = JobKey::new(device, &[0x02u8; JOB_ID_LEN]).unwrap();

        // A live job (in the table) and a stale dir (left by a previous boot).
        server.jobs.insert(Arc::new(Job {
            key: live,
            unit: Mutex::new(None),
            cancelled: AtomicBool::new(false),
            logs: JobLogs::new(),
            started_at: 0,
            finished_at: Mutex::new(None),
            end: Mutex::new(None),
        }));
        std::fs::create_dir_all(stale.scratch_dir(&server.root)).unwrap();
        std::fs::create_dir_all(live.scratch_dir(&server.root)).unwrap();
        // An unrelated, non-job entry must be left alone.
        std::fs::create_dir_all(server.root.jobs_dir().join("keep-me")).unwrap();

        server.sweep_stale_scratch();

        assert!(
            !stale.scratch_dir(&server.root).exists(),
            "stale scratch must be swept"
        );
        assert!(
            live.scratch_dir(&server.root).exists(),
            "a live job's scratch stays"
        );
        assert!(
            server.root.jobs_dir().join("keep-me").exists(),
            "non-job entries are left alone"
        );
    }
}
