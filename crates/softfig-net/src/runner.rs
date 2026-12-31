//! Remote-runner wire support (spec remote-runner §3.3, §11): the requester
//! side of a one-connection-per-job session, first-contact certificate
//! verification, the never-committed `.softfig/runners.toml` sidecar, and the
//! `JobOffer` / `RunnerCertRevoke` signing bytes.
//!
//! This crate stays frontend-neutral and holds **no signing secrets**. The
//! requester's Ed25519 identity secret lives in keeperd's vault; keeperd signs
//! a `JobOffer` with [`offer_signing_bytes`] (like it precomputes the transport
//! attestation for [`crate::pairing::LocalDevice`]) and passes the signature in.
//! The runner certificate is *verified* here (never signed): signing goes
//! through keeperd's `runner_sign_cert` (slice 002), which holds the device
//! identity secret.
//!
//! protobuf is not canonical: a signed frame's signature is over
//! domain-separated, length-prefixed bytes re-derived from the fields, never a
//! re-serialization (same discipline as `turn` / `ceremony` / `offer`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::io::{Read, Write};
use std::net::ToSocketAddrs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::attest::{KEY_LEN, SIG_LEN};
use crate::error::{NetError, Result};
use crate::job_attest;
use crate::pairing::LocalDevice;
use crate::proto::{
    self, Frame, JobAttach, JobCancel, JobEvent, JobLog, JobOffer, JobResult, RunnerCaps,
    RunnerCertRevoke, SourceChunk, frame,
};
use crate::run_plan::RunFailure;
use crate::runner_cert::{self, RUNNER_SERIAL_LEN};
use crate::transport::{RunnerSession, runner_ik_initiator, runner_xx_initiator};

/// The requester-side log-ring byte budget (spec §6 Logs): the requester keeps
/// at most this many bytes of a job's log in memory, regardless of how long the
/// job ran. Matches the runner's default per-job ring so the requester never
/// ships more than the runner retains.
pub const REQUESTER_LOG_RING_BYTES: usize = 4 * 1024 * 1024;

/// The requester-side log ring (spec §6 Logs): a fixed **byte** budget of
/// [`JobLog`] frames (oldest evicted past the cap; at least one frame is always
/// retained). Chunk-structured so a `seq` gap — a frame the runner streamed but
/// the requester never saw — is detected and marked with a synthetic `system`
/// frame rather than silently vanishing. The requester ships this ring (never
/// the whole unbounded stream) up to keeperd, so the shipped log is bounded
/// however long the job ran.
#[derive(Debug, Default)]
struct RequesterLogRing {
    frames: VecDeque<JobLog>,
    bytes: usize,
    cap: usize,
    next_seq: u64,
    seen: bool,
}

impl RequesterLogRing {
    fn new(cap: usize) -> Self {
        Self {
            cap,
            ..Self::default()
        }
    }

    /// Append one live frame, first marking a `seq` gap when the frame's
    /// sequence skips ahead of the expected next one (spec §6 Logs: the
    /// requester detects `seq` gaps and says so). The marker is a synthetic
    /// `system` frame (`stream == 2`) so a renderer shows where frames are
    /// missing instead of silently concatenating across the hole.
    fn push(&mut self, frame: JobLog) {
        if self.seen && frame.seq > self.next_seq {
            let marker = JobLog {
                job_id: frame.job_id.clone(),
                seq: self.next_seq,
                stream: 2,
                bytes: format!("[log gap: seq {}..{} missing]\n", self.next_seq, frame.seq)
                    .into_bytes(),
            };
            self.push_frame(marker);
        }
        let next = frame.seq.saturating_add(1);
        self.push_frame(frame);
        self.next_seq = next;
        self.seen = true;
    }

    /// Push one frame and evict the oldest until the byte budget holds. At
    /// least one frame is always retained, so a single frame over the cap is
    /// kept (bounded, never empty).
    fn push_frame(&mut self, frame: JobLog) {
        self.frames.push_back(frame);
        self.bytes += self.frames.back().map(|f| f.bytes.len()).unwrap_or(0);
        while self.bytes > self.cap && self.frames.len() > 1 {
            if let Some(front) = self.frames.pop_front() {
                self.bytes -= front.bytes.len();
            } else {
                break;
            }
        }
    }

    fn into_vec(self) -> Vec<JobLog> {
        self.frames.into_iter().collect()
    }
}

// --- Closed reason enum (spec §6) -----------------------------------------

/// The closed list of `JobReject` reasons (spec §6 step 1). The discriminant is
/// the wire value; an unknown value is read as "other", never as success.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JobRejectReason {
    /// The requester is not in the runner's `accept.toml`.
    NotGranted = 1,
    /// The runner is disabled.
    Disabled = 2,
    /// The runner is draining (stopping).
    Draining = 3,
    /// The runner's queue is full and the wait timed out.
    BusyTimeout = 4,
    /// On battery and `on_battery = "refuse"`.
    OnBattery = 5,
    /// The requested toolchain is not installed.
    ToolchainMissing = 6,
    /// The requested limits exceed `[serve]`.
    LimitsExceed = 7,
    /// The offered source id does not match the ingested tree.
    SourceMismatch = 8,
    /// The offer's `requested_at` is outside the freshness window.
    StaleOffer = 9,
    /// This requester already used that `job_id`.
    DuplicateJob = 10,
    /// The offer is signed for a different runner certificate serial.
    WrongRunner = 11,
}

impl JobRejectReason {
    /// The wire value (field 2 of `JobReject`).
    pub fn to_u32(self) -> u32 {
        self as u32
    }

    /// Parse a wire value. `None` on an unknown discriminant — the caller must
    /// treat an unknown reason as a rejection, never as success.
    pub fn from_u32(v: u32) -> Option<Self> {
        match v {
            1 => Some(Self::NotGranted),
            2 => Some(Self::Disabled),
            3 => Some(Self::Draining),
            4 => Some(Self::BusyTimeout),
            5 => Some(Self::OnBattery),
            6 => Some(Self::ToolchainMissing),
            7 => Some(Self::LimitsExceed),
            8 => Some(Self::SourceMismatch),
            9 => Some(Self::StaleOffer),
            10 => Some(Self::DuplicateJob),
            11 => Some(Self::WrongRunner),
            _ => None,
        }
    }

    /// The reason's wire name (spec §6), for logs and rejection surfaces.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotGranted => "not-granted",
            Self::Disabled => "disabled",
            Self::Draining => "draining",
            Self::BusyTimeout => "busy-timeout",
            Self::OnBattery => "on-battery",
            Self::ToolchainMissing => "toolchain-missing",
            Self::LimitsExceed => "limits-exceed",
            Self::SourceMismatch => "source-mismatch",
            Self::StaleOffer => "stale-offer",
            Self::DuplicateJob => "duplicate-job",
            Self::WrongRunner => "wrong-runner",
        }
    }
}

/// The job lifecycle states (spec remote-runner §6). The discriminant is the
/// `JobEvent.state` wire value. `Lost` is the terminal state for a job the
/// runner no longer holds (expired past the TTL).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JobState {
    Queued = 0,
    Ingesting = 1,
    Fetching = 2,
    Running = 3,
    Collecting = 4,
    Done = 5,
    Failed = 6,
    Cancelled = 7,
    Lost = 8,
}

// --- Deadlines (M7) --------------------------------------------------------

/// The `JobEvent.detail` the runner puts on its periodic keep-alive event. The
/// requester drops these instead of recording them; their only job is to prove
/// the runner is alive while a job is quiet.
pub const HEARTBEAT_DETAIL: &str = "heartbeat";

/// What a requester is told when the job it is following was cancelled before
/// it ran (the runner's terminal `JobEvent{Cancelled}` on the job's own stream).
const CANCELLED_DETAIL: &str = "the job was cancelled before it started";

/// How often the runner sends a heartbeat while a job runs or an attach waits.
pub const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(5);

/// Bounds on every wait the requester makes on a runner (spec §9). A hung
/// connect or a silent runner must end in a failure the fallback policy can act
/// on, never in a hang.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timeouts {
    /// The TCP connect (`[use] connect_timeout`).
    pub connect: Duration,
    /// The longest the connection may stay silent. The runner heartbeats every
    /// [`HEARTBEAT_INTERVAL`] while a job runs, so a silence this long is a lost
    /// runner: before the offer is accepted it reads as "no runner" (a fallback
    /// trigger), after it as `Lost`. It also covers the quiet source ingest.
    pub read: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(10),
            read: Duration::from_secs(90),
        }
    }
}

/// Where to dial a runner and how long to wait on it.
#[derive(Clone, Copy, Debug)]
pub struct Target<'a> {
    pub endpoint: &'a str,
    pub timeouts: Timeouts,
}

impl<'a> Target<'a> {
    pub fn new(endpoint: &'a str, timeouts: Timeouts) -> Self {
        Self { endpoint, timeouts }
    }
}

/// Turn TCP keepalive on, so a peer that vanished without a FIN (laptop asleep,
/// wifi gone) is noticed by the kernel instead of holding the socket forever.
pub fn enable_keepalive(stream: &std::net::TcpStream) -> std::io::Result<()> {
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(30))
        .with_interval(Duration::from_secs(10))
        .with_retries(3);
    socket2::SockRef::from(stream).set_tcp_keepalive(&keepalive)
}

/// Dial `endpoint` within `connect`, then bound every later read and write by
/// `read` and turn keepalive on.
fn dial(endpoint: &str, timeouts: &Timeouts) -> std::io::Result<std::net::TcpStream> {
    let mut last = None;
    for addr in endpoint.to_socket_addrs()? {
        match std::net::TcpStream::connect_timeout(&addr, timeouts.connect) {
            Ok(stream) => {
                stream.set_read_timeout(Some(timeouts.read))?;
                stream.set_write_timeout(Some(timeouts.read))?;
                let _ = enable_keepalive(&stream);
                return Ok(stream);
            }
            Err(e) => last = Some(e),
        }
    }
    Err(last.unwrap_or_else(|| std::io::Error::other("endpoint resolved to no address")))
}

// --- Certificate conversion + verification --------------------------------

/// Decode a fixed-size byte field, mapping a wrong length to a protocol error.
fn fixed<const N: usize>(b: &[u8], what: &'static str) -> Result<[u8; N]> {
    b.try_into().map_err(|_| NetError::Protocol(what))
}

impl TryFrom<proto::RunnerCert> for runner_cert::RunnerCert {
    type Error = NetError;

    fn try_from(m: proto::RunnerCert) -> Result<Self> {
        Ok(runner_cert::RunnerCert {
            device_id: fixed::<KEY_LEN>(&m.device_id, "runner cert device_id wrong length")?,
            runner_transport_pubkey: fixed::<KEY_LEN>(
                &m.runner_transport_pubkey,
                "runner cert transport key wrong length",
            )?,
            runner_attest_pubkey: fixed::<KEY_LEN>(
                &m.runner_attest_pubkey,
                "runner cert attest key wrong length",
            )?,
            serial: fixed::<RUNNER_SERIAL_LEN>(&m.serial, "runner cert serial wrong length")?,
            issued_at: m.issued_at,
            expires_at: m.expires_at,
        })
    }
}

/// Verify a runner's handshake certificate against a ring identity, the revoked
/// serials, and the handshake's authenticated static key. The cert itself
/// (signature, expiry, identity, serial) is checked by
/// [`runner_cert::verify`]; this additionally binds the certificate to *this*
/// handshake by requiring `handshake_static == cert.runner_transport_pubkey`.
/// Returns `false` on any failure — a certificate that fails verification never
/// gets a job (it is a local-fallback trigger, slice 007).
pub fn verify_runner_handshake(
    cert: &runner_cert::RunnerCert,
    signature: &[u8; SIG_LEN],
    ring_identity: &[u8; KEY_LEN],
    now: i64,
    revoked_serials: &[[u8; RUNNER_SERIAL_LEN]],
    handshake_static: &[u8; KEY_LEN],
) -> bool {
    runner_cert::verify(cert, signature, ring_identity, now, revoked_serials)
        && &cert.runner_transport_pubkey == handshake_static
}

/// Verify a `RunnerCertRevoke` frame: the signature is the *device identity*'s
/// over [`runner_cert::revocation_message`], so a stolen runner key cannot
/// revoke itself (spec §3.1). Never panics.
pub fn verify_runner_cert_revoke(revoke: &RunnerCertRevoke) -> bool {
    let Ok(device_id) = fixed::<KEY_LEN>(&revoke.device_id, "revoke device_id wrong length") else {
        return false;
    };
    let Ok(serial) = fixed::<RUNNER_SERIAL_LEN>(&revoke.serial, "revoke serial wrong length")
    else {
        return false;
    };
    let Ok(sig) = <[u8; SIG_LEN]>::try_from(revoke.signature.as_slice()) else {
        return false;
    };
    let Ok(vk) = VerifyingKey::from_bytes(&device_id) else {
        return false;
    };
    vk.verify(
        &runner_cert::revocation_message(&device_id, &serial),
        &Signature::from_bytes(&sig),
    )
    .is_ok()
}

// --- JobOffer signing -----------------------------------------------------

/// Domain-separation prefix for the `JobOffer` signature.
const JOB_OFFER_DOMAIN: &[u8] = b"softfig/runner/job-offer/v2";

fn put_len(m: &mut Vec<u8>, n: usize) {
    m.extend_from_slice(&(n as u32).to_be_bytes());
}

fn put_bytes(m: &mut Vec<u8>, b: &[u8]) {
    put_len(m, b.len());
    m.extend_from_slice(b);
}

fn put_str(m: &mut Vec<u8>, s: &str) {
    put_bytes(m, s.as_bytes());
}

/// How far `requested_at` may sit from the runner's clock, either way, before
/// the runner rejects the offer as stale (`StaleOffer`). Bounds how long a
/// captured signed offer stays replayable.
pub const OFFER_FRESHNESS_SECS: i64 = 5 * 60;

/// Whether an offer stamped `requested_at` is within [`OFFER_FRESHNESS_SECS`] of `now`.
pub fn offer_is_fresh(requested_at: i64, now: i64) -> bool {
    requested_at.abs_diff(now) <= OFFER_FRESHNESS_SECS as u64
}

/// The exact bytes a requester's Ed25519 identity signs to issue a `JobOffer`.
/// Covers every field except the signature itself, including the serial of the
/// runner certificate the offer is addressed to (`runner_serial`). Every list
/// is count-prefixed so elements cannot migrate between lists under one
/// signature; `env` is sorted by name so the bytes are canonical regardless of
/// map/entry order. The verifier re-derives these bytes from the received fields.
pub fn offer_signing_bytes(offer: &JobOffer) -> Vec<u8> {
    let mut m = Vec::new();
    m.extend_from_slice(JOB_OFFER_DOMAIN);
    put_bytes(&mut m, &offer.job_id);
    put_bytes(&mut m, &offer.repo_key);
    put_bytes(&mut m, &offer.source_id);
    put_bytes(&mut m, &offer.snapshot_commit);
    put_bytes(&mut m, &offer.runner_serial);
    put_str(&mut m, &offer.profile);
    put_len(&mut m, offer.cmd.len());
    for c in &offer.cmd {
        put_str(&mut m, c);
    }
    let mut env: Vec<(&str, &str)> = offer
        .env
        .iter()
        .map(|e| (e.name.as_str(), e.value.as_str()))
        .collect();
    env.sort_unstable();
    put_len(&mut m, env.len());
    for (name, value) in env {
        put_str(&mut m, name);
        put_str(&mut m, value);
    }
    put_str(&mut m, &offer.toolchain);
    put_str(&mut m, &offer.network);
    put_str(&mut m, &offer.cache);
    put_str(&mut m, &offer.fetch);
    put_str(&mut m, &offer.time_max);
    put_len(&mut m, offer.artifacts.len());
    for a in &offer.artifacts {
        put_str(&mut m, a);
    }
    m.extend_from_slice(&offer.requested_at.to_le_bytes());
    m
}

/// Verify a `JobOffer` signature against the requester's Ed25519 identity key.
/// Never panics — a bad key, wrong-length signature, or a non-verifying
/// signature all return `false`. Proves *who* offered; the allowlist check
/// (`accept.toml`) is the runner's separate job.
pub fn verify_offer_sig(offer: &JobOffer, requester_id: &[u8; KEY_LEN], sig: &[u8]) -> bool {
    let Ok(vk) = VerifyingKey::from_bytes(requester_id) else {
        return false;
    };
    let Ok(sig_bytes) = <[u8; SIG_LEN]>::try_from(sig) else {
        return false;
    };
    vk.verify(
        &offer_signing_bytes(offer),
        &Signature::from_bytes(&sig_bytes),
    )
    .is_ok()
}

// --- The never-committed sidecar: `.softfig/runners.toml` -----------------

/// Filename of the runner-certificate sidecar within `.softfig/`.
pub const RUNNER_CACHE_FILE: &str = "runners.toml";

/// Path to the sidecar for a given state root:
/// `<state_root>/.softfig/runners.toml`. Like `peers-endpoints.toml`, it is
/// volatile (certificates can be re-learned by re-running `XX`) and never
/// committed.
pub fn runner_cache_path(state_root: &Path) -> PathBuf {
    state_root.join(".softfig").join(RUNNER_CACHE_FILE)
}

/// One cached, previously-verified runner certificate plus its signature. The
/// `cert` serializes to its hex-string wire form; `signature` is the device
/// identity's Ed25519 signature as lowercase hex.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedRunner {
    pub cert: runner_cert::RunnerCert,
    pub signature: String,
}

impl CachedRunner {
    /// The signature bytes, decoded from hex. `None` on a malformed (tampered)
    /// cache entry — the caller treats that as "no cache".
    pub fn signature_bytes(&self) -> Option<[u8; SIG_LEN]> {
        let bytes = hex::decode(self.signature.trim()).ok()?;
        bytes.try_into().ok()
    }
}

/// The requester's runner-certificate cache + revoked serials, keyed by the
/// runner device's lowercase-hex `device_id`. `BTreeMap` keeps the on-disk key
/// order stable. Never committed; a lost cache costs one extra `XX` handshake.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct RunnerCache {
    /// `device_id` (lowercase hex) → the last verified certificate.
    #[serde(default)]
    runners: BTreeMap<String, CachedRunner>,
    /// Revoked serials (lowercase hex), across all runner devices. Filled by
    /// `RunnerCertRevoke` fan-out and checked during certificate verification.
    #[serde(default)]
    revoked_serials: Vec<String>,
    /// `device_id` (lowercase hex) → the job-listener `host:port` an mDNS browse
    /// last saw. This is the *runner's* endpoint (runnerd's port), never the
    /// peer's keeperd sync endpoint in the ring — the two differ.
    #[serde(default)]
    endpoints: BTreeMap<String, String>,
    /// The `runners` keys [`put`](Self::put) wrote since the load, and the
    /// `endpoints` keys set since then: what [`merge_saved`](Self::merge_saved)
    /// keeps over the file.
    #[serde(skip)]
    put_runners: BTreeSet<String>,
    #[serde(skip)]
    put_endpoints: BTreeSet<String>,
}

impl RunnerCache {
    /// Load the sidecar. A missing file is an empty cache.
    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(path)?;
        Ok(toml::from_str(&raw)?)
    }

    /// Atomically write the sidecar (temp + rename), creating `.softfig/`.
    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let raw = toml::to_string_pretty(self)?;
        let mut tmp = path.as_os_str().to_owned();
        tmp.push(".tmp");
        let tmp = PathBuf::from(tmp);
        fs::write(&tmp, raw)?;
        fs::rename(&tmp, path)?;
        Ok(())
    }

    /// The cached certificate for `device_id` (hex), if any.
    pub fn get(&self, device_id: &str) -> Option<&CachedRunner> {
        self.runners.get(device_id)
    }

    /// Store (or refresh) a verified certificate for `device_id` (hex).
    pub fn put(&mut self, device_id: &str, cached: CachedRunner) {
        self.put_runners.insert(device_id.to_string());
        self.runners.insert(device_id.to_string(), cached);
    }

    /// The last runner endpoint an mDNS browse saw for `device_id` (hex).
    pub fn endpoint(&self, device_id: &str) -> Option<&str> {
        self.endpoints.get(device_id).map(String::as_str)
    }

    /// Remember the runner endpoint a browse just resolved for `device_id` (hex).
    pub fn set_endpoint(&mut self, device_id: &str, endpoint: &str) {
        self.put_endpoints.insert(device_id.to_string());
        self.endpoints
            .insert(device_id.to_string(), endpoint.to_string());
    }

    /// Fold in `saved`, the sidecar as it is now, which another run may have
    /// written since this cache was loaded. Revocations are the union, so
    /// neither run can forget one, and a revoked pin is dropped whichever side
    /// held it. For pins and endpoints, what this cache wrote itself wins and
    /// everything else is taken from `saved`.
    pub fn merge_saved(&mut self, saved: RunnerCache) {
        for serial in &saved.revoked_serials {
            self.revoke(serial);
        }
        for (id, theirs) in saved.runners {
            let keep_ours = self.put_runners.contains(&id) && self.runners.contains_key(&id);
            if !keep_ours && !self.is_serial_revoked(&theirs.cert.serial) {
                self.runners.insert(id, theirs);
            }
        }
        for (id, endpoint) in saved.endpoints {
            if !self.put_endpoints.contains(&id) {
                self.endpoints.insert(id, endpoint);
            }
        }
    }

    /// Record a revoked serial (deduplicated). Returns `true` if it was new.
    ///
    /// A cached certificate carrying the serial is evicted: its pinned static
    /// belongs to a runner that must not be trusted again, and keeping it would
    /// make every later dial `IK` against that key and never reach the
    /// replacement certificate.
    pub fn revoke(&mut self, serial_hex: &str) -> bool {
        self.runners
            .retain(|_, c| hex::encode(c.cert.serial) != serial_hex);
        if self.revoked_serials.iter().any(|s| s == serial_hex) {
            return false;
        }
        self.revoked_serials.push(serial_hex.to_string());
        true
    }

    /// The revoked serials as byte arrays for verification.
    pub fn revoked_serial_bytes(&self) -> Vec<[u8; RUNNER_SERIAL_LEN]> {
        self.revoked_serials
            .iter()
            .filter_map(|s| {
                let b = hex::decode(s).ok()?;
                b.try_into().ok()
            })
            .collect()
    }

    /// Whether `serial` (bytes) is revoked.
    pub fn is_serial_revoked(&self, serial: &[u8; RUNNER_SERIAL_LEN]) -> bool {
        self.revoked_serials
            .iter()
            .any(|s| s == &hex::encode(serial))
    }

    pub fn is_empty(&self) -> bool {
        self.runners.is_empty() && self.revoked_serials.is_empty()
    }
}

// --- Requester client -----------------------------------------------------

/// The outcome of one job offer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JobOutcome {
    /// The runner accepted and (in slice 003) returned a stub [`JobResult`].
    Accepted(JobResult),
    /// The runner refused, with the closed reason.
    Rejected(JobRejectReason),
}

/// Run the Noise handshake with a runner (spec §3.3): `IK` keyed by the cached
/// static on reconnect, `XX` on first contact. Nothing is verified here — the
/// caller admits the session with [`admit_runner`] (or [`verify_presented`]).
pub fn runner_handshake<S: Read + Write>(
    io: S,
    local: &LocalDevice,
    cached: Option<&CachedRunner>,
) -> Result<RunnerSession<S>> {
    match cached {
        Some(c) => runner_ik_initiator(
            io,
            &local.transport_secret,
            &c.cert.runner_transport_pubkey,
            &local.hello(),
        ),
        None => runner_xx_initiator(io, &local.transport_secret, &local.hello()),
    }
}

/// Verify the certificate a runner presented in its handshake against the ring
/// identity, `revoked_serials`, and the handshake's authenticated static key.
/// A runner that presented no certificate (it holds none it may serve under) is
/// a [`NetError::RunnerCert`], as is any failed check.
pub fn verify_presented<S>(
    session: &RunnerSession<S>,
    ring_identity: &[u8; KEY_LEN],
    revoked_serials: &[[u8; RUNNER_SERIAL_LEN]],
    now: i64,
) -> Result<runner_cert::RunnerCert> {
    let msg = session
        .cert()
        .ok_or_else(|| NetError::RunnerCert("the runner presented no certificate".into()))?;
    let cert = runner_cert::RunnerCert::try_from(msg.clone())?;
    if !verify_runner_handshake(
        &cert,
        session.signature(),
        ring_identity,
        now,
        revoked_serials,
        session.peer_static(),
    ) {
        return Err(NetError::RunnerCert(
            "runner certificate failed verification".into(),
        ));
    }
    Ok(cert)
}

/// Connect to a runner for one job (spec §3.3): `XX` on first contact, `IK` on
/// reconnect (keyed by the cached static). Verifies the certificate — signature
/// against the runner device's ring identity, expiry, revoked serials, and the
/// handshake-static binding — and returns the session plus the verified cert so
/// the caller can (re)cache it. A certificate that fails verification is a
/// [`NetError::RunnerCert`], never a job. This takes the revoked serials as a
/// fixed list; a requester that also learns revocations from the runner's
/// handshake goes through [`admit_runner`] instead.
pub fn connect_runner<S: Read + Write>(
    io: S,
    local: &LocalDevice,
    ring_identity: &[u8; KEY_LEN],
    cached: Option<&CachedRunner>,
    revoked_serials: &[[u8; RUNNER_SERIAL_LEN]],
    now: i64,
) -> Result<(RunnerSession<S>, runner_cert::RunnerCert)> {
    let session = runner_handshake(io, local, cached)?;
    let cert = verify_presented(&session, ring_identity, revoked_serials, now)?;
    Ok((session, cert))
}

/// Why a runner's handshake was not admitted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The certificate (or, when the runner presented none, the runner itself)
    /// is revoked.
    Revoked,
    /// The certificate is missing, malformed, expired, mis-signed, or not bound
    /// to this handshake.
    Invalid(String),
}

/// Record the revocations a runner presented in its handshake into `cache` and
/// return how many were new. Only a `RunnerCertRevoke` signed by `ring_identity`
/// — the runner's own device, the one identity entitled to revoke its
/// certificates — is believed; a record for any other device, or one whose
/// signature does not verify, is ignored. Recording a serial also evicts a
/// cached certificate carrying it, so the next dial is a fresh `XX` that can
/// pick up the replacement.
pub fn absorb_revocations(
    cache: &mut RunnerCache,
    ring_identity: &[u8; KEY_LEN],
    revocations: &[RunnerCertRevoke],
) -> usize {
    revocations
        .iter()
        .filter(|r| r.device_id == ring_identity && verify_runner_cert_revoke(r))
        .filter(|r| cache.revoke(&hex::encode(&r.serial)))
        .count()
}

/// Admit a runner's handshake: absorb the revocations it carried into `cache`
/// ([`absorb_revocations`]), then verify its certificate against the updated
/// revoked list. The cache is changed even when the runner is refused — a
/// revocation learned from a refused runner is exactly what the requester must
/// keep.
pub fn admit_runner<S>(
    session: &RunnerSession<S>,
    ring_identity: &[u8; KEY_LEN],
    cache: &mut RunnerCache,
    now: i64,
) -> std::result::Result<runner_cert::RunnerCert, Refusal> {
    absorb_revocations(cache, ring_identity, session.revocations());
    let Some(msg) = session.cert() else {
        // A runner that holds no certificate it may serve under says so by
        // carrying the revocation that took its certificate away.
        return Err(if session.revocations().is_empty() {
            Refusal::Invalid("the runner presented no certificate".into())
        } else {
            Refusal::Revoked
        });
    };
    let cert = runner_cert::RunnerCert::try_from(msg.clone())
        .map_err(|e| Refusal::Invalid(e.to_string()))?;
    if cache.is_serial_revoked(&cert.serial) {
        return Err(Refusal::Revoked);
    }
    if !verify_runner_handshake(
        &cert,
        session.signature(),
        ring_identity,
        now,
        &cache.revoked_serial_bytes(),
        session.peer_static(),
    ) {
        return Err(Refusal::Invalid(
            "runner certificate failed verification".into(),
        ));
    }
    Ok(cert)
}

/// Run one job over an established runner session, including the source
/// transfer (spec §4.3, §6): read the runner's [`RunnerCaps`], send the signed
/// [`JobOffer`], read [`JobAccept`]/[`JobReject`], then — on accept — read the
/// runner's [`SourceHave`] and stream the have/want bundle (produced by
/// `make_bundle`) as [`SourceChunk`]s before reading the [`JobResult`] (or a
/// [`JobReject`] carrying `source-mismatch`). The caller signs the offer
/// (keeperd holds the secret); `make_bundle` receives the runner's tips +
/// parents and returns the bundle bytes (`softfig_source::create_bundle`).
pub fn run_job<S, F, E>(
    session: &mut RunnerSession<S>,
    offer: &JobOffer,
    make_bundle: F,
) -> Result<(RunnerCaps, JobOutcome)>
where
    S: Read + Write,
    F: FnOnce(&[Vec<u8>]) -> std::result::Result<Vec<u8>, E>,
    E: std::fmt::Display,
{
    let (caps, outcome, _logs, _events) = run_job_inner(session, offer, make_bundle, |_| {})?;
    Ok((caps, outcome))
}

/// [`run_job`], but also returns the live `JobLog`/`JobEvent` frames the runner
/// streamed before the result. The `JobOutcome` (accept/reject) is unchanged;
/// this is the collector variant the log-rendering surface (slice 007) and the
/// loopback streaming test use.
pub fn run_job_collecting<S, F, E>(
    session: &mut RunnerSession<S>,
    offer: &JobOffer,
    make_bundle: F,
) -> Result<(RunnerCaps, JobOutcome, Vec<JobLog>, Vec<JobEvent>)>
where
    S: Read + Write,
    F: FnOnce(&[Vec<u8>]) -> std::result::Result<Vec<u8>, E>,
    E: std::fmt::Display,
{
    Ok(run_job_inner(session, offer, make_bundle, |_| {})?)
}

/// A job-session failure, tagged by where in the lifecycle it struck (pre-merge
/// review B2). The tag is what decides local fallback: a [`Self::PreAccept`]
/// failure means the runner never took the job (dial, handshake, certificate,
/// caps, offer — the §9 triggers), while everything after `JobAccept` means the
/// runner may be running it, so the requester must neither fall back nor
/// resubmit.
enum JobError {
    /// Before the runner's `JobAccept`: nothing is running remotely.
    PreAccept(NetError),
    /// After `JobAccept`: the connection broke or the runner broke protocol.
    PostAccept(NetError),
    /// The requester could not build the source bundle. The runner is waiting
    /// for chunks that will never come; this is the requester's own failure,
    /// not "no runner".
    Bundle(String),
    /// The runner said so itself: a terminal `JobEvent{Lost}` with a reason.
    Lost(String),
}

impl JobError {
    /// The [`RunFailure`] for `job_id`. Only a pre-accept failure can read as
    /// "no runner" / "invalid certificate" (a fallback trigger).
    fn into_failure(self, job_id: &[u8]) -> RunFailure {
        let lost = |detail: String| RunFailure::Lost {
            job_id: hex::encode(job_id),
            detail,
        };
        match self {
            Self::PreAccept(NetError::RunnerCert(_)) => RunFailure::InvalidCert,
            Self::PreAccept(_) => RunFailure::NoRunner,
            Self::PostAccept(e) => lost(e.to_string()),
            Self::Bundle(detail) => RunFailure::Bundle(detail),
            Self::Lost(detail) => lost(detail),
        }
    }
}

impl From<JobError> for NetError {
    fn from(e: JobError) -> Self {
        match e {
            JobError::PreAccept(e) | JobError::PostAccept(e) => e,
            JobError::Bundle(s) => NetError::Source(s),
            JobError::Lost(s) => NetError::RunnerLost(s),
        }
    }
}

/// The offer/source-transfer phase outcome (spec §4.3, §6 step 1): the runner
/// accepted and received the full bundle, or it rejected the offer. `RunnerCaps`
/// is read first and returned on both paths so the caller can surface it.
enum TransferOutcome {
    Accepted,
    Rejected(JobRejectReason),
}

/// Send the signed [`JobOffer`], read the [`RunnerCaps`]/[`JobAccept`]/
/// [`JobReject`], and — on accept — stream the have/want bundle (produced by
/// `make_bundle`) as [`SourceChunk`]s. Returns after the source transfer, or on
/// a reject before `SourceHave` (at once, or when a queued offer times out). Shared by the collecting, start
/// and attach paths.
fn transfer_source<S, F, E>(
    session: &mut RunnerSession<S>,
    offer: &JobOffer,
    make_bundle: F,
) -> std::result::Result<(RunnerCaps, TransferOutcome), JobError>
where
    S: Read + Write,
    F: FnOnce(&[Vec<u8>]) -> std::result::Result<Vec<u8>, E>,
    E: std::fmt::Display,
{
    use JobError::{Bundle, PostAccept, PreAccept};

    let caps = match session.recv_frame().map_err(PreAccept)?.kind {
        Some(frame::Kind::RunnerCaps(c)) => c,
        _ => {
            return Err(PreAccept(NetError::Protocol(
                "expected RunnerCaps after handshake",
            )));
        }
    };
    session
        .send_frame(&Frame::job_offer(offer.clone()))
        .map_err(PreAccept)?;
    match session.recv_frame().map_err(PreAccept)?.kind {
        Some(frame::Kind::JobAccept(_)) => {
            // A queued offer hears heartbeats until a slot frees, and a
            // `busy-timeout` reject if none does.
            let haves = loop {
                match session.recv_frame().map_err(PostAccept)?.kind {
                    Some(frame::Kind::SourceHave(h)) => break h,
                    Some(frame::Kind::JobReject(r)) => {
                        let reason = JobRejectReason::from_u32(r.reason).ok_or(PostAccept(
                            NetError::Protocol("runner sent an unknown reject reason"),
                        ))?;
                        return Ok((caps, TransferOutcome::Rejected(reason)));
                    }
                    Some(frame::Kind::JobEvent(e)) if e.state == JobState::Lost as u32 => {
                        return Err(JobError::Lost(e.detail));
                    }
                    Some(frame::Kind::JobEvent(e)) if e.state == JobState::Cancelled as u32 => {
                        return Err(JobError::Lost(CANCELLED_DETAIL.into()));
                    }
                    Some(frame::Kind::JobEvent(e)) if e.detail == HEARTBEAT_DETAIL => {}
                    _ => {
                        return Err(PostAccept(NetError::Protocol(
                            "expected SourceHave after JobAccept",
                        )));
                    }
                }
            };
            let mut have_list: Vec<Vec<u8>> = Vec::new();
            have_list.extend(haves.tips);
            have_list.extend(haves.recent_commits);
            let bundle = make_bundle(&have_list).map_err(|e| Bundle(e.to_string()))?;
            stream_chunks(session, &offer.job_id, &bundle).map_err(PostAccept)?;
            Ok((caps, TransferOutcome::Accepted))
        }
        Some(frame::Kind::JobReject(r)) => {
            let reason = JobRejectReason::from_u32(r.reason).ok_or(PreAccept(
                NetError::Protocol("runner sent an unknown reject reason"),
            ))?;
            Ok((caps, TransferOutcome::Rejected(reason)))
        }
        _ => Err(PreAccept(NetError::Protocol(
            "expected JobAccept or JobReject",
        ))),
    }
}

/// Drive one job, reading the interleaved [`JobLog`]/[`JobEvent`] frames the
/// runner streams ahead of the terminal [`JobResult`]/[`JobReject`] (spec §6).
/// A terminal `JobEvent{Lost}` ends the job with the runner's own reason.
fn run_job_inner<S, F, E, H>(
    session: &mut RunnerSession<S>,
    offer: &JobOffer,
    make_bundle: F,
    mut on_log: H,
) -> std::result::Result<(RunnerCaps, JobOutcome, Vec<JobLog>, Vec<JobEvent>), JobError>
where
    S: Read + Write,
    F: FnOnce(&[Vec<u8>]) -> std::result::Result<Vec<u8>, E>,
    E: std::fmt::Display,
    H: FnMut(&JobLog),
{
    use JobError::PostAccept;

    let (caps, transfer) = transfer_source(session, offer, make_bundle)?;
    let mut logs = RequesterLogRing::new(REQUESTER_LOG_RING_BYTES);
    let mut events = Vec::new();
    match transfer {
        TransferOutcome::Rejected(reason) => {
            Ok((caps, JobOutcome::Rejected(reason), logs.into_vec(), events))
        }
        TransferOutcome::Accepted => {
            // The runner streams JobLog/JobEvent frames before the terminal
            // JobResult/JobReject; consume them in arrival order.
            loop {
                match session.recv_frame().map_err(PostAccept)?.kind {
                    Some(frame::Kind::JobResult(r)) => {
                        return Ok((caps, JobOutcome::Accepted(r), logs.into_vec(), events));
                    }
                    Some(frame::Kind::JobReject(r)) => {
                        let reason = JobRejectReason::from_u32(r.reason).ok_or(PostAccept(
                            NetError::Protocol("runner sent an unknown reject reason"),
                        ))?;
                        return Ok((caps, JobOutcome::Rejected(reason), logs.into_vec(), events));
                    }
                    Some(frame::Kind::JobLog(l)) => {
                        on_log(&l);
                        logs.push(l);
                    }
                    Some(frame::Kind::JobEvent(e)) if e.state == JobState::Lost as u32 => {
                        return Err(JobError::Lost(e.detail));
                    }
                    Some(frame::Kind::JobEvent(e)) if e.state == JobState::Cancelled as u32 => {
                        return Err(JobError::Lost(CANCELLED_DETAIL.into()));
                    }
                    Some(frame::Kind::JobEvent(e)) if e.detail == HEARTBEAT_DETAIL => {}
                    Some(frame::Kind::JobEvent(e)) => events.push(e),
                    _ => {
                        return Err(PostAccept(NetError::Protocol(
                            "expected JobResult or JobReject after transfer",
                        )));
                    }
                }
            }
        }
    }
}

/// Run one job against a runner at `endpoint` (spec §9): dial, verify the
/// certificate against `ring_identity` + the cached revocation list, then
/// [`run_job`] with the caller's bundle closure. Maps transport/cert failures
/// onto [`RunFailure`] so the CLI's fallback/exit-code decision is a pure
/// function of the result, and caches a freshly-verified certificate back into
/// `cache` for the next `IK` reconnect. The offer is addressed to the verified
/// certificate's serial and then signed by `sign` (keeperd signs it — the
/// requester holds no secret).
#[allow(clippy::too_many_arguments)]
pub fn run_remote<E, F, G>(
    local: &LocalDevice,
    ring_identity: &[u8; KEY_LEN],
    target: &Target<'_>,
    cache: &mut RunnerCache,
    offer: &mut JobOffer,
    sign: G,
    make_bundle: F,
    now: i64,
) -> std::result::Result<JobOutcome, RunFailure>
where
    F: FnOnce(&[Vec<u8>]) -> std::result::Result<Vec<u8>, E>,
    E: std::fmt::Display,
    G: FnOnce(&JobOffer) -> std::result::Result<Vec<u8>, String>,
{
    run_remote_collecting(
        local,
        ring_identity,
        target,
        cache,
        offer,
        sign,
        make_bundle,
        now,
    )
    .map(|(outcome, _logs, _events)| outcome)
}

/// Dial the runner, run the Noise handshake (XX on first contact, IK when the
/// cached static is known), verify the certificate, and cache the verified cert
/// back into `cache` for the next `IK` reconnect. The revoked-cache fast path
/// refuses before dialing. Shared by the collect/start/attach/cancel paths.
fn dial_and_verify(
    local: &LocalDevice,
    ring_identity: &[u8; KEY_LEN],
    endpoint: &str,
    cache: &mut RunnerCache,
    timeouts: &Timeouts,
    now: i64,
) -> std::result::Result<(RunnerSession<std::net::TcpStream>, runner_cert::RunnerCert), RunFailure>
{
    let cached_key = hex::encode(ring_identity);
    let cached = cache.get(&cached_key).cloned();

    let stream = dial(endpoint, timeouts).map_err(|_| RunFailure::NoRunner)?;
    let (session, relearned) = match runner_handshake(stream, local, cached.as_ref()) {
        Ok(session) => (session, false),
        Err(_) if cached.is_some() => {
            // The pinned static did not complete `IK`. The usual cause is a
            // re-keyed runner, which a requester cannot tell from a network
            // fault on this connection: re-introduce over `XX`, once, and trust
            // only what the new certificate proves (review 041 M3). The pin is
            // replaced by a certificate that verifies, never dropped silently.
            let stream = dial(endpoint, timeouts).map_err(|_| RunFailure::NoRunner)?;
            match runner_handshake(stream, local, None) {
                Ok(session) => (session, true),
                Err(NetError::Io(_)) => return Err(RunFailure::NoRunner),
                Err(e) => return Err(RunFailure::RunnerKeyRefused(e.to_string())),
            }
        }
        Err(_) => return Err(RunFailure::NoRunner),
    };

    let cert =
        admit_runner(&session, ring_identity, cache, now).map_err(|refusal| match refusal {
            Refusal::Revoked => RunFailure::RevokedCert,
            Refusal::Invalid(detail) if relearned => RunFailure::RunnerKeyRefused(detail),
            Refusal::Invalid(_) => RunFailure::InvalidCert,
        })?;

    // Cache the verified certificate (keyed by the owner identity == the
    // cert's device_id) for the next IK reconnect; a re-learned one replaces the
    // pin it superseded.
    cache.put(
        &cached_key,
        CachedRunner {
            cert: cert.clone(),
            signature: hex::encode(session.signature()),
        },
    );
    Ok((session, cert))
}

/// Address the offer to the runner certificate that just verified (its serial
/// is part of the signed bytes) and have `sign` produce the requester's
/// signature over the result. The serial is only known after the handshake, so
/// the offer cannot be signed any earlier.
fn bind_and_sign<G>(
    offer: &mut JobOffer,
    cert: &runner_cert::RunnerCert,
    sign: G,
) -> std::result::Result<(), RunFailure>
where
    G: FnOnce(&JobOffer) -> std::result::Result<Vec<u8>, String>,
{
    offer.runner_serial = cert.serial.to_vec();
    offer.signature = sign(offer).map_err(RunFailure::Sign)?;
    Ok(())
}

/// Read the [`RunnerCaps`] every runner advertises right after the handshake,
/// before it reads the requester's first frame. An attach or cancel has no use
/// for the caps but must still consume them, or they read as the reply.
fn read_caps(
    session: &mut RunnerSession<std::net::TcpStream>,
) -> std::result::Result<(), RunFailure> {
    match session.recv_frame().map_err(|_| RunFailure::NoRunner)?.kind {
        Some(frame::Kind::RunnerCaps(_)) => Ok(()),
        _ => Err(RunFailure::NoRunner),
    }
}

/// [`run_remote`], but also returns the live `JobLog`/`JobEvent` frames the
/// runner streamed before the terminal result. The requester-side job table
/// (slice 007) records these into keeperd's bounded in-memory log ring.
#[allow(clippy::too_many_arguments)]
pub fn run_remote_collecting<E, F, G>(
    local: &LocalDevice,
    ring_identity: &[u8; KEY_LEN],
    target: &Target<'_>,
    cache: &mut RunnerCache,
    offer: &mut JobOffer,
    sign: G,
    make_bundle: F,
    now: i64,
) -> std::result::Result<(JobOutcome, Vec<JobLog>, Vec<JobEvent>), RunFailure>
where
    F: FnOnce(&[Vec<u8>]) -> std::result::Result<Vec<u8>, E>,
    E: std::fmt::Display,
    G: FnOnce(&JobOffer) -> std::result::Result<Vec<u8>, String>,
{
    run_remote_collecting_stream(
        local,
        ring_identity,
        target,
        cache,
        offer,
        sign,
        make_bundle,
        now,
        |_| {},
    )
}

/// [`run_remote_collecting`], but also streams each live `JobLog` frame through
/// `on_log` as it arrives (before it lands in the bounded ring) — the
/// synchronous `softfig run` path prints logs live (review 041 M10). `on_log`
/// is an observer, never a filter: the returned ring is unchanged.
#[allow(clippy::too_many_arguments)]
pub fn run_remote_collecting_stream<E, F, G, H>(
    local: &LocalDevice,
    ring_identity: &[u8; KEY_LEN],
    target: &Target<'_>,
    cache: &mut RunnerCache,
    offer: &mut JobOffer,
    sign: G,
    make_bundle: F,
    now: i64,
    on_log: H,
) -> std::result::Result<(JobOutcome, Vec<JobLog>, Vec<JobEvent>), RunFailure>
where
    F: FnOnce(&[Vec<u8>]) -> std::result::Result<Vec<u8>, E>,
    E: std::fmt::Display,
    G: FnOnce(&JobOffer) -> std::result::Result<Vec<u8>, String>,
    H: FnMut(&JobLog),
{
    let (mut session, cert) = dial_and_verify(
        local,
        ring_identity,
        target.endpoint,
        cache,
        &target.timeouts,
        now,
    )?;
    bind_and_sign(offer, &cert, sign)?;
    let offer = &*offer;

    let mut digest = job_attest::LogDigest::default();
    let mut on_log = on_log;
    let (_caps, outcome, logs, events) = run_job_inner(&mut session, offer, make_bundle, |l| {
        digest.push(l);
        on_log(l);
    })
    .map_err(|e| e.into_failure(&offer.job_id))?;

    match outcome {
        JobOutcome::Rejected(reason) => Err(RunFailure::Rejected(reason)),
        JobOutcome::Accepted(result) => {
            // The runner is trusted for nothing it does not sign: refuse a
            // result whose attestation does not verify or does not describe
            // this offer (review 041 M2). Never a fallback.
            let log = digest.complete().ok_or_else(|| {
                RunFailure::Attestation("the runner skipped part of the log".into())
            })?;
            job_attest::verify_result(&result, offer, &cert, &local.device_id, log)
                .map_err(RunFailure::Attestation)?;
            Ok((JobOutcome::Accepted(result), logs, events))
        }
    }
}

/// Start a job and return once the runner has accepted the offer and received
/// the full source bundle — WITHOUT reading the streamed logs or the result
/// (spec §6 Detach). The caller records a `running` row and exits; the runner
/// runs the job to completion regardless of the requester's disconnect, and the
/// result is held for the TTL for a later [`run_remote_attach`]/cancel.
#[allow(clippy::too_many_arguments)]
pub fn run_remote_start<E, F, G>(
    local: &LocalDevice,
    ring_identity: &[u8; KEY_LEN],
    target: &Target<'_>,
    cache: &mut RunnerCache,
    offer: &mut JobOffer,
    sign: G,
    make_bundle: F,
    now: i64,
) -> std::result::Result<(), RunFailure>
where
    F: FnOnce(&[Vec<u8>]) -> std::result::Result<Vec<u8>, E>,
    E: std::fmt::Display,
    G: FnOnce(&JobOffer) -> std::result::Result<Vec<u8>, String>,
{
    let (mut session, cert) = dial_and_verify(
        local,
        ring_identity,
        target.endpoint,
        cache,
        &target.timeouts,
        now,
    )?;
    bind_and_sign(offer, &cert, sign)?;
    let offer = &*offer;
    let (_caps, transfer) = transfer_source(&mut session, offer, make_bundle)
        .map_err(|e| e.into_failure(&offer.job_id))?;
    match transfer {
        TransferOutcome::Accepted => Ok(()),
        TransferOutcome::Rejected(reason) => Err(RunFailure::Rejected(reason)),
    }
    // (the session is dropped here — the runner runs on, detached)
}

/// Re-attach to a detached job (spec §6): re-dial (IK via the cached static),
/// send `JobAttach{job_id, from_seq}`, and read the replayed + live `JobLog`/
/// `JobEvent` frames through the terminal `JobResult`/`JobReject`.
pub fn run_remote_attach(
    local: &LocalDevice,
    ring_identity: &[u8; KEY_LEN],
    target: &Target<'_>,
    cache: &mut RunnerCache,
    job_id: &[u8],
    from_seq: u64,
    now: i64,
) -> std::result::Result<(JobOutcome, Vec<JobLog>, Vec<JobEvent>), RunFailure> {
    let (mut session, cert) = dial_and_verify(
        local,
        ring_identity,
        target.endpoint,
        cache,
        &target.timeouts,
        now,
    )?;
    read_caps(&mut session)?;
    session
        .send_frame(&Frame::job_attach(JobAttach {
            job_id: job_id.to_vec(),
            from_seq,
        }))
        .map_err(|_| RunFailure::NoRunner)?;

    // The runner holds the job, so a break from here on is a lost connection to
    // a job that may still be running — never "no runner".
    let lost = |detail: String| RunFailure::Lost {
        job_id: hex::encode(job_id),
        detail,
    };
    let mut logs = RequesterLogRing::new(REQUESTER_LOG_RING_BYTES);
    let mut digest = job_attest::LogDigest::default();
    let mut events = Vec::new();
    let outcome = loop {
        match session.recv_frame().map_err(|e| lost(e.to_string()))?.kind {
            Some(frame::Kind::JobResult(r)) => break JobOutcome::Accepted(r),
            Some(frame::Kind::JobReject(r)) => {
                let reason = JobRejectReason::from_u32(r.reason)
                    .ok_or_else(|| lost("runner sent an unknown reject reason".into()))?;
                break JobOutcome::Rejected(reason);
            }
            Some(frame::Kind::JobLog(l)) => {
                digest.push(&l);
                logs.push(l);
            }
            Some(frame::Kind::JobEvent(e)) if e.state == JobState::Lost as u32 => {
                return Err(lost(e.detail));
            }
            Some(frame::Kind::JobEvent(e)) if e.state == JobState::Cancelled as u32 => {
                return Err(lost(CANCELLED_DETAIL.into()));
            }
            Some(frame::Kind::JobEvent(e)) if e.detail == HEARTBEAT_DETAIL => {}
            Some(frame::Kind::JobEvent(e)) => events.push(e),
            _ => return Err(lost("unexpected frame from the runner".into())),
        }
    };
    // An attach has no offer in hand, so it checks what it can: the signature
    // under the verified cert, the job id, the cert, the requester, the exit
    // code, and the log when the runner still held all of it. The caller holds
    // the rest against its job row ([`job_attest::verify_requested`]).
    if let JobOutcome::Accepted(result) = &outcome {
        job_attest::verify_result_identity(
            result,
            job_id,
            &cert,
            &local.device_id,
            digest.complete(),
        )
        .map_err(RunFailure::Attestation)?;
    }
    Ok((outcome, logs.into_vec(), events))
}

/// The outcome of a [`run_remote_cancel`] (spec §6): `cancelled` (the runner
/// marked the job and stopped its unit), `lost` (the runner no longer holds the
/// job — expired past the TTL), `finished` (the job had already ended, with
/// this exit code, so there was nothing to cancel), or `rejected`
/// (not-granted/disabled/…).
pub enum CancelOutcome {
    Cancelled,
    Finished { exit_code: i32 },
    Lost,
    Rejected(JobRejectReason),
}

/// Cancel a running job (spec §6): re-dial, send `JobCancel{job_id}`, and read
/// the runner's terminal `JobEvent`/`JobReject`.
pub fn run_remote_cancel(
    local: &LocalDevice,
    ring_identity: &[u8; KEY_LEN],
    target: &Target<'_>,
    cache: &mut RunnerCache,
    job_id: &[u8],
    now: i64,
) -> std::result::Result<CancelOutcome, RunFailure> {
    let (mut session, _cert) = dial_and_verify(
        local,
        ring_identity,
        target.endpoint,
        cache,
        &target.timeouts,
        now,
    )?;
    read_caps(&mut session)?;
    session
        .send_frame(&Frame::job_cancel(JobCancel {
            job_id: job_id.to_vec(),
        }))
        .map_err(|_| RunFailure::NoRunner)?;

    match session.recv_frame().map_err(|_| RunFailure::NoRunner)?.kind {
        Some(frame::Kind::JobEvent(e)) if e.state == JobState::Cancelled as u32 => {
            Ok(CancelOutcome::Cancelled)
        }
        Some(frame::Kind::JobEvent(e)) if e.state == JobState::Lost as u32 => {
            Ok(CancelOutcome::Lost)
        }
        Some(frame::Kind::JobResult(r)) => Ok(CancelOutcome::Finished {
            exit_code: r.exit_code,
        }),
        Some(frame::Kind::JobReject(r)) => Ok(CancelOutcome::Rejected(
            JobRejectReason::from_u32(r.reason).ok_or(RunFailure::NoRunner)?,
        )),
        _ => Err(RunFailure::NoRunner),
    }
}

/// Stream `bundle` as [`SourceChunk`] frames (bounded chunks, `seq` + `last`).
fn stream_chunks<S: Read + Write>(
    session: &mut RunnerSession<S>,
    job_id: &[u8],
    bundle: &[u8],
) -> Result<()> {
    const CHUNK: usize = 256 * 1024;
    let chunks: Vec<&[u8]> = if bundle.is_empty() {
        vec![bundle]
    } else {
        bundle.chunks(CHUNK).collect()
    };
    let n = chunks.len();
    for (i, chunk) in chunks.into_iter().enumerate() {
        session.send_frame(&Frame::source_chunk(SourceChunk {
            job_id: job_id.to_vec(),
            seq: i as u64,
            last: i == n - 1,
            payload: chunk.to_vec(),
        }))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::{EnvEntry, JobOffer};
    use ed25519_dalek::{Signer, SigningKey};

    fn sk(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn offer() -> JobOffer {
        JobOffer {
            job_id: vec![0xAB; 16],
            repo_key: vec![0x11; 32],
            source_id: vec![0x22; 32],
            snapshot_commit: vec![0x33; 32],
            profile: "gate".into(),
            cmd: vec!["cargo".into(), "test".into()],
            env: vec![
                EnvEntry {
                    name: "B".into(),
                    value: "2".into(),
                },
                EnvEntry {
                    name: "A".into(),
                    value: "1".into(),
                },
            ],
            toolchain: "rust".into(),
            network: "none".into(),
            cache: "shared".into(),
            fetch: "cargo".into(),
            time_max: "45m".into(),
            artifacts: vec!["target/release/softfig".into()],
            requested_at: 1_800_000_000,
            signature: Vec::new(),
            runner_serial: vec![7u8; RUNNER_SERIAL_LEN],
        }
    }

    #[test]
    fn offer_sign_then_verify_round_trips() {
        let id = sk(1);
        let o = offer();
        let sig = id.sign(&offer_signing_bytes(&o)).to_bytes();
        assert!(verify_offer_sig(&o, &id.verifying_key().to_bytes(), &sig));
    }

    #[test]
    fn offer_env_order_is_canonical() {
        // The same logical offer with env in a different order signs the same
        // bytes (env is sorted by name), so a reordered message still verifies.
        let mut a = offer();
        let mut b = offer();
        b.env.reverse();
        assert_eq!(offer_signing_bytes(&a), offer_signing_bytes(&b));
        let _ = &mut a;
    }

    #[test]
    fn offer_tampered_field_fails() {
        let id = sk(2);
        let o = offer();
        let sig = id.sign(&offer_signing_bytes(&o)).to_bytes();
        let mut tampered = offer();
        tampered.cmd = vec!["cargo".into(), "build".into()];
        assert!(!verify_offer_sig(
            &tampered,
            &id.verifying_key().to_bytes(),
            &sig
        ));
    }

    /// M13: the added `fetch` and `time_max` fields are signed — tampering
    /// either fails verification, so a runner can trust the request it reads.
    #[test]
    fn offer_fetch_and_time_max_are_signed() {
        let id = sk(2);
        let o = offer();
        let sig = id.sign(&offer_signing_bytes(&o)).to_bytes();
        for field in ["fetch", "time_max"] {
            let mut t = o.clone();
            match field {
                "fetch" => t.fetch = "none".into(),
                "time_max" => t.time_max = "90m".into(),
                _ => unreachable!(),
            }
            assert!(
                !verify_offer_sig(&t, &id.verifying_key().to_bytes(), &sig),
                "tampering {field} must fail verification"
            );
        }
    }

    #[test]
    fn offer_signed_by_wrong_key_fails() {
        let o = offer();
        let other = sk(3);
        let sig = other.sign(&offer_signing_bytes(&o)).to_bytes();
        let claimed = sk(4).verifying_key().to_bytes();
        assert!(!verify_offer_sig(&o, &claimed, &sig));
    }

    #[test]
    fn field_boundaries_are_unambiguous() {
        // Shifting a byte across the profile/cmd boundary produces different
        // signed bytes (length-prefixing, not concatenation).
        let a = offer_signing_bytes(&JobOffer {
            profile: "ab".into(),
            cmd: vec!["cd".into()],
            ..offer()
        });
        let b = offer_signing_bytes(&JobOffer {
            profile: "a".into(),
            cmd: vec!["bcd".into()],
            ..offer()
        });
        assert_ne!(a, b);
    }

    /// m1: the list elements cannot be re-partitioned under one signature —
    /// `cmd=["sh","-c","X"]` no longer signs like `cmd=["sh"], env=[("-c","X")]`.
    #[test]
    fn lists_cannot_be_repartitioned() {
        let a = offer_signing_bytes(&JobOffer {
            cmd: vec!["sh".into(), "-c".into(), "X".into()],
            env: vec![],
            artifacts: vec![],
            ..offer()
        });
        let b = offer_signing_bytes(&JobOffer {
            cmd: vec!["sh".into()],
            env: vec![EnvEntry {
                name: "-c".into(),
                value: "X".into(),
            }],
            artifacts: vec![],
            ..offer()
        });
        assert_ne!(a, b);
        // …and an element moving between cmd and artifacts is distinguishable too.
        let c = offer_signing_bytes(&JobOffer {
            cmd: vec!["a".into(), "b".into()],
            artifacts: vec![],
            ..offer()
        });
        let d = offer_signing_bytes(&JobOffer {
            cmd: vec!["a".into()],
            artifacts: vec!["b".into()],
            ..offer()
        });
        assert_ne!(c, d);
    }

    /// m1: the offer is bound to one runner certificate serial.
    #[test]
    fn offer_signature_binds_the_runner_serial() {
        let id = sk(6);
        let o = offer();
        let sig = id.sign(&offer_signing_bytes(&o)).to_bytes();
        assert!(verify_offer_sig(&o, &id.verifying_key().to_bytes(), &sig));
        let elsewhere = JobOffer {
            runner_serial: vec![8u8; RUNNER_SERIAL_LEN],
            ..o
        };
        assert!(!verify_offer_sig(
            &elsewhere,
            &id.verifying_key().to_bytes(),
            &sig
        ));
    }

    #[test]
    fn offer_freshness_window_is_symmetric() {
        let now = 1_800_000_000;
        assert!(offer_is_fresh(now, now));
        assert!(offer_is_fresh(now - OFFER_FRESHNESS_SECS, now));
        assert!(offer_is_fresh(now + OFFER_FRESHNESS_SECS, now));
        assert!(!offer_is_fresh(now - OFFER_FRESHNESS_SECS - 1, now));
        assert!(!offer_is_fresh(now + OFFER_FRESHNESS_SECS + 1, now));
        assert!(!offer_is_fresh(i64::MIN, now));
    }

    #[test]
    fn runner_cache_round_trips_and_tracks_revocations() {
        let id = sk(5);
        let cert = runner_cert::RunnerCert {
            device_id: id.verifying_key().to_bytes(),
            runner_transport_pubkey: [1u8; 32],
            runner_attest_pubkey: [2u8; 32],
            serial: [9u8; RUNNER_SERIAL_LEN],
            issued_at: 1_800_000_000,
            expires_at: 1_800_000_000 + crate::RUNNER_MAX_LIFETIME_SECS,
        };
        let sig = id.sign(&cert.signing_message()).to_bytes();

        let mut cache = RunnerCache::default();
        cache.put(
            &hex::encode(cert.device_id),
            CachedRunner {
                cert: cert.clone(),
                signature: hex::encode(sig),
            },
        );
        // The pin round-trips through the sidecar before any revocation.
        let dir = tempfile::tempdir().unwrap();
        let path = runner_cache_path(dir.path());
        cache.save(&path).unwrap();
        assert_eq!(
            RunnerCache::load(&path)
                .unwrap()
                .get(&hex::encode(cert.device_id))
                .unwrap()
                .cert,
            cert
        );

        assert!(cache.revoke(&hex::encode(cert.serial)));
        assert!(!cache.revoke(&hex::encode(cert.serial))); // dedup
        // Revoking the serial evicts the pin that carried it: the next dial is
        // a fresh `XX`, which can pick up the replacement certificate.
        assert!(cache.get(&hex::encode(cert.device_id)).is_none());
        assert!(cache.is_serial_revoked(&cert.serial));
        assert_eq!(cache.revoked_serial_bytes().len(), 1);

        // The revocation (and the eviction) survive the sidecar.
        cache.save(&path).unwrap();
        let loaded = RunnerCache::load(&path).unwrap();
        assert!(loaded.is_serial_revoked(&cert.serial));
        assert!(loaded.get(&hex::encode(cert.device_id)).is_none());
    }

    /// A `RunnerCertRevoke` for `serial`, signed by `id`.
    fn revoke_record(id: &SigningKey, serial: [u8; RUNNER_SERIAL_LEN]) -> RunnerCertRevoke {
        let device_id = id.verifying_key().to_bytes();
        RunnerCertRevoke {
            device_id: device_id.to_vec(),
            serial: serial.to_vec(),
            signature: id
                .sign(&runner_cert::revocation_message(&device_id, &serial))
                .to_bytes()
                .to_vec(),
        }
    }

    #[test]
    fn absorb_believes_only_the_runners_own_signed_revocations() {
        let owner = sk(20);
        let ring = owner.verifying_key().to_bytes();
        let mut forged = revoke_record(&owner, [3u8; RUNNER_SERIAL_LEN]);
        forged.signature = sk(21).sign(b"not it").to_bytes().to_vec();
        let revs = [
            revoke_record(&owner, [1u8; RUNNER_SERIAL_LEN]),
            // Validly signed, but by a device that is not the runner's owner.
            revoke_record(&sk(22), [2u8; RUNNER_SERIAL_LEN]),
            forged,
            revoke_record(&owner, [1u8; RUNNER_SERIAL_LEN]), // duplicate
        ];
        let mut cache = RunnerCache::default();
        assert_eq!(absorb_revocations(&mut cache, &ring, &revs), 1);
        assert!(cache.is_serial_revoked(&[1u8; RUNNER_SERIAL_LEN]));
        assert!(!cache.is_serial_revoked(&[2u8; RUNNER_SERIAL_LEN]));
        assert!(!cache.is_serial_revoked(&[3u8; RUNNER_SERIAL_LEN]));
    }

    /// Run `handshake` through a real Noise handshake over a socket pair and
    /// return the requester's side of it.
    fn handshake_with(
        handshake: proto::RunnerHandshake,
    ) -> RunnerSession<std::os::unix::net::UnixStream> {
        use std::os::unix::net::UnixStream;
        let runner_secret = [50u8; 32];
        let (a, b) = UnixStream::pair().unwrap();
        let responder = std::thread::spawn(move || {
            let _ = crate::transport::runner_responder(b, &runner_secret, &handshake);
        });
        let local = LocalDevice {
            transport_secret: [51u8; 32],
            device_id: [0u8; KEY_LEN],
            device_name: "requester".into(),
            static_attestation: [0u8; SIG_LEN],
        };
        let session = runner_handshake(a, &local, None).unwrap();
        responder.join().unwrap();
        session
    }

    /// A certificate signed by `owner` for the fixed runner transport static
    /// [`handshake_with`] uses, as it rides a `RunnerHandshake`.
    fn presented_cert(owner: &SigningKey, serial: u8) -> (proto::RunnerCert, Vec<u8>) {
        let cert = runner_cert::RunnerCert {
            device_id: owner.verifying_key().to_bytes(),
            runner_transport_pubkey: x25519_dalek::x25519(
                [50u8; 32],
                x25519_dalek::X25519_BASEPOINT_BYTES,
            ),
            runner_attest_pubkey: [2u8; KEY_LEN],
            serial: [serial; RUNNER_SERIAL_LEN],
            issued_at: 1_800_000_000 - 100,
            expires_at: 1_800_000_000 - 100 + crate::RUNNER_MAX_LIFETIME_SECS,
        };
        let sig = owner.sign(&cert.signing_message()).to_bytes().to_vec();
        let msg = proto::RunnerCert {
            device_id: cert.device_id.to_vec(),
            runner_transport_pubkey: cert.runner_transport_pubkey.to_vec(),
            runner_attest_pubkey: cert.runner_attest_pubkey.to_vec(),
            serial: cert.serial.to_vec(),
            issued_at: cert.issued_at,
            expires_at: cert.expires_at,
        };
        (msg, sig)
    }

    #[test]
    fn admit_learns_a_revocation_carried_with_the_replacement_cert() {
        let owner = sk(30);
        let ring = owner.verifying_key().to_bytes();
        let (cert, signature) = presented_cert(&owner, 2);
        let session = handshake_with(proto::RunnerHandshake {
            cert: Some(cert),
            signature,
            revocations: vec![revoke_record(&owner, [1u8; RUNNER_SERIAL_LEN])],
        });
        let mut cache = RunnerCache::default();
        let admitted = admit_runner(&session, &ring, &mut cache, 1_800_000_000).unwrap();
        assert_eq!(admitted.serial, [2u8; RUNNER_SERIAL_LEN]);
        assert!(cache.is_serial_revoked(&[1u8; RUNNER_SERIAL_LEN]));
        assert!(!cache.is_serial_revoked(&[2u8; RUNNER_SERIAL_LEN]));
    }

    #[test]
    fn admit_refuses_a_cert_that_the_same_handshake_revokes() {
        // A stolen-key runner cannot talk its way out: the revocation in its
        // own handshake (or one learned earlier) outranks the certificate.
        let owner = sk(31);
        let ring = owner.verifying_key().to_bytes();
        let (cert, signature) = presented_cert(&owner, 4);
        let session = handshake_with(proto::RunnerHandshake {
            cert: Some(cert),
            signature,
            revocations: vec![revoke_record(&owner, [4u8; RUNNER_SERIAL_LEN])],
        });
        let mut cache = RunnerCache::default();
        assert_eq!(
            admit_runner(&session, &ring, &mut cache, 1_800_000_000),
            Err(Refusal::Revoked)
        );
        assert!(cache.is_serial_revoked(&[4u8; RUNNER_SERIAL_LEN]));
    }

    #[test]
    fn admit_keeps_the_revocation_from_a_runner_with_no_certificate() {
        let owner = sk(32);
        let ring = owner.verifying_key().to_bytes();
        let session = handshake_with(proto::RunnerHandshake {
            cert: None,
            signature: vec![],
            revocations: vec![revoke_record(&owner, [5u8; RUNNER_SERIAL_LEN])],
        });
        let mut cache = RunnerCache::default();
        assert_eq!(
            admit_runner(&session, &ring, &mut cache, 1_800_000_000),
            Err(Refusal::Revoked)
        );
        assert!(cache.is_serial_revoked(&[5u8; RUNNER_SERIAL_LEN]));
    }

    #[test]
    fn admit_ignores_a_revocation_signed_by_someone_else() {
        let owner = sk(33);
        let ring = owner.verifying_key().to_bytes();
        let (cert, signature) = presented_cert(&owner, 6);
        let session = handshake_with(proto::RunnerHandshake {
            cert: Some(cert),
            signature,
            revocations: vec![revoke_record(&sk(34), [6u8; RUNNER_SERIAL_LEN])],
        });
        let mut cache = RunnerCache::default();
        assert!(admit_runner(&session, &ring, &mut cache, 1_800_000_000).is_ok());
        assert!(!cache.is_serial_revoked(&[6u8; RUNNER_SERIAL_LEN]));
    }

    #[test]
    fn revoke_frame_verifies_and_rejects_forgery() {
        let id = sk(6);
        let device_id = id.verifying_key().to_bytes();
        let serial = [7u8; RUNNER_SERIAL_LEN];
        let sig = id
            .sign(&runner_cert::revocation_message(&device_id, &serial))
            .to_bytes();

        let good = RunnerCertRevoke {
            device_id: device_id.to_vec(),
            serial: serial.to_vec(),
            signature: sig.to_vec(),
        };
        assert!(verify_runner_cert_revoke(&good));

        // A runner (attest) key cannot forge a revocation — only the identity
        // key's signature verifies.
        let forged = RunnerCertRevoke {
            device_id: device_id.to_vec(),
            serial: serial.to_vec(),
            signature: sk(8)
                .sign(&runner_cert::revocation_message(&device_id, &serial))
                .to_bytes()
                .to_vec(),
        };
        assert!(!verify_runner_cert_revoke(&forged));
    }

    fn mk_log(seq: u64, bytes: &[u8]) -> JobLog {
        JobLog {
            job_id: vec![0xAB; 16],
            seq,
            stream: 0,
            bytes: bytes.to_vec(),
        }
    }

    /// M8 (requester side): the requester ring is bounded to its byte budget
    /// however much a job prints — a `cargo test --workspace` can no longer grow
    /// the requester's memory without bound.
    #[test]
    fn requester_ring_is_bounded_when_a_job_prints_past_the_cap() {
        let mut ring = RequesterLogRing::new(64);
        for i in 0..1000 {
            ring.push(mk_log(i, &[b'x'; 32]));
        }
        let frames = ring.into_vec();
        let total: usize = frames.iter().map(|f| f.bytes.len()).sum();
        assert!(total <= 64, "ring grew past the cap: {total}");
        assert!(!frames.is_empty(), "the ring keeps at least one frame");
    }

    /// M8 (requester side): a `seq` gap is marked with a `system` frame naming
    /// the missing range, never silently concatenated away.
    #[test]
    fn requester_ring_marks_a_seq_gap() {
        let mut ring = RequesterLogRing::new(1 << 20);
        ring.push(mk_log(0, b"a"));
        ring.push(mk_log(1, b"b"));
        ring.push(mk_log(5, b"c")); // seq jumps 1 -> 5: frames 2,3,4 are missing
        let frames = ring.into_vec();
        let marker = frames
            .iter()
            .find(|f| f.stream == 2 && String::from_utf8_lossy(&f.bytes).contains("log gap"))
            .expect("a seq gap is marked");
        let text = String::from_utf8_lossy(&marker.bytes);
        assert!(text.contains("2..5"), "marker names the gap: {text}");
        // The real frames are all still present alongside the marker.
        assert_eq!(frames.iter().filter(|f| f.stream == 0).count(), 3);
    }
}
