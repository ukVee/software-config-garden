//! Loopback integration test for the runner wire (spec remote-runner §3.3,
//! §11): a real `WireServer` on a temp state root, driven over loopback TCP by
//! a real requester (`softfig_net::connect_runner` + `run_job`).
//!
//! Covers the slice-003 "done when" plus slice-006 chunk 1: the happy path
//! (offer → accept → the real `JobResult`), a `toolchain-missing` reject, a
//! full loopback fetch → build → collect, an unknown requester refused, an
//! expired certificate refused,
//! a revoked serial refused, an offer signed by the wrong key refused, and a
//! second connection using `IK`. mDNS announce/browse is a manual smoke (needs
//! multicast on a real interface); its pure TXT encode/parse is unit-tested in
//! `softfig-net`'s `discovery` module.

use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ed25519_dalek::{Signer, SigningKey};
use softfig_net::proto::{Frame, JobAttach, JobCancel, JobLog, frame};
use softfig_net::runner_cert::RunnerCert;
use softfig_net::{
    CachedRunner, JobOutcome, JobRejectReason, JobState, LocalDevice, RunFailure, RunnerCache,
    Target, Timeouts, offer_signing_bytes, run_job_collecting, run_remote,
    static_attestation_message, testing,
};
use softfig_runnerd::cert::StoredCert;
use softfig_runnerd::config::{AcceptConfig, AcceptedPeer, ServeConfig};
use softfig_runnerd::keys::RunnerKeys;
use softfig_runnerd::state::StateRoot;
use softfig_runnerd::wire::WireServer;
use softfig_runnerd::{Manager, SandboxBinaries};
use softfig_source::{SubmodulePolicy, create_bundle, repo_key, root_commits, snapshot_repo};

/// A fixed "now" so certificate expiry is deterministic.
const NOW: i64 = 1_800_000_000;

fn xpub(secret: [u8; 32]) -> [u8; 32] {
    x25519_dalek::x25519(secret, x25519_dalek::X25519_BASEPOINT_BYTES)
}

/// A requester: Ed25519 identity + X25519 transport static + self-attestation.
struct Requester {
    id: SigningKey,
    transport_secret: [u8; 32],
    device_id: [u8; 32],
    transport_pubkey: [u8; 32],
}

impl Requester {
    fn new(id_seed: u8, tk_seed: u8) -> Self {
        let id = SigningKey::from_bytes(&[id_seed; 32]);
        let transport_secret = [tk_seed; 32];
        Self {
            device_id: id.verifying_key().to_bytes(),
            transport_pubkey: xpub(transport_secret),
            id,
            transport_secret,
        }
    }

    fn local(&self) -> LocalDevice {
        let attestation = self
            .id
            .sign(&static_attestation_message(&self.transport_pubkey))
            .to_bytes();
        LocalDevice {
            transport_secret: self.transport_secret,
            device_id: self.device_id,
            device_name: "requester".into(),
            static_attestation: attestation,
        }
    }

    /// The raw signature over `offer` as it stands (the `run_remote` signer
    /// callback: the offer is already addressed to the runner's certificate).
    fn sign_bytes(&self, offer: &softfig_net::proto::JobOffer) -> Vec<u8> {
        self.id
            .sign(&offer_signing_bytes(offer))
            .to_bytes()
            .to_vec()
    }

    /// Address `offer` to the fixture's certificate and sign it — what
    /// `run_remote` does after the handshake, for tests that drive `run_job`
    /// directly.
    fn sign_offer(&self, offer: &mut softfig_net::proto::JobOffer, fx: &RunnerFixture) {
        offer.runner_serial = fx.cert.serial.to_vec();
        offer.signature = self.sign_bytes(offer);
    }
}

/// A runner fixture: temp state root with keys, a signed certificate, an
/// enabled `serve.toml`, and a bound `WireServer`.
struct RunnerFixture {
    _dir: Option<tempfile::TempDir>,
    _shm_root: Option<PathBuf>,
    root: StateRoot,
    server: Arc<WireServer>,
    signer: SigningKey,
    cert: RunnerCert,
}

impl RunnerFixture {
    fn new(serial: [u8; 16], expires_at: i64) -> Self {
        Self::new_tweaked(serial, expires_at, |_| {})
    }

    /// [`Self::new`], with a hook to adjust the server before it is shared
    /// (heartbeat interval, handshake limits).
    fn new_tweaked(serial: [u8; 16], expires_at: i64, tweak: impl FnOnce(&mut WireServer)) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = StateRoot::new(dir.path());
        let (server, signer, cert) = Self::setup(
            root.clone(),
            serial,
            expires_at,
            Manager::Direct,
            std::env::current_exe().unwrap(),
            tweak,
        );
        Self {
            _dir: Some(dir),
            _shm_root: None,
            root,
            server,
            signer,
            cert,
        }
    }

    /// A runner whose jobs run in `systemd-run --user` transient units, rooted
    /// under `/dev/shm` (not `/tmp`, which the unit's `PrivateTmp` hides from
    /// its payload). `shm_root` must already be a fresh, writable dir; the
    /// caller removes it.
    fn new_transient_unit(shm_root: PathBuf, serial: [u8; 16], expires_at: i64) -> Self {
        let root = StateRoot::new(&shm_root);
        let staged = stage_runnerd(&shm_root);
        let (server, signer, cert) = Self::setup(
            root.clone(),
            serial,
            expires_at,
            Manager::User,
            staged,
            |_| {},
        );
        Self {
            _dir: None,
            _shm_root: Some(shm_root),
            root,
            server,
            signer,
            cert,
        }
    }

    /// Shared setup: state-root dirs, keys, a signed certificate, an enabled
    /// `serve.toml`, and a `WireServer` bound with the given manager.
    fn setup(
        root: StateRoot,
        serial: [u8; 16],
        expires_at: i64,
        manager: Manager,
        runnerd_bin: PathBuf,
        tweak: impl FnOnce(&mut WireServer),
    ) -> (Arc<WireServer>, SigningKey, RunnerCert) {
        root.ensure_dirs().unwrap();
        let keys = RunnerKeys::generate();
        keys.persist(&root.keys_dir()).unwrap();

        let signer = SigningKey::from_bytes(&[0x42; 32]);
        let cert = RunnerCert {
            device_id: signer.verifying_key().to_bytes(),
            runner_transport_pubkey: keys.transport_pubkey(),
            runner_attest_pubkey: keys.attest_pubkey(),
            serial,
            // Issued as late as the lifetime cap allows (m6) for a long-lived cert.
            issued_at: (expires_at - softfig_net::RUNNER_MAX_LIFETIME_SECS).max(NOW - 100),
            expires_at,
        };
        let cert_sig = signer.sign(&cert.signing_message()).to_bytes();

        StoredCert {
            device_id: hex::encode(cert.device_id),
            runner_transport_pubkey: hex::encode(cert.runner_transport_pubkey),
            runner_attest_pubkey: hex::encode(cert.runner_attest_pubkey),
            serial: hex::encode(cert.serial),
            issued_at: cert.issued_at,
            expires_at: cert.expires_at,
            signature: hex::encode(cert_sig),
        }
        .save(&root.cert_toml())
        .unwrap();

        let serve = ServeConfig {
            enabled: true,
            toolchains: vec!["rust".into()],
            egress: vec![
                "index.crates.io".into(),
                "static.crates.io".into(),
                "crates.io".into(),
                "github.com".into(),
                "codeload.github.com".into(),
            ],
            ..ServeConfig::default()
        };
        serve.save(&root.serve_toml()).unwrap();

        let mut server =
            WireServer::bind_with_bins(root.clone(), "127.0.0.1:0", sandbox_bins()).unwrap();
        server.set_manager(manager);
        if !matches!(manager, Manager::Direct) {
            server.set_runnerd_bin(runnerd_bin);
        }
        server.set_clock(|| NOW);
        tweak(&mut server);
        (Arc::new(server), signer, cert)
    }

    /// The runner device's ring identity (the cert's signing device).
    fn ring_identity(&self) -> [u8; 32] {
        self.signer.verifying_key().to_bytes()
    }

    /// The bound job-listener address.
    fn addr(&self) -> String {
        self.server.local_addr().unwrap().to_string()
    }

    /// Grant a requester into `accept.toml`.
    fn grant(&self, req: &Requester) {
        let mut accept = AcceptConfig::load(&self.root.accept_toml()).unwrap();
        accept.grant(AcceptedPeer {
            device_id: hex::encode(req.device_id),
            transport_pubkey: hex::encode(req.transport_pubkey),
            name: "requester".into(),
        });
        accept.save(&self.root.accept_toml()).unwrap();
    }

    /// [`Self::serve_one`], reporting the connection's error line (nothing is
    /// sent when the connection ended cleanly).
    fn serve_one_logged(&self) -> std::sync::mpsc::Receiver<String> {
        let s = Arc::clone(&self.server);
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let stream = testing::accept_within(s.listener(), "runner");
            let mut log = Vec::new();
            s.serve_logged(stream, &mut log);
            if !log.is_empty() {
                let _ = tx.send(String::from_utf8_lossy(&log).into_owned());
            }
        });
        rx
    }

    /// Spawn a thread that accepts one connection and serves it.
    fn serve_one(&self) {
        let s = Arc::clone(&self.server);
        std::thread::spawn(move || {
            let stream = testing::accept_within(s.listener(), "runner");
            let _ = s.serve_connection(stream);
        });
    }
}

/// The built `softfig-runnerd` binary, beside this test's target dir (the
/// transient unit's `--run-job` payload).
fn runnerd_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_softfig-runnerd"))
}

/// Stage the runnerd binary into `dir` (non-`/tmp`, so the unit's `PrivateTmp`
/// doesn't hide it) and return the staged path.
fn stage_runnerd(dir: &Path) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let src = runnerd_bin();
    assert!(
        src.exists(),
        "build softfig-runnerd first: {}",
        src.display()
    );
    let dst = dir.join("softfig-runnerd");
    std::fs::copy(&src, &dst).unwrap();
    let mut perms = std::fs::metadata(&dst).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&dst, perms).unwrap();
    // The payload resolves its sandbox helpers from beside itself
    // (`SandboxBinaries::next_to_runnerd`, the install layout), and the source
    // step now runs git through them — stage them next to the copy.
    let built = sandbox_bins();
    for helper in [&built.init, &built.forwarder, &built.collect] {
        if helper.exists() {
            std::fs::copy(helper, dir.join(helper.file_name().unwrap())).unwrap();
        }
    }
    dst
}

/// The sandbox helper binaries live beside this test's own target dir:
/// `<target>/<profile>/<name>`, found from the built binary cargo names (the
/// test executable's own path depends on cargo's build-dir layout).
fn sandbox_bins() -> SandboxBinaries {
    let profile_dir = std::path::Path::new(env!("CARGO_BIN_EXE_softfig-runnerd"))
        .parent()
        .unwrap();
    SandboxBinaries::new(
        profile_dir.join("softfig-sandbox-init"),
        profile_dir.join("softfig-sandbox-forward"),
        profile_dir.join("softfig-sandbox-collect"),
        PathBuf::from(env!("CARGO_BIN_EXE_softfig-runnerd")),
    )
}

#[path = "../../../test-support/sandbox_skip.rs"]
mod sandbox_skip;
use sandbox_skip::loud_skip;

/// `true` when the sandbox preconditions for the loopback executor test are
/// unmet, after printing a loud skip.
fn sandbox_skip() -> bool {
    if !Command::new("bwrap")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
        || !Command::new("unshare")
            .args(["-Ur", "true"])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    {
        return loud_skip(
            "bwrap or user namespaces unavailable; cannot run the loopback executor test",
        );
    }
    if !Command::new("cargo")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
    {
        return loud_skip("cargo unavailable; cannot run the loopback executor test");
    }
    if std::net::TcpStream::connect(("index.crates.io", 443)).is_err() {
        return loud_skip("no network to index.crates.io; cannot run the loopback executor test");
    }
    false
}

/// `true` when the sandbox preconditions for the *source-step-only* loopback
/// tests are unmet (bwrap + user namespaces + git + the sandbox init helper),
/// after a loud skip. Unlike [`sandbox_skip`] this needs no cargo and no
/// network: the tests it guards ingest/verify/materialize a git bundle and run
/// at most a shell command — never a real fetch/build.
fn source_skip() -> bool {
    let works = |cmd: &mut Command| cmd.output().map(|o| o.status.success()).unwrap_or(false);
    if !works(Command::new("bwrap").arg("--version"))
        || !works(Command::new("unshare").args(["-Ur", "true"]))
    {
        return loud_skip(
            "bwrap or user namespaces unavailable; cannot run the source-step loopback test",
        );
    }
    if !works(Command::new("git").arg("--version")) {
        return loud_skip("git unavailable; cannot run the source-step loopback test");
    }
    if !sandbox_bins().init.exists() {
        return loud_skip(
            "softfig-sandbox-init not built; cannot run the source-step loopback test",
        );
    }
    false
}

/// `true` (after a loud skip line) when `python3` is unavailable — the
/// network-denial test needs a command that can attempt an outbound connect.
fn python3_skip() -> bool {
    let ok = Command::new("python3")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !ok {
        return loud_skip("python3 unavailable; cannot run the network-denial loopback test");
    }
    false
}

/// M14: a byte-tampered bundle (a valid bundle whose header is corrupted) is
/// rejected over the wire — the ingest step's `git fetch` refuses it inside the
/// sandbox, the runner reports the job lost, and the requester neither accepts
/// it nor falls back locally (a local re-run is the "ran twice" hazard the
/// runner exists to remove).
#[test]
fn a_tampered_bundle_is_rejected_over_the_wire() {
    if source_skip() {
        return;
    }
    let req = Requester::new(74, 75);
    let fx = RunnerFixture::new([0x74; 16], NOW + softfig_net::RUNNER_MAX_LIFETIME_SECS);
    fx.grant(&req);
    fx.serve_one();

    let snap = SnapshotFixture::new([74u8; 32]);
    let mut offer = snap.offer();
    let mut cache = RunnerCache::default();
    let err = run_remote(
        &req.local(),
        &fx.ring_identity(),
        &Target::new(&fx.addr(), Timeouts::default()),
        &mut cache,
        &mut offer,
        |o| Ok(req.sign_bytes(o)),
        |haves| -> softfig_source::Result<Vec<u8>> {
            let mut bundle = snap.make_bundle(haves)?;
            // Corrupt the bundle header (`# v2 git bundle\n…`): the ingest
            // step's `git fetch` must refuse it.
            bundle[0] ^= 0xFF;
            Ok(bundle)
        },
        NOW,
    )
    .unwrap_err();
    match &err {
        RunFailure::Lost { detail, .. } => assert!(
            detail.contains("ingest failed"),
            "lost for the wrong reason: {detail}"
        ),
        other => panic!("a tampered bundle must read as lost, got {other:?}"),
    }
    assert!(
        !softfig_net::is_fallback_trigger(&err),
        "a tampered bundle must never trigger a local fallback"
    );
}

/// M14: `cache = "fresh"` gives the job a job-local cache and never creates (or
/// touches) the shared per-requester cache — a fresh job starts empty. The
/// shared-cache side (a `shared` job *does* create `cache/<device>/<repo_key>`)
/// is already asserted by `a_requester_cannot_reach_anothers_mirror_or_cache_via_repo_key`.
#[test]
fn cache_fresh_never_creates_the_shared_cache() {
    if source_skip() {
        return;
    }
    let req = Requester::new(76, 77);
    let fx = RunnerFixture::new([0x76; 16], NOW + softfig_net::RUNNER_MAX_LIFETIME_SECS);
    fx.grant(&req);
    fx.serve_one();

    let snap = SnapshotFixture::new([76u8; 32]);
    let mut offer = snap.offer();
    offer.cache = "fresh".into();
    req.sign_offer(&mut offer, &fx);

    let (mut session, _cert) = connect(&req, &fx, None, &[]);
    let (_caps, outcome) =
        softfig_net::run_job(&mut session, &offer, |haves| snap.make_bundle(haves)).unwrap();
    let result = match outcome {
        JobOutcome::Accepted(r) => r,
        other => panic!("expected Accepted, got {other:?}"),
    };
    assert_eq!(result.exit_code, 0, "the fresh-cache job must run");

    let shared = fx
        .root
        .requester_cache_dir(&hex::encode(req.device_id))
        .join(hex::encode(snap.repo_key));
    assert!(
        !shared.exists(),
        "cache = fresh must never create the shared cache: {}",
        shared.display()
    );
}

/// M14: a job whose command attempts an outbound TCP connection is denied —
/// `network = "none"` unshares the net namespace (loopback only), so the
/// connect fails and the command's own exit reflects it. The wire-level
/// companion to `softfig-sandbox`'s `no_outbound_network`, which exercises the
/// profile directly.
#[test]
fn a_job_attempting_network_is_denied_over_the_wire() {
    if source_skip() {
        return;
    }
    if python3_skip() {
        return;
    }
    let req = Requester::new(78, 79);
    let fx = RunnerFixture::new([0x78; 16], NOW + softfig_net::RUNNER_MAX_LIFETIME_SECS);
    fx.grant(&req);
    fx.serve_one();

    let snap = SnapshotFixture::new([78u8; 32]);
    let mut offer = snap.offer();
    // Exit 0 iff the connect succeeds; an unhandled OSError (no network) exits
    // non-zero.
    // The `control-ran` line proves python started and reached the connect; the
    // errno proves the connect failed for want of a network.
    offer.cmd = vec![
        "python3".into(),
        "-c".into(),
        "import socket; print('control-ran', flush=True); s=socket.socket(); \
         s.settimeout(2); s.connect(('1.1.1.1',443))"
            .into(),
    ];
    offer.network = "none".into();
    req.sign_offer(&mut offer, &fx);

    let (mut session, _cert) = connect(&req, &fx, None, &[]);
    let (_caps, outcome, logs, _events) =
        run_job_collecting(&mut session, &offer, |haves| snap.make_bundle(haves)).unwrap();
    let result = match outcome {
        JobOutcome::Accepted(r) => r,
        other => panic!("expected Accepted, got {other:?}"),
    };
    assert_ne!(
        result.exit_code, 0,
        "connect() to 1.1.1.1:443 must fail under network = \"none\""
    );
    let log = String::from_utf8_lossy(
        &logs
            .iter()
            .flat_map(|l| l.bytes.clone())
            .collect::<Vec<_>>(),
    )
    .into_owned();
    assert!(log.contains("control-ran"), "python never ran: {log}");
    assert!(
        log.contains("Network is unreachable"),
        "failed for another reason: {log}"
    );
}

fn job_offer() -> softfig_net::proto::JobOffer {
    softfig_net::proto::JobOffer {
        job_id: vec![0x01; 16],
        repo_key: vec![0x02; 32],
        source_id: vec![0x03; 32],
        snapshot_commit: vec![0x04; 32],
        profile: "gate".into(),
        cmd: vec!["cargo".into(), "test".into()],
        env: vec![],
        toolchain: "rust".into(),
        network: "none".into(),
        cache: "shared".into(),
        fetch: "cargo".into(),
        time_max: String::new(),
        artifacts: vec![],
        requested_at: NOW,
        signature: Vec::new(),
        runner_serial: Vec::new(),
    }
}

fn connect(
    req: &Requester,
    fx: &RunnerFixture,
    cached: Option<&CachedRunner>,
    revoked: &[[u8; 16]],
) -> (softfig_net::RunnerSession<TcpStream>, RunnerCert) {
    let stream = testing::connect_within(fx.addr(), "runner");
    softfig_net::connect_runner(
        stream,
        &req.local(),
        &fx.ring_identity(),
        cached,
        revoked,
        NOW,
    )
    .unwrap()
}

/// A requester-side git repo + snapshot: the offer fields the source step fills.
struct SnapshotFixture {
    _repo: tempfile::TempDir,
    repo_path: std::path::PathBuf,
    source_id: softfig_source::SourceId,
    commit: Vec<u8>,
    repo_key: [u8; 32],
}

impl SnapshotFixture {
    fn new(device_id: [u8; 32]) -> Self {
        Self::build(device_id, None)
    }

    /// A fixture whose tree pins a `rust-toolchain.toml` channel, for the
    /// toolchain-missing reject test.
    fn with_toolchain(device_id: [u8; 32], channel: &str) -> Self {
        Self::build(device_id, Some(channel))
    }

    fn build(device_id: [u8; 32], toolchain: Option<&str>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let g = |args: &[&str]| {
            let ok = std::process::Command::new("git")
                .arg("-C")
                .arg(dir.path())
                .args(args)
                .status()
                .expect("run git");
            assert!(ok.success(), "git {args:?} failed");
        };
        g(&["init", "-q"]);
        g(&["config", "user.email", "t@t"]);
        g(&["config", "user.name", "t"]);
        g(&["config", "commit.gpgsign", "false"]);
        std::fs::write(dir.path().join("f.txt"), "hello\n").unwrap();
        if let Some(channel) = toolchain {
            std::fs::write(
                dir.path().join("rust-toolchain.toml"),
                format!("[toolchain]\nchannel = \"{channel}\"\n"),
            )
            .unwrap();
        }
        g(&["add", "-A"]);
        g(&["commit", "-q", "-m", "c1"]);

        let snap = snapshot_repo(dir.path(), SubmodulePolicy::Refuse).unwrap();
        let roots = root_commits(dir.path()).unwrap();
        let repo_key = repo_key(&device_id, &roots);
        let repo_path = dir.path().to_path_buf();
        Self {
            _repo: dir,
            repo_path,
            source_id: snap.source_id,
            commit: snap.commit,
            repo_key,
        }
    }

    fn offer(&self) -> softfig_net::proto::JobOffer {
        softfig_net::proto::JobOffer {
            job_id: vec![0x01; 16],
            repo_key: self.repo_key.to_vec(),
            source_id: self.source_id.encode(),
            snapshot_commit: self.commit.clone(),
            profile: "gate".into(),
            // No command: the wire happy-path test exercises the round trip
            // without needing bwrap/cargo (the fetch→build→collect mechanics are
            // proven by the loopback executor test).
            cmd: vec![],
            env: vec![],
            toolchain: "rust".into(),
            network: "none".into(),
            cache: "shared".into(),
            fetch: "cargo".into(),
            time_max: String::new(),
            artifacts: vec![],
            requested_at: NOW,
            signature: Vec::new(),
            runner_serial: Vec::new(),
        }
    }

    fn make_bundle(&self, haves: &[Vec<u8>]) -> softfig_source::Result<Vec<u8>> {
        create_bundle(&self.repo_path, &self.source_id, &self.commit, haves)
    }
}

/// A requester-side *cargo* repo + snapshot: the loopback executor test's
/// fixture. The tree carries a real registry dependency, so the runner's fetch
/// step actually downloads through the proxy and the run step builds offline.
struct CargoSnapshotFixture {
    _repo: tempfile::TempDir,
    repo_path: std::path::PathBuf,
    source_id: softfig_source::SourceId,
    commit: Vec<u8>,
    repo_key: [u8; 32],
}

impl CargoSnapshotFixture {
    fn new(device_id: [u8; 32]) -> Self {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname = \"job\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nlibc = \"0.2.191\"\n",
        )
        .unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(dir.path().join("src/lib.rs"), "pub fn m() -> i32 { 42 }\n").unwrap();
        // Pin the lockfile (host cargo fetch into a throwaway home) so the
        // fetch step's `--locked` has a lockfile to honor.
        let pin = tempfile::tempdir().unwrap();
        let out = std::process::Command::new("cargo")
            .env("CARGO_HOME", pin.path())
            .arg("fetch")
            .current_dir(dir.path())
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "pin lockfile failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        let g = |args: &[&str]| {
            let ok = std::process::Command::new("git")
                .arg("-C")
                .arg(dir.path())
                .args(args)
                .status()
                .expect("run git");
            assert!(ok.success(), "git {args:?} failed");
        };
        g(&["init", "-q"]);
        g(&["config", "user.email", "t@t"]);
        g(&["config", "user.name", "t"]);
        g(&["config", "commit.gpgsign", "false"]);
        g(&["add", "-A"]);
        g(&["commit", "-q", "-m", "c1"]);

        let snap = snapshot_repo(dir.path(), SubmodulePolicy::Refuse).unwrap();
        let roots = root_commits(dir.path()).unwrap();
        let repo_key = repo_key(&device_id, &roots);
        let repo_path = dir.path().to_path_buf();
        Self {
            _repo: dir,
            repo_path,
            source_id: snap.source_id,
            commit: snap.commit,
            repo_key,
        }
    }

    fn offer(&self) -> softfig_net::proto::JobOffer {
        softfig_net::proto::JobOffer {
            job_id: vec![0x01; 16],
            repo_key: self.repo_key.to_vec(),
            source_id: self.source_id.encode(),
            snapshot_commit: self.commit.clone(),
            profile: "gate".into(),
            cmd: vec!["cargo".into(), "build".into(), "--offline".into()],
            env: vec![],
            toolchain: "rust".into(),
            network: "none".into(),
            cache: "shared".into(),
            fetch: "cargo".into(),
            time_max: String::new(),
            artifacts: vec!["Cargo.lock".into()],
            requested_at: NOW,
            signature: Vec::new(),
            runner_serial: Vec::new(),
        }
    }

    fn make_bundle(&self, haves: &[Vec<u8>]) -> softfig_source::Result<Vec<u8>> {
        create_bundle(&self.repo_path, &self.source_id, &self.commit, haves)
    }
}

/// The bundle is never requested for a job the runner rejects up front.
fn no_bundle(_haves: &[Vec<u8>]) -> softfig_source::Result<Vec<u8>> {
    unreachable!("the source bundle is never requested for a rejected job")
}

#[test]
fn happy_path_offer_accept_result() {
    let req = Requester::new(1, 2);
    let fx = RunnerFixture::new([0xAA; 16], NOW + softfig_net::RUNNER_MAX_LIFETIME_SECS);
    fx.grant(&req);
    fx.serve_one();

    let (mut session, cert) = connect(&req, &fx, None, &[]);
    assert_eq!(cert.device_id, fx.ring_identity());

    let snap = SnapshotFixture::new([1u8; 32]);
    let mut offer = snap.offer();
    req.sign_offer(&mut offer, &fx);
    let (_caps, outcome) =
        softfig_net::run_job(&mut session, &offer, |haves| snap.make_bundle(haves)).unwrap();
    let result = match outcome {
        JobOutcome::Accepted(r) => r,
        other => panic!("expected Accepted, got {other:?}"),
    };
    assert_eq!(result.exit_code, 0);
    assert_eq!(result.job_id, offer.job_id);
    // Chunk 3: the result carries a signed, verifiable attestation.
    let signed = softfig_runnerd::SignedAttestation::from_bytes(&result.attestation).unwrap();
    assert!(signed.verify(&cert.runner_attest_pubkey));
}

/// M5: two granted requesters, A and B. A ingests its snapshot, populating A's
/// mirror and cache. B then offers A's `repo_key` verbatim: B's mirror, cache
/// and cargo home must all land under B's device id, never A's — the offered
/// `repo_key` cannot address another requester's state (spec §4.3/§7.3/§12).
#[test]
fn a_requester_cannot_reach_anothers_mirror_or_cache_via_repo_key() {
    let a = Requester::new(0x61, 0x62);
    let b = Requester::new(0x71, 0x72);
    let fx = RunnerFixture::new([0x55; 16], NOW + softfig_net::RUNNER_MAX_LIFETIME_SECS);
    fx.grant(&a);
    fx.grant(&b);

    // A ingests its snapshot.
    let snap_a = SnapshotFixture::new(a.device_id);
    {
        fx.serve_one();
        let (mut session, _) = connect(&a, &fx, None, &[]);
        let mut offer = snap_a.offer();
        a.sign_offer(&mut offer, &fx);
        let (_caps, outcome) =
            softfig_net::run_job(&mut session, &offer, |haves| snap_a.make_bundle(haves)).unwrap();
        assert!(
            matches!(outcome, JobOutcome::Accepted(_)),
            "A's job: {outcome:?}"
        );
    }

    // B offers A's repo_key verbatim, with its own snapshot and signature.
    let snap_b = SnapshotFixture::new(b.device_id);
    let mut b_offer = snap_b.offer();
    b_offer.repo_key = snap_a.repo_key.to_vec();
    {
        fx.serve_one();
        let (mut session, _) = connect(&b, &fx, None, &[]);
        b.sign_offer(&mut b_offer, &fx);
        let (_caps, outcome) =
            softfig_net::run_job(&mut session, &b_offer, |haves| snap_b.make_bundle(haves))
                .unwrap();
        assert!(
            matches!(outcome, JobOutcome::Accepted(_)),
            "B's job: {outcome:?}"
        );
    }

    let repo_key_hex = hex::encode(snap_a.repo_key);
    let a_device_hex = hex::encode(a.device_id);
    let b_device_hex = hex::encode(b.device_id);

    // Mirrors: disjoint, under each requester's device id, never the offered key.
    let a_mirror = fx
        .root
        .repos_dir()
        .join(&a_device_hex)
        .join(format!("{repo_key_hex}.git"));
    let b_mirror = fx
        .root
        .repos_dir()
        .join(&b_device_hex)
        .join(format!("{repo_key_hex}.git"));
    assert!(a_mirror.exists(), "A's mirror exists under A's device id");
    assert!(
        b_mirror.exists(),
        "B's mirror was created under B's device id"
    );
    assert!(
        !fx.root
            .repos_dir()
            .join(format!("{repo_key_hex}.git"))
            .exists(),
        "no shared, un-namespaced mirror exists"
    );

    // Caches: the shared cache root is created under each requester's device id.
    let a_cache = fx.root.cache_dir().join(&a_device_hex).join(&repo_key_hex);
    let b_cache = fx.root.cache_dir().join(&b_device_hex).join(&repo_key_hex);
    assert!(
        a_cache.exists(),
        "A's cache root exists under A's device id"
    );
    assert!(
        b_cache.exists(),
        "B's cache root was created under B's device id"
    );
    assert!(
        !fx.root.cache_dir().join(&repo_key_hex).exists(),
        "no shared, un-namespaced cache exists"
    );

    // Cargo home: disjoint per requester.
    let a_cargo = fx.root.cargo_home_dir().join(&a_device_hex);
    let b_cargo = fx.root.cargo_home_dir().join(&b_device_hex);
    assert!(
        a_cargo.exists(),
        "A's cargo home exists under A's device id"
    );
    assert!(
        b_cargo.exists(),
        "B's cargo home was created under B's device id"
    );
}

#[test]
fn run_remote_happy_path_returns_the_job_code() {
    let req = Requester::new(21, 22);
    let fx = RunnerFixture::new([0x21; 16], NOW + softfig_net::RUNNER_MAX_LIFETIME_SECS);
    fx.grant(&req);
    fx.serve_one();

    let snap = SnapshotFixture::new([21u8; 32]);
    let mut offer = snap.offer();

    let mut cache = RunnerCache::default();
    let outcome = run_remote(
        &req.local(),
        &fx.ring_identity(),
        &Target::new(&fx.addr(), Timeouts::default()),
        &mut cache,
        &mut offer,
        |o| Ok(req.sign_bytes(o)),
        |haves| snap.make_bundle(haves),
        NOW,
    )
    .unwrap();
    let result = match outcome {
        JobOutcome::Accepted(r) => r,
        other => panic!("expected Accepted, got {other:?}"),
    };
    assert_eq!(result.exit_code, 0);
    assert_eq!(result.job_id, offer.job_id);
}

#[test]
fn run_remote_maps_a_reject_to_a_run_failure() {
    let req = Requester::new(31, 32);
    let fx = RunnerFixture::new([0x31; 16], NOW + softfig_net::RUNNER_MAX_LIFETIME_SECS);
    // No grant: the runner refuses with `not-granted` before any bundle.
    fx.serve_one();

    let snap = SnapshotFixture::new([31u8; 32]);
    let mut offer = snap.offer();

    let mut cache = RunnerCache::default();
    let err = run_remote(
        &req.local(),
        &fx.ring_identity(),
        &Target::new(&fx.addr(), Timeouts::default()),
        &mut cache,
        &mut offer,
        |o| Ok(req.sign_bytes(o)),
        no_bundle,
        NOW,
    )
    .unwrap_err();
    assert_eq!(err, RunFailure::Rejected(JobRejectReason::NotGranted));
}

#[test]
fn run_remote_maps_a_cert_failure_to_invalid_cert() {
    let req = Requester::new(41, 42);
    let fx = RunnerFixture::new([0x41; 16], NOW + softfig_net::RUNNER_MAX_LIFETIME_SECS);
    fx.grant(&req);
    fx.serve_one();

    let snap = SnapshotFixture::new([41u8; 32]);
    let mut offer = snap.offer();

    // A ring identity that is NOT the signer of the certificate: the cert
    // signature fails to verify, so `run_remote` reports `InvalidCert`.
    let wrong_ring: [u8; 32] = [0xEE; 32];
    let mut cache = RunnerCache::default();
    let err = run_remote(
        &req.local(),
        &wrong_ring,
        &Target::new(&fx.addr(), Timeouts::default()),
        &mut cache,
        &mut offer,
        |o| Ok(req.sign_bytes(o)),
        no_bundle,
        NOW,
    )
    .unwrap_err();
    assert_eq!(err, RunFailure::InvalidCert);
}

#[test]
fn run_remote_maps_an_unreachable_runner_to_no_runner() {
    let req = Requester::new(51, 52);
    let snap = SnapshotFixture::new([51u8; 32]);
    let mut offer = snap.offer();

    // Dial a port nobody is listening on: connection refused -> NoRunner.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    drop(listener);

    let mut cache = RunnerCache::default();
    let err = run_remote(
        &req.local(),
        &[0u8; 32],
        &Target::new(&addr, Timeouts::default()),
        &mut cache,
        &mut offer,
        |o| Ok(req.sign_bytes(o)),
        no_bundle,
        NOW,
    )
    .unwrap_err();
    assert_eq!(err, RunFailure::NoRunner);
}

/// B2: an error after the runner accepted the offer is a lost job — never "no
/// runner", never a fallback trigger. The offer carries a malformed source id,
/// which the runner only discovers after `JobAccept`; it must say so with a
/// terminal `JobEvent{Lost}` rather than closing the connection silently.
#[test]
fn post_accept_runner_error_reads_as_lost_not_no_runner() {
    let req = Requester::new(61, 62);
    let fx = RunnerFixture::new([0x61; 16], NOW + softfig_net::RUNNER_MAX_LIFETIME_SECS);
    fx.grant(&req);
    fx.serve_one();

    let snap = SnapshotFixture::new([61u8; 32]);
    let mut offer = snap.offer();
    offer.source_id = vec![1, 2, 3];

    let mut cache = RunnerCache::default();
    let err = run_remote(
        &req.local(),
        &fx.ring_identity(),
        &Target::new(&fx.addr(), Timeouts::default()),
        &mut cache,
        &mut offer,
        |o| Ok(req.sign_bytes(o)),
        no_bundle,
        NOW,
    )
    .unwrap_err();
    match &err {
        RunFailure::Lost { job_id, detail } => {
            assert_eq!(job_id, &hex::encode(&offer.job_id));
            assert!(detail.contains("malformed source id"), "detail: {detail}");
        }
        other => panic!("expected Lost, got {other:?}"),
    }
    assert!(
        !softfig_net::is_fallback_trigger(&err),
        "a lost job must never fall back"
    );
    assert!(
        err.reason().contains("softfig run attach"),
        "reason: {}",
        err.reason()
    );
}

/// B2: the connection dying right after `JobAccept` (wifi blip, laptop sleep,
/// runnerd restart) is `Lost` too: no "ran LOCALLY", no resubmit under
/// `fallback = wait` — `fallback_action` answers `None` for every mode.
#[test]
fn connection_dropped_after_accept_reads_as_lost() {
    let req = Requester::new(63, 64);
    let fx = RunnerFixture::new([0x63; 16], NOW + softfig_net::RUNNER_MAX_LIFETIME_SECS);
    let keys = RunnerKeys::load(&fx.root.keys_dir()).unwrap();
    let cert = fx.cert.clone();
    let cert_sig = fx.signer.sign(&cert.signing_message()).to_vec();
    let secret = *keys.transport_secret();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        let stream = testing::accept_within(&listener, "fake runner");
        let handshake = softfig_net::proto::RunnerHandshake {
            cert: Some(softfig_net::proto::RunnerCert {
                device_id: cert.device_id.to_vec(),
                runner_transport_pubkey: cert.runner_transport_pubkey.to_vec(),
                runner_attest_pubkey: cert.runner_attest_pubkey.to_vec(),
                serial: cert.serial.to_vec(),
                issued_at: cert.issued_at,
                expires_at: cert.expires_at,
            }),
            signature: cert_sig,
            revocations: Vec::new(),
        };
        let mut session = softfig_net::runner_responder(stream, &secret, &handshake).unwrap();
        session
            .send_frame(&Frame::runner_caps(
                softfig_net::proto::RunnerCaps::default(),
            ))
            .unwrap();
        let offer = match session.recv_frame().unwrap().kind {
            Some(frame::Kind::JobOffer(o)) => o,
            other => panic!("expected JobOffer, got {other:?}"),
        };
        session
            .send_frame(&Frame::job_accept(softfig_net::proto::JobAccept {
                job_id: offer.job_id,
                queue_pos: 0,
            }))
            .unwrap();
        // Dropped here: the requester sees the connection close mid-transfer.
    });

    let snap = SnapshotFixture::new([63u8; 32]);
    let mut offer = snap.offer();
    let mut cache = RunnerCache::default();
    let err = run_remote(
        &req.local(),
        &fx.ring_identity(),
        &Target::new(&addr, Timeouts::default()),
        &mut cache,
        &mut offer,
        |o| Ok(req.sign_bytes(o)),
        |haves| snap.make_bundle(haves),
        NOW,
    )
    .unwrap_err();
    assert!(matches!(err, RunFailure::Lost { .. }), "got {err:?}");
    for mode in [
        softfig_net::Fallback::Local,
        softfig_net::Fallback::Wait,
        softfig_net::Fallback::Fail,
    ] {
        assert_eq!(
            softfig_net::fallback_action(mode, None, &err),
            None,
            "{mode:?}"
        );
    }
}

/// B2: `serve_connection` errors used to be discarded; the journal line is the
/// runner's only record of why a connection never became a job.
#[test]
fn a_failed_connection_is_journalled() {
    let fx = RunnerFixture::new([0x65; 16], NOW + softfig_net::RUNNER_MAX_LIFETIME_SECS);
    let client = std::thread::spawn({
        let addr = fx.addr();
        move || {
            use std::io::Write as _;
            let mut s = testing::connect_within(addr, "garbage client");
            let _ = s.write_all(&[0xFF; 64]);
        }
    });
    let conn = testing::accept_within(fx.server.listener(), "runner");
    let mut log = Vec::new();
    fx.server.serve_logged(conn, &mut log);
    client.join().unwrap();
    let line = String::from_utf8(log).unwrap();
    assert!(
        line.contains("softfig-runnerd: connection from 127.0.0.1:"),
        "log: {line:?}"
    );
}

#[test]
fn second_connection_uses_ik() {
    let req = Requester::new(3, 4);
    let fx = RunnerFixture::new([0xBB; 16], NOW + softfig_net::RUNNER_MAX_LIFETIME_SECS);
    fx.grant(&req);

    // First contact: XX, then cache the verified certificate.
    fx.serve_one();
    let (session, cert) = connect(&req, &fx, None, &[]);
    let mut cache = RunnerCache::default();
    cache.put(
        &hex::encode(fx.ring_identity()),
        CachedRunner {
            cert: cert.clone(),
            signature: hex::encode(session.signature()),
        },
    );
    drop(session);

    // Second connection: IK keyed by the cached static, then a full job.
    fx.serve_one();
    let cached = cache.get(&hex::encode(fx.ring_identity())).unwrap().clone();
    let (mut session2, cert2) = connect(&req, &fx, Some(&cached), &[]);
    assert_eq!(
        cert2, cert,
        "IK reconnect must re-present and re-verify the same cert"
    );

    let snap = SnapshotFixture::new([3u8; 32]);
    let mut offer = snap.offer();
    req.sign_offer(&mut offer, &fx);
    let (_caps, outcome) =
        softfig_net::run_job(&mut session2, &offer, |haves| snap.make_bundle(haves)).unwrap();
    assert!(matches!(outcome, JobOutcome::Accepted(_)));
}

/// m1: a captured signed offer replayed on a second connection is refused —
/// the first connection registered `(requester, job_id)`, so the duplicate is
/// `duplicate-job` before any source transfer.
#[test]
fn a_replayed_offer_is_refused_as_a_duplicate_job() {
    let req = Requester::new(15, 16);
    let fx = RunnerFixture::new([0x15; 16], NOW + softfig_net::RUNNER_MAX_LIFETIME_SECS);
    fx.grant(&req);
    fx.serve_one();
    fx.serve_one();

    let snap = SnapshotFixture::new([15u8; 32]);
    let mut offer = snap.offer();
    req.sign_offer(&mut offer, &fx);

    let (mut first, _cert) = connect(&req, &fx, None, &[]);
    let (_caps, outcome) =
        softfig_net::run_job(&mut first, &offer, |haves| snap.make_bundle(haves)).unwrap();
    assert!(
        matches!(outcome, JobOutcome::Accepted(_)),
        "the first use runs: {outcome:?}"
    );

    let (mut replay, _cert) = connect(&req, &fx, None, &[]);
    let (_caps, outcome) = softfig_net::run_job(&mut replay, &offer, no_bundle).unwrap();
    assert_eq!(outcome, JobOutcome::Rejected(JobRejectReason::DuplicateJob));
}

/// m1: an offer signed for one runner certificate is refused by another, and an
/// offer stamped long ago is refused as stale — both correctly signed.
#[test]
fn an_offer_for_another_runner_or_from_the_past_is_refused() {
    let req = Requester::new(17, 18);
    let fx = RunnerFixture::new([0x17; 16], NOW + softfig_net::RUNNER_MAX_LIFETIME_SECS);
    fx.grant(&req);
    fx.serve_one();
    fx.serve_one();

    let (mut session, _cert) = connect(&req, &fx, None, &[]);
    let mut offer = job_offer();
    req.sign_offer(&mut offer, &fx);
    offer.runner_serial = vec![0x99; 16];
    offer.signature = req.sign_bytes(&offer);
    let (_caps, outcome) = softfig_net::run_job(&mut session, &offer, no_bundle).unwrap();
    assert_eq!(outcome, JobOutcome::Rejected(JobRejectReason::WrongRunner));

    let (mut session, _cert) = connect(&req, &fx, None, &[]);
    let mut offer = job_offer();
    offer.requested_at = NOW - softfig_net::OFFER_FRESHNESS_SECS - 1;
    req.sign_offer(&mut offer, &fx);
    let (_caps, outcome) = softfig_net::run_job(&mut session, &offer, no_bundle).unwrap();
    assert_eq!(outcome, JobOutcome::Rejected(JobRejectReason::StaleOffer));
}

#[test]
fn source_tree_mismatch_is_rejected_over_the_wire() {
    let req = Requester::new(13, 14);
    let fx = RunnerFixture::new([0x10; 16], NOW + softfig_net::RUNNER_MAX_LIFETIME_SECS);
    fx.grant(&req);
    fx.serve_one();

    let (mut session, _cert) = connect(&req, &fx, None, &[]);

    let snap = SnapshotFixture::new([13u8; 32]);
    // A wrong source id (same format, different root): the offer claims it, but
    // the bundle ships `snap.commit` whose tree is the honest one.
    let wrong = softfig_source::SourceId::from_git_hash(&"ff".repeat(20)).unwrap();
    let mut offer = snap.offer();
    offer.source_id = wrong.encode();
    req.sign_offer(&mut offer, &fx);

    let (_caps, outcome) = softfig_net::run_job(&mut session, &offer, |haves| {
        create_bundle(&snap.repo_path, &wrong, &snap.commit, haves)
    })
    .unwrap();
    assert_eq!(
        outcome,
        JobOutcome::Rejected(JobRejectReason::SourceMismatch)
    );
}

#[test]
fn unknown_requester_is_refused() {
    let req = Requester::new(5, 6); // not granted
    let fx = RunnerFixture::new([0xCC; 16], NOW + softfig_net::RUNNER_MAX_LIFETIME_SECS);
    fx.serve_one();

    let (mut session, _cert) = connect(&req, &fx, None, &[]);
    let mut offer = job_offer();
    req.sign_offer(&mut offer, &fx);
    let (_caps, outcome) = softfig_net::run_job(&mut session, &offer, no_bundle).unwrap();
    assert_eq!(outcome, JobOutcome::Rejected(JobRejectReason::NotGranted));
}

#[test]
fn malformed_job_id_is_refused_and_never_wipes_jobs_dir() {
    // m2: an empty `job_id` made the job's scratch dir `jobs/` itself, so the
    // post-job cleanup wiped every other job's scratch. A short id is just as
    // malformed. Both are refused at intake, before any scratch dir exists.
    for job_id in [Vec::new(), vec![0x6d; 15]] {
        let req = Requester::new(60, 61);
        let fx = RunnerFixture::new([0x60; 16], NOW + softfig_net::RUNNER_MAX_LIFETIME_SECS);
        fx.grant(&req);
        fx.serve_one();
        let (mut session, _cert) = connect(&req, &fx, None, &[]);

        // Another job's scratch, which this offer must leave alone.
        let other = fx.root.jobs_dir().join("other-job");
        std::fs::create_dir_all(&other).unwrap();
        std::fs::write(other.join("keep"), "keep").unwrap();

        let snap = SnapshotFixture::new([60u8; 32]);
        let mut offer = snap.offer();
        offer.job_id = job_id.clone();
        req.sign_offer(&mut offer, &fx);
        let res = softfig_net::run_job(&mut session, &offer, |haves| snap.make_bundle(haves));

        assert!(
            other.join("keep").exists(),
            "a {}-byte job_id wiped jobs/",
            job_id.len()
        );
        assert!(res.is_err(), "a {}-byte job_id was accepted", job_id.len());
        let names: Vec<_> = std::fs::read_dir(fx.root.jobs_dir())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(
            names,
            ["other-job"],
            "a refused offer creates no scratch dir"
        );
    }
}

#[test]
fn offer_signed_by_wrong_key_is_refused() {
    let req = Requester::new(7, 8);
    let fx = RunnerFixture::new([0xDD; 16], NOW + softfig_net::RUNNER_MAX_LIFETIME_SECS);
    fx.grant(&req);
    fx.serve_one();

    let (mut session, _cert) = connect(&req, &fx, None, &[]);
    let mut offer = job_offer();
    let other = SigningKey::from_bytes(&[0x99; 32]);
    offer.runner_serial = fx.cert.serial.to_vec();
    offer.signature = other.sign(&offer_signing_bytes(&offer)).to_bytes().to_vec();
    let (_caps, outcome) = softfig_net::run_job(&mut session, &offer, no_bundle).unwrap();
    assert_eq!(outcome, JobOutcome::Rejected(JobRejectReason::NotGranted));
}

#[test]
fn expired_certificate_is_refused() {
    let req = Requester::new(9, 10);
    let fx = RunnerFixture::new([0xEE; 16], NOW - 1); // already expired
    fx.grant(&req);
    fx.serve_one();

    let stream = testing::connect_within(fx.addr(), "runner");
    let err =
        softfig_net::connect_runner(stream, &req.local(), &fx.ring_identity(), None, &[], NOW)
            .err()
            .expect("connect must fail");
    assert!(
        matches!(err, softfig_net::NetError::RunnerCert(_)),
        "expected a RunnerCert error for an expired certificate, got {err:?}"
    );
}

#[test]
fn revoked_serial_is_refused() {
    let req = Requester::new(11, 12);
    let fx = RunnerFixture::new([0xFF; 16], NOW + softfig_net::RUNNER_MAX_LIFETIME_SECS);
    fx.grant(&req);
    fx.serve_one();

    let stream = testing::connect_within(fx.addr(), "runner");
    let err = softfig_net::connect_runner(
        stream,
        &req.local(),
        &fx.ring_identity(),
        None,
        &[fx.cert.serial],
        NOW,
    )
    .err()
    .expect("connect must fail");
    assert!(
        matches!(err, softfig_net::NetError::RunnerCert(_)),
        "expected a RunnerCert error for a revoked serial, got {err:?}"
    );
}

/// A job whose tree pins a toolchain channel the runner does not have installed
/// is rejected with `toolchain-missing` (spec §7.2) — over the wire, before any
/// sandbox runs, so this needs no bwrap/cargo/network, only git (snapshot +
/// materialize). The offer's toolchain *kind* is still "rust", which the runner
/// serves; the pinned *channel* ("1.85.0") is what it lacks (M13).
#[test]
fn toolchain_missing_is_rejected_over_the_wire() {
    let req = Requester::new(30, 31);
    let fx = RunnerFixture::new([0x30; 16], NOW + softfig_net::RUNNER_MAX_LIFETIME_SECS);
    fx.grant(&req);
    fx.serve_one();

    let (mut session, _cert) = connect(&req, &fx, None, &[]);

    let snap = SnapshotFixture::with_toolchain([30u8; 32], "1.85.0");
    let mut offer = snap.offer();
    req.sign_offer(&mut offer, &fx);

    let (_caps, outcome) =
        softfig_net::run_job(&mut session, &offer, |haves| snap.make_bundle(haves)).unwrap();
    assert_eq!(
        outcome,
        JobOutcome::Rejected(JobRejectReason::ToolchainMissing)
    );
}

/// The slice-006 chunk-1 "done when": a loopback job runs fetch → build →
/// collect in real sandboxes and returns a real (non-stub) `JobResult` — the
/// run step's real exit code, with the attestation still empty (signing is
/// chunk 2). Skips loudly when the sandbox stack is unavailable.
#[test]
fn loopback_job_runs_fetch_build_collect_over_the_wire() {
    if sandbox_skip() {
        return;
    }

    let req = Requester::new(40, 41);
    let fx = RunnerFixture::new([0x40; 16], NOW + softfig_net::RUNNER_MAX_LIFETIME_SECS);
    // Point the runner's rustup home at the build host's real toolchains
    // (production installs them into the state root with `runner toolchain
    // add`; bwrap resolves the symlink when it binds `/opt/toolchain`).
    std::os::unix::fs::symlink("/home/ukv/.rustup", fx.root.rustup_home()).unwrap();
    fx.grant(&req);
    fx.serve_one();

    let (mut session, cert) = connect(&req, &fx, None, &[]);

    let snap = CargoSnapshotFixture::new([40u8; 32]);
    let mut offer = snap.offer();
    req.sign_offer(&mut offer, &fx);

    let (_caps, outcome) =
        softfig_net::run_job(&mut session, &offer, |haves| snap.make_bundle(haves)).unwrap();
    let result = match outcome {
        JobOutcome::Accepted(r) => r,
        other => panic!("expected Accepted, got {other:?}"),
    };
    assert_eq!(
        result.exit_code, 0,
        "the offline build must succeed over the wire"
    );
    let signed = softfig_runnerd::SignedAttestation::from_bytes(&result.attestation).unwrap();
    assert!(signed.verify(&cert.runner_attest_pubkey));
}

/// `true` when `systemd-run --user` can't run a unit, after a loud skip.
fn systemd_skip() -> bool {
    let ok = Command::new("systemd-run")
        .args(["--user", "--wait", "true"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !ok {
        return loud_skip(
            "systemd-run --user unavailable; cannot run the transient-unit loopback test",
        );
    }
    false
}

/// The slice-006 chunk-2 "done when": a loopback job runs fetch → run → collect
/// **inside a `systemd-run --user` transient unit** (the real `serve_source`
/// path — spec §7.1 layer 2), with a no-manifest tree and an empty command so
/// the sequence needs no bwrap/cargo/network yet still exercises the unit +
/// spec/report round-trip. Skips loudly when systemd-run is unavailable.
#[test]
fn loopback_job_runs_in_a_transient_unit() {
    if systemd_skip() {
        return;
    }

    let req = Requester::new(42, 43);
    let shm_root = std::path::PathBuf::from("/dev/shm")
        .join(format!("softfig-wire-unit-{}", std::process::id()));
    std::fs::create_dir_all(&shm_root).unwrap();
    let fx = RunnerFixture::new_transient_unit(
        shm_root.clone(),
        [0x42; 16],
        NOW + softfig_net::RUNNER_MAX_LIFETIME_SECS,
    );
    fx.grant(&req);
    fx.serve_one();

    let (mut session, cert) = connect(&req, &fx, None, &[]);

    // A no-manifest tree + empty command: the executor runs fetch(skip) →
    // run(skip) → collect(skip) entirely inside the transient unit.
    let snap = SnapshotFixture::new([42u8; 32]);
    let mut offer = snap.offer();
    req.sign_offer(&mut offer, &fx);

    let (_caps, outcome) =
        softfig_net::run_job(&mut session, &offer, |haves| snap.make_bundle(haves)).unwrap();
    let result = match outcome {
        JobOutcome::Accepted(r) => r,
        other => panic!("expected Accepted, got {other:?}"),
    };
    assert_eq!(
        result.exit_code, 0,
        "the empty job must run inside the unit and exit 0"
    );
    let signed = softfig_runnerd::SignedAttestation::from_bytes(&result.attestation).unwrap();
    assert!(signed.verify(&cert.runner_attest_pubkey));

    let _ = std::fs::remove_dir_all(&shm_root);
}

/// A job is rejected with `on-battery` when the runner is on battery and
/// `[serve] on_battery = "refuse"` (spec §6 step 1) — over the wire, before any
/// source transfer. The power check reads the fixture's sysfs dir (Mains
/// offline, Battery present), so this needs no real battery.
#[test]
fn battery_refused_over_the_wire() {
    let req = Requester::new(44, 45);
    let mut fx = RunnerFixture::new([0x44; 16], NOW + softfig_net::RUNNER_MAX_LIFETIME_SECS);

    // A fixture power_supply tree that reports "on battery".
    let ps = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(ps.path().join("AC0")).unwrap();
    std::fs::write(ps.path().join("AC0/type"), "Mains").unwrap();
    std::fs::write(ps.path().join("AC0/online"), "0").unwrap();
    std::fs::create_dir_all(ps.path().join("BAT0")).unwrap();
    std::fs::write(ps.path().join("BAT0/type"), "Battery").unwrap();

    // Refuse on battery + point the check at the fixture.
    let mut serve = ServeConfig::load(&fx.root.serve_toml()).unwrap();
    serve.on_battery = "refuse".into();
    serve.save(&fx.root.serve_toml()).unwrap();
    Arc::get_mut(&mut fx.server)
        .unwrap()
        .set_power_supply_path(ps.path().to_path_buf());

    fx.grant(&req);
    fx.serve_one();

    let (mut session, _cert) = connect(&req, &fx, None, &[]);
    let snap = SnapshotFixture::new([44u8; 32]);
    let mut offer = snap.offer();
    req.sign_offer(&mut offer, &fx);

    let (_caps, outcome) = softfig_net::run_job(&mut session, &offer, no_bundle).unwrap();
    assert_eq!(outcome, JobOutcome::Rejected(JobRejectReason::OnBattery));
}

/// The slice-006 chunk-3 "done when": a loopback job (a no-manifest tree with a
/// command that emits both stdout and stderr) streams its logs live as
/// `JobLog` frames and returns a signed attestation whose signature verifies
/// against the cached certificate's attest key, while a tampered attestation is
/// rejected. Runs in `Direct` mode (the executor in-process), where log
/// streaming is live. Skips loudly when the sandbox stack is unavailable.
#[test]
fn loopback_job_streams_logs_and_returns_verified_attestation() {
    if sandbox_skip() {
        return;
    }

    let req = Requester::new(50, 51);
    let fx = RunnerFixture::new([0x50; 16], NOW + softfig_net::RUNNER_MAX_LIFETIME_SECS);
    fx.grant(&req);
    fx.serve_one();

    let (mut session, cert) = connect(&req, &fx, None, &[]);

    let snap = SnapshotFixture::new([50u8; 32]);
    let mut offer = snap.offer();
    // A command that emits a distinct line to each stream: proves stdout (0)
    // and stderr (1) are both streamed, and that the run step's output — not
    // the fetch step's — is what flows back.
    offer.cmd = vec![
        "sh".into(),
        "-c".into(),
        "echo HELLO_STDOUT; echo HELLO_STDERR >&2".into(),
    ];
    req.sign_offer(&mut offer, &fx);

    let (_caps, outcome, logs, _events) =
        run_job_collecting(&mut session, &offer, |haves| snap.make_bundle(haves)).unwrap();
    let result = match outcome {
        JobOutcome::Accepted(r) => r,
        other => panic!("expected Accepted, got {other:?}"),
    };
    assert_eq!(result.exit_code, 0, "the echo job must exit 0");

    // Both streams arrived, in order, via JobLog frames.
    let stdout: String = logs
        .iter()
        .filter(|l| l.stream == 0)
        .flat_map(|l| l.bytes.iter().copied())
        .map(char::from)
        .collect();
    let stderr: String = logs
        .iter()
        .filter(|l| l.stream == 1)
        .flat_map(|l| l.bytes.iter().copied())
        .map(char::from)
        .collect();
    assert!(
        stdout.contains("HELLO_STDOUT"),
        "stdout streamed: {stdout:?}"
    );
    assert!(
        stderr.contains("HELLO_STDERR"),
        "stderr streamed: {stderr:?}"
    );

    // The attestation verifies against the cached certificate's attest key.
    let signed = softfig_runnerd::SignedAttestation::from_bytes(&result.attestation).unwrap();
    assert!(signed.verify(&cert.runner_attest_pubkey));
    // Its source/cmd/exit fields reflect what was offered and run.
    assert_eq!(signed.attestation.job_id, hex::encode(&offer.job_id));
    assert_eq!(signed.attestation.cmd, offer.cmd);
    assert_eq!(signed.attestation.exit.code, Some(0));
    // The log hash in the attestation matches the streamed bytes' BLAKE3.
    let mut combined: Vec<u8> = Vec::new();
    for l in &logs {
        combined.extend_from_slice(&l.bytes);
    }
    assert_eq!(
        signed.attestation.log_blake3,
        hex::encode(*blake3::hash(&combined).as_bytes()),
        "attestation log_blake3 must be the BLAKE3 of the streamed log"
    );

    // A tampered attestation is rejected: flip the exit code and re-verify.
    let mut tampered = signed.clone();
    tampered.attestation.exit = softfig_runnerd::ExitInfo::code(99);
    let tampered_bytes = tampered.to_bytes().unwrap();
    let tampered = softfig_runnerd::SignedAttestation::from_bytes(&tampered_bytes).unwrap();
    assert!(!tampered.verify(&cert.runner_attest_pubkey));
}

/// Copy the sandbox helper binaries into `dir`, beside the staged runnerd, so
/// the transient unit's `--run-job` payload (which resolves them via
/// `next_to_runnerd`) can reach them when it runs a bwrap step.
fn stage_sandbox_bins(dir: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let bins = sandbox_bins();
    for (src, name) in [
        (bins.init, "softfig-sandbox-init"),
        (bins.forwarder, "softfig-sandbox-forward"),
        (bins.collect, "softfig-sandbox-collect"),
    ] {
        let dst = dir.join(name);
        std::fs::copy(&src, &dst).unwrap();
        let mut perms = std::fs::metadata(&dst).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&dst, perms).unwrap();
    }
}

/// The slice-006 chunk-4 "done when": a loopback job is cancelled mid-run and
/// leaves no stray pid in its cgroup. A no-manifest tree with a long `sleep`
/// runs inside a `systemd-run --user` unit; a second connection sends
/// `JobCancel`, which stops the unit. Skips loudly when systemd-run/bwrap are
/// unavailable.
#[test]
fn loopback_job_can_be_cancelled_mid_run() {
    if systemd_skip() {
        return;
    }
    if sandbox_skip() {
        return;
    }

    let req = Requester::new(60, 61);
    let shm_root = std::path::PathBuf::from("/dev/shm")
        .join(format!("softfig-wire-cancel-{}", std::process::id()));
    std::fs::create_dir_all(&shm_root).unwrap();
    let fx = RunnerFixture::new_transient_unit(
        shm_root.clone(),
        [0x60; 16],
        NOW + softfig_net::RUNNER_MAX_LIFETIME_SECS,
    );
    // Stage the sandbox helpers beside the staged runnerd so the payload can run
    // the (bwrap) run step.
    stage_sandbox_bins(&shm_root);
    fx.grant(&req);
    fx.serve_one(); // the job connection
    fx.serve_one(); // the cancel connection

    let snap = SnapshotFixture::new([60u8; 32]);
    let mut offer = snap.offer();
    offer.cmd = vec!["sh".into(), "-c".into(), "sleep 30".into()];
    req.sign_offer(&mut offer, &fx);
    let job_id = offer.job_id.clone();

    let (mut job_session, _cert) = connect(&req, &fx, None, &[]);
    let offer2 = offer.clone();
    let job_handle = std::thread::spawn(move || {
        run_job_collecting(&mut job_session, &offer2, |haves| snap.make_bundle(haves))
    });

    // Wait for the transient unit to be running before cancelling.
    let unit =
        softfig_runnerd::unit_name(&softfig_runnerd::JobKey::new(req.device_id, &job_id).unwrap());
    let mut saw_active = false;
    for _ in 0..150 {
        let out = Command::new("systemctl")
            .args(["--user", "show", &unit, "--property=ActiveState"])
            .output();
        if let Ok(o) = out {
            let t = String::from_utf8_lossy(&o.stdout).to_string();
            if t.contains("ActiveState=active") {
                saw_active = true;
                break;
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    assert!(
        saw_active,
        "the job's transient unit should be active before cancel"
    );

    // Cancel over a second connection.
    let (mut cancel_session, _c) = connect(&req, &fx, None, &[]);
    match cancel_session.recv_frame().unwrap().kind {
        Some(frame::Kind::RunnerCaps(_)) => {}
        other => panic!("expected RunnerCaps, got {other:?}"),
    }
    cancel_session
        .send_frame(&Frame::job_cancel(JobCancel {
            job_id: job_id.clone(),
        }))
        .unwrap();
    let ev = match cancel_session.recv_frame().unwrap().kind {
        Some(frame::Kind::JobEvent(e)) => e,
        other => panic!("expected JobEvent, got {other:?}"),
    };
    assert_eq!(
        ev.state,
        JobState::Cancelled as u32,
        "cancel must report cancelled"
    );

    // The job thread's run returns the (cancelled) result.
    let (_caps, outcome, _logs, _events) = job_handle.join().unwrap().unwrap();
    let result = match outcome {
        JobOutcome::Accepted(r) => r,
        other => panic!("expected Accepted, got {other:?}"),
    };
    assert_eq!(
        result.exit_code,
        softfig_runnerd::CANCELLED_EXIT,
        "a cancelled job reports the cancelled exit code"
    );

    // No stray pids: the unit is gone and its cgroup is empty.
    let out = Command::new("systemctl")
        .args([
            "--user",
            "show",
            &unit,
            "--property=ActiveState",
            "--property=TasksCurrent",
        ])
        .output()
        .unwrap();
    let t = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(
        t.contains("ActiveState=inactive") || t.contains("ActiveState=failed"),
        "the unit must be stopped after cancel: {t}"
    );
    // No stray pids: the cgroup is empty (TasksCurrent=0) or already torn down
    // (property not set) — never a positive count.
    assert!(
        t.contains("TasksCurrent=0") || t.contains("TasksCurrent=[not set]"),
        "no stray pids may remain in the cgroup after cancel: {t}"
    );

    let _ = std::fs::remove_dir_all(&shm_root);
}

/// M13: the offer's `time_max` is the job unit's run-time cap, below the
/// runner's own.
#[test]
fn a_job_is_stopped_at_the_time_max_its_offer_asked_for() {
    if systemd_skip() {
        return;
    }
    if sandbox_skip() {
        return;
    }
    let req = Requester::new(0x88, 0x89);
    let shm_root =
        PathBuf::from("/dev/shm").join(format!("softfig-wire-timemax-{}", std::process::id()));
    std::fs::create_dir_all(&shm_root).unwrap();
    let fx = RunnerFixture::new_transient_unit(
        shm_root.clone(),
        [0x88; 16],
        NOW + softfig_net::RUNNER_MAX_LIFETIME_SECS,
    );
    stage_sandbox_bins(&shm_root);
    fx.grant(&req);
    fx.serve_one();

    let snap = SnapshotFixture::new([0x88; 32]);
    let mut offer = snap.offer();
    offer.cmd = vec!["sh".into(), "-c".into(), "sleep 25".into()];
    offer.time_max = "3s".into();
    req.sign_offer(&mut offer, &fx);
    let (mut session, _cert) = connect(&req, &fx, None, &[]);
    let started = Instant::now();
    let (_caps, outcome, _logs, _events) =
        run_job_collecting(&mut session, &offer, |haves| snap.make_bundle(haves)).unwrap();
    let took = started.elapsed();
    let _ = std::fs::remove_dir_all(&shm_root);
    match outcome {
        JobOutcome::Accepted(r) => assert_ne!(r.exit_code, 0, "the job was cut short"),
        other => panic!("expected Accepted, got {other:?}"),
    }
    assert!(
        took < Duration::from_secs(20),
        "the 3 s request was not applied: {took:?}"
    );
}

/// The slice-006 chunk-4 "done when": a finished job can be re-attached from a
/// `from_seq`, replaying exactly the retained tail (seq >= from_seq) and the
/// stored result. Direct mode (in-process executor) keeps the job in the table.
#[test]
fn loopback_job_can_be_reattached_from_a_seq() {
    if sandbox_skip() {
        return;
    }

    let req = Requester::new(52, 53);
    let fx = RunnerFixture::new([0x52; 16], NOW + softfig_net::RUNNER_MAX_LIFETIME_SECS);
    fx.grant(&req);

    // Connection 1: run the job and collect its logs.
    fx.serve_one();
    let (mut session, _cert) = connect(&req, &fx, None, &[]);
    let snap = SnapshotFixture::new([52u8; 32]);
    let mut offer = snap.offer();
    offer.cmd = vec![
        "sh".into(),
        "-c".into(),
        "echo AAA; sleep 0.3; echo BBB; sleep 0.3; echo CCC".into(),
    ];
    req.sign_offer(&mut offer, &fx);
    let (_caps, outcome, logs, _events) =
        run_job_collecting(&mut session, &offer, |haves| snap.make_bundle(haves)).unwrap();
    let result = match outcome {
        JobOutcome::Accepted(r) => r,
        other => panic!("expected Accepted, got {other:?}"),
    };
    assert_eq!(result.exit_code, 0, "the echo job must exit 0");
    drop(session);

    let stdout_seqs: Vec<u64> = logs
        .iter()
        .filter(|l| l.stream == 0)
        .map(|l| l.seq)
        .collect();
    assert!(
        stdout_seqs.len() >= 2,
        "expected multiple stdout chunks, got seqs {stdout_seqs:?}"
    );

    // Connection 2: attach from seq 1.
    fx.serve_one();
    let (mut session2, _cert2) = connect(&req, &fx, None, &[]);
    match session2.recv_frame().unwrap().kind {
        Some(frame::Kind::RunnerCaps(_)) => {}
        other => panic!("expected RunnerCaps, got {other:?}"),
    }
    session2
        .send_frame(&Frame::job_attach(JobAttach {
            job_id: offer.job_id.clone(),
            from_seq: 1,
        }))
        .unwrap();
    let mut replayed: Vec<JobLog> = Vec::new();
    let result2 = loop {
        match session2.recv_frame().unwrap().kind {
            Some(frame::Kind::JobLog(l)) => replayed.push(l),
            Some(frame::Kind::JobResult(r)) => break r,
            other => panic!("expected JobLog/JobResult, got {other:?}"),
        }
    };
    assert_eq!(result2.job_id, offer.job_id);
    assert_eq!(
        result2.attestation, result.attestation,
        "attach must re-deliver the same signed attestation"
    );

    // Replayed chunks all carry seq >= 1, and their bytes match the original tail.
    assert!(
        replayed.iter().all(|l| l.seq >= 1),
        "from_seq=1 must not replay seq 0"
    );
    let replayed_stdout: String = replayed
        .iter()
        .filter(|l| l.stream == 0)
        .flat_map(|l| l.bytes.iter().copied())
        .map(char::from)
        .collect();
    let original_tail: String = logs
        .iter()
        .filter(|l| l.stream == 0 && l.seq >= 1)
        .flat_map(|l| l.bytes.iter().copied())
        .map(char::from)
        .collect();
    assert_eq!(
        replayed_stdout, original_tail,
        "attach replays exactly the seq>=1 tail"
    );
    assert!(
        replayed_stdout.contains("BBB") && replayed_stdout.contains("CCC"),
        "the replayed tail carries the later chunks: {replayed_stdout:?}"
    );
}

/// The slice-006 chunk-4 "done when": every job leaves a `jobs.ndjson` row whose
/// `attestation_hash` matches the returned attestation's digest (spec §6 step 9).
#[test]
fn loopback_job_leaves_a_jobs_ndjson_row() {
    if sandbox_skip() {
        return;
    }

    let req = Requester::new(54, 55);
    let fx = RunnerFixture::new([0x54; 16], NOW + softfig_net::RUNNER_MAX_LIFETIME_SECS);
    fx.grant(&req);
    fx.serve_one();

    let (mut session, _cert) = connect(&req, &fx, None, &[]);
    let snap = SnapshotFixture::new([54u8; 32]);
    let mut offer = snap.offer();
    offer.cmd = vec!["sh".into(), "-c".into(), "echo NDJSON_TEST".into()];
    req.sign_offer(&mut offer, &fx);
    let (_caps, outcome, _logs, _events) =
        run_job_collecting(&mut session, &offer, |haves| snap.make_bundle(haves)).unwrap();
    let result = match outcome {
        JobOutcome::Accepted(r) => r,
        other => panic!("expected Accepted, got {other:?}"),
    };
    let signed = softfig_runnerd::SignedAttestation::from_bytes(&result.attestation).unwrap();
    let expected_hash = hex::encode(signed.attestation.hash().unwrap());

    let text = std::fs::read_to_string(fx.root.log_dir().join("jobs.ndjson")).unwrap();
    let mut found = None;
    for line in text.lines() {
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        if v["job_id"] == serde_json::Value::String(hex::encode(&offer.job_id)) {
            found = Some(v);
        }
    }
    let row = found.expect("the job must leave a jobs.ndjson row");
    assert_eq!(
        row["attestation_hash"], expected_hash,
        "attestation_hash must match the returned attestation"
    );
    assert_eq!(row["where_route"], "lan");
    assert_eq!(row["cache_mode"], "shared");
    assert_eq!(row["exit"]["code"], 0);
}

/// M6: a job that ran and then failed (its collect step errored after the run)
/// still leaves a `jobs.ndjson` row, with a `lost` exit (spec §6 step 9 — a row
/// for every job that ran, failures after the run included).
#[test]
fn a_job_that_ran_then_failed_still_leaves_an_ndjson_row() {
    if sandbox_skip() {
        return;
    }

    let req = Requester::new(56, 57);
    let fx = RunnerFixture::new([0x56; 16], NOW + softfig_net::RUNNER_MAX_LIFETIME_SECS);
    fx.grant(&req);
    fx.serve_one();

    let (mut session, _cert) = connect(&req, &fx, None, &[]);
    let snap = SnapshotFixture::new([56u8; 32]);
    let mut offer = snap.offer();
    offer.cmd = vec!["sh".into(), "-c".into(), "echo RAN_THEN_FAILED".into()];
    // An invalid glob makes the collect step (which runs after the command)
    // fail, so the job ran and was then lost.
    offer.artifacts = vec!["[z-a]".into()];
    req.sign_offer(&mut offer, &fx);
    let err = run_job_collecting(&mut session, &offer, |haves| snap.make_bundle(haves))
        .expect_err("the collect failure must read as a lost job");
    assert!(
        matches!(&err, softfig_net::NetError::RunnerLost(_)),
        "a collect failure is a lost job, never a fallback: {err:?}"
    );

    // The durable log still records the job that ran (spec §6 step 9).
    let text = std::fs::read_to_string(fx.root.log_dir().join("jobs.ndjson")).unwrap();
    let row: serde_json::Value = text
        .lines()
        .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
        .find(|v| v["job_id"] == serde_json::Value::String(hex::encode(&offer.job_id)))
        .expect("a job that ran and failed must still leave a jobs.ndjson row");
    assert_eq!(row["exit"]["reason"], "lost");
    assert_eq!(
        row["attestation_hash"], "",
        "no attestation was built for a lost job"
    );
}

// --- M7 / M9: bounded waits, heartbeats, attach terminal state --------------

/// A fake runner on a fresh port: it completes the real handshake, sends caps,
/// reads the offer, and hands the session to `then` — so a test can model a
/// runner that goes quiet at an exact point.
fn fake_runner(
    fx: &RunnerFixture,
    then: impl FnOnce(softfig_net::NoiseSession<TcpStream>, softfig_net::proto::JobOffer)
    + Send
    + 'static,
) -> String {
    let keys = RunnerKeys::load(&fx.root.keys_dir()).unwrap();
    let cert = fx.cert.clone();
    let cert_sig = fx.signer.sign(&cert.signing_message()).to_vec();
    let secret = *keys.transport_secret();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        let stream = testing::accept_within(&listener, "fake runner");
        let handshake = softfig_net::proto::RunnerHandshake {
            cert: Some(softfig_net::proto::RunnerCert {
                device_id: cert.device_id.to_vec(),
                runner_transport_pubkey: cert.runner_transport_pubkey.to_vec(),
                runner_attest_pubkey: cert.runner_attest_pubkey.to_vec(),
                serial: cert.serial.to_vec(),
                issued_at: cert.issued_at,
                expires_at: cert.expires_at,
            }),
            signature: cert_sig,
            revocations: Vec::new(),
        };
        let mut session = softfig_net::runner_responder(stream, &secret, &handshake).unwrap();
        session
            .send_frame(&Frame::runner_caps(
                softfig_net::proto::RunnerCaps::default(),
            ))
            .unwrap();
        let offer = match session.recv_frame().unwrap().kind {
            Some(frame::Kind::JobOffer(o)) => o,
            other => panic!("expected JobOffer, got {other:?}"),
        };
        then(session, offer);
    });
    addr
}

/// What a lying runner changes before it signs and sends its result.
struct Forge {
    attestation: softfig_runnerd::JobAttestation,
    exit_code: i32,
    flip_signature: bool,
}

/// A fake runner that accepts, swallows the source bundle, and returns a
/// `JobResult` whose attestation describes the offer faithfully (signed by the
/// fixture's real attest key) after `forge` has had its way with it.
fn attesting_fake_runner(
    fx: &RunnerFixture,
    requester: [u8; 32],
    forge: impl FnOnce(&mut Forge) + Send + 'static,
) -> String {
    let keys = RunnerKeys::load(&fx.root.keys_dir()).unwrap();
    let cert = fx.cert.clone();
    fake_runner(fx, move |mut session, offer| {
        session
            .send_frame(&Frame::job_accept(softfig_net::proto::JobAccept {
                job_id: offer.job_id.clone(),
                queue_pos: 0,
            }))
            .unwrap();
        session
            .send_frame(&Frame::source_have(softfig_net::proto::SourceHave {
                repo_key: offer.repo_key.clone(),
                tips: vec![],
                recent_commits: vec![],
            }))
            .unwrap();
        loop {
            match session.recv_frame().unwrap().kind {
                Some(frame::Kind::SourceChunk(c)) if c.last => break,
                Some(frame::Kind::SourceChunk(_)) => {}
                other => panic!("expected SourceChunk, got {other:?}"),
            }
        }
        let source = softfig_source::SourceId::decode(&offer.source_id).unwrap();
        let mut env: Vec<_> = offer
            .env
            .iter()
            .map(|e| softfig_runnerd::EnvBinding {
                name: e.name.clone(),
                value: e.value.clone(),
            })
            .collect();
        env.sort_unstable_by(|a, b| a.name.cmp(&b.name));
        let attestation = softfig_runnerd::JobAttestation {
            job_id: hex::encode(&offer.job_id),
            requester_device: hex::encode(requester),
            runner_device: hex::encode(cert.device_id),
            runner_cert_serial: hex::encode(cert.serial),
            source: softfig_runnerd::SourceRef {
                format: source.format.as_str().to_string(),
                root: source.hex(),
                commit: hex::encode(&offer.snapshot_commit),
            },
            repo_key: hex::encode(&offer.repo_key),
            profile: offer.profile.clone(),
            cmd: offer.cmd.clone(),
            env,
            network: offer.network.clone(),
            cache: offer.cache.clone(),
            toolchain: Default::default(),
            sandbox_policy: None,
            exit: softfig_runnerd::ExitInfo::code(0),
            started_at: NOW,
            finished_at: NOW + 1,
            artifacts: vec![],
            // This runner streams no log.
            log_blake3: blake3::hash(b"").to_hex().to_string(),
        };
        let mut forged = Forge {
            attestation,
            exit_code: 0,
            flip_signature: false,
        };
        forge(&mut forged);
        let mut sig = forged.attestation.sign(keys.attest_signing()).unwrap();
        if forged.flip_signature {
            sig[0] ^= 1;
        }
        let signed = softfig_runnerd::SignedAttestation {
            attestation: forged.attestation,
            signature: hex::encode(sig),
        };
        session
            .send_frame(&Frame::job_result(softfig_net::proto::JobResult {
                job_id: offer.job_id,
                exit_code: forged.exit_code,
                attestation: signed.to_bytes().unwrap(),
            }))
            .unwrap();
    })
}

/// Run `run_remote` against [`attesting_fake_runner`] and return its result.
fn run_against_forged(
    seed: u8,
    forge: impl FnOnce(&mut Forge) + Send + 'static,
) -> Result<JobOutcome, RunFailure> {
    let req = Requester::new(seed, seed + 1);
    let fx = RunnerFixture::new([seed; 16], NOW + softfig_net::RUNNER_MAX_LIFETIME_SECS);
    let addr = attesting_fake_runner(&fx, req.device_id, forge);
    let snap = SnapshotFixture::new([seed; 32]);
    let mut offer = snap.offer();
    run_remote(
        &req.local(),
        &fx.ring_identity(),
        &Target::new(&addr, Timeouts::default()),
        &mut RunnerCache::default(),
        &mut offer,
        |o| Ok(req.sign_bytes(o)),
        |haves| snap.make_bundle(haves),
        NOW,
    )
}

/// M2: a faithful, correctly signed attestation is accepted (the control for
/// the three refusals below).
#[test]
fn a_faithful_attestation_is_accepted() {
    match run_against_forged(120, |_| {}) {
        Ok(JobOutcome::Accepted(r)) => assert_eq!(r.exit_code, 0),
        other => panic!("expected Accepted, got {other:?}"),
    }
}

/// M2: a correctly signed attestation for another requester, or for a log other
/// than the one streamed, is refused.
#[test]
fn an_attestation_for_another_requester_or_log_is_refused() {
    type Case = (u8, fn(&mut Forge), &'static str);
    let cases: [Case; 2] = [
        (
            126,
            |f| f.attestation.requester_device = "aa".repeat(32),
            "different requester",
        ),
        (
            128,
            |f| f.attestation.log_blake3 = "00".repeat(32),
            "log received",
        ),
    ];
    for (seed, forge, want) in cases {
        match run_against_forged(seed, forge).unwrap_err() {
            RunFailure::Attestation(d) => assert!(d.contains(want), "{d}"),
            other => panic!("got {other:?}"),
        }
    }
}

/// M2: an attestation whose signature does not verify under the cert's attest
/// key is refused, and is not a fallback trigger.
#[test]
fn a_tampered_attestation_signature_is_refused() {
    let err = run_against_forged(122, |f| f.flip_signature = true).unwrap_err();
    assert!(matches!(err, RunFailure::Attestation(_)), "got {err:?}");
    assert!(!softfig_net::is_fallback_trigger(&err));
    assert!(
        err.reason().starts_with("attestation invalid"),
        "{}",
        err.reason()
    );
}

/// M2: a correctly signed attestation for a different command than the one
/// offered is refused.
#[test]
fn an_attestation_for_a_different_command_is_refused() {
    let err = run_against_forged(124, |f| f.attestation.cmd = vec!["true".into()]).unwrap_err();
    match err {
        RunFailure::Attestation(d) => assert!(d.contains("cmd"), "{d}"),
        other => panic!("got {other:?}"),
    }
}

/// M2: the exit code comes from the attestation; an unsigned `JobResult` code
/// that disagrees with it is refused.
#[test]
fn an_exit_code_that_disagrees_with_the_attestation_is_refused() {
    let err = run_against_forged(126, |f| f.exit_code = 7).unwrap_err();
    assert!(matches!(err, RunFailure::Attestation(_)), "got {err:?}");
}

fn short_read(read_ms: u64) -> Timeouts {
    Timeouts {
        read: Duration::from_millis(read_ms),
        ..Timeouts::default()
    }
}

/// M9: a job that ended after the accept but with no result (here: the
/// toolchain is missing) stores its terminal outcome, so a later attach is
/// answered with it instead of `Lost "no such job"`.
#[test]
fn attach_after_a_post_accept_failure_gets_the_stored_terminal() {
    let req = Requester::new(66, 67);
    let fx = RunnerFixture::new([0x66; 16], NOW + softfig_net::RUNNER_MAX_LIFETIME_SECS);
    fx.grant(&req);

    fx.serve_one();
    let (mut session, _cert) = connect(&req, &fx, None, &[]);
    let snap = SnapshotFixture::with_toolchain([66u8; 32], "1.85.0");
    let mut offer = snap.offer();
    req.sign_offer(&mut offer, &fx);
    let (_caps, outcome) =
        softfig_net::run_job(&mut session, &offer, |haves| snap.make_bundle(haves)).unwrap();
    assert_eq!(
        outcome,
        JobOutcome::Rejected(JobRejectReason::ToolchainMissing)
    );
    drop(session);

    fx.serve_one();
    let (mut session2, _cert2) = connect(&req, &fx, None, &[]);
    match session2.recv_frame().unwrap().kind {
        Some(frame::Kind::RunnerCaps(_)) => {}
        other => panic!("expected RunnerCaps, got {other:?}"),
    }
    session2
        .send_frame(&Frame::job_attach(JobAttach {
            job_id: offer.job_id.clone(),
            from_seq: 0,
        }))
        .unwrap();
    match session2.recv_frame().unwrap().kind {
        Some(frame::Kind::JobReject(r)) => {
            assert_eq!(r.reason, JobRejectReason::ToolchainMissing.to_u32());
        }
        other => panic!("expected the stored JobReject, got {other:?}"),
    }
}

/// M7: a runner that never answers the offer is "no runner" — a fallback
/// trigger — after the read deadline, not a hang.
#[test]
fn a_runner_silent_before_accept_reads_as_no_runner() {
    let req = Requester::new(68, 69);
    let fx = RunnerFixture::new([0x68; 16], NOW + softfig_net::RUNNER_MAX_LIFETIME_SECS);
    let addr = fake_runner(&fx, |session, _offer| {
        std::thread::sleep(Duration::from_secs(3));
        drop(session);
    });
    let snap = SnapshotFixture::new([68u8; 32]);
    let mut offer = snap.offer();
    let started = Instant::now();
    let err = run_remote(
        &req.local(),
        &fx.ring_identity(),
        &Target::new(&addr, short_read(300)),
        &mut RunnerCache::default(),
        &mut offer,
        |o| Ok(req.sign_bytes(o)),
        |haves| snap.make_bundle(haves),
        NOW,
    )
    .unwrap_err();
    assert_eq!(err, RunFailure::NoRunner);
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "took {:?}",
        started.elapsed()
    );
}

/// M7: a runner that accepted and then goes silent (no result, no heartbeat) is
/// `Lost` after the read deadline — never a fallback trigger, never a hang.
#[test]
fn a_runner_silent_after_accept_reads_as_lost() {
    let req = Requester::new(70, 71);
    let fx = RunnerFixture::new([0x70; 16], NOW + softfig_net::RUNNER_MAX_LIFETIME_SECS);
    let addr = fake_runner(&fx, |mut session, offer| {
        session
            .send_frame(&Frame::job_accept(softfig_net::proto::JobAccept {
                job_id: offer.job_id,
                queue_pos: 0,
            }))
            .unwrap();
        std::thread::sleep(Duration::from_secs(3));
        drop(session);
    });
    let snap = SnapshotFixture::new([70u8; 32]);
    let mut offer = snap.offer();
    let started = Instant::now();
    let err = run_remote(
        &req.local(),
        &fx.ring_identity(),
        &Target::new(&addr, short_read(300)),
        &mut RunnerCache::default(),
        &mut offer,
        |o| Ok(req.sign_bytes(o)),
        |haves| snap.make_bundle(haves),
        NOW,
    )
    .unwrap_err();
    assert!(matches!(err, RunFailure::Lost { .. }), "got {err:?}");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "took {:?}",
        started.elapsed()
    );
}

/// M7: the connect is bounded by `connect_timeout`. 192.0.2.1 (TEST-NET-1) is
/// either unroutable (refused at once) or a black hole (times out); both end as
/// `NoRunner` well inside the bound.
#[test]
fn a_blackholed_endpoint_is_no_runner_within_the_connect_timeout() {
    let req = Requester::new(72, 73);
    let snap = SnapshotFixture::new([72u8; 32]);
    let mut offer = snap.offer();
    let timeouts = Timeouts {
        connect: Duration::from_millis(300),
        ..Timeouts::default()
    };
    let started = Instant::now();
    let err = run_remote(
        &req.local(),
        &[0u8; 32],
        &Target::new("192.0.2.1:9", timeouts),
        &mut RunnerCache::default(),
        &mut offer,
        |o| Ok(req.sign_bytes(o)),
        no_bundle,
        NOW,
    )
    .unwrap_err();
    assert_eq!(err, RunFailure::NoRunner);
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "took {:?}",
        started.elapsed()
    );
}

/// M7: while a job is quiet the runner heartbeats. The requester's read
/// deadline (8 s) is shorter than the job (12 s), so the run only completes
/// if heartbeats arrive; it also drops them from the recorded events. (The
/// deadline must outlast the runner's silent source ingest, which is why it is
/// not shorter.)
#[test]
fn heartbeats_keep_a_quiet_job_alive_and_are_not_recorded() {
    if sandbox_skip() {
        return;
    }
    let req = Requester::new(74, 75);
    let fx = RunnerFixture::new_tweaked(
        [0x74; 16],
        NOW + softfig_net::RUNNER_MAX_LIFETIME_SECS,
        |s| {
            s.set_heartbeat_interval(Duration::from_millis(100));
        },
    );
    fx.grant(&req);
    fx.serve_one();
    let snap = SnapshotFixture::new([74u8; 32]);
    let mut offer = snap.offer();
    offer.cmd = vec!["sh".into(), "-c".into(), "sleep 12".into()];
    let (outcome, _logs, events) = softfig_net::run_remote_collecting(
        &req.local(),
        &fx.ring_identity(),
        &Target::new(&fx.addr(), short_read(8000)),
        &mut RunnerCache::default(),
        &mut offer,
        |o| Ok(req.sign_bytes(o)),
        |haves| snap.make_bundle(haves),
        NOW,
    )
    .unwrap();
    assert!(matches!(outcome, JobOutcome::Accepted(_)));
    assert!(
        events
            .iter()
            .all(|e| e.detail != softfig_net::HEARTBEAT_DETAIL),
        "heartbeats must not be recorded: {events:?}"
    );
}

/// M9: an attach to a job that is still running heartbeats, and notices the
/// client leaving — the runnerd thread ends while the job goes on.
#[test]
fn attach_heartbeats_and_ends_when_the_client_departs() {
    if sandbox_skip() {
        return;
    }
    let req = Requester::new(76, 77);
    let fx = RunnerFixture::new_tweaked(
        [0x76; 16],
        NOW + softfig_net::RUNNER_MAX_LIFETIME_SECS,
        |s| {
            s.set_heartbeat_interval(Duration::from_millis(100));
        },
    );
    fx.grant(&req);

    // Start a long job detached.
    fx.serve_one();
    let snap = SnapshotFixture::new([76u8; 32]);
    let mut offer = snap.offer();
    offer.cmd = vec!["sh".into(), "-c".into(), "sleep 6".into()];
    softfig_net::run_remote_start(
        &req.local(),
        &fx.ring_identity(),
        &Target::new(&fx.addr(), Timeouts::default()),
        &mut RunnerCache::default(),
        &mut offer,
        |o| Ok(req.sign_bytes(o)),
        |haves| snap.make_bundle(haves),
        NOW,
    )
    .unwrap();

    // Attach on a connection we can watch end. The job is registered at accept,
    // so an attach straight after the detached start finds it (m9) - no retry.
    let (session, done_rx) = {
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let server = Arc::clone(&fx.server);
        std::thread::spawn(move || {
            let stream = testing::accept_within(server.listener(), "runner");
            let _ = server.serve_connection(stream);
            let _ = done_tx.send(());
        });
        let (mut session, _cert) = connect(&req, &fx, None, &[]);
        match session.recv_frame().unwrap().kind {
            Some(frame::Kind::RunnerCaps(_)) => {}
            other => panic!("expected RunnerCaps, got {other:?}"),
        }
        session
            .send_frame(&Frame::job_attach(JobAttach {
                job_id: offer.job_id.clone(),
                from_seq: 0,
            }))
            .unwrap();
        match session.recv_frame().unwrap().kind {
            Some(frame::Kind::JobEvent(e)) if e.detail == softfig_net::HEARTBEAT_DETAIL => {
                assert_eq!(e.state, JobState::Running as u32);
            }
            Some(frame::Kind::JobLog(_)) => loop {
                match session.recv_frame().unwrap().kind {
                    Some(frame::Kind::JobEvent(e)) if e.detail == softfig_net::HEARTBEAT_DETAIL => {
                        assert_eq!(e.state, JobState::Running as u32);
                        break;
                    }
                    Some(frame::Kind::JobLog(_)) => {}
                    other => panic!("expected a heartbeat, got {other:?}"),
                }
            },
            other => {
                panic!("an attach right after the detached start must find the job, got {other:?}")
            }
        }
        (session, done_rx)
    };
    drop(session);
    done_rx
        .recv_timeout(Duration::from_secs(4))
        .expect("the attach thread must end once the client is gone, while the job still runs");
}

/// Send a `JobCancel` for `job_id` on a fresh connection and return the
/// runner's single reply frame.
fn cancel_over_new_connection(req: &Requester, fx: &RunnerFixture, job_id: &[u8]) -> Frame {
    fx.serve_one();
    let (mut session, _cert) = connect(req, fx, None, &[]);
    match session.recv_frame().unwrap().kind {
        Some(frame::Kind::RunnerCaps(_)) => {}
        other => panic!("expected RunnerCaps, got {other:?}"),
    }
    session
        .send_frame(&Frame::job_cancel(JobCancel {
            job_id: job_id.to_vec(),
        }))
        .unwrap();
    session.recv_frame().unwrap()
}

/// m9: the job is registered at accept, so a cancel that lands while the
/// requester is still sending the source finds it, and the job ends cancelled
/// without ever running (it used to answer "no such job" and then run).
#[test]
fn a_cancel_during_ingest_ends_the_job_cancelled_and_it_never_runs() {
    let req = Requester::new(86, 87);
    let fx = RunnerFixture::new([0x86; 16], NOW + softfig_net::RUNNER_MAX_LIFETIME_SECS);
    fx.grant(&req);

    fx.serve_one();
    let snap = SnapshotFixture::new([86u8; 32]);
    let mut offer = snap.offer();
    req.sign_offer(&mut offer, &fx);
    let (mut session, _cert) = connect(&req, &fx, None, &[]);
    match session.recv_frame().unwrap().kind {
        Some(frame::Kind::RunnerCaps(_)) => {}
        other => panic!("expected RunnerCaps, got {other:?}"),
    }
    session
        .send_frame(&Frame::job_offer(offer.clone()))
        .unwrap();
    match session.recv_frame().unwrap().kind {
        Some(frame::Kind::JobAccept(_)) => {}
        other => panic!("expected JobAccept, got {other:?}"),
    }
    match session.recv_frame().unwrap().kind {
        Some(frame::Kind::SourceHave(_)) => {}
        other => panic!("expected SourceHave, got {other:?}"),
    }

    // The runner is now waiting for the bundle: cancel from a second connection.
    match cancel_over_new_connection(&req, &fx, &offer.job_id).kind {
        Some(frame::Kind::JobEvent(e)) => {
            assert_eq!(
                e.state,
                JobState::Cancelled as u32,
                "cancel during ingest: {}",
                e.detail
            )
        }
        other => panic!("expected a cancelled JobEvent, got {other:?}"),
    }

    // Finish the transfer. The job must end cancelled, never produce a result.
    let bundle = snap.make_bundle(&[]).unwrap();
    session
        .send_frame(&Frame::source_chunk(softfig_net::proto::SourceChunk {
            job_id: offer.job_id.clone(),
            seq: 0,
            last: true,
            payload: bundle,
        }))
        .unwrap();
    loop {
        match session.recv_frame().unwrap().kind {
            Some(frame::Kind::JobEvent(e)) if e.detail == softfig_net::HEARTBEAT_DETAIL => {}
            Some(frame::Kind::JobEvent(e)) => {
                assert_eq!(e.state, JobState::Cancelled as u32);
                break;
            }
            other => panic!("a cancelled job must end cancelled, got {other:?}"),
        }
    }

    // Asking again reports the stored outcome, not a fresh cancel.
    match cancel_over_new_connection(&req, &fx, &offer.job_id).kind {
        Some(frame::Kind::JobEvent(e)) => assert_eq!(e.state, JobState::Cancelled as u32),
        other => panic!("expected the stored cancelled event, got {other:?}"),
    }
}

/// m9: cancelling a job that already ended answers with how it really ended
/// and leaves it alone (it used to answer `Cancelled` for anything held).
#[test]
fn cancelling_a_finished_job_returns_its_real_outcome() {
    let req = Requester::new(88, 89);
    let fx = RunnerFixture::new([0x88; 16], NOW + softfig_net::RUNNER_MAX_LIFETIME_SECS);
    fx.grant(&req);

    // A job the runner rejects after accepting it (no such toolchain): a
    // finished job whose end is a `JobReject`.
    fx.serve_one();
    let (mut session, _cert) = connect(&req, &fx, None, &[]);
    let snap = SnapshotFixture::with_toolchain([88u8; 32], "1.85.0");
    let mut offer = snap.offer();
    req.sign_offer(&mut offer, &fx);
    let (_caps, outcome) =
        softfig_net::run_job(&mut session, &offer, |haves| snap.make_bundle(haves)).unwrap();
    assert_eq!(
        outcome,
        JobOutcome::Rejected(JobRejectReason::ToolchainMissing)
    );
    drop(session);

    match cancel_over_new_connection(&req, &fx, &offer.job_id).kind {
        Some(frame::Kind::JobReject(r)) => {
            assert_eq!(r.reason, JobRejectReason::ToolchainMissing.to_u32());
        }
        other => panic!("expected the stored JobReject, got {other:?}"),
    }
}

/// m9: the same through the requester API, for a job that finished with a
/// result: `Finished` carries the job's exit code, never `Cancelled`.
#[test]
fn run_remote_cancel_reports_a_finished_job_as_finished() {
    if sandbox_skip() {
        return;
    }
    let req = Requester::new(90, 91);
    let fx = RunnerFixture::new([0x90; 16], NOW + softfig_net::RUNNER_MAX_LIFETIME_SECS);
    fx.grant(&req);

    fx.serve_one();
    let (mut session, _cert) = connect(&req, &fx, None, &[]);
    let snap = SnapshotFixture::new([90u8; 32]);
    let mut offer = snap.offer();
    offer.cmd = vec!["sh".into(), "-c".into(), "exit 3".into()];
    req.sign_offer(&mut offer, &fx);
    let (_caps, outcome) =
        softfig_net::run_job(&mut session, &offer, |haves| snap.make_bundle(haves)).unwrap();
    assert!(matches!(outcome, JobOutcome::Accepted(r) if r.exit_code == 3));
    drop(session);

    fx.serve_one();
    let got = softfig_net::run_remote_cancel(
        &req.local(),
        &fx.ring_identity(),
        &Target::new(&fx.addr(), Timeouts::default()),
        &mut RunnerCache::default(),
        &offer.job_id,
        NOW,
    )
    .unwrap_or_else(|f| panic!("cancel failed: {f:?}"));
    assert!(
        matches!(got, softfig_net::CancelOutcome::Finished { exit_code: 3 }),
        "a finished job must report its own exit"
    );
}

/// The runner advertises `RunnerCaps` before it reads the first frame; the
/// requester's attach must consume them, or they read as the reply.
#[test]
fn run_remote_attach_replays_a_finished_job_through_the_requester_api() {
    if sandbox_skip() {
        return;
    }
    let req = Requester::new(94, 95);
    let fx = RunnerFixture::new([0x94; 16], NOW + softfig_net::RUNNER_MAX_LIFETIME_SECS);
    fx.grant(&req);

    fx.serve_one();
    let (mut session, _cert) = connect(&req, &fx, None, &[]);
    let snap = SnapshotFixture::new([94u8; 32]);
    let mut offer = snap.offer();
    offer.cmd = vec!["sh".into(), "-c".into(), "exit 4".into()];
    req.sign_offer(&mut offer, &fx);
    let (_caps, outcome) =
        softfig_net::run_job(&mut session, &offer, |haves| snap.make_bundle(haves)).unwrap();
    assert!(matches!(outcome, JobOutcome::Accepted(r) if r.exit_code == 4));
    drop(session);

    fx.serve_one();
    let (outcome, _logs, _events) = softfig_net::run_remote_attach(
        &req.local(),
        &fx.ring_identity(),
        &Target::new(&fx.addr(), Timeouts::default()),
        &mut RunnerCache::default(),
        &offer.job_id,
        0,
        NOW,
    )
    .unwrap_or_else(|f| panic!("attach failed: {f:?}"));
    assert!(matches!(outcome, JobOutcome::Accepted(r) if r.exit_code == 4));
}

/// m8: a `--detach` start that the runner refuses at accept surfaces as a
/// reject (the CLI exits 254 on it), not as a started job.
#[test]
fn a_detached_start_the_runner_refuses_surfaces_the_reject() {
    let req = Requester::new(92, 93);
    let fx = RunnerFixture::new([0x92; 16], NOW + softfig_net::RUNNER_MAX_LIFETIME_SECS);
    // Deliberately not granted: the runner answers `not-granted`.
    fx.serve_one();
    let snap = SnapshotFixture::new([92u8; 32]);
    let mut offer = snap.offer();
    let got = softfig_net::run_remote_start(
        &req.local(),
        &fx.ring_identity(),
        &Target::new(&fx.addr(), Timeouts::default()),
        &mut RunnerCache::default(),
        &mut offer,
        |o| Ok(req.sign_bytes(o)),
        no_bundle,
        NOW,
    );
    assert!(
        matches!(got, Err(RunFailure::Rejected(JobRejectReason::NotGranted))),
        "got {got:?}"
    );
}

/// m8: a signal-killed remote job exits 128+signal, as a shell reports it.
#[test]
fn a_signal_killed_job_reports_128_plus_the_signal() {
    if sandbox_skip() {
        return;
    }
    let req = Requester::new(94, 95);
    let fx = RunnerFixture::new([0x94; 16], NOW + softfig_net::RUNNER_MAX_LIFETIME_SECS);
    fx.grant(&req);
    fx.serve_one();
    let (mut session, _cert) = connect(&req, &fx, None, &[]);
    let snap = SnapshotFixture::new([94u8; 32]);
    let mut offer = snap.offer();
    offer.cmd = vec!["sh".into(), "-c".into(), "kill -KILL $$".into()];
    req.sign_offer(&mut offer, &fx);
    let (_caps, outcome) =
        softfig_net::run_job(&mut session, &offer, |haves| snap.make_bundle(haves)).unwrap();
    match outcome {
        JobOutcome::Accepted(r) => assert_eq!(r.exit_code, 128 + 9),
        other => panic!("expected Accepted, got {other:?}"),
    }
}

/// M7: a connection that never finishes the handshake is dropped at the
/// deadline, and past the cap a new one is refused on arrival.
#[test]
fn stalled_handshakes_time_out_and_the_unauthenticated_cap_holds() {
    let fx = RunnerFixture::new_tweaked(
        [0x78; 16],
        NOW + softfig_net::RUNNER_MAX_LIFETIME_SECS,
        |s| {
            s.set_handshake_limits(Duration::from_millis(400), 1);
        },
    );

    // Connection A: connects and says nothing.
    let _a = testing::connect_within(fx.addr(), "idle client A");
    let conn_a = testing::accept_within(fx.server.listener(), "runner");
    let server = Arc::clone(&fx.server);
    let (a_tx, a_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut log = Vec::new();
        server.serve_logged(conn_a, &mut log);
        let _ = a_tx.send(String::from_utf8(log).unwrap());
    });
    std::thread::sleep(Duration::from_millis(100)); // let A take the only slot

    // Connection B arrives while A holds the slot: refused at once.
    let _b = testing::connect_within(fx.addr(), "idle client B");
    let conn_b = testing::accept_within(fx.server.listener(), "runner");
    let mut log_b = Vec::new();
    fx.server.serve_logged(conn_b, &mut log_b);
    let log_b = String::from_utf8(log_b).unwrap();
    assert!(
        log_b.contains("too many unauthenticated connections"),
        "log: {log_b:?}"
    );

    // A's stalled handshake ends at the deadline instead of holding its thread.
    let log_a = a_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("A must time out");
    assert!(
        log_a.contains("softfig-runnerd: connection from"),
        "log: {log_a:?}"
    );
}

/// D1b / #193: the handshake deadline is total, not per read. A peer that
/// drips one byte inside every per-read timeout is still cut off at the
/// deadline, freeing its unauthenticated slot.
#[test]
fn a_byte_drip_handshake_is_cut_off_at_the_total_deadline() {
    use std::io::Write;
    let fx = RunnerFixture::new_tweaked(
        [0x79; 16],
        NOW + softfig_net::RUNNER_MAX_LIFETIME_SECS,
        |s| {
            s.set_handshake_limits(Duration::from_millis(500), 1);
        },
    );
    let mut dripper = testing::connect_within(fx.addr(), "byte-drip client");
    let conn = testing::accept_within(fx.server.listener(), "runner");
    let server = Arc::clone(&fx.server);
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut log = Vec::new();
        server.serve_logged(conn, &mut log);
        let _ = tx.send(String::from_utf8(log).unwrap());
    });
    // A length prefix promising a large handshake message, then one byte every
    // 100 ms for 6 s — far inside the 500 ms per-read timeout, far past the
    // 500 ms total.
    std::thread::spawn(move || {
        let _ = dripper.write_all(&[0xEA, 0x60]);
        for _ in 0..60 {
            std::thread::sleep(Duration::from_millis(100));
            if dripper.write_all(&[0u8]).is_err() {
                break;
            }
        }
    });
    let log = rx
        .recv_timeout(Duration::from_secs(3))
        .expect("the drip must be cut off at the total handshake deadline");
    assert!(
        log.contains("softfig-runnerd: connection from"),
        "log: {log:?}"
    );
}

/// D6 (review 063): the source transfer is bounded in bytes. The bundle lands in
/// the job's scratch dir, so `scratch_max` is its cap; a requester that streams
/// past it is cut off with a `lost` job instead of filling the disk.
#[test]
fn an_oversized_bundle_is_refused_at_the_scratch_bound() {
    if source_skip() {
        return;
    }
    let req = Requester::new(0x7A, 0x7B);
    let fx = RunnerFixture::new([0x7A; 16], NOW + softfig_net::RUNNER_MAX_LIFETIME_SECS);
    fx.grant(&req);
    let mut serve = ServeConfig::load(&fx.root.serve_toml()).unwrap();
    serve.scratch_max = "1M".into();
    serve.save(&fx.root.serve_toml()).unwrap();
    let conn_log = fx.serve_one_logged();

    let (mut session, _cert) = connect(&req, &fx, None, &[]);
    let snap = SnapshotFixture::new([0x7A; 32]);
    let mut offer = snap.offer();
    req.sign_offer(&mut offer, &fx);
    // The runner stops reading at the cap, so the tail of this write may fail.
    let _ = softfig_net::run_job(
        &mut session,
        &offer,
        |_haves| -> softfig_source::Result<Vec<u8>> { Ok(vec![0u8; 3 * 1024 * 1024]) },
    );
    let log = conn_log
        .recv_timeout(Duration::from_secs(10))
        .expect("the runner must end the connection at the bundle cap");
    assert!(
        log.contains("exceeds the 1048576-byte scratch bound"),
        "log: {log:?}"
    );
}

/// D6: the transfer is also bounded in total time. A requester that is accepted
/// and then trickles (here: goes quiet, with the socket open) is cut off at the
/// transfer deadline rather than after the 120 s per-read timeout, and the
/// admission slot it held is released with the connection.
#[test]
fn a_stalled_bundle_transfer_is_cut_off_at_the_total_deadline() {
    if source_skip() {
        return;
    }
    let req = Requester::new(0x7C, 0x7D);
    let fx = RunnerFixture::new_tweaked(
        [0x7C; 16],
        NOW + softfig_net::RUNNER_MAX_LIFETIME_SECS,
        |s| {
            s.set_transfer_timeout(Duration::from_millis(500));
        },
    );
    fx.grant(&req);
    let conn_log = fx.serve_one_logged();

    let (mut session, _cert) = connect(&req, &fx, None, &[]);
    let snap = SnapshotFixture::new([0x7C; 32]);
    let mut offer = snap.offer();
    req.sign_offer(&mut offer, &fx);
    std::thread::spawn(move || {
        let _ = softfig_net::run_job(
            &mut session,
            &offer,
            |_haves| -> softfig_source::Result<Vec<u8>> {
                std::thread::sleep(Duration::from_secs(8));
                Ok(Vec::new())
            },
        );
    });
    conn_log
        .recv_timeout(Duration::from_secs(5))
        .expect("a stalled transfer must be cut off at the total transfer deadline");
    assert_eq!(
        fx.server.active_jobs(),
        0,
        "the stalled job's slot must be released"
    );
}

// --- D5: the requester hears the runner while it waits -------------------------

/// Occupy the runner's only slot: a job that is accepted and then holds back its
/// bundle. It gives the slot up when the returned sender is dropped.
fn hold_the_slot(req: &Requester, fx: &RunnerFixture, seed: u8) -> std::sync::mpsc::Sender<()> {
    fx.serve_one();
    let (mut session, _cert) = connect(req, fx, None, &[]);
    let snap = SnapshotFixture::new([seed; 32]);
    let mut offer = snap.offer();
    offer.job_id = vec![0xA1; 16];
    req.sign_offer(&mut offer, fx);
    let (release, released) = std::sync::mpsc::channel::<()>();
    let (holding, held) = std::sync::mpsc::channel::<()>();
    std::thread::spawn(move || {
        let _ = softfig_net::run_job(
            &mut session,
            &offer,
            |_haves| -> softfig_source::Result<Vec<u8>> {
                holding.send(()).unwrap();
                let _ = released.recv();
                Ok(Vec::new())
            },
        );
    });
    held.recv_timeout(Duration::from_secs(20))
        .expect("the first job takes the slot");
    release
}

/// An offer queued for longer than the requester's read timeout is still heard
/// from, and ends as the `busy-timeout` reject rather than as a lost job.
#[test]
fn a_queued_offer_outlives_the_read_timeout_and_reads_busy_timeout() {
    if source_skip() {
        return;
    }
    let req = Requester::new(0x80, 0x81);
    let fx = RunnerFixture::new_tweaked(
        [0x80; 16],
        NOW + softfig_net::RUNNER_MAX_LIFETIME_SECS,
        |s| {
            s.set_heartbeat_interval(Duration::from_millis(100));
            s.set_busy_timeout(Duration::from_millis(1500));
        },
    );
    fx.grant(&req);
    let _release = hold_the_slot(&req, &fx, 0x80);

    fx.serve_one();
    let snap = SnapshotFixture::new([0x81; 32]);
    let mut offer = snap.offer();
    let outcome = run_remote(
        &req.local(),
        &fx.ring_identity(),
        &Target::new(&fx.addr(), short_read(600)),
        &mut RunnerCache::default(),
        &mut offer,
        |o| Ok(req.sign_bytes(o)),
        no_bundle,
        NOW,
    );
    let err = outcome.expect_err("the queued offer is refused");
    assert_eq!(err, RunFailure::Rejected(JobRejectReason::BusyTimeout));
    assert!(
        softfig_net::is_fallback_trigger(&err),
        "busy-timeout falls back"
    );
}

/// A cancel ends a queued offer's wait at once, not at the busy timeout.
#[test]
fn a_cancel_ends_a_queued_offers_wait() {
    if source_skip() {
        return;
    }
    let req = Requester::new(0x82, 0x83);
    let fx = RunnerFixture::new_tweaked(
        [0x82; 16],
        NOW + softfig_net::RUNNER_MAX_LIFETIME_SECS,
        |s| {
            s.set_heartbeat_interval(Duration::from_millis(100));
        },
    );
    fx.grant(&req);
    let _release = hold_the_slot(&req, &fx, 0x82);

    fx.serve_one();
    let (mut session, _cert) = connect(&req, &fx, None, &[]);
    let snap = SnapshotFixture::new([0x83; 32]);
    let mut offer = snap.offer();
    req.sign_offer(&mut offer, &fx);
    let job_id = offer.job_id.clone();
    let (done, queued) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = done.send(softfig_net::run_job(&mut session, &offer, no_bundle).map(|(_, o)| o));
    });
    assert!(
        queued.recv_timeout(Duration::from_millis(600)).is_err(),
        "the offer must be waiting in the queue"
    );

    fx.serve_one();
    let (mut canceller, _cert) = connect(&req, &fx, None, &[]);
    assert!(matches!(
        canceller.recv_frame().unwrap().kind,
        Some(frame::Kind::RunnerCaps(_))
    ));
    canceller
        .send_frame(&Frame::job_cancel(JobCancel { job_id }))
        .unwrap();
    match canceller.recv_frame().unwrap().kind {
        Some(frame::Kind::JobEvent(e)) => assert_eq!(e.state, JobState::Cancelled as u32, "{e:?}"),
        other => panic!("expected the Cancelled event, got {other:?}"),
    }

    let outcome = queued
        .recv_timeout(Duration::from_secs(5))
        .expect("the queued offer's wait must end on cancel");
    let err = outcome
        .expect_err("a cancelled job has no result")
        .to_string();
    assert!(err.contains("cancelled before it started"), "{err}");
}

/// The source steps are quiet. With each one made slower than the requester's
/// read timeout, the job still completes.
#[test]
fn a_source_step_slower_than_the_read_timeout_does_not_lose_the_job() {
    use std::os::unix::fs::PermissionsExt;
    if source_skip() {
        return;
    }
    // A sandbox shim that dawdles, then runs the command unconfined (only the
    // timing is under test). Its arguments are `--policy <json> -- <cmd…>`.
    let tools = tempfile::tempdir().unwrap();
    let real = sandbox_bins();
    let slow_init = tools.path().join("slow-init");
    std::fs::write(&slow_init, "#!/bin/sh\nsleep 2\nshift 3\nexec \"$@\"\n").unwrap();
    std::fs::set_permissions(&slow_init, std::fs::Permissions::from_mode(0o755)).unwrap();

    let req = Requester::new(0x84, 0x85);
    let bins = SandboxBinaries {
        init: slow_init,
        ..real
    };
    let fx = RunnerFixture::new_tweaked(
        [0x84; 16],
        NOW + softfig_net::RUNNER_MAX_LIFETIME_SECS,
        |s| {
            s.set_heartbeat_interval(Duration::from_millis(100));
            s.set_sandbox_bins(bins);
        },
    );
    fx.grant(&req);
    fx.serve_one();
    let snap = SnapshotFixture::new([0x84; 32]);
    let mut offer = snap.offer();
    let started = Instant::now();
    let outcome = run_remote(
        &req.local(),
        &fx.ring_identity(),
        &Target::new(&fx.addr(), short_read(1000)),
        &mut RunnerCache::default(),
        &mut offer,
        |o| Ok(req.sign_bytes(o)),
        |haves| snap.make_bundle(haves),
        NOW,
    );
    assert!(
        matches!(outcome, Ok(JobOutcome::Accepted(_))),
        "got {outcome:?}"
    );
    assert!(
        started.elapsed() > Duration::from_secs(4),
        "both source steps must have been slow"
    );
}

/// D10: a connection that fails right after the job is registered still leaves
/// it with an outcome, so an attach is answered rather than left waiting.
#[test]
fn a_job_whose_accept_cannot_be_sent_is_finished() {
    let req = Requester::new(0x86, 0x87);
    let fx = RunnerFixture::new_tweaked(
        [0x86; 16],
        NOW + softfig_net::RUNNER_MAX_LIFETIME_SECS,
        |s| {
            s.set_heartbeat_interval(Duration::from_millis(100));
            // The clock is read while the offer is authorized; dawdling there lets
            // the requester's reset land before the runner answers.
            s.set_clock(|| {
                std::thread::sleep(Duration::from_millis(300));
                NOW
            });
        },
    );
    fx.grant(&req);
    let conn_log = fx.serve_one_logged();

    let (mut session, _cert) = connect(&req, &fx, None, &[]);
    let mut offer = job_offer();
    req.sign_offer(&mut offer, &fx);
    // Closing with the caps still unread resets the connection, so the runner
    // reads the offer and then cannot send.
    std::thread::sleep(Duration::from_millis(500));
    session
        .send_frame(&Frame::job_offer(offer.clone()))
        .unwrap();
    // Let the offer leave first (a reset discards what is still unsent), well
    // inside the runner's dawdle above.
    std::thread::sleep(Duration::from_millis(100));
    drop(session);
    conn_log
        .recv_timeout(Duration::from_secs(10))
        .expect("the runner's send must fail");

    fx.serve_one();
    let (mut session, _cert) = connect(&req, &fx, None, &[]);
    assert!(matches!(
        session.recv_frame().unwrap().kind,
        Some(frame::Kind::RunnerCaps(_))
    ));
    session
        .send_frame(&Frame::job_attach(JobAttach {
            job_id: offer.job_id.clone(),
            from_seq: 0,
        }))
        .unwrap();
    match session.recv_frame().unwrap().kind {
        Some(frame::Kind::JobEvent(e)) => {
            assert_eq!(e.state, JobState::Lost as u32, "{e:?}");
            assert!(e.detail.contains("before the job finished"), "{e:?}");
        }
        other => panic!("expected the stored outcome, got {other:?}"),
    }
}

// --- M3: revocation reaches requesters; a re-keyed runner is re-learned -------

impl RunnerFixture {
    /// Append a revocation of `serial`, signed by `signer`, to the runner's
    /// `revocations.toml` — what `revoke-cert` leaves behind.
    fn record_revocation(&self, signer: &SigningKey, serial: [u8; 16]) {
        use softfig_runnerd::cert::{RevocationList, StoredRevocation};
        let device = signer.verifying_key().to_bytes();
        let sig = signer.sign(&softfig_net::runner_cert::revocation_message(
            &device, &serial,
        ));
        let path = self.root.revocations_toml();
        let mut list = RevocationList::load(&path).unwrap();
        list.add(StoredRevocation {
            device_id: hex::encode(device),
            serial: hex::encode(serial),
            signature: hex::encode(sig.to_bytes()),
            runner_transport_pubkey: None,
            runner_attest_pubkey: None,
        });
        list.save(&path).unwrap();
    }

    /// What `softfig runner rekey` + `renew` leave behind: fresh keys on disk and
    /// a certificate over them with `serial`, signed by `cert_signer`.
    fn rekey(&self, serial: [u8; 16], cert_signer: &SigningKey) -> RunnerCert {
        let keys = RunnerKeys::generate();
        keys.persist(&self.root.keys_dir()).unwrap();
        let cert = RunnerCert {
            device_id: cert_signer.verifying_key().to_bytes(),
            runner_transport_pubkey: keys.transport_pubkey(),
            runner_attest_pubkey: keys.attest_pubkey(),
            serial,
            issued_at: NOW - 100,
            // Within the lifetime cap, so only the signer can fail it.
            expires_at: NOW - 100 + softfig_net::RUNNER_MAX_LIFETIME_SECS,
        };
        let sig = cert_signer.sign(&cert.signing_message()).to_bytes();
        StoredCert {
            device_id: hex::encode(cert.device_id),
            runner_transport_pubkey: hex::encode(cert.runner_transport_pubkey),
            runner_attest_pubkey: hex::encode(cert.runner_attest_pubkey),
            serial: hex::encode(cert.serial),
            issued_at: cert.issued_at,
            expires_at: cert.expires_at,
            signature: hex::encode(sig),
        }
        .save(&self.root.cert_toml())
        .unwrap();
        cert
    }
}

/// `run_remote` with the standard callbacks, one fresh job per call.
fn run_once(
    req: &Requester,
    fx: &RunnerFixture,
    snap: &SnapshotFixture,
    cache: &mut RunnerCache,
    job_byte: u8,
) -> Result<JobOutcome, RunFailure> {
    let mut offer = snap.offer();
    offer.job_id = vec![job_byte; 16];
    run_remote(
        &req.local(),
        &fx.ring_identity(),
        &Target::new(&fx.addr(), Timeouts::default()),
        cache,
        &mut offer,
        |o| Ok(req.sign_bytes(o)),
        |haves| snap.make_bundle(haves),
        NOW,
    )
}

/// M3: a revocation the runner holds reaches a requester that never saw it — an
/// EMPTY cache, nothing hand-seeded. The runner withholds the revoked
/// certificate and presents the signed revocation; the requester verifies it,
/// refuses, and records the serial durably in its cache.
#[test]
fn a_revoked_runner_reaches_a_fresh_requester_and_is_cached() {
    let req = Requester::new(81, 82);
    let fx = RunnerFixture::new([0x81; 16], NOW + softfig_net::RUNNER_MAX_LIFETIME_SECS);
    fx.grant(&req);
    fx.record_revocation(&fx.signer, fx.cert.serial);
    fx.serve_one();

    let snap = SnapshotFixture::new([81u8; 32]);
    let mut cache = RunnerCache::default();
    assert!(cache.revoked_serial_bytes().is_empty());
    let err = run_once(&req, &fx, &snap, &mut cache, 0x01).unwrap_err();
    assert_eq!(err, RunFailure::RevokedCert);
    assert_eq!(cache.revoked_serial_bytes(), vec![fx.cert.serial]);

    // And it sticks: a later contact refuses without being told again.
    fx.serve_one();
    assert_eq!(
        run_once(&req, &fx, &snap, &mut cache, 0x02).unwrap_err(),
        RunFailure::RevokedCert
    );
}

/// M3: a requester that PINNED the certificate (an `IK` reconnect) learns of its
/// revocation on the next contact, and the pin is evicted.
#[test]
fn a_pinned_certificate_is_evicted_when_the_runner_revokes_it() {
    let req = Requester::new(83, 84);
    let fx = RunnerFixture::new([0x83; 16], NOW + softfig_net::RUNNER_MAX_LIFETIME_SECS);
    fx.grant(&req);
    let snap = SnapshotFixture::new([83u8; 32]);
    let mut cache = RunnerCache::default();

    fx.serve_one();
    assert!(matches!(
        run_once(&req, &fx, &snap, &mut cache, 0x01),
        Ok(JobOutcome::Accepted(_))
    ));
    assert!(
        cache.get(&hex::encode(fx.ring_identity())).is_some(),
        "the first contact pins"
    );

    fx.record_revocation(&fx.signer, fx.cert.serial);
    fx.serve_one();
    assert_eq!(
        run_once(&req, &fx, &snap, &mut cache, 0x02).unwrap_err(),
        RunFailure::RevokedCert
    );
    assert!(
        cache.get(&hex::encode(fx.ring_identity())).is_none(),
        "the pin must be evicted"
    );
    assert_eq!(cache.revoked_serial_bytes(), vec![fx.cert.serial]);
}

/// M3: stolen-key recovery. The runner revokes certificate A, re-keys, and gets
/// certificate B. A requester pinned to A fails `IK`, re-introduces over `XX`
/// once, finds B (signed by the ring identity) with A's revocation, replaces
/// the pin, and the job runs.
#[test]
fn a_rekeyed_runner_is_relearned_over_xx_and_the_job_runs() {
    let req = Requester::new(85, 86);
    let fx = RunnerFixture::new([0x85; 16], NOW + softfig_net::RUNNER_MAX_LIFETIME_SECS);
    fx.grant(&req);
    let snap = SnapshotFixture::new([85u8; 32]);
    let mut cache = RunnerCache::default();

    fx.serve_one();
    assert!(matches!(
        run_once(&req, &fx, &snap, &mut cache, 0x01),
        Ok(JobOutcome::Accepted(_))
    ));
    let pinned_a = cache
        .get(&hex::encode(fx.ring_identity()))
        .unwrap()
        .cert
        .clone();
    assert_eq!(pinned_a.serial, fx.cert.serial);

    fx.record_revocation(&fx.signer, fx.cert.serial);
    let cert_b = fx.rekey([0x86; 16], &fx.signer);

    // One accept for the failed IK attempt, one for the XX re-introduction.
    fx.serve_one();
    fx.serve_one();
    let outcome =
        run_once(&req, &fx, &snap, &mut cache, 0x02).expect("the rekeyed runner must serve");
    assert!(
        matches!(outcome, JobOutcome::Accepted(_)),
        "got {outcome:?}"
    );

    let pinned = cache.get(&hex::encode(fx.ring_identity())).unwrap();
    assert_eq!(
        pinned.cert.serial, cert_b.serial,
        "the pin is replaced by certificate B"
    );
    assert_eq!(
        pinned.cert.runner_transport_pubkey,
        cert_b.runner_transport_pubkey
    );
    assert_eq!(
        cache.revoked_serial_bytes(),
        vec![fx.cert.serial],
        "A is recorded revoked"
    );
}

/// M3: a runner whose key changed AND whose new certificate the ring identity
/// did not sign is refused loudly — `RunnerKeyRefused`, never `NoRunner` (which
/// would fall back to LOCAL silently) — and the old pin is left alone.
#[test]
fn a_rekeyed_runner_with_a_foreign_certificate_is_refused_loudly() {
    let req = Requester::new(87, 88);
    let fx = RunnerFixture::new([0x87; 16], NOW + softfig_net::RUNNER_MAX_LIFETIME_SECS);
    fx.grant(&req);
    let snap = SnapshotFixture::new([87u8; 32]);
    let mut cache = RunnerCache::default();

    fx.serve_one();
    assert!(matches!(
        run_once(&req, &fx, &snap, &mut cache, 0x01),
        Ok(JobOutcome::Accepted(_))
    ));

    let attacker = SigningKey::from_bytes(&[0x66; 32]);
    fx.rekey([0x88; 16], &attacker);
    fx.serve_one();
    fx.serve_one();
    let err = run_once(&req, &fx, &snap, &mut cache, 0x02).unwrap_err();
    assert!(
        matches!(err, RunFailure::RunnerKeyRefused(_)),
        "got {err:?}"
    );
    let pinned = cache.get(&hex::encode(fx.ring_identity())).unwrap();
    assert_eq!(
        pinned.cert.serial, fx.cert.serial,
        "a refused re-learn keeps the old pin"
    );
}

/// D11: cancelling a live job leaves the marker its unit payload looks for.
#[test]
fn a_cancel_leaves_a_marker_in_the_jobs_scratch_dir() {
    if source_skip() {
        return;
    }
    let req = Requester::new(0x8a, 0x8b);
    let fx = RunnerFixture::new([0x8a; 16], NOW + softfig_net::RUNNER_MAX_LIFETIME_SECS);
    fx.grant(&req);
    let release = hold_the_slot(&req, &fx, 0x8a);

    fx.serve_one();
    let (mut session, _cert) = connect(&req, &fx, None, &[]);
    assert!(matches!(
        session.recv_frame().unwrap().kind,
        Some(frame::Kind::RunnerCaps(_))
    ));
    session
        .send_frame(&Frame::job_cancel(JobCancel {
            job_id: vec![0xA1; 16],
        }))
        .unwrap();
    match session.recv_frame().unwrap().kind {
        Some(frame::Kind::JobEvent(e)) => assert_eq!(e.state, JobState::Cancelled as u32, "{e:?}"),
        other => panic!("expected the cancel to be acknowledged, got {other:?}"),
    }

    let marker = fx
        .root
        .jobs_dir()
        .join(hex::encode(req.device_id))
        .join(hex::encode([0xA1u8; 16]))
        .join(softfig_runnerd::systemd::CANCEL_MARKER);
    assert!(marker.is_file(), "no marker at {}", marker.display());
    drop(release);
}
