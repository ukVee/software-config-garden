//! soft-fig networking (M5a) — the frontend-neutral transport + control plane
//! for cross-device sync.
//!
//! This crate is the foundation slice (M5a-1): a vault-keyed X25519 static key
//! drives an application-level [Noise] tunnel (the [`snow`] crate) over an
//! ordinary `TcpStream`, carrying a length-delimited protobuf control plane.
//! No kernel network interface and no elevated privileges — keeperd runs as an
//! unprivileged user unit, so a WireGuard-style interface is off the table.
//! Logic lives here; CLI/TUI are thin wrappers and keeperd hosts an instance
//! (the `softfig-deploy` / `softfig-onboard` precedent).
//!
//! M5a-2 adds pairing: the [`sas`] short code derived from the Noise handshake
//! hash, the Ed25519 transport [`attest`]ation carried in the handshake, the
//! [`pairing`] state machine, and the signed peer [`ring`] (`peers.toml`).
//!
//! M5a-3 makes peers reachable, LAN and off-LAN: [`discovery`] announces and
//! browses `_softfig._tcp` over mDNS (refreshing ring endpoints), the
//! [`relay`] is a blind, ring-authorized dumb-pipe for off-LAN peers (the
//! end-to-end Noise session tunnels through it as opaque `RelayData`), and
//! [`connect`] picks a route — LAN-direct first, relay as fallback.
//!
//! # Concurrency model: sync + threads (decision)
//!
//! The transport is **blocking, thread-per-connection**, not async/`tokio`.
//! Rationale: it matches the existing daemon/IPC style (blocking sockets,
//! `SO_PEERCRED`), device counts in a personal mesh are tiny (a handful of
//! peers, not thousands of connections), and it keeps the dependency surface
//! and reasoning small. A `TcpStream` per peer plus the relay's two standing
//! connections is well within what threads handle comfortably. If a future
//! milestone needs to fan out to many relayed peers at once, revisit this —
//! the [`NoiseSession`] codec is `Read + Write`-generic, so swapping the IO
//! substrate later does not touch the crypto/framing.
//!
//! [Noise]: https://noiseprotocol.org/

#![forbid(unsafe_code)]

pub mod attest;
pub mod ceremony;
pub mod connect;
pub mod discovery;
pub mod endpoint_cache;
pub mod error;
pub mod job_attest;
pub mod offer;
pub mod pairing;
pub mod proto;
pub mod relay;
pub mod replica;
pub mod ring;
pub mod runner;
pub mod runner_cert;
pub mod run_config;
pub mod run_plan;
pub mod sanitize;
pub mod sas;
// Test support (task 055): bounded accepts/reads for tests that own both ends of
// a loopback socket. `pub` because keeperd's unit AND integration tests need it
// too, and three copies of a poll loop is three different deadlines.
pub mod testing;
pub mod transport;
pub mod turn;

pub use attest::{static_attestation_message, verify_static_attestation};
pub use ceremony::{
    commit_signing_bytes, commitment, derive_shared_key, key_id, member_set_digest,
    reveal_signing_bytes, verify_commit_sig, verify_reveal_sig, Ceremony, Contribution,
    MemberContribution, Phase, SharedKey, Transcript, TranscriptEntry,
};
pub use connect::{connect_first, plan_routes, Route};
pub use discovery::{Advertisement, DiscoveredPeer, PeerTxt};
pub use endpoint_cache::{endpoint_cache_path, EndpointCache};
pub use error::{NetError, Result};
pub use offer::{share_offer_signing_bytes, verify_share_offer_sig};
pub use pairing::{pair_initiator, pair_responder, LocalDevice, PendingPair};
pub use proto::{
    ChainRejected, CommitData, DeviceStateAnnounce, Frame, GetCommit, GetObject, GetTip, GetTree,
    HelloPayload, ObjectData, Ping, Pong, RelayConnect, RelayData, ReplicaDone, ReplicaGrant,
    ShareOffer, SharedChainPush, StateAnnounce, TipAnnounce, TreeData, TreeEntryMsg, TurnRequest,
    TurnRevoke, TurnYield,
};
pub use turn::{
    chain_rejected_signing_bytes, device_state_signing_bytes, shared_chain_push_signing_bytes,
    turn_request_signing_bytes, turn_revoke_signing_bytes, turn_yield_signing_bytes,
    verify_chain_rejected_sig, verify_device_state_sig, verify_shared_chain_push_sig,
    verify_turn_request_sig, verify_turn_revoke_sig, verify_turn_yield_sig, ChainRejectReason,
    ChainRejection, DeviceState, LeaseConfig, LeaseEvent, LeaseScope, WriteTurn,
};
pub use relay::{relay_accept, relay_connect, Relay, RelayStream};
pub use replica::{
    grant_signing_bytes, pull_replication, pull_replication_pipelined, pull_subtree,
    serve_replication, tipannounce_signing_bytes, verify_grant, verify_tipannounce, PullSummary,
    ReplicaSink, ReplicaSource, ServeSummary, SubtreeSummary,
};
pub use ring::{ring_path, Ring, RingEntry};
pub use runner_cert::{signing_message as runner_cert_signing_message, verify as verify_runner_cert, RunnerCert, RUNNER_CERT_DOMAIN, RUNNER_CLOCK_SKEW_SECS, RUNNER_DEFAULT_LIFETIME_SECS, RUNNER_MAX_LIFETIME_SECS, RUNNER_SERIAL_LEN};
pub use runner::{
    absorb_revocations, admit_runner, connect_runner, offer_is_fresh, offer_signing_bytes, run_job, run_job_collecting, run_remote,
    run_remote_attach, run_remote_cancel, run_remote_collecting, run_remote_collecting_stream,
    run_remote_start,
    runner_cache_path, verify_offer_sig, verify_presented, verify_runner_cert_revoke, verify_runner_handshake, runner_handshake, Refusal,
    enable_keepalive, CancelOutcome, CachedRunner, JobOutcome, JobRejectReason, JobState,
    RunnerCache, Target, Timeouts, OFFER_FRESHNESS_SECS, HEARTBEAT_DETAIL, HEARTBEAT_INTERVAL, RUNNER_CACHE_FILE,
    REQUESTER_LOG_RING_BYTES,
};
pub use run_config::{
    parse_duration as parse_runner_duration, Fallback, ProjectConfig, ProfileConfig, ResolvedRun,
    RunnerConfig, Submodules, UseConfig,
};
pub use run_plan::{
    fallback_action, is_fallback_trigger, outcome_exit_code, signal_exit_code, FallbackAction,
    RunFailure,
    REQUESTER_FAILURE_EXIT, RUNNER_FAILURE_EXIT,
};
pub use sanitize::strip_control_sequences;
pub use sas::Sas;
pub use transport::{
    ik_initiator, ik_responder, runner_ik_initiator, runner_responder, runner_xx_initiator,
    xx_initiator, xx_responder, NoiseReader, NoiseSession, NoiseWriter, RunnerSession, SplitIo,
    SplitSession, MAX_HANDSHAKE_REVOCATIONS,
};

/// Control-plane protocol version, carried in the handshake [`HelloPayload`].
/// Bump on an incompatible control-plane change.
pub const PROTOCOL_VERSION: u32 = 1;
