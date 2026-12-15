//! soft-fig IPC: a **facade** for in-repo consumers, not a public surface,
//! and no longer the protocol itself (`docs/protocol-stability.md`).
//!
//! `feat/tui-split-protocol` moved the wire out; every moved item is
//! re-exported here unchanged, so every pre-split `softfig_ipc::...` path
//! still compiles. A frontend depends on the concrete crate; this facade is
//! what keeps the daemons and the CLI unedited (the mergeability argument in
//! `meta/spec-softfig-tui-frontend-split.md` §3).
//!
//! - `softfig-protocol-keeperd` — the JSON-Lines envelope (`Request`,
//!   `Response`, `ErrorKind`), the keeperd verb types, `PROTOCOL_VERSION`, and
//!   the pure value rules the wire surface reads:
//!   `fleet::{holds, parse_not_before, days_from_civil}` and
//!   `queue_v2::{EntryKind, Lane, SliceStatus, RestackBranch,
//!   hold_annotation}` with the IO-free `queue_v2::migrate::{Answers,
//!   BatonMove, CallClass}`.
//! - `softfig-protocol-growlightd` — the growlightd wire types (`growlightd`).
//! - `softfig-client` — `client`, `socket`, the reconnecting call, `compat`
//!   (the build stamp and version handshake, release-pipeline) and `usage`
//!   (the `usage.json` budget file).
//! - `softfig-client-core` — `baton` (`feat/tui-split-core`), the pure baton
//!   head parse and classification every client shares.
//!
//! What is left here is the daemon-shared garden code: `backlog_doc`,
//! `agents` (the shared harness-config renderer), `claude_profiles`, `item_meta`, `item_repo`, `member`, `model_choice`,
//! `opencode`, `slot_name`, `testing`, `tz`, the `queue_v2` state-file
//! half (`validate`, and the IO-bound `migrate` plan) and the `fleet` item-doc
//! scanner.
//!
//! Wire format: one JSON object per line, `\n`-terminated. Both directions
//! identical. See `meta/spec-keeper.md` "IPC protocol" in the soft-fig
//! garden for the design rationale.

#![deny(unsafe_code)]
#![warn(missing_debug_implementations)]

pub mod agents;
pub mod backlog_doc;
pub mod claude_profiles;
pub mod depth;
pub mod fleet;
pub mod item_meta;
pub mod item_repo;
pub mod member;
pub mod model_choice;
pub mod opencode;
pub mod queue_v2;
pub mod semi_loop;
pub mod slot_name;
pub mod testing;
pub mod tz;

pub use baton::{BatonDisposition, BatonView, classify_status, parse_baton};
pub use fleet::fleet_marker;
pub use member::{
    AGENT_ENV, MEMBER_ENV, MemberIdentity, SEMI_LOOP_ENV, SEMI_LOOP_PREFIX, agent_from_env,
    is_safe_member_id, is_semi_loop_id, semi_loop_from_env,
};
pub use model_choice::{
    Backend, Declaration, DeclaredModels, ModelChoice, ModelList, ModelRuleError, ModelSpec,
    item_doc_candidates, item_doc_candidates_listed, item_model_field, member_default,
    parse_declaration, parse_model_spec, resolve_item_models, validate_declared_subset,
    validate_model_change,
};
pub use queue_v2::{
    ArchivedEntry, Entry, EntryKind, EntryStatus, FinalStatus, Lane, Project, QueueArchiveToml,
    QueueRefusal, QueueToml, QueueV2Error, SliceItem, SliceKind, SliceStatus, SlicesToml,
    sub_depth,
};
pub use slot_name::{SlotNameError, validate_slot_name};
pub use softfig_client::{
    ClientError, ReconnectError, RetryPolicy, call, call_reconnecting, connect, connect_stream,
};
pub use softfig_client::{
    NoRuntimeDir, growlightd_runtime_socket_path, runtime_dir, runtime_socket_path,
};
pub use softfig_client::{client, compat, socket, usage};
pub use softfig_client_core::baton;
pub use softfig_protocol_growlightd::growlightd;
pub use softfig_protocol_keeperd::proto::{ErrorKind, Request, Response};
pub use softfig_protocol_keeperd::verbs::*;
pub use softfig_protocol_keeperd::{PROTOCOL_VERSION, proto, verbs};

/// The in-garden config directory (`<garden_root>/config/`) holding the
/// encrypted, versioned, M5b-backed daemon config files.
pub const GARDEN_CONFIG_DIR: &str = "config";

/// The in-garden fleet config file, relative to the garden root
/// (`<garden_root>/config/growlight.toml`). growlightd reads the full fleet
/// schema (gate + roster) from it through the mount; keeperd reads only its
/// `fleet_enabled` gate to decide whether to start the growlightd unit on
/// unlock. Shared here so those two readers — in separate crates that can't
/// depend on each other — can never drift on the path. See
/// `journal/decisions/decision-growlight-config-in-garden.md`.
pub const GROWLIGHT_CONFIG_FILE: &str = "growlight.toml";
