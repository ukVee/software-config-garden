//! soft-fig VCS core.
//!
//! Sits on top of `softfig-store` (objects + sqlite metadata) and
//! `softfig-vault` (encryption + identity). Owns the working-tree walker,
//! tree builder, commit construction + signing, log iteration, and fsck.
//!
//! The CLI in `softfig-cli` is a thin wrapper around `Repo`. The future
//! daemon (M1c) will sit at the same `Repo` API and add filesystem
//! watching, intent auto-classification, and IPC.

#![forbid(unsafe_code)]
#![warn(missing_debug_implementations)]

pub mod chain;
pub mod commit;
pub mod error;
pub mod fsck;
pub mod gc;
pub mod ignore;
pub mod intent;
pub mod log;
pub mod repo;
pub mod shared_config;
pub mod tree;
pub mod walk;

pub use chain::{Chain, ChainId, ChainKind, ChainRegistry, DEVICE_CHAIN_ID};
pub use commit::{CanonicalCommit, verify_commit};
pub use error::{CoreError, Result};
pub use fsck::{FsckReport, run as fsck, run_chain as fsck_chain};
pub use gc::{
    GcReport, Reachable, gc, live_blobs, reachable_extend, reachable_from, reachable_from_tree,
};
pub use ignore::{IGNORE_FILE, IGNORED_TOP_LEVEL, Ignore, is_ignored};
pub use intent::{Intent, KNOWN_INTENTS};
pub use log::{LogIter, collect as log_collect};
pub use repo::{CommitOutcome, Repo, SameTreePolicy, TIP_REF, TipChangedCallback};
pub use shared_config::{
    INFRA_NAMES, LOCAL_TOGGLES_FILE, LocalToggles, MACHINE_DIRS, RESERVED_TOP_DIRS,
    SHARED_SUBTREES_FILE, ShareValidationError, SharedSubtreeEntry, SharedSubtreesConfig,
    validate_share_add,
};
pub use tree::{BlobEncryptor, Blueprint, LayerAEncryptor, canonical_tree_bytes};
pub use walk::{TreeNode, WalkSnapshot, walk, walk_filtered};
