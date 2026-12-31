//! The runner's durable state root (`/var/lib/softfig-runner/` by default,
//! overridable for tests).

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use crate::error::Result;

/// Default state root for the system service (spec §3.1).
pub const DEFAULT_STATE_ROOT: &str = "/var/lib/softfig-runner";

/// Default admin socket (spec §3.3). It lives in the unit's `RuntimeDirectory=`
/// (`/run/softfig-runner/`, 0755), **not** under the 0700 state root: the owner
/// uid is not the runner uid, so it needs search permission on the socket's
/// directory. The `SO_PEERCRED` check on the socket is the actual gate.
pub const DEFAULT_ADMIN_SOCKET: &str = "/run/softfig-runner/admin.sock";

/// The runner's state root and the paths it owns. Everything under it is the
/// runner's alone; the runner never reads a garden, and an escape landing here
/// (the `softfig-runner` uid) must not reach anything else.
#[derive(Debug, Clone)]
pub struct StateRoot {
    root: PathBuf,
}

impl StateRoot {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// `keys/` — transport static + attest key, mode 0700.
    pub fn keys_dir(&self) -> PathBuf {
        self.root.join("keys")
    }

    /// The enforced copy of the garden's `[serve]` table.
    pub fn serve_toml(&self) -> PathBuf {
        self.root.join("serve.toml")
    }

    /// The allowlist of granted requesters.
    pub fn accept_toml(&self) -> PathBuf {
        self.root.join("accept.toml")
    }

    /// The signed runner certificate, written on `enable` once the device
    /// identity has signed it (slice 003 wires the handshake; stored here so
    /// `status` can report expiry).
    pub fn cert_toml(&self) -> PathBuf {
        self.root.join("cert.toml")
    }

    /// `log/` — the durable job run log (`jobs.ndjson`, §6 step 9).
    pub fn log_dir(&self) -> PathBuf {
        self.root.join("log")
    }

    /// The signed revocation records (`revocations.toml`), appended by
    /// `revoke-cert` and presented to every requester in the Noise handshake.
    pub fn revocations_toml(&self) -> PathBuf {
        self.root.join("revocations.toml")
    }

    /// `repos/` — the mirror root. Each requester's mirrors live under
    /// `repos/<devicehex>/` (M5), so the offered `repo_key` can never address
    /// another requester's mirror. Purged by `revoke`/`purge`.
    pub fn repos_dir(&self) -> PathBuf {
        self.root.join("repos")
    }

    /// `repos/<devicehex>/` — one bare-mirror root per authenticated requester
    /// (M5). A job's mirror is `<here>/<repo_key>.git`, keyed by the
    /// session-authenticated device id, never the offered `repo_key` alone.
    pub fn requester_repos_dir(&self, device_hex: &str) -> PathBuf {
        self.repos_dir().join(device_hex)
    }

    /// `cache/` — per-(device, repo key, toolchain fingerprint) target caches
    /// (M5). The eviction walks the nested layout.
    pub fn cache_dir(&self) -> PathBuf {
        self.root.join("cache")
    }

    /// `cache/<devicehex>/` — one target-cache root per authenticated requester
    /// (M5); under it, `/<repo_key>/<fingerprint>/target`.
    pub fn requester_cache_dir(&self, device_hex: &str) -> PathBuf {
        self.cache_dir().join(device_hex)
    }

    /// `jobs/` — per-job scratch (the materialized tree, the transient unit's
    /// spec/result files, a fresh cache), one `jobs/<devicehex>/<jobhex>` dir
    /// per job (`JobKey::scratch_dir`). Lives under the state root rather
    /// than `/tmp` because the unit's `PrivateTmp` hides `/tmp` from its
    /// payload, and `ProtectSystem=strict` re-opens only the state root via
    /// `ReadWritePaths` (slice 006 chunk 2).
    pub fn jobs_dir(&self) -> PathBuf {
        self.root.join("jobs")
    }

    /// `cargo/` — cargo-home roots, one per requester (M5).
    pub fn cargo_home_dir(&self) -> PathBuf {
        self.root.join("cargo")
    }

    /// `cargo/<devicehex>/` — one cargo home per authenticated requester (M5):
    /// the fetch step fills it and the run step reads it read-only (spec §7.1).
    /// Two requesters never share a cargo home, even if one sends the other's
    /// `repo_key` (spec §7.3/§12).
    pub fn requester_cargo_home_dir(&self, device_hex: &str) -> PathBuf {
        self.cargo_home_dir().join(device_hex)
    }

    /// The rustup toolchain root (`RUSTUP_HOME`), bound read-only at
    /// `/opt/toolchain` (spec §7.1). `softfig runner toolchain add` installs
    /// channels here. A test can symlink this path to a real rustup home.
    pub fn rustup_home(&self) -> PathBuf {
        self.root.join("rustup")
    }

    /// Create the state-root layout with the runner's ownership modes (root and
    /// `keys/` 0700; `log/` 0700). Idempotent.
    pub fn ensure_dirs(&self) -> Result<()> {
        create_private_dir(&self.root)?;
        create_private_dir(&self.keys_dir())?;
        create_private_dir(&self.log_dir())?;
        Ok(())
    }
}

fn create_private_dir(path: &Path) -> Result<()> {
    fs::create_dir_all(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_paths_are_under_root() {
        let dir = tempfile::tempdir().unwrap();
        let root = StateRoot::new(dir.path());
        assert_eq!(root.keys_dir(), dir.path().join("keys"));
        assert_eq!(root.serve_toml(), dir.path().join("serve.toml"));
        assert_eq!(root.accept_toml(), dir.path().join("accept.toml"));
        assert_eq!(root.cert_toml(), dir.path().join("cert.toml"));
        assert_eq!(root.log_dir(), dir.path().join("log"));
    }

    #[test]
    fn ensure_dirs_creates_private_layout() {
        let dir = tempfile::tempdir().unwrap();
        let root = StateRoot::new(dir.path().join("state"));
        root.ensure_dirs().unwrap();

        for p in [root.root().to_path_buf(), root.keys_dir(), root.log_dir()] {
            let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "{} must be 0700", p.display());
        }
    }

    #[test]
    fn ensure_dirs_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let root = StateRoot::new(dir.path());
        root.ensure_dirs().unwrap();
        root.ensure_dirs().unwrap();
    }

    #[test]
    fn requester_roots_namespace_by_device_id() {
        // M5: two requesters get disjoint mirror/cache/cargo-home roots, so a
        // second granted requester sending the first's `repo_key` still lands
        // in its own subtree, never the first's.
        let dir = tempfile::tempdir().unwrap();
        let root = StateRoot::new(dir.path());
        let a = "aa".repeat(64);
        let b = "bb".repeat(64);
        assert_eq!(
            root.requester_repos_dir(&a),
            dir.path().join("repos").join(&a)
        );
        assert_eq!(
            root.requester_cache_dir(&a),
            dir.path().join("cache").join(&a)
        );
        assert_eq!(
            root.requester_cargo_home_dir(&a),
            dir.path().join("cargo").join(&a)
        );
        assert_ne!(root.requester_repos_dir(&a), root.requester_repos_dir(&b));
        assert_ne!(root.requester_cache_dir(&a), root.requester_cache_dir(&b));
        assert_ne!(
            root.requester_cargo_home_dir(&a),
            root.requester_cargo_home_dir(&b)
        );
    }
}
