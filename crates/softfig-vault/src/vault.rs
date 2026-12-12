//! Public `Vault` handle: init, unlock, recover. The handle is just a path —
//! no secrets are held until `unlock` returns a `VaultSession`.

use std::fs;
use std::path::{Path, PathBuf};

use crate::error::{Result, VaultError};
use crate::identity::{self, Identity};
use crate::kek::{self, Kek};
use crate::master::{self, MasterKey, MasterKeyStore};
use crate::params::{ActiveKey, VaultParams, aad};
use crate::recovery::RecoveryPhrase;
use crate::recovery_policy::{self, RecoveryPath, RecoveryPolicy};
use crate::session::VaultSession;
use crate::storage::{self, VaultPaths};
use crate::transport::{self, TransportKey};
use crate::wrappings;

#[derive(Debug, Clone)]
pub struct Vault {
    paths: VaultPaths,
}

impl Vault {
    /// Construct a handle from a garden root path. Does not check that a
    /// vault is actually initialized there. M1c callers use this; M2a
    /// callers (with relocated state) use [`Self::at_state_root`].
    pub fn at(garden_root: &Path) -> Self {
        Self {
            paths: VaultPaths::for_garden(garden_root),
        }
    }

    /// M2a: vault lives under a relocated state root (e.g.,
    /// `~/.local/share/softfig/<repo_id>/.softfig/vault/`).
    pub fn at_state_root(state_root: &Path) -> Self {
        Self {
            paths: VaultPaths::for_state_root(state_root),
        }
    }

    pub fn paths(&self) -> &VaultPaths {
        &self.paths
    }

    pub fn is_initialized(&self) -> bool {
        self.paths.exists()
    }

    /// Initialize a fresh vault: generate K, M_1, identity, return the
    /// recovery phrase exactly once. Caller must show the phrase to the
    /// user and drop it; the vault never stores it in plaintext.
    pub fn init(
        garden_root: &Path,
        passphrase: &[u8],
    ) -> Result<(Self, VaultSession, RecoveryPhrase)> {
        Self::init_with_params(garden_root, passphrase, VaultParams::default())
    }

    /// Like [`init`] but lets the caller pick non-default parameters
    /// (e.g., weaker Argon2id cost for tests, or stronger for high-threat
    /// installations).
    pub fn init_with_params(
        garden_root: &Path,
        passphrase: &[u8],
        params: VaultParams,
    ) -> Result<(Self, VaultSession, RecoveryPhrase)> {
        let paths = VaultPaths::for_garden(garden_root);
        if paths.exists() {
            return Err(VaultError::AlreadyInitialized(paths.root.clone()));
        }
        storage::ensure_dirs(&paths)?;

        storage::store_params(&paths, &params)?;

        let kek = Kek::generate();

        // Self-path passphrase wrapping.
        let wrapped_self =
            kek::wrap_kek_under_passphrase(passphrase, &kek, &params.argon2, aad::KEK_SELF)?;
        wrappings::write_wrapping(&paths.kek_self(), &wrapped_self)?;

        // Recovery passphrase wrapping.
        let recovery = RecoveryPhrase::generate();
        let wrapped_recovery = kek::wrap_kek_under_passphrase(
            &recovery.as_passphrase_bytes(),
            &kek,
            &params.argon2,
            aad::KEK_RECOVERY,
        )?;
        wrappings::write_wrapping(&paths.kek_recovery(), &wrapped_recovery)?;

        // First master generation + identity.
        let m1 = MasterKey::generate(1);
        master::write_master(&paths, &kek, &m1)?;
        storage::store_active(&paths, &ActiveKey { master_key_id: 1 })?;

        let identity = Identity::generate();
        identity::write_identity(&paths, &kek, &identity)?;

        // Declare the shape `init` just built. This is not the tool inventing
        // an intent on the user's behalf — the two doors were created by this
        // very call, so the declaration is a true statement about them, and
        // there is no divergence for it to paper over. Leaving a fresh vault
        // undeclared would instead make "undeclared" the permanent normal
        // state, which is the silence this milestone exists to break. Re-declare
        // at any time with `vault recovery declare`.
        recovery_policy::store_declared_policy(
            &paths,
            &RecoveryPolicy::new([RecoveryPath::Passphrase, RecoveryPath::Phrase]),
        )?;

        // M5a: the X25519 transport key joins M and the identity under K.
        let transport = TransportKey::generate();
        transport::write_transport(&paths, &kek, &transport)?;

        let mut masters = MasterKeyStore::new(1);
        masters.insert(m1);

        let session = VaultSession {
            paths: paths.clone(),
            kek,
            masters,
            identity,
            transport,
        };
        Ok((Self { paths }, session, recovery))
    }

    /// Unlock the vault using the self-path passphrase.
    pub fn unlock(&self, passphrase: &[u8]) -> Result<VaultSession> {
        self.unlock_with(passphrase, aad::KEK_SELF, &self.paths.kek_self())
    }

    /// Unlock using the recovery phrase.
    pub fn unlock_with_recovery(&self, phrase: &RecoveryPhrase) -> Result<VaultSession> {
        let bytes = phrase.as_passphrase_bytes();
        self.unlock_with(&bytes, aad::KEK_RECOVERY, &self.paths.kek_recovery())
    }

    fn unlock_with(
        &self,
        secret: &[u8],
        wrap_aad: &[u8],
        wrap_path: &PathBuf,
    ) -> Result<VaultSession> {
        if !self.is_initialized() {
            return Err(VaultError::NotInitialized(self.paths.root.clone()));
        }
        let params = storage::load_params(&self.paths)?;
        let wrapped = fs::read(wrap_path)?;
        let kek = kek::unwrap_kek_under_passphrase(secret, &wrapped, &params.argon2, wrap_aad)?;
        self.build_session(kek)
    }

    /// Build the in-memory [`VaultSession`] from an already-unwrapped KEK:
    /// load the active master pointer, read all master generations, the
    /// identity, and the transport key. Shared by the passphrase/recovery
    /// `unlock` paths and the growlight `redeem_relock` path — every route to
    /// Unlocked lands the same session shape.
    pub(crate) fn build_session(&self, kek: Kek) -> Result<VaultSession> {
        let active = storage::load_active(&self.paths)?;
        let masters = master::read_all(&self.paths, &kek, active.master_key_id)?;
        let identity = identity::read_identity(&self.paths, &kek)?;
        // M5a: auto-generate the transport key on unlock if absent, so vaults
        // initialised before M5a gain one without re-init.
        let transport = transport::read_or_init_transport(&self.paths, &kek)?;
        Ok(VaultSession {
            paths: self.paths.clone(),
            kek,
            masters,
            identity,
            transport,
        })
    }

    /// Growlight relock: redeem a minted token + its on-tmpfs blob into a
    /// full [`VaultSession`], identical to a passphrase `unlock`. Verifies the
    /// authenticated expiry against `now` (unix seconds), recomputes the vault
    /// fingerprint, and unwraps the KEK under the token. Fails closed on
    /// expiry, fingerprint mismatch (cross-garden reuse), or a tampered blob.
    ///
    /// The caller (daemon) is responsible for reading + deleting the blob file
    /// — this never touches the filesystem beyond the vault tree.
    pub fn redeem_relock(
        &self,
        token: &crate::relock::RelockToken,
        blob_bytes: &[u8],
        now: i64,
    ) -> Result<VaultSession> {
        if !self.is_initialized() {
            return Err(VaultError::NotInitialized(self.paths.root.clone()));
        }
        let blob = crate::relock::RelockBlob::decode(blob_bytes)?;
        if now >= blob.expires_at {
            return Err(VaultError::RelockExpired);
        }
        let fingerprint = crate::relock::vault_fingerprint(&self.paths)?;
        let aad = crate::relock::relock_aad(&fingerprint, blob.expires_at);
        let kek = kek::unwrap_kek_under_token(token.expose(), &blob.wrapped, &aad)?;
        self.build_session(kek)
    }

    /// Recover from a forgotten passphrase: unlock with the recovery phrase,
    /// then re-wrap K under a new passphrase. Old `k.self` is replaced.
    ///
    /// # The cost the new door gets
    ///
    /// [`crate::wrappings::new_door_params`]: whatever `k.self` opens under
    /// now, not whatever `params.toml` says. Deriving from the file would make
    /// this verb a way to silently undo a [`crate::rewrap`] — the floor
    /// `rewrap` refuses to cross, crossed by a different door — and there is
    /// no `--allow-downgrade` here to consent to it with. When `k.self` cannot
    /// be read at all, which is the state this verb repairs, the fallback is
    /// `params.toml` and recovery still runs. Recovery is the last door: it
    /// warns, it does not refuse.
    ///
    /// # Publishing
    ///
    /// The same standard [`crate::rewrap::apply`] holds itself to, and for a
    /// stronger reason — `rewrap` replaces a door its caller can already open,
    /// while this one replaces a door whose secret is by premise lost. The new
    /// bytes are proven to reproduce `K` in memory before they replace bytes
    /// that already do, and the publish is crash-atomic, so an interrupted
    /// recovery leaves the old `k.self` intact rather than a torn one that no
    /// passphrase and no phrase can open.
    pub fn recover(&self, phrase: &RecoveryPhrase, new_passphrase: &[u8]) -> Result<()> {
        let params = storage::load_params(&self.paths)?;
        let wrapped_recovery = fs::read(self.paths.kek_recovery())?;
        let kek = kek::unwrap_kek_under_passphrase(
            &phrase.as_passphrase_bytes(),
            &wrapped_recovery,
            &params.argon2,
            aad::KEK_RECOVERY,
        )?;

        let target = wrappings::new_door_params(&self.paths, &params.argon2);
        let new_self =
            kek::wrap_kek_under_passphrase(new_passphrase, &kek, &target, aad::KEK_SELF)?;

        let proof =
            kek::unwrap_kek_under_passphrase(new_passphrase, &new_self, &target, aad::KEK_SELF)?;
        if proof.expose() != kek.expose() {
            return Err(VaultError::Malformed(
                "the new k.self did not reproduce K — refusing to publish it",
            ));
        }

        wrappings::write_wrapping(&self.paths.kek_self(), &new_self)?;
        // The declared policy is deliberately untouched: recovery replaces the
        // secret behind the self-path door, it does not add or remove a door.
        Ok(())
    }
}
