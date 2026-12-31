//! The runner's stored certificate (spec §3.1): the device identity's signed
//! certificate, plus its signature, held at `cert.toml`.
//!
//! runnerd stores the certificate as the *hex-string wire form* (the exact
//! serde shape `softfig-net::runner_cert::RunnerCert` serializes to, shared here
//! as a plain struct) plus the identity's signature. This on-disk form keeps the
//! storage self-contained; the wire module (`wire.rs`) converts it to the
//! protobuf `RunnerHandshake` payload for the Noise handshake (slice 003). The
//! fields are otherwise opaque to runnerd — it reports `serial`/`expires_at`
//! (status), hands the record to a requester's handshake, and revokes it.
//!
//! This struct's field set MUST stay byte-compatible with
//! `softfig-ipc::verbs::RunnerCertWire` + a `signature` field.

use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::Result;

/// The signed runner certificate as stored in `cert.toml`. Keys and serial are
/// lowercase hex; the signature is the device identity's Ed25519 signature over
/// the canonical bytes, also lowercase hex.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredCert {
    pub device_id: String,
    pub runner_transport_pubkey: String,
    pub runner_attest_pubkey: String,
    pub serial: String,
    pub issued_at: i64,
    pub expires_at: i64,
    pub signature: String,
}

impl StoredCert {
    pub fn load(path: &Path) -> Result<Self> {
        Ok(toml::from_str(&fs::read_to_string(path)?)?)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        fs::write(path, toml::to_string_pretty(self)?)?;
        Ok(())
    }
}

/// A signed revocation record (spec §3.1). runnerd presents these in the Noise
/// handshake (`RunnerHandshake.revocations`) so a requester that still trusts
/// the revoked certificate learns of it on its next contact.
///
/// The two key fields are runnerd-local: copied from `cert.toml` at revoke time
/// when its serial matches, so `store-cert` can refuse to re-certify the keys of
/// a revoked certificate (a stolen runner key stays revoked across `renew`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredRevocation {
    pub device_id: String,
    pub serial: String,
    pub signature: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runner_transport_pubkey: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runner_attest_pubkey: Option<String>,
}

impl StoredRevocation {
    /// True when `cert` carries either key this revocation retired.
    pub fn retires_keys_of(&self, cert: &StoredCert) -> bool {
        self.runner_transport_pubkey.as_deref() == Some(cert.runner_transport_pubkey.as_str())
            || self.runner_attest_pubkey.as_deref() == Some(cert.runner_attest_pubkey.as_str())
    }
}

/// The revocation records held at `revocations.toml` (`[[revocation]]` entries),
/// oldest first.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevocationList {
    #[serde(default, rename = "revocation")]
    pub records: Vec<StoredRevocation>,
}

impl RevocationList {
    /// Load the list; a missing file is an empty list, a corrupt one is an
    /// error (fail closed: a runner that cannot read its revocations must not
    /// present the certificate they may have revoked).
    pub fn load(path: &Path) -> Result<Self> {
        match fs::read_to_string(path) {
            Ok(text) => Ok(toml::from_str(&text)?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e.into()),
        }
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let tmp = path.with_extension("toml.tmp");
        fs::write(&tmp, toml::to_string_pretty(self)?)?;
        fs::rename(&tmp, path)?;
        Ok(())
    }

    pub fn contains_serial(&self, serial: &str) -> bool {
        self.records.iter().any(|r| r.serial == serial)
    }

    /// Add `record` unless its serial is already held. Returns whether it was new.
    pub fn add(&mut self, record: StoredRevocation) -> bool {
        if self.contains_serial(&record.serial) {
            return false;
        }
        self.records.push(record);
        true
    }

    /// The revocation that retired a key of `cert`, if any.
    pub fn retiring(&self, cert: &StoredCert) -> Option<&StoredRevocation> {
        self.records
            .iter()
            .find(|r| r.serial == cert.serial || r.retires_keys_of(cert))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_cert_round_trips() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cert.toml");
        let c = StoredCert {
            device_id: "aa".repeat(32),
            runner_transport_pubkey: "bb".repeat(32),
            runner_attest_pubkey: "cc".repeat(32),
            serial: "dd".repeat(16),
            issued_at: 1_800_000_000,
            expires_at: 1_800_000_000 + softfig_net::RUNNER_MAX_LIFETIME_SECS,
            signature: "ee".repeat(64),
        };
        c.save(&path).unwrap();
        assert_eq!(StoredCert::load(&path).unwrap(), c);
    }

    fn record(serial: &str) -> StoredRevocation {
        StoredRevocation {
            device_id: "aa".repeat(32),
            serial: serial.repeat(16),
            signature: "ee".repeat(64),
            runner_transport_pubkey: None,
            runner_attest_pubkey: None,
        }
    }

    fn cert_with(serial: &str, transport: &str, attest: &str) -> StoredCert {
        StoredCert {
            device_id: "aa".repeat(32),
            runner_transport_pubkey: transport.repeat(32),
            runner_attest_pubkey: attest.repeat(32),
            serial: serial.repeat(16),
            issued_at: 0,
            expires_at: 1,
            signature: "ee".repeat(64),
        }
    }

    #[test]
    fn revocation_list_round_trips_and_missing_file_is_empty() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("revocations.toml");
        assert_eq!(
            RevocationList::load(&path).unwrap(),
            RevocationList::default()
        );
        let mut list = RevocationList::default();
        let mut r = record("dd");
        r.runner_transport_pubkey = Some("bb".repeat(32));
        assert!(list.add(r));
        assert!(list.add(record("d1")));
        list.save(&path).unwrap();
        assert_eq!(RevocationList::load(&path).unwrap(), list);
    }

    #[test]
    fn revocation_list_dedups_by_serial() {
        let mut list = RevocationList::default();
        assert!(list.add(record("dd")));
        assert!(!list.add(record("dd")));
        assert_eq!(list.records.len(), 1);
    }

    #[test]
    fn corrupt_revocation_list_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("revocations.toml");
        fs::write(&path, "[[revocation]]\nserial = 5\n").unwrap();
        assert!(RevocationList::load(&path).is_err());
    }

    #[test]
    fn retiring_matches_serial_or_either_key() {
        let mut r = record("dd");
        r.runner_transport_pubkey = Some("bb".repeat(32));
        r.runner_attest_pubkey = Some("cc".repeat(32));
        let mut list = RevocationList::default();
        list.add(r);
        // Same serial.
        assert!(list.retiring(&cert_with("dd", "01", "02")).is_some());
        // New serial, reused transport key.
        assert!(list.retiring(&cert_with("11", "bb", "02")).is_some());
        // New serial, reused attest key.
        assert!(list.retiring(&cert_with("11", "01", "cc")).is_some());
        // Fresh serial and fresh keys.
        assert!(list.retiring(&cert_with("11", "01", "02")).is_none());
    }
}
