//! The signed canonical-JSON job attestation (spec remote-runner §8).
//!
//! `JobAttestation` is canonical (JCS-sorted) JSON, reusing the VCS's
//! `serde_jcs` canonicalizer (never a second one), signed by the runner's
//! Ed25519 attest key under the domain `softfig/runner/attestation/v1`.
//!
//! The signing message is the domain byte-prefix followed by
//! `BLAKE3(canonical_bytes)` — the same "sign the canonical digest" shape as a
//! VCS commit signature, with a domain prefix so an attestation signature can
//! never be confused with a commit signature (which signs a bare 32-byte
//! digest under the *identity* key) or any other use of the attest key.

use ed25519_dalek::{Signature, Signer, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::error::{NetError as Error, Result};
use crate::proto::{JobOffer, JobResult};
use crate::run_plan::signal_exit_code;
use crate::runner_cert::RunnerCert;

/// The `JobResult.exit_code` sentinel for a job killed by the time cap
/// (`timeout(1)`'s conventional 124).
pub const TIMEOUT_EXIT: i32 = 124;
/// The `JobResult.exit_code` sentinel for a job killed by the memory cap
/// (128 + SIGKILL).
pub const OOM_EXIT: i32 = 137;
/// `JobResult.exit_code` for a cancelled job (128 + SIGTERM). The attestation
/// records the richer `exit.reason = "cancelled"`; this is the wire exit code.
pub const CANCELLED_EXIT: i32 = 143;

/// Domain-separation prefix for the attestation signing message. Versioned so a
/// future attestation scheme can coexist; distinct from the runner-certificate
/// domain (`softfig/runner/delegation/v1`) and every commit-signature context.
pub const ATTEST_DOMAIN: &[u8] = b"softfig/runner/attestation/v1";

/// The typed source id (spec §4.5) as it appears in the attestation: the hash
/// format, the tree root, and the snapshot commit it was built from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceRef {
    pub format: String,
    pub root: String,
    pub commit: String,
}

/// The toolchain the runner used (spec §8): the `rustc` version line, the host
/// target triple, and the libc. Empty strings mean "unknown" (no rustc on the
/// runner, or a cap-killed payload that never wrote a report).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolchainInfo {
    pub rustc: String,
    pub host_triple: String,
    pub libc: String,
}

/// One name/value environment binding. The attestation sorts these by name so
/// the canonical form is independent of insertion order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvBinding {
    pub name: String,
    pub value: String,
}

/// The job's exit: exactly one of `code` (a normal exit), `signal` (the run
/// step was signal-killed), or `reason` (a resource-cap kill, e.g. "time").
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitInfo {
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub signal: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub reason: Option<String>,
}

impl ExitInfo {
    /// A normal exit code.
    pub fn code(code: i32) -> Self {
        Self { code: Some(code), signal: None, reason: None }
    }

    /// A signal-killed run step.
    pub fn signal(signal: i32) -> Self {
        Self { code: None, signal: Some(signal), reason: None }
    }

    /// A resource-cap kill (reason is `CapsHit::as_str()`: "time" | "memory").
    pub fn reason(reason: &str) -> Self {
        Self { code: None, signal: None, reason: Some(reason.to_string()) }
    }

    /// The process exit code this exit stands for, the way the runner reports it
    /// on the wire: the code itself, `128 + signal` for a signal kill, and the
    /// fixed sentinel for a cap kill or a cancel. `None` for anything that is not
    /// exactly one well-formed exit — the requester treats that as invalid, never
    /// as a guess.
    pub fn wire_exit_code(&self) -> Option<i32> {
        match (self.code, self.signal, self.reason.as_deref()) {
            (Some(code), None, None) => Some(code),
            (None, Some(signal), None) => Some(signal_exit_code(signal)),
            (None, None, Some("time")) => Some(TIMEOUT_EXIT),
            (None, None, Some("memory")) => Some(OOM_EXIT),
            (None, None, Some("cancelled")) => Some(CANCELLED_EXIT),
            _ => None,
        }
    }
}

/// One collected artifact (spec §8): path, size, BLAKE3.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactEntry {
    pub path: String,
    pub size: u64,
    pub blake3: String,
}

/// The attestation object (spec §8). Binary fields are lowercase hex; `env` is
/// sorted by name; `sandbox_policy` is the hex BLAKE3 of the resolved run
/// policy (`None` when the offer named no command, so no run step happened).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobAttestation {
    pub job_id: String,
    pub requester_device: String,
    pub runner_device: String,
    pub runner_cert_serial: String,
    pub source: SourceRef,
    pub repo_key: String,
    pub profile: String,
    pub cmd: Vec<String>,
    pub env: Vec<EnvBinding>,
    pub network: String,
    pub cache: String,
    pub toolchain: ToolchainInfo,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub sandbox_policy: Option<String>,
    pub exit: ExitInfo,
    pub started_at: i64,
    pub finished_at: i64,
    pub artifacts: Vec<ArtifactEntry>,
    pub log_blake3: String,
}

impl JobAttestation {
    /// The canonical (JCS-sorted) bytes this attestation signs over.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        serde_jcs::to_vec(self).map_err(Error::from)
    }

    /// `BLAKE3(canonical_bytes)` — the fixed 32-byte digest the signature
    /// covers, and what §6 step 9 records as `attestation_hash`.
    pub fn hash(&self) -> Result<[u8; 32]> {
        Ok(*blake3::hash(&self.canonical_bytes()?).as_bytes())
    }

    /// The exact bytes the attest key signs: the domain prefix followed by the
    /// canonical digest (see the module doc).
    pub fn signing_message(&self) -> Result<Vec<u8>> {
        let mut msg = Vec::with_capacity(ATTEST_DOMAIN.len() + 32);
        msg.extend_from_slice(ATTEST_DOMAIN);
        msg.extend_from_slice(&self.hash()?);
        Ok(msg)
    }

    /// Sign with the runner's attest key.
    pub fn sign(&self, signing_key: &ed25519_dalek::SigningKey) -> Result<[u8; 64]> {
        Ok(signing_key.sign(&self.signing_message()?).to_bytes())
    }

    /// Verify a signature over this attestation under the runner's attest key.
    /// Never panics — a bad key, bad signature, or a non-verifying signature all
    /// return `false`.
    pub fn verify(&self, attest_pubkey: &[u8; 32], signature: &[u8; 64]) -> bool {
        let Ok(vk) = VerifyingKey::from_bytes(attest_pubkey) else {
            return false;
        };
        let Ok(msg) = self.signing_message() else {
            return false;
        };
        vk.verify(&msg, &Signature::from_bytes(signature)).is_ok()
    }
}

/// A signed attestation as carried in `JobResult.attestation`: the attestation
/// plus the attest key's signature (lowercase hex). The signature covers the
/// [`JobAttestation::signing_message`] bytes, not this container — the container
/// is the transport wrapper and is plain JSON, not itself canonical.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedAttestation {
    pub attestation: JobAttestation,
    pub signature: String,
}

impl SignedAttestation {
    /// Serialize to the `JobResult.attestation` bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(self).map_err(Error::from)
    }

    /// Parse from `JobResult.attestation` bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        serde_json::from_slice(bytes).map_err(Error::from)
    }

    /// Verify the signature against the runner's attest public key (from the
    /// requester's cached certificate). Never panics.
    pub fn verify(&self, attest_pubkey: &[u8; 32]) -> bool {
        let Some(sig) = hex::decode(self.signature.trim())
            .ok()
            .and_then(|b| b.try_into().ok())
        else {
            return false;
        };
        self.attestation.verify(attest_pubkey, &sig)
    }
}

/// Verify the parts of a runner's `JobResult` that need no offer (review 041
/// M2): the attestation must carry a valid signature under the verified cert's
/// `runner_attest_pubkey`, name this `job_id`, this cert's serial and device,
/// and be the only source of the exit code (the unsigned `JobResult.exit_code`
/// must agree with it). This is all an attach can check, since it has no offer
/// in hand. Returns the signed attestation and its exit code.
pub fn verify_result_identity(
    result: &JobResult,
    job_id: &[u8],
    cert: &RunnerCert,
) -> std::result::Result<(JobAttestation, i32), String> {
    if result.attestation.is_empty() {
        return Err("the runner returned no attestation".into());
    }
    let signed = SignedAttestation::from_bytes(&result.attestation)
        .map_err(|e| format!("malformed attestation: {e}"))?;
    if !signed.verify(&cert.runner_attest_pubkey) {
        return Err("attestation signature does not verify under the runner's attest key".into());
    }
    let a = signed.attestation;
    if a.job_id != hex::encode(job_id) || result.job_id != job_id {
        return Err("attestation is for a different job".into());
    }
    if a.runner_cert_serial != hex::encode(cert.serial) || a.runner_device != hex::encode(cert.device_id)
    {
        return Err("attestation names a different runner certificate".into());
    }
    let exit = a
        .exit
        .wire_exit_code()
        .ok_or_else(|| "attestation carries a malformed exit".to_string())?;
    if result.exit_code != exit {
        return Err(format!(
            "attested exit {exit} disagrees with the reported exit {}",
            result.exit_code
        ));
    }
    Ok((a, exit))
}

/// [`verify_result_identity`], plus: the attestation must describe exactly the
/// job that was offered (source, repo key, profile, cmd, env, network, cache).
/// Returns the attested exit code, or the reason the result is not to be
/// believed.
pub fn verify_result(
    result: &JobResult,
    offer: &JobOffer,
    cert: &RunnerCert,
) -> std::result::Result<i32, String> {
    let (a, exit) = verify_result_identity(result, &offer.job_id, cert)?;

    let mut mismatch = Vec::new();
    let mut check = |field: &str, ok: bool| {
        if !ok {
            mismatch.push(field.to_string());
        }
    };
    let source = softfig_source::SourceId::decode(&offer.source_id);
    check(
        "source",
        source.is_some_and(|id| {
            a.source.format == id.format.as_str()
                && a.source.root == id.hex()
                && a.source.commit == hex::encode(&offer.snapshot_commit)
        }),
    );
    check("repo_key", a.repo_key == hex::encode(&offer.repo_key));
    check("profile", a.profile == offer.profile);
    check("cmd", a.cmd == offer.cmd);
    let mut env: Vec<EnvBinding> = offer
        .env
        .iter()
        .map(|e| EnvBinding { name: e.name.clone(), value: e.value.clone() })
        .collect();
    env.sort_unstable_by(|x, y| x.name.cmp(&y.name));
    check("env", a.env == env);
    check("network", a.network == offer.network);
    check("cache", a.cache == offer.cache);
    if !mismatch.is_empty() {
        return Err(format!("attestation does not match the offer: {}", mismatch.join(", ")));
    }
    Ok(exit)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{SigningKey, Verifier};

    fn attestation() -> JobAttestation {
        JobAttestation {
            job_id: "ab".repeat(16),
            requester_device: "cd".repeat(32),
            runner_device: "ef".repeat(32),
            runner_cert_serial: "11".repeat(16),
            source: SourceRef {
                format: "git-sha1".into(),
                root: "aa".repeat(20),
                commit: "bb".repeat(20),
            },
            repo_key: "cc".repeat(32),
            profile: "gate".into(),
            cmd: vec!["cargo".into(), "test".into()],
            env: vec![
                EnvBinding { name: "B".into(), value: "2".into() },
                EnvBinding { name: "A".into(), value: "1".into() },
            ],
            network: "none".into(),
            cache: "shared".into(),
            toolchain: ToolchainInfo {
                rustc: "1.85.0".into(),
                host_triple: "x86_64-unknown-linux-gnu".into(),
                libc: "gnu".into(),
            },
            sandbox_policy: Some("dd".repeat(32)),
            exit: ExitInfo::code(0),
            started_at: 1_800_000_000,
            finished_at: 1_800_000_100,
            artifacts: vec![ArtifactEntry {
                path: "target/release/softfig".into(),
                size: 42,
                blake3: "ee".repeat(32),
            }],
            log_blake3: "ff".repeat(32),
        }
    }

    #[test]
    fn canonical_bytes_are_jcs_sorted_and_deterministic() {
        let a = attestation();
        // Canonical JSON sorts object keys: `job_id` is not alphabetically
        // first, so the canonical form must start with a sorted key (e.g.
        // "artifacts") rather than the struct's field order.
        let bytes = a.canonical_bytes().unwrap();
        let text = String::from_utf8(bytes.clone()).unwrap();
        assert!(text.starts_with("{\"artifacts\""), "canonical JSON must sort keys: {text}");
        // Deterministic across two calls.
        assert_eq!(bytes, a.canonical_bytes().unwrap());
    }

    #[test]
    fn sign_then_verify_round_trips() {
        let a = attestation();
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let pubkey = sk.verifying_key().to_bytes();
        let sig = a.sign(&sk).unwrap();
        assert!(a.verify(&pubkey, &sig));
    }

    #[test]
    fn tampered_attestation_is_rejected() {
        let a = attestation();
        let sk = SigningKey::from_bytes(&[8u8; 32]);
        let pubkey = sk.verifying_key().to_bytes();
        let sig = a.sign(&sk).unwrap();

        // Flip one bit of a field: the digest changes, the signature no longer
        // verifies.
        let mut tampered = a.clone();
        tampered.exit = ExitInfo::code(1);
        assert!(!tampered.verify(&pubkey, &sig));
    }

    #[test]
    fn wrong_key_is_rejected() {
        let a = attestation();
        let sk = SigningKey::from_bytes(&[9u8; 32]);
        let sig = a.sign(&sk).unwrap();
        let other = SigningKey::from_bytes(&[10u8; 32]).verifying_key().to_bytes();
        assert!(!a.verify(&other, &sig));
    }

    #[test]
    fn signed_attestation_round_trips_and_verifies() {
        let a = attestation();
        let sk = SigningKey::from_bytes(&[11u8; 32]);
        let pubkey = sk.verifying_key().to_bytes();
        let sig = a.sign(&sk).unwrap();
        let signed = SignedAttestation { attestation: a.clone(), signature: hex::encode(sig) };

        let bytes = signed.to_bytes().unwrap();
        let parsed = SignedAttestation::from_bytes(&bytes).unwrap();
        assert_eq!(parsed, signed);
        assert!(parsed.verify(&pubkey));

        // Tamper the wrapped attestation, re-encode, re-parse: still fails.
        let mut bad = parsed.clone();
        bad.attestation.exit = ExitInfo::code(1);
        let bad_bytes = bad.to_bytes().unwrap();
        let bad_parsed = SignedAttestation::from_bytes(&bad_bytes).unwrap();
        assert!(!bad_parsed.verify(&pubkey));
    }

    #[test]
    fn domain_separates_attestation_from_a_bare_digest_signature() {
        // A signature over the bare digest (a commit-shaped signature) must not
        // verify as an attestation signature, because the attestation signs
        // `domain || digest`.
        let a = attestation();
        let sk = SigningKey::from_bytes(&[12u8; 32]);
        let pubkey = sk.verifying_key().to_bytes();
        let digest = a.hash().unwrap();
        let bare_sig = sk.sign(&digest).to_bytes();
        assert!(!a.verify(&pubkey, &bare_sig));
        // Sanity: the verifier agrees the bare signature is valid over the bare
        // digest, so the failure above is genuinely the domain, not the key.
        let vk = VerifyingKey::from_bytes(&pubkey).unwrap();
        assert!(vk.verify(&digest, &Signature::from_bytes(&bare_sig)).is_ok());
    }

    // ----- verify_result / verify_result_identity (review 041 M2) -----

    use crate::proto::EnvEntry;

    const ATTEST_SEED: [u8; 32] = [21; 32];

    fn cert() -> RunnerCert {
        RunnerCert {
            device_id: [0x31; 32],
            runner_transport_pubkey: [0x32; 32],
            runner_attest_pubkey: SigningKey::from_bytes(&ATTEST_SEED).verifying_key().to_bytes(),
            serial: [0x33; 16],
            issued_at: 1_800_000_000,
            expires_at: 1_800_086_400,
        }
    }

    fn offer() -> JobOffer {
        JobOffer {
            job_id: vec![0xab; 16],
            repo_key: vec![0xcc; 32],
            source_id: {
                let mut v = vec![1u8];
                v.extend_from_slice(&[0xaa; 20]);
                v
            },
            snapshot_commit: vec![0xbb; 20],
            profile: "gate".into(),
            cmd: vec!["cargo".into(), "test".into()],
            env: vec![
                EnvEntry { name: "B".into(), value: "2".into() },
                EnvEntry { name: "A".into(), value: "1".into() },
            ],
            network: "none".into(),
            cache: "shared".into(),
            ..Default::default()
        }
    }

    /// The attestation a faithful runner holding `cert()` would produce for
    /// `offer()`.
    fn faithful() -> JobAttestation {
        let mut a = attestation();
        a.job_id = hex::encode(vec![0xab; 16]);
        a.runner_device = hex::encode([0x31u8; 32]);
        a.runner_cert_serial = hex::encode([0x33u8; 16]);
        a.repo_key = hex::encode(vec![0xcc; 32]);
        // The runner sorts env by name (the canonical form).
        a.env.sort_unstable_by(|x, y| x.name.cmp(&y.name));
        a
    }

    fn result_for(a: &JobAttestation, exit_code: i32) -> JobResult {
        let sk = SigningKey::from_bytes(&ATTEST_SEED);
        let sig = a.sign(&sk).unwrap();
        JobResult {
            job_id: vec![0xab; 16],
            exit_code,
            attestation: SignedAttestation { attestation: a.clone(), signature: hex::encode(sig) }
                .to_bytes()
                .unwrap(),
        }
    }

    #[test]
    fn a_faithful_signed_result_verifies_and_yields_the_attested_exit() {
        assert_eq!(verify_result(&result_for(&faithful(), 0), &offer(), &cert()), Ok(0));
        let mut a = faithful();
        a.exit = ExitInfo::signal(9);
        assert_eq!(verify_result(&result_for(&a, 137), &offer(), &cert()), Ok(137));
        a.exit = ExitInfo::reason("time");
        assert_eq!(verify_result(&result_for(&a, 124), &offer(), &cert()), Ok(124));
    }

    #[test]
    fn a_result_signed_by_another_key_is_refused() {
        let mut r = result_for(&faithful(), 0);
        let mut signed = SignedAttestation::from_bytes(&r.attestation).unwrap();
        let other = SigningKey::from_bytes(&[22; 32]);
        signed.signature = hex::encode(signed.attestation.sign(&other).unwrap());
        r.attestation = signed.to_bytes().unwrap();
        let e = verify_result(&r, &offer(), &cert()).unwrap_err();
        assert!(e.contains("signature"), "{e}");
    }

    #[test]
    fn a_tampered_attestation_body_is_refused() {
        let mut r = result_for(&faithful(), 0);
        let mut signed = SignedAttestation::from_bytes(&r.attestation).unwrap();
        signed.attestation.log_blake3 = "00".repeat(32);
        r.attestation = signed.to_bytes().unwrap();
        let e = verify_result(&r, &offer(), &cert()).unwrap_err();
        assert!(e.contains("signature"), "{e}");
    }

    #[test]
    fn an_empty_or_garbled_attestation_is_refused() {
        let mut r = result_for(&faithful(), 0);
        r.attestation.clear();
        assert!(verify_result(&r, &offer(), &cert()).is_err());
        r.attestation = b"not json".to_vec();
        assert!(verify_result(&r, &offer(), &cert()).is_err());
    }

    #[test]
    fn every_offered_field_is_compared() {
        type Mutation = Box<dyn Fn(&mut JobAttestation)>;
        let cases: Vec<(&str, Mutation)> = vec![
            ("source", Box::new(|a| a.source.root = "00".repeat(20))),
            ("source", Box::new(|a| a.source.format = "git-sha256".into())),
            ("source", Box::new(|a| a.source.commit = "00".repeat(20))),
            ("repo_key", Box::new(|a| a.repo_key = "00".repeat(32))),
            ("profile", Box::new(|a| a.profile = "other".into())),
            ("cmd", Box::new(|a| a.cmd = vec!["true".into()])),
            ("env", Box::new(|a| a.env.pop().map(drop).unwrap_or(()))),
            ("env", Box::new(|a| a.env[0].value = "9".into())),
            ("network", Box::new(|a| a.network = "egress".into())),
            ("cache", Box::new(|a| a.cache = "fresh".into())),
        ];
        for (field, mutate) in cases {
            let mut a = faithful();
            mutate(&mut a);
            let e = verify_result(&result_for(&a, 0), &offer(), &cert()).unwrap_err();
            assert!(e.contains("does not match the offer") && e.contains(field), "{field}: {e}");
        }
    }

    #[test]
    fn a_result_for_another_job_cert_or_exit_is_refused() {
        let mut a = faithful();
        a.job_id = hex::encode(vec![0x01; 16]);
        assert!(verify_result(&result_for(&a, 0), &offer(), &cert()).unwrap_err().contains("different job"));
        let mut a = faithful();
        a.runner_cert_serial = hex::encode([0x44u8; 16]);
        assert!(verify_result(&result_for(&a, 0), &offer(), &cert()).unwrap_err().contains("certificate"));
        // The unsigned wire exit must agree with the signed one.
        let e = verify_result(&result_for(&faithful(), 3), &offer(), &cert()).unwrap_err();
        assert!(e.contains("disagrees"), "{e}");
        // A malformed exit (both a code and a signal) is not guessed at.
        let mut a = faithful();
        a.exit = ExitInfo { code: Some(0), signal: Some(9), reason: None };
        assert!(verify_result(&result_for(&a, 0), &offer(), &cert()).unwrap_err().contains("malformed exit"));
    }

    #[test]
    fn identity_check_alone_needs_no_offer() {
        let (a, exit) =
            verify_result_identity(&result_for(&faithful(), 0), &[0xab; 16], &cert()).unwrap();
        assert_eq!((a.profile.as_str(), exit), ("gate", 0));
        assert!(verify_result_identity(&result_for(&faithful(), 0), &[0x01; 16], &cert()).is_err());
    }
}
