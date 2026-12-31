//! `softfig runner …` — the remote-runner control surface (spec §9, slice 002).
//!
//! A runner is a paired peer running `softfig-runnerd` under its own
//! `softfig-runner` uid. The runner's own identity is a delegated certificate
//! the device identity signs; the CLI drives three things:
//!
//! * **runnerd's admin socket** (`/run/softfig-runner/admin.sock` by
//!   default), gated by `SO_PEERCRED` to the owner uid — `enable`/`disable`/
//!   `status`/`grant`/`revoke`/`apply`/`purge`/`toolchain list`/`store-cert`.
//! * **keeperd** (unlocked) for the identity-key signing: `runner_sign_cert`
//!   (enable/renew), `runner_sign_revoke` (revoke-cert), `pair_list` (grant
//!   reads the peer's keys from the ring), and `read_file` (apply reads the
//!   garden's `config/runner.toml` `[serve]`).
//! * **the human** for root steps: `toolchain add` shells `rustup` as
//!   `softfig-runner`, so it is written out as a fenced command, never run
//!   here (the loop never runs sudo).

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow};
use clap::{Args, Subcommand};
use serde_json::Value;
use softfig_ipc::{
    Request, runtime_socket_path,
    verbs::{
        PairListReply, ReadFileArgs, ReadFileReply, RunnerSignCertArgs, RunnerSignCertReply,
        RunnerSignRevokeArgs, RunnerSignRevokeReply, op,
    },
};
use softfig_runnerd::{
    admin::{AdminClient, ApplyArgs, GrantArgs, RevokeArgs, StoreCertArgs},
    cert::StoredCert,
    config::ServeConfig,
    state::DEFAULT_ADMIN_SOCKET,
};

/// Default admin socket path (`/run/softfig-runner/admin.sock`, outside the
/// 0700 state root so the owner uid can reach it).
fn default_admin_socket() -> PathBuf {
    PathBuf::from(DEFAULT_ADMIN_SOCKET)
}

#[derive(Subcommand, Debug)]
pub enum RunnerCmd {
    /// Enable the runner (generate keys if needed) and issue its certificate.
    Enable(RunnerArgs),
    /// Disable the runner.
    Disable(RunnerArgs),
    /// Show certificate expiry, accepted requesters, and the enforced `[serve]`.
    Status(RunnerArgs),
    /// Grant a ring peer permission to use this runner.
    Grant(GrantRevokeArgs),
    /// Revoke a ring peer and purge its mirrors.
    Revoke(GrantRevokeArgs),
    /// Re-issue the certificate (new serial + window) without touching keys.
    Renew(RunnerArgs),
    /// Sign and store a revocation for the current certificate serial. The
    /// runner presents it to every requester on their next contact.
    RevokeCert(RunnerArgs),
    /// Recover from a stolen or suspect runner key: revoke the current
    /// certificate, generate fresh runner keys, and issue a new certificate.
    Rekey(RunnerArgs),
    /// Copy the garden's `config/runner.toml` `[serve]` into `serve.toml`.
    Apply(RunnerArgs),
    /// Clear the runner's mirrors and caches.
    Purge(RunnerArgs),
    /// Manage toolchains (`list`, `add` — `add` needs the human).
    Toolchain(ToolchainArgs),
}

#[derive(Args, Debug)]
pub struct RunnerArgs {
    /// The runnerd admin socket path.
    #[arg(long, default_value_os_t = default_admin_socket())]
    pub socket: PathBuf,
    /// The keeperd socket path.
    #[arg(long)]
    pub daemon_socket: Option<PathBuf>,
}

#[derive(Args, Debug)]
pub struct GrantRevokeArgs {
    /// The peer's device-id fingerprint (full or unique prefix) or name.
    pub peer: String,
    #[arg(long, default_value_os_t = default_admin_socket())]
    pub socket: PathBuf,
    #[arg(long)]
    pub daemon_socket: Option<PathBuf>,
}

#[derive(Args, Debug)]
pub struct ToolchainArgs {
    #[command(subcommand)]
    pub cmd: ToolchainCmd,
    #[arg(long, default_value_os_t = default_admin_socket())]
    pub socket: PathBuf,
}

#[derive(Subcommand, Debug)]
pub enum ToolchainCmd {
    /// List the toolchains `[serve]` declares this runner can serve.
    List,
    /// Print the (root) command that installs a toolchain as `softfig-runner`.
    Add { spec: String },
}

pub fn run(cmd: RunnerCmd) -> Result<()> {
    match cmd {
        RunnerCmd::Enable(a) => enable(a),
        RunnerCmd::Disable(a) => disable(a),
        RunnerCmd::Status(a) => status(a),
        RunnerCmd::Grant(a) => grant(a),
        RunnerCmd::Revoke(a) => revoke(a),
        RunnerCmd::Renew(a) => renew(a),
        RunnerCmd::RevokeCert(a) => revoke_cert(a),
        RunnerCmd::Rekey(a) => rekey(a),
        RunnerCmd::Apply(a) => apply(a),
        RunnerCmd::Purge(a) => purge(a),
        RunnerCmd::Toolchain(a) => toolchain(a),
    }
}

fn client(socket: &Path) -> AdminClient {
    AdminClient::new(socket)
}

fn daemon_socket(args: &RunnerArgs) -> Result<PathBuf> {
    match args.daemon_socket.clone() {
        Some(p) => Ok(p),
        None => runtime_socket_path().map_err(|e| anyhow!("{e}")),
    }
}

fn daemon_socket_g(args: &GrantRevokeArgs) -> Result<PathBuf> {
    match args.daemon_socket.clone() {
        Some(p) => Ok(p),
        None => runtime_socket_path().map_err(|e| anyhow!("{e}")),
    }
}

/// Call keeperd, surfacing an absent daemon as a clear error (the signing and
/// ring reads need the unlocked vault).
fn daemon_call(socket: &Path, op: &str, args: Value) -> Result<Value> {
    let mut stream = softfig_ipc::connect(socket).map_err(|e| {
        if e.is_daemon_absent() {
            anyhow!("daemon not running — start it and unlock the vault first")
        } else {
            anyhow!("{e}")
        }
    })?;
    let req = Request::new(op, args);
    let resp = softfig_ipc::call(&mut stream, &req)?;
    match resp.into_result() {
        Ok(v) => Ok(v),
        Err((kind, message)) => {
            Err(anyhow!("{message}").context(format!("daemon error ({kind:?})")))
        }
    }
}

/// Drive a runnerd verb and return its `data`; a `!ok` response is an error.
fn runner_call(c: &AdminClient, verb: &str, args: Value) -> Result<Value> {
    let resp = c.request(verb, args).context(format!(
        "{verb}: runnerd admin socket at {}",
        c.socket().display()
    ))?;
    if !resp.ok {
        return Err(anyhow!(
            "runnerd {verb} failed: {}",
            resp.error.as_deref().unwrap_or("unknown error")
        ));
    }
    Ok(resp.data.unwrap_or(Value::Null))
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Sign a fresh certificate for the runner's two pubkeys via keeperd, then
/// store it on runnerd. Shared by `enable` and `renew` (keeperd mints a fresh
/// serial each call).
fn sign_and_store(c: &AdminClient, dsock: &Path, transport: &str, attest: &str) -> Result<()> {
    let issued = now_secs();
    let sign_args = serde_json::to_value(RunnerSignCertArgs {
        runner_transport_pubkey: transport.to_string(),
        runner_attest_pubkey: attest.to_string(),
        issued_at: issued,
        expires_at: issued + softfig_net::RUNNER_DEFAULT_LIFETIME_SECS,
    })?;
    let reply: RunnerSignCertReply =
        serde_json::from_value(daemon_call(dsock, op::RUNNER_SIGN_CERT, sign_args)?)?;

    let cert = StoredCert {
        device_id: reply.cert.device_id,
        runner_transport_pubkey: reply.cert.runner_transport_pubkey,
        runner_attest_pubkey: reply.cert.runner_attest_pubkey,
        serial: reply.cert.serial,
        issued_at: reply.cert.issued_at,
        expires_at: reply.cert.expires_at,
        signature: reply.signature,
    };
    runner_call(
        c,
        "store-cert",
        serde_json::to_value(StoreCertArgs { cert })?,
    )?;
    Ok(())
}

fn enable(args: RunnerArgs) -> Result<()> {
    let c = client(&args.socket);
    let dsock = daemon_socket(&args)?;
    let enabled = runner_call(&c, "enable", Value::Null)?;
    let transport = enabled["transport_pubkey"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let attest = enabled["attest_pubkey"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    if transport.len() != 64 || attest.len() != 64 {
        return Err(anyhow!("runnerd enable returned malformed pubkeys"));
    }
    sign_and_store(&c, &dsock, &transport, &attest)?;
    println!(
        "runner enabled; certificate issued (transport {})",
        &transport[..16]
    );
    Ok(())
}

fn disable(args: RunnerArgs) -> Result<()> {
    let c = client(&args.socket);
    let _ = runner_call(&c, "disable", Value::Null)?;
    println!("runner disabled");
    Ok(())
}

fn renew(args: RunnerArgs) -> Result<()> {
    let c = client(&args.socket);
    let dsock = daemon_socket(&args)?;
    let st = runner_call(&c, "status", Value::Null)?;
    let transport = st["transport_pubkey"]
        .as_str()
        .ok_or_else(|| anyhow!("no runner keys"))?;
    let attest = st["attest_pubkey"]
        .as_str()
        .ok_or_else(|| anyhow!("no runner keys"))?;
    // A revoked key must not be re-certified; runnerd enforces this too, but
    // say what to do instead of surfacing its refusal.
    if keys_are_retired(&st) {
        return Err(anyhow!(
            "this runner's keys belong to a revoked certificate and cannot be renewed; \
             run `softfig runner rekey` to generate fresh keys and a new certificate"
        ));
    }
    // Renewal re-signs the same keys under a new serial, so the certificate it
    // replaces would otherwise stay valid until its own expiry (up to its 14-day lifetime).
    // Revoke that superseded serial. The order matters: the revocation is signed
    // first (the step that can fail — keeperd must be unlocked), the new
    // certificate is stored next, and only then is the revocation recorded.
    // runnerd copies a revoked certificate's keys into the record only while that
    // certificate is the stored one, so recording after `store-cert` leaves a
    // serial-only revocation that does not retire the keys the new certificate
    // carries (recording before would make `store-cert` refuse them).
    let superseded = match st["cert"]["serial"].as_str() {
        Some(serial) => Some((serial.to_string(), sign_revocation(&dsock, serial)?)),
        None => None,
    };
    sign_and_store(&c, &dsock, transport, attest)?;
    if let Some((serial, signed)) = superseded {
        store_revocation(&c, &serial, signed)?;
        println!("certificate renewed; superseded certificate {serial} revoked");
    } else {
        println!("certificate renewed");
    }
    Ok(())
}

/// True when a revocation retired the runner's current certificate or either of
/// its current keys (from runnerd's `status`).
fn keys_are_retired(st: &Value) -> bool {
    let transport = st["transport_pubkey"].as_str();
    let attest = st["attest_pubkey"].as_str();
    let serial = st["cert"]["serial"].as_str();
    st["revocations"].as_array().is_some_and(|records| {
        records.iter().any(|r| {
            (serial.is_some() && r["serial"].as_str() == serial)
                || (transport.is_some() && r["runner_transport_pubkey"].as_str() == transport)
                || (attest.is_some() && r["runner_attest_pubkey"].as_str() == attest)
        })
    })
}

/// Have keeperd sign a revocation of `serial`.
fn sign_revocation(dsock: &Path, serial: &str) -> Result<RunnerSignRevokeReply> {
    let revoke_args = serde_json::to_value(RunnerSignRevokeArgs {
        serial: serial.to_string(),
    })?;
    Ok(serde_json::from_value(daemon_call(
        dsock,
        op::RUNNER_SIGN_REVOKE,
        revoke_args,
    )?)?)
}

/// Hand a keeperd-signed revocation of `serial` to runnerd.
fn store_revocation(c: &AdminClient, serial: &str, signed: RunnerSignRevokeReply) -> Result<()> {
    runner_call(
        c,
        "revoke-cert",
        serde_json::json!({
            "device_id": signed.device_id,
            "serial": serial,
            "signature": signed.signature,
        }),
    )?;
    Ok(())
}

/// Have keeperd sign a revocation of `serial` and hand it to runnerd.
fn sign_and_store_revocation(c: &AdminClient, dsock: &Path, serial: &str) -> Result<()> {
    store_revocation(c, serial, sign_revocation(dsock, serial)?)
}

/// Stolen-key recovery: revoke the current certificate (unless already
/// revoked), replace the runner's keys, and certify the new ones. Requesters
/// learn of the revocation, and re-pin the new certificate, on their next
/// contact with this runner.
fn rekey(args: RunnerArgs) -> Result<()> {
    let c = client(&args.socket);
    let dsock = daemon_socket(&args)?;
    let st = runner_call(&c, "status", Value::Null)?;
    if let Some(serial) = st["cert"]["serial"].as_str() {
        let already = st["revocations"]
            .as_array()
            .is_some_and(|r| r.iter().any(|r| r["serial"].as_str() == Some(serial)));
        if !already {
            sign_and_store_revocation(&c, &dsock, serial)?;
            println!("certificate {serial} revoked");
        }
    }
    let fresh = runner_call(&c, "rekey", Value::Null)?;
    let transport = fresh["transport_pubkey"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let attest = fresh["attest_pubkey"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    if transport.len() != 64 || attest.len() != 64 {
        return Err(anyhow!("runnerd rekey returned malformed pubkeys"));
    }
    sign_and_store(&c, &dsock, &transport, &attest)?;
    println!(
        "runner rekeyed; new certificate issued (transport {})",
        &transport[..16]
    );
    Ok(())
}

fn revoke_cert(args: RunnerArgs) -> Result<()> {
    let c = client(&args.socket);
    let dsock = daemon_socket(&args)?;
    let st = runner_call(&c, "status", Value::Null)?;
    let serial = st["cert"]["serial"]
        .as_str()
        .ok_or_else(|| anyhow!("no certificate present — nothing to revoke"))?;
    sign_and_store_revocation(&c, &dsock, serial)?;
    println!(
        "certificate {serial} revoked; the runner presents the revocation to each requester on \
         its next contact (run `softfig runner rekey` to issue replacement keys)"
    );
    Ok(())
}

/// Resolve `<peer>` (fingerprint prefix or name) against the ring, returning
/// the peer's identity + transport key + name.
fn resolve_peer(dsock: &Path, query: &str) -> Result<(String, String, String)> {
    let list: PairListReply =
        serde_json::from_value(daemon_call(dsock, op::PAIR_LIST, Value::Null)?)?;
    let q = query.trim().to_ascii_lowercase();
    let matches: Vec<_> = list
        .peers
        .iter()
        .filter(|p| p.fingerprint.starts_with(&q) || p.name.to_ascii_lowercase() == q)
        .collect();
    match matches.as_slice() {
        [p] => Ok((
            p.fingerprint.clone(),
            p.transport_pubkey.clone(),
            p.name.clone(),
        )),
        [] => Err(anyhow!(
            "peer {query:?} not in the ring (try `softfig peers`)"
        )),
        many => Err(anyhow!(
            "peer {query:?} is ambiguous: {}",
            many.iter()
                .map(|p| format!("{} ({})", p.name, short(&p.fingerprint)))
                .collect::<Vec<_>>()
                .join(", ")
        )),
    }
}

fn grant(args: GrantRevokeArgs) -> Result<()> {
    let c = client(&args.socket);
    let dsock = daemon_socket_g(&args)?;
    let (device_id, transport_pubkey, name) = resolve_peer(&dsock, &args.peer)?;
    let data = runner_call(
        &c,
        "grant",
        serde_json::to_value(GrantArgs {
            device_id,
            transport_pubkey,
            name,
        })?,
    )?;
    let granted = data["granted"].as_bool().unwrap_or(false);
    if granted {
        println!("granted {} ({})", args.peer, short(&args.peer));
    } else {
        println!("{} was already granted (refreshed)", args.peer);
    }
    Ok(())
}

fn revoke(args: GrantRevokeArgs) -> Result<()> {
    let c = client(&args.socket);
    let dsock = daemon_socket_g(&args)?;
    let (device_id, _, _) = resolve_peer(&dsock, &args.peer)?;
    let data = runner_call(
        &c,
        "revoke",
        serde_json::to_value(RevokeArgs { device_id })?,
    )?;
    if data["revoked"].as_bool().unwrap_or(false) {
        println!("revoked {}", args.peer);
    } else {
        println!("{} was not granted", args.peer);
    }
    Ok(())
}

fn status(args: RunnerArgs) -> Result<()> {
    let c = client(&args.socket);
    let st = runner_call(&c, "status", Value::Null)?;

    println!("enabled: {}", st["enabled"].as_bool().unwrap_or(false));
    if let Some(tp) = st["transport_pubkey"].as_str() {
        println!("transport key: {}", short(tp));
    }
    if let Some(cert) = st["cert"].as_object() {
        let serial = cert.get("serial").and_then(|v| v.as_str()).unwrap_or("?");
        let expires = cert.get("expires_at").and_then(|v| v.as_i64()).unwrap_or(0);
        let device = cert
            .get("device_id")
            .and_then(|v| v.as_str())
            .unwrap_or("?");
        println!(
            "certificate: serial {serial} expires {expires} (device {})",
            short(device)
        );
    } else {
        println!("certificate: none");
    }
    for rev in st["revocations"].as_array().into_iter().flatten() {
        println!("revoked: serial {}", rev["serial"].as_str().unwrap_or("?"));
    }
    if let Some(err) = st["revocations_error"].as_str() {
        println!("revocations: UNREADABLE ({err}) — the runner will not present its certificate");
    }
    let accepted = st["accepted_requesters"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    if accepted.is_empty() {
        println!("accepted requesters: none");
    } else {
        println!("accepted requesters:");
        for id in accepted {
            if let Some(s) = id.as_str() {
                println!("  {s}");
            }
        }
    }
    // The enforced `[serve]` table (drift against the garden's `[serve]` is
    // surfaced by comparing `softfig runner status` with `config/runner.toml`).
    if let Ok(serve) = serde_json::from_value::<ServeConfig>(st["serve"].clone()) {
        println!(
            "serve: enabled={} max_jobs={} memory_max={} toolchains={:?} egress={:?}",
            serve.enabled, serve.max_jobs, serve.memory_max, serve.toolchains, serve.egress
        );
    }
    Ok(())
}

fn apply(args: RunnerArgs) -> Result<()> {
    let c = client(&args.socket);
    let dsock = daemon_socket(&args)?;

    // The garden's `config/runner.toml` `[serve]` is the reviewed source of
    // truth (spec §5.2); read it through keeperd so it works in FUSE and Disk
    // modes alike.
    let read: ReadFileReply = serde_json::from_value(daemon_call(
        &dsock,
        op::READ_FILE,
        serde_json::to_value(ReadFileArgs {
            path: "config/runner.toml".to_string(),
        })?,
    )?)?;
    if read.sealed {
        return Err(anyhow!("config/runner.toml is sealed; cannot read [serve]"));
    }
    let doc: toml::Value =
        toml::from_str(&read.content).context("config/runner.toml is not valid TOML")?;
    let serve_toml = doc
        .get("serve")
        .ok_or_else(|| anyhow!("config/runner.toml has no [serve] table"))?;
    let serve: ServeConfig = serve_toml
        .clone()
        .try_into()
        .context("config/runner.toml [serve] is malformed")?;

    runner_call(&c, "apply", serde_json::to_value(ApplyArgs { serve })?)?;
    println!("applied [serve] to runnerd's serve.toml");
    Ok(())
}

fn purge(args: RunnerArgs) -> Result<()> {
    let c = client(&args.socket);
    let data = runner_call(&c, "purge", Value::Null)?;
    println!("purged {} dir(s)", data["purged"].as_u64().unwrap_or(0));
    Ok(())
}

fn toolchain(args: ToolchainArgs) -> Result<()> {
    let c = client(&args.socket);
    match args.cmd {
        ToolchainCmd::List => {
            let data = runner_call(&c, "toolchain", serde_json::json!({ "action": "list" }))?;
            let tcs = data["toolchains"].as_array().cloned().unwrap_or_default();
            if tcs.is_empty() {
                println!("no toolchains configured in [serve]");
            } else {
                for t in tcs {
                    if let Some(s) = t.as_str() {
                        println!("{s}");
                    }
                }
            }
            Ok(())
        }
        ToolchainCmd::Add { spec } => {
            // Runs `rustup` as `softfig-runner`, which needs root — write it as
            // a fenced command for the human (the loop never runs sudo).
            println!("install a toolchain as the runner user (needs root):");
            println!();
            println!("    runuser -u softfig-runner -- rustup toolchain install {spec}");
            println!();
            println!("rollback (only if the install breaks a working toolchain):");
            println!("    runuser -u softfig-runner -- rustup toolchain uninstall {spec}");
            Ok(())
        }
    }
}

fn short(fp: &str) -> &str {
    &fp[..16.min(fp.len())]
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU8, Ordering};

    use ed25519_dalek::{Signer, SigningKey};
    use softfig_ipc::verbs::{RunnerCertWire, RunnerSignCertArgs};

    /// A keeperd stand-in that signs runner certificates (fresh serial per call)
    /// and revocations with a real identity key, so runnerd's `revoke-cert`
    /// verification runs for real.
    fn fake_keeperd(socket: &Path) {
        let listener = UnixListener::bind(socket).unwrap();
        let identity = SigningKey::from_bytes(&[9u8; 32]);
        let serials = Arc::new(AtomicU8::new(1));
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { return };
                let mut line = String::new();
                BufReader::new(&stream).read_line(&mut line).unwrap();
                let req: Request = serde_json::from_str(&line).unwrap();
                let device_id = identity.verifying_key().to_bytes();
                let data = match req.op.as_str() {
                    op::RUNNER_SIGN_CERT => {
                        let a: RunnerSignCertArgs = serde_json::from_value(req.args).unwrap();
                        let n = serials.fetch_add(1, Ordering::SeqCst);
                        serde_json::to_value(RunnerSignCertReply {
                            cert: RunnerCertWire {
                                device_id: hex::encode(device_id),
                                runner_transport_pubkey: a.runner_transport_pubkey,
                                runner_attest_pubkey: a.runner_attest_pubkey,
                                serial: hex::encode([n; 16]),
                                issued_at: a.issued_at,
                                expires_at: a.expires_at,
                            },
                            signature: "22".repeat(64),
                        })
                        .unwrap()
                    }
                    op::RUNNER_SIGN_REVOKE => {
                        let a: RunnerSignRevokeArgs = serde_json::from_value(req.args).unwrap();
                        let serial: [u8; 16] = hex::decode(a.serial).unwrap().try_into().unwrap();
                        let sig = identity.sign(&softfig_net::runner_cert::revocation_message(
                            &device_id, &serial,
                        ));
                        serde_json::to_value(RunnerSignRevokeReply {
                            device_id: hex::encode(device_id),
                            signature: hex::encode(sig.to_bytes()),
                        })
                        .unwrap()
                    }
                    other => panic!("unexpected op {other}"),
                };
                let mut bytes = serde_json::to_vec(&softfig_ipc::Response::ok(data)).unwrap();
                bytes.push(b'\n');
                stream.write_all(&bytes).unwrap();
            }
        });
    }

    /// A real runnerd `Runner` on a temp state root plus the fake keeperd.
    fn boot(dir: &Path) -> RunnerArgs {
        let socket = dir.join("admin.sock");
        let dsock = dir.join("keeperd.sock");
        fake_keeperd(&dsock);
        // The temp dir is created by this process, so its owner is our euid.
        let uid = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(dir).unwrap());
        let runner = softfig_runnerd::daemon::Runner::load(&dir.join("state"), uid).unwrap();
        let sock = socket.clone();
        std::thread::spawn(move || {
            let _ = runner.serve(&sock);
        });
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !socket.exists() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        RunnerArgs {
            socket,
            daemon_socket: Some(dsock),
        }
    }

    fn args_of(a: &RunnerArgs) -> RunnerArgs {
        RunnerArgs {
            socket: a.socket.clone(),
            daemon_socket: a.daemon_socket.clone(),
        }
    }

    fn status_of(a: &RunnerArgs) -> Value {
        runner_call(&client(&a.socket), "status", Value::Null).unwrap()
    }

    /// M3: after `revoke-cert`, `renew` refuses with a pointer at `rekey`; `rekey`
    /// then revokes nothing twice, replaces the keys, and certifies them.
    #[test]
    fn renew_after_revoke_cert_is_refused_and_rekey_recovers() {
        let dir = tempfile::tempdir().unwrap();
        let a = boot(dir.path());
        enable(args_of(&a)).unwrap();
        let before = status_of(&a);
        let old_serial = before["cert"]["serial"].as_str().unwrap().to_string();
        let old_transport = before["transport_pubkey"].as_str().unwrap().to_string();

        revoke_cert(args_of(&a)).unwrap();
        let revoked = status_of(&a);
        assert_eq!(revoked["revocations"].as_array().unwrap().len(), 1);
        assert_eq!(revoked["revocations"][0]["serial"], old_serial.as_str());

        let err = renew(args_of(&a)).unwrap_err().to_string();
        assert!(err.contains("softfig runner rekey"), "{err}");
        assert_eq!(
            status_of(&a)["cert"]["serial"],
            old_serial.as_str(),
            "cert untouched"
        );

        rekey(args_of(&a)).unwrap();
        let after = status_of(&a);
        assert_ne!(after["transport_pubkey"], old_transport.as_str());
        assert_ne!(after["cert"]["serial"], old_serial.as_str());
        assert_eq!(
            after["cert"]["runner_transport_pubkey"],
            after["transport_pubkey"]
        );
        assert_eq!(
            after["revocations"].as_array().unwrap().len(),
            1,
            "no double revoke"
        );
        // The fresh keys renew normally.
        renew(args_of(&a)).unwrap();
    }

    /// 063 D3: `renew` re-signs the same keys under a new serial, so it must
    /// revoke the certificate it supersedes — without retiring the keys the new
    /// certificate carries (a second renew still works).
    #[test]
    fn renew_revokes_the_superseded_serial_but_not_the_keys() {
        let dir = tempfile::tempdir().unwrap();
        let a = boot(dir.path());
        enable(args_of(&a)).unwrap();
        let first = status_of(&a);
        let first_serial = first["cert"]["serial"].as_str().unwrap().to_string();
        let transport = first["transport_pubkey"].as_str().unwrap().to_string();

        renew(args_of(&a)).unwrap();
        let st = status_of(&a);
        let second_serial = st["cert"]["serial"].as_str().unwrap().to_string();
        assert_ne!(second_serial, first_serial, "renew issues a new serial");
        assert_eq!(
            st["transport_pubkey"],
            transport.as_str(),
            "renew keeps the keys"
        );
        let revoked: Vec<_> = st["revocations"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["serial"].as_str().unwrap())
            .collect();
        assert_eq!(
            revoked,
            [first_serial.as_str()],
            "the superseded serial is revoked, the new one is not"
        );
        assert!(!keys_are_retired(&st), "the keys stay usable");

        // The next renew supersedes the second certificate in turn.
        renew(args_of(&a)).unwrap();
        let st = status_of(&a);
        assert_eq!(st["revocations"].as_array().unwrap().len(), 2);
        assert_ne!(st["cert"]["serial"], second_serial.as_str());
    }

    /// M3: `rekey` on a live (unrevoked) runner revokes the old certificate
    /// itself, so one command recovers a stolen key.
    #[test]
    fn rekey_revokes_the_current_certificate_first() {
        let dir = tempfile::tempdir().unwrap();
        let a = boot(dir.path());
        enable(args_of(&a)).unwrap();
        let old = status_of(&a)["cert"]["serial"]
            .as_str()
            .unwrap()
            .to_string();
        rekey(args_of(&a)).unwrap();
        let st = status_of(&a);
        assert_eq!(st["revocations"][0]["serial"], old.as_str());
        assert_ne!(st["cert"]["serial"], old.as_str());
    }

    #[test]
    fn keys_are_retired_matches_serial_or_either_key() {
        let st = |rev: Value| {
            serde_json::json!({
                "transport_pubkey": "t1", "attest_pubkey": "a1",
                "cert": { "serial": "s1" }, "revocations": [rev],
            })
        };
        assert!(keys_are_retired(&st(serde_json::json!({ "serial": "s1" }))));
        assert!(keys_are_retired(&st(
            serde_json::json!({ "serial": "s0", "runner_transport_pubkey": "t1" })
        )));
        assert!(keys_are_retired(&st(
            serde_json::json!({ "serial": "s0", "runner_attest_pubkey": "a1" })
        )));
        assert!(!keys_are_retired(&st(
            serde_json::json!({ "serial": "s0", "runner_transport_pubkey": "t0" })
        )));
        assert!(!keys_are_retired(
            &serde_json::json!({ "cert": null, "revocations": [] })
        ));
    }
}
