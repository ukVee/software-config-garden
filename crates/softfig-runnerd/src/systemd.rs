//! The transient-systemd-unit job wrapper (spec remote-runner §6, §7.1 layer 2,
//! §5.2 power state): one `systemd-run` unit per job, its cgroup caps + unit
//! hardening derived from the `[serve]` table (lowered by `on_battery_caps`
//! when the runner is on battery), plus the `[serve] on_battery = "refuse"`
//! reject and the payload/report types the `--run-job` mode consumes.
//!
//! **Directive set.** The cgroup caps (`CPUWeight`, `Nice`, `IOSchedulingClass`,
//! `MemoryMax`, `MemorySwapMax=0`, `TasksMax`, `RuntimeMaxSec`,
//! `KillMode=control-group`) and the hardening (`NoNewPrivileges`,
//! `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateDevices`, `PrivateTmp`)
//! are spec §7.1's table, recorded as-is. The slice-001 laptop probe — which
//! settles the exact directive set bwrap needs under the *system* manager — is
//! still parked for the human, so the hardening set is applied verbatim and any
//! deviation the loopback test surfaces is recorded in slice 006's `## Outcome`.

use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};

use softfig_sandbox::JobContext;

use crate::config::ServeConfig;
use crate::error::{Error, Result};
use crate::executor::{RunOutcome, parse_duration, parse_size};
use crate::jobs::JobKey;

/// The default sysfs power-supply root (spec §5.2 "check the power state
/// through sysfs").
pub const POWER_SUPPLY_PATH: &str = "/sys/class/power_supply";

/// The transient unit name for a job (spec §6):
/// `softfig-runner-<devicehex>-<jobhex>`, named by the whole [`JobKey`] so two
/// requesters' jobs never share a unit (pre-merge review m2).
pub fn unit_name(key: &JobKey) -> String {
    format!(
        "softfig-runner-{}-{}",
        hex::encode(key.device_id()),
        hex::encode(key.job_id())
    )
}

/// Which systemd manager a transient unit runs under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Manager {
    /// The system manager (`systemd-run --system`) — production, where runnerd
    /// is itself a system service under the `softfig-runner` uid. Requires
    /// root; the loop never runs `sudo`, so this path is the laptop's.
    System,
    /// The user manager (`systemd-run --user`) — the loopback/test path where a
    /// system manager isn't reachable.
    User,
    /// Run the job in-process with no transient unit (tests that don't need
    /// systemd; the spec's unit is the real path, this is a test seam only).
    Direct,
}

/// `true` when the host is running on battery: there is a battery and no online
/// mains supply. `false` on AC (mains online) or when there is no battery at
/// all (a desktop, or a session host with no power source). `base` is the
/// sysfs `power_supply` dir — injectable so tests can point it at a fixture.
pub fn on_battery(base: &Path) -> Result<bool> {
    let mut mains_online = false;
    let mut has_battery = false;
    let entries = match std::fs::read_dir(base) {
        Ok(e) => e,
        // No power_supply dir (e.g. a container) — treat as not on battery.
        Err(_) => return Ok(false),
    };
    for entry in entries {
        let dir = match entry {
            Ok(e) => e.path(),
            Err(_) => continue,
        };
        let ty = std::fs::read_to_string(dir.join("type")).unwrap_or_default();
        match ty.trim() {
            "Mains" if supply_online(&dir) => mains_online = true,
            "Battery" => has_battery = true,
            _ => {}
        }
    }
    Ok(has_battery && !mains_online)
}

fn supply_online(dir: &Path) -> bool {
    std::fs::read_to_string(dir.join("online"))
        .map(|s| s.trim() == "1")
        .unwrap_or(false)
}

/// Whether an offer is rejected for the power state: `on_battery = "refuse"`
/// and the runner is on battery (spec §6 step 1, reason `on-battery`).
pub fn battery_reject(
    serve: &ServeConfig,
    on_battery: bool,
) -> Option<softfig_net::JobRejectReason> {
    if serve.on_battery == "refuse" && on_battery {
        Some(softfig_net::JobRejectReason::OnBattery)
    } else {
        None
    }
}

/// Whether an offer's requested `time_max` exceeds the runner's `[serve]` cap
/// (battery-lowered when on battery), reason `limits-exceed` (spec §6 step 1).
/// An empty request (no limit) is satisfied. An unparsable request or cap is
/// treated as exceeding — fail closed, never a silent default (slice 007).
pub fn limits_exceed(
    offer: &softfig_net::proto::JobOffer,
    serve: &ServeConfig,
    on_battery: bool,
) -> Option<softfig_net::JobRejectReason> {
    let requested = offer.time_max.trim();
    if requested.is_empty() {
        return None;
    }
    let requested_secs = match parse_duration(requested) {
        Ok(s) => s,
        Err(_) => return Some(softfig_net::JobRejectReason::LimitsExceed),
    };
    let cap_secs = match Caps::resolve(serve, on_battery) {
        Ok(c) => c.time_max_sec,
        Err(_) => return Some(softfig_net::JobRejectReason::LimitsExceed),
    };
    // Zero is not "no time at all" to systemd, so it is refused too.
    if requested_secs == 0 || requested_secs > cap_secs {
        Some(softfig_net::JobRejectReason::LimitsExceed)
    } else {
        None
    }
}

/// The resolved caps + hardening for one job's transient unit. `[serve]` is the
/// ceiling; `on_battery_caps` lowers the cgroup caps when the runner is on
/// battery (spec §5.2). The hardening flags are fixed by spec §7.1 layer 2 and
/// always applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caps {
    pub cpu_weight: u32,
    pub nice: i32,
    pub io_class: String,
    /// `MemoryMax`, in bytes.
    pub memory_max: u64,
    pub tasks_max: u32,
    /// `RuntimeMaxSec`, in seconds.
    pub time_max_sec: u64,
}

impl Caps {
    /// Resolve the cgroup caps from `[serve]`, lowering them when on battery.
    pub fn resolve(serve: &ServeConfig, on_battery: bool) -> Result<Self> {
        let mut cpu_weight = serve.cpu_weight;
        let mut memory_max = serve.memory_max.as_str();
        let mut tasks_max = serve.tasks_max;
        let mut time_max = serve.time_max.as_str();
        if on_battery && let Some(bc) = &serve.on_battery_caps {
            cpu_weight = bc.cpu_weight;
            memory_max = bc.memory_max.as_str();
            tasks_max = bc.tasks_max;
            time_max = bc.time_max.as_str();
        }
        Ok(Caps {
            cpu_weight,
            nice: serve.nice,
            io_class: serve.io_class.clone(),
            memory_max: parse_size(memory_max)?,
            tasks_max,
            time_max_sec: parse_duration(time_max)?,
        })
    }

    /// [`Self::resolve`] for one job: a run time the offer asks for lowers the
    /// cap and never raises it.
    pub fn for_offer(serve: &ServeConfig, on_battery: bool, time_max: &str) -> Result<Self> {
        let mut caps = Self::resolve(serve, on_battery)?;
        if !time_max.trim().is_empty() {
            caps.time_max_sec = caps.time_max_sec.min(parse_duration(time_max)?);
        }
        Ok(caps)
    }

    /// The `--property=` list: the cgroup caps plus spec §7.1's hardening set.
    /// Every value is emitted as a `KEY=VALUE` string for `systemd-run
    /// --property=`.
    pub fn properties(&self) -> Vec<String> {
        vec![
            format!("CPUWeight={}", self.cpu_weight),
            format!("Nice={}", self.nice),
            format!("IOSchedulingClass={}", self.io_class),
            format!("MemoryMax={}", self.memory_max),
            "MemorySwapMax=0".to_string(),
            format!("TasksMax={}", self.tasks_max),
            format!("RuntimeMaxSec={}", self.time_max_sec),
            "KillMode=control-group".to_string(),
            "NoNewPrivileges=yes".to_string(),
            "CapabilityBoundingSet=".to_string(),
            "SystemCallArchitectures=native".to_string(),
            "ProtectSystem=strict".to_string(),
            "ProtectHome=yes".to_string(),
            "PrivateDevices=yes".to_string(),
            "PrivateTmp=yes".to_string(),
        ]
    }
}

// The wire exit sentinels live next to the attestation they are checked against.
pub use softfig_net::job_attest::{CANCELLED_EXIT, OOM_EXIT, TIMEOUT_EXIT};

/// Which resource cap killed a job (spec §6 step 9's `caps_hit`; folded into
/// the attestation in chunk 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapsHit {
    /// `RuntimeMaxSec` (the time cap).
    Time,
    /// `MemoryMax` (the memory cap).
    Memory,
}

impl CapsHit {
    /// The wire/log name.
    pub fn as_str(self) -> &'static str {
        match self {
            CapsHit::Time => "time",
            CapsHit::Memory => "memory",
        }
    }

    /// The `JobResult.exit_code` sentinel for this kill.
    pub fn exit_code(self) -> i32 {
        match self {
            CapsHit::Time => TIMEOUT_EXIT,
            CapsHit::Memory => OOM_EXIT,
        }
    }
}

/// What happened to a completed transient unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnitResult {
    /// The payload ran to completion and exited with this code (the job's real
    /// exit code, passed through by `systemd-run --wait`).
    Exited(i32),
    /// Killed by the `RuntimeMaxSec` time cap.
    TimedOut,
    /// Killed by the `MemoryMax` memory cap.
    OomKilled,
    /// The unit failed for some other reason (payload missing, etc.).
    Failed,
}

/// The unprivileged account every job unit runs as (spec §7.1). The unit must
/// never run the payload, the skeleton extraction or bwrap as root, whichever
/// route the manager authorizes the `systemd-run` call by.
pub const RUNNER_USER: &str = "softfig-runner";

/// The full `systemd-run` argv (without the program name) for a job unit:
/// manager flag, unit name, `--wait --collect`, the identity + capability
/// properties, the [`Caps`] hardening set, the read-write paths, then the
/// payload.
///
/// `User=`/`Group=` are system-manager properties: a `--user` manager already
/// runs the unit as the calling user and refuses to switch.
pub fn run_unit_args(
    manager: Manager,
    unit: &str,
    caps: &Caps,
    payload: &[String],
    read_write: &[PathBuf],
) -> Vec<String> {
    let mut args = Vec::new();
    match manager {
        Manager::System => args.push("--system".to_string()),
        Manager::User => args.push("--user".to_string()),
        Manager::Direct => unreachable!("run_unit never takes Direct"),
    }
    args.push("--unit".to_string());
    args.push(unit.to_string());
    args.push("--wait".to_string());
    args.push("--collect".to_string());
    if matches!(manager, Manager::System) {
        args.push(format!("--property=User={RUNNER_USER}"));
        args.push(format!("--property=Group={RUNNER_USER}"));
    }
    for p in caps.properties() {
        args.push(format!("--property={p}"));
    }
    for rw in read_write {
        args.push(format!("--property=ReadWritePaths={}", rw.display()));
        // No unit needs the runner's private keys, and the code it parses is
        // the requester's.
        args.push(format!(
            "--property=InaccessiblePaths=-{}",
            rw.join("keys").display()
        ));
    }
    args.extend(payload.iter().cloned());
    args
}

/// The file in a job's scratch dir that says it was cancelled. A cancel that
/// lands before `systemd-run` has created the unit has nothing to stop, so the
/// payload looks for this before running anything.
pub const CANCEL_MARKER: &str = "cancel";

/// Run a payload command inside a transient unit with `caps`, under `manager`.
///
/// `unit` is the transient unit name; `payload` is the full argv; `read_write`
/// lists host paths re-opened for writing under `ProtectSystem=strict` (the
/// runner's state root — job scratch, cargo home, target cache). Returns the
/// parsed [`UnitResult`] and `systemd-run`'s exit code.
///
/// The cap kills are distinguished from a payload's own exit code by parsing
/// `systemd-run --wait`'s human-readable result line: `result: timeout` and
/// `result: oom-kill` both exit `1`, so the text is the reliable signal.
pub fn run_unit(
    manager: Manager,
    unit: &str,
    caps: &Caps,
    payload: &[String],
    read_write: &[PathBuf],
) -> Result<(UnitResult, i32)> {
    assert!(
        !matches!(manager, Manager::Direct),
        "run_unit never takes Direct"
    );

    let mut cmd = Command::new("systemd-run");
    cmd.args(run_unit_args(manager, unit, caps, payload, read_write));

    let out = cmd.output().map_err(Error::Io)?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let code = out.status.code().unwrap_or(-1);

    let result = if text.contains("result: timeout") {
        UnitResult::TimedOut
    } else if text.contains("result: oom-kill") {
        UnitResult::OomKilled
    } else if out.status.success() {
        UnitResult::Exited(code)
    } else if code > 0 && code != 1 {
        // A non-zero exit that isn't a cap kill: the payload's own exit code
        // (systemd-run passes it through). `1` is ambiguous (a payload exit 1
        // looks like a unit failure), so treat 1 as the payload's code too.
        UnitResult::Exited(code)
    } else {
        UnitResult::Failed
    };

    Ok((result, code))
}

/// Stop a job's transient unit (`systemctl stop`), killing its whole cgroup
/// (spec §6 `JobCancel`). Best-effort: a stop on an already-finished unit is a
/// no-op, and the `Direct` test seam has no unit to stop.
pub fn stop_unit(manager: Manager, unit: &str) {
    if matches!(manager, Manager::Direct) {
        return;
    }
    let mut cmd = Command::new("systemctl");
    match manager {
        Manager::System => {
            cmd.arg("--system");
        }
        Manager::User => {
            cmd.arg("--user");
        }
        Manager::Direct => unreachable!("guarded above"),
    }
    cmd.arg("stop").arg(unit);
    let _ = cmd.output();
}

/// The unit names from `systemctl list-units --plain --no-legend` stdout that
/// are this runner's transient units (M6). The first whitespace-delimited field
/// of each line is the unit name; the runner's own `softfig-runner-` prefix
/// selects them (the list command's glob already narrows to that prefix, so the
/// filter here is belt-and-braces against a stray line).
fn runner_unit_names(list_units_stdout: &str) -> Vec<&str> {
    list_units_stdout
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .filter(|name| name.starts_with("softfig-runner-"))
        .collect()
}

/// Stop every transient unit whose name carries the runner's prefix
/// (`softfig-runner-*`) but whose job is not in the live table (M6). After a
/// runnerd restart, a job's unit keeps running under systemd while its in-memory
/// table entry is gone; these orphaned units must be stopped before the new
/// listener serves. Called once at boot, so every matching unit is orphaned.
/// Best-effort: a `systemctl` failure is swallowed, never fatal to boot.
pub fn stop_orphan_units(manager: Manager) {
    if matches!(manager, Manager::Direct) {
        return;
    }
    let mut cmd = Command::new("systemctl");
    match manager {
        Manager::System => {
            cmd.arg("--system");
        }
        Manager::User => {
            cmd.arg("--user");
        }
        Manager::Direct => unreachable!("guarded above"),
    }
    cmd.args([
        "list-units",
        "--type=service",
        "--plain",
        "--no-legend",
        "softfig-runner-*",
    ]);
    let Ok(out) = cmd.output() else { return };
    if !out.status.success() {
        return;
    }
    for name in runner_unit_names(&String::from_utf8_lossy(&out.stdout)) {
        stop_unit(manager, name);
    }
}

// --- Payload/report types (the `--run-job` mode) -------------------------

/// The executor-relevant subset of a job, serialized for the transient unit's
/// payload process (`softfig-runnerd --run-job <spec> <result>`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobSpec {
    pub ctx: JobContext,
    /// `[serve] egress` — the fetch proxy's allowlist.
    pub egress: Vec<String>,
    /// The offered command.
    pub cmd: Vec<String>,
    /// The offered environment (name/value pairs).
    pub env: Vec<EnvSpec>,
    /// `"none" | "egress"`.
    pub network: String,
    /// The declared artifact globs.
    pub artifacts: Vec<String>,
    /// `"none" | "egress"`-style fetch kind. No serde default: an absent
    /// field must fail the parse, never fall back to "fetch" (review 063 D1).
    pub fetch: String,
    /// `"fresh" | "shared"` target-cache kind (same no-default rule).
    pub cache: String,
    /// The offer's job id (`SOFTFIG_JOB_ID`).
    pub job_id: Vec<u8>,
}

impl JobSpec {
    /// The payload's spec for `offer`. Every offer field the executor reads
    /// must be carried here — [`JobSpec::to_offer`] is its inverse, and the
    /// round-trip test below pins the pair.
    pub fn from_offer(
        ctx: JobContext,
        egress: Vec<String>,
        offer: &softfig_net::proto::JobOffer,
    ) -> Self {
        Self {
            ctx,
            egress,
            cmd: offer.cmd.clone(),
            env: offer
                .env
                .iter()
                .map(|e| EnvSpec {
                    name: e.name.clone(),
                    value: e.value.clone(),
                })
                .collect(),
            network: offer.network.clone(),
            artifacts: offer.artifacts.clone(),
            fetch: offer.fetch.clone(),
            cache: offer.cache.clone(),
            job_id: offer.job_id.clone(),
        }
    }

    /// The offer the payload's executor runs (inverse of [`JobSpec::from_offer`]).
    pub fn to_offer(&self) -> softfig_net::proto::JobOffer {
        softfig_net::proto::JobOffer {
            cmd: self.cmd.clone(),
            env: self
                .env
                .iter()
                .map(|e| softfig_net::proto::EnvEntry {
                    name: e.name.clone(),
                    value: e.value.clone(),
                })
                .collect(),
            network: self.network.clone(),
            artifacts: self.artifacts.clone(),
            fetch: self.fetch.clone(),
            cache: self.cache.clone(),
            job_id: self.job_id.clone(),
            ..Default::default()
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvSpec {
    pub name: String,
    pub value: String,
}

/// The payload's report, written to the result file. Exactly one of `outcome`
/// / `error` is set: a clean run fills `outcome`, a runner-side failure (e.g.
/// `toolchain-missing`) fills `error` with the rendered message.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobReport {
    #[serde(default)]
    pub outcome: Option<RunOutcome>,
    #[serde(default)]
    pub error: Option<String>,
}

impl JobReport {
    /// A clean run.
    pub fn ok(outcome: RunOutcome) -> Self {
        Self {
            outcome: Some(outcome),
            error: None,
        }
    }

    /// A runner-side failure.
    pub fn err(message: impl Into<String>) -> Self {
        Self {
            outcome: None,
            error: Some(message.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::BatteryCaps;

    fn serve(on_battery: &str, caps: Option<BatteryCaps>) -> ServeConfig {
        ServeConfig {
            on_battery: on_battery.into(),
            on_battery_caps: caps,
            ..ServeConfig::default()
        }
    }

    #[test]
    fn battery_reject_only_when_refusing_and_on_battery() {
        assert_eq!(battery_reject(&serve("allow", None), true), None);
        assert_eq!(battery_reject(&serve("refuse", None), false), None);
        assert_eq!(
            battery_reject(&serve("refuse", None), true),
            Some(softfig_net::JobRejectReason::OnBattery)
        );
    }

    #[test]
    fn job_spec_round_trips_the_offer_fields_the_executor_reads() {
        let offer = softfig_net::proto::JobOffer {
            cmd: vec!["cargo".into(), "test".into()],
            env: vec![softfig_net::proto::EnvEntry {
                name: "A".into(),
                value: "b".into(),
            }],
            network: "egress".into(),
            artifacts: vec!["target/*.bin".into()],
            fetch: "none".into(),
            cache: "fresh".into(),
            job_id: vec![0xab; 16],
            ..Default::default()
        };
        let ctx = JobContext {
            src: "/s".into(),
            target_cache: "/t".into(),
            toolchain: "/r".into(),
            cargo_home: "/c".into(),
            etc: "/etc".into(),
            scratch_size: 1,
        };
        let spec = JobSpec::from_offer(ctx, vec![], &offer);
        // Through JSON, as the unit's payload reads it.
        let back: JobSpec = serde_json::from_slice(&serde_json::to_vec(&spec).unwrap()).unwrap();
        let got = back.to_offer();
        assert_eq!(got.fetch, "none", "fetch = none must survive unit mode");
        assert_eq!(got.cache, "fresh");
        assert_eq!(
            got.job_id, offer.job_id,
            "SOFTFIG_JOB_ID must survive unit mode"
        );
        assert_eq!(
            (got.cmd, got.network, got.artifacts),
            (offer.cmd, offer.network, offer.artifacts)
        );
        assert_eq!(got.env.len(), 1);
    }

    #[test]
    fn job_spec_without_fetch_fails_to_parse() {
        let json = r#"{"ctx":{"src":"/s","target_cache":"/t","toolchain":"/r","cargo_home":"/c","etc":"/etc","scratch_size":1},"egress":[],"cmd":[],"env":[],"network":"none","artifacts":[]}"#;
        assert!(serde_json::from_str::<JobSpec>(json).is_err());
    }

    fn offer(time_max: &str) -> softfig_net::proto::JobOffer {
        softfig_net::proto::JobOffer {
            time_max: time_max.into(),
            ..Default::default()
        }
    }

    #[test]
    fn limits_exceed_compares_the_request_against_the_serve_cap() {
        let s = serve("allow", None); // time_max = "60m"
        assert_eq!(
            limits_exceed(&offer(""), &s, false),
            None,
            "no request is satisfied"
        );
        assert_eq!(
            limits_exceed(&offer("45m"), &s, false),
            None,
            "within the cap is satisfied"
        );
        assert_eq!(
            limits_exceed(&offer("60m"), &s, false),
            None,
            "at the cap is satisfied"
        );
        assert_eq!(
            limits_exceed(&offer("90m"), &s, false),
            Some(softfig_net::JobRejectReason::LimitsExceed)
        );
        assert_eq!(
            limits_exceed(&offer("not-a-duration"), &s, false),
            Some(softfig_net::JobRejectReason::LimitsExceed),
            "an unparsable request fails closed"
        );
    }

    #[test]
    fn a_zero_run_time_is_refused() {
        let s = serve("allow", None);
        assert_eq!(
            limits_exceed(&offer("0"), &s, false),
            Some(softfig_net::JobRejectReason::LimitsExceed)
        );
    }

    #[test]
    fn an_offers_time_max_lowers_the_job_cap_and_never_raises_it() {
        let s = serve("allow", None); // time_max = "60m"
        let secs = |asked| Caps::for_offer(&s, false, asked).unwrap().time_max_sec;
        assert_eq!(secs("5m"), 300);
        assert_eq!(secs(""), 3600);
        assert_eq!(secs("90m"), 3600);
    }

    #[test]
    fn limits_exceed_uses_the_battery_lowered_cap() {
        let s = serve(
            "allow",
            Some(BatteryCaps {
                cpu_weight: 10,
                memory_max: "4G".into(),
                tasks_max: 2048,
                time_max: "20m".into(),
            }),
        );
        assert_eq!(
            limits_exceed(&offer("45m"), &s, false),
            None,
            "on AC the full 60m cap applies"
        );
        assert_eq!(
            limits_exceed(&offer("45m"), &s, true),
            Some(softfig_net::JobRejectReason::LimitsExceed),
            "on battery the 20m cap applies"
        );
    }

    #[test]
    fn caps_resolve_lowers_when_on_battery() {
        let s = ServeConfig {
            cpu_weight: 20,
            memory_max: "8G".into(),
            tasks_max: 4096,
            time_max: "60m".into(),
            on_battery_caps: Some(BatteryCaps {
                cpu_weight: 10,
                memory_max: "4G".into(),
                tasks_max: 2048,
                time_max: "20m".into(),
            }),
            ..ServeConfig::default()
        };
        let ac = Caps::resolve(&s, false).unwrap();
        assert_eq!(ac.cpu_weight, 20);
        assert_eq!(ac.memory_max, 8 * 1024 * 1024 * 1024);
        assert_eq!(ac.tasks_max, 4096);
        assert_eq!(ac.time_max_sec, 3600);

        let batt = Caps::resolve(&s, true).unwrap();
        assert_eq!(batt.cpu_weight, 10);
        assert_eq!(batt.memory_max, 4 * 1024 * 1024 * 1024);
        assert_eq!(batt.tasks_max, 2048);
        assert_eq!(batt.time_max_sec, 1200);
    }

    #[test]
    fn run_unit_argv_drops_root_and_caps() {
        let caps = Caps::resolve(&ServeConfig::default(), false).unwrap();
        let payload = vec!["/bin/true".to_string()];
        let rw = [PathBuf::from("/var/lib/softfig-runner")];
        let args = run_unit_args(Manager::System, "u1", &caps, &payload, &rw);
        assert_eq!(
            args[..5],
            ["--system", "--unit", "u1", "--wait", "--collect"]
        );
        assert!(args.contains(&"--property=User=softfig-runner".to_string()));
        assert!(args.contains(&"--property=Group=softfig-runner".to_string()));
        assert!(args.contains(&"--property=CapabilityBoundingSet=".to_string()));
        assert!(args.contains(&"--property=ReadWritePaths=/var/lib/softfig-runner".to_string()));
        assert!(
            args.contains(
                &"--property=InaccessiblePaths=-/var/lib/softfig-runner/keys".to_string()
            )
        );
        assert_eq!(args.last().unwrap(), "/bin/true");

        let user = run_unit_args(Manager::User, "u2", &caps, &payload, &rw);
        assert_eq!(user[0], "--user");
        assert!(!user.iter().any(|a| a.starts_with("--property=User=")));
        assert!(user.contains(&"--property=CapabilityBoundingSet=".to_string()));
    }

    #[test]
    fn caps_properties_map_to_systemd_directives() {
        let s = ServeConfig {
            cpu_weight: 20,
            nice: 10,
            io_class: "idle".into(),
            memory_max: "8G".into(),
            tasks_max: 4096,
            time_max: "60m".into(),
            ..ServeConfig::default()
        };
        let caps = Caps::resolve(&s, false).unwrap();
        let props = caps.properties();
        assert!(props.contains(&"CPUWeight=20".to_string()));
        assert!(props.contains(&"Nice=10".to_string()));
        assert!(props.contains(&"IOSchedulingClass=idle".to_string()));
        assert!(props.contains(&"MemoryMax=8589934592".to_string()));
        assert!(props.contains(&"MemorySwapMax=0".to_string()));
        assert!(props.contains(&"TasksMax=4096".to_string()));
        assert!(props.contains(&"RuntimeMaxSec=3600".to_string()));
        assert!(props.contains(&"KillMode=control-group".to_string()));
        assert!(props.contains(&"NoNewPrivileges=yes".to_string()));
        assert!(props.contains(&"SystemCallArchitectures=native".to_string()));
        assert!(props.contains(&"ProtectSystem=strict".to_string()));
        assert!(props.contains(&"ProtectHome=yes".to_string()));
        assert!(props.contains(&"PrivateDevices=yes".to_string()));
        assert!(props.contains(&"PrivateTmp=yes".to_string()));
    }

    #[test]
    fn runner_unit_names_selects_only_the_runner_prefix() {
        // M6: the boot sweep stops orphaned `softfig-runner-*` units. The
        // parse takes the first field of each `list-units --plain` line and
        // keeps only the runner's own prefix — the source units
        // (`-src` suffix) included, anything else excluded.
        let out = "  softfig-runner-aa-bb.service  loaded active running  job\n\
                     some-other.service        loaded active running  other\n\
                     softfig-runner-cc-dd-src.service loaded active running source\n\
                     sshd.service               loaded active running  ssh\n";
        assert_eq!(
            runner_unit_names(out),
            vec![
                "softfig-runner-aa-bb.service",
                "softfig-runner-cc-dd-src.service"
            ]
        );
    }
}
