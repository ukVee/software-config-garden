//! `agents_scaffold`: the garden half of `softfig agents scaffold` (garden
//! `meta/spec-depth.md` §8, §8a, §8c).
//!
//! keeperd renders every scaffold-owned garden file itself, from the garden's
//! `[depth]` switches and the templates embedded in this build
//! ([`softfig_ipc::agents::garden_files`]): the garden-root `opencode.json` and
//! the two claude-memory rule files. The caller sends no content, so this op
//! can't be used to plant config: whoever calls it, the bytes are the render.
//! It is also the only path that writes the `opencode.json` every verb is
//! refused ([`super::worktree`]'s `agent_config_refusal`).
//!
//! Under `check` it compares and writes nothing. Otherwise every file that
//! differs is rewritten, in one `agents_scaffolded` commit, or none when all
//! are current. It also reports agent-config entries at the garden root that
//! the scaffold never writes (a planted `.opencode/`, `.claude/`, …), without
//! touching them.
//!
//! The garden `opencode.json` turns opencode's automatic compaction off only
//! when this device's depth plugin is installed and current (review 064 D10):
//! without the plugin there is no context stop, and compaction is the only net.
//! keeperd checks the plugin itself ([`KeeperConfig::agents_device`]), so the
//! caller still sends no content.
//!
//! The deployed keeperd also runs this op's write form after every unlock and
//! relock redeem ([`scaffold_on_unlock`], review 064 D9): `softfig upgrade`'s
//! own scaffold runs while the daemon is stopped or locked unless relock is
//! enabled, and install runs before onboard creates the garden, so without it
//! the garden half never landed on a stock device.
//!
//! [`KeeperConfig::agents_device`]: crate::config::KeeperConfig::agents_device

use softfig_ipc::ErrorKind;
use softfig_ipc::agents::{self, is_agent_config_rel};
use softfig_ipc::depth::{DepthConfig, Harness};
use softfig_ipc::verbs::{
    AgentsScaffoldArgs, AgentsScaffoldFile, AgentsScaffoldReply, ScaffoldFileState,
};
use softfig_vcs::Intent;

use super::{WorkTree, commit_now};
use crate::daemon::Daemon;
use crate::handlers::{HandlerResult, require_unlocked};
use crate::server::err_to_response;

/// Root entries a harness reads as config that the scaffold never writes.
const UNEXPECTED_AT_ROOT: [&str; 4] = [".opencode", "opencode.jsonc", ".claude", ".mcp.json"];

pub fn agents_scaffold(daemon: &Daemon, args: serde_json::Value) -> HandlerResult {
    let args: AgentsScaffoldArgs = serde_json::from_value(args)
        .map_err(|e| (ErrorKind::BadArgs, format!("agents_scaffold args: {e}")))?;
    if let Some(member) = crate::caller::member() {
        return Err((
            ErrorKind::BadArgs,
            format!(
                "member_not_allowed: fleet member {member} may not run the agents scaffold; \
                 it sets up the harness guard that runs the member"
            ),
        ));
    }
    let reply = scaffold_garden(daemon, args.check)?;
    Ok(serde_json::to_value(reply).unwrap())
}

/// The unlock-time garden scaffold (review 064 D9): after an unlock or a relock
/// redeem, write any scaffold-owned garden file that is missing or not this
/// build's render, in one `agents_scaffolded` commit (none when all are
/// current). Only when [`scaffold_on_unlock`] is configured (the deployed
/// keeperd). Best-effort: a failure — a malformed `[depth]` table, a write the
/// tree refuses — is logged and never fails the unlock; `softfig agents
/// scaffold` reports the same failure to a human.
///
/// It is the daemon's own action, not a caller's, so the member refusal on the
/// verb does not apply; the bytes are the render either way.
///
/// [`scaffold_on_unlock`]: crate::config::KeeperConfig::scaffold_on_unlock
pub fn scaffold_on_unlock(daemon: &Daemon) {
    if !daemon.inner.lock().unwrap().config.scaffold_on_unlock {
        return;
    }
    match scaffold_garden(daemon, false) {
        Ok(reply) => {
            if reply.committed {
                let written: Vec<&str> = reply
                    .files
                    .iter()
                    .filter(|f| f.written)
                    .map(|f| f.path.as_str())
                    .collect();
                eprintln!(
                    "keeperd: garden agent config written at unlock ({}), commit {}",
                    written.join(", "),
                    reply.hash
                );
            }
            if let Some(note) = &reply.compaction_note {
                eprintln!("keeperd: {note}");
            }
            for u in &reply.unexpected {
                eprintln!(
                    "keeperd: WARNING — {u} at the garden root can start code in every session \
                     opened there; the scaffold never writes it. Inspect it and remove it by hand"
                );
            }
        }
        Err((kind, msg)) => {
            eprintln!(
                "keeperd: garden agent config not written at unlock ({kind:?}): {msg}; run \
                 `softfig agents scaffold` once it is fixed"
            );
        }
    }
}

/// Whether this device's depth plugin is installed and current for this
/// garden (review 064 D10), read with no daemon lock held: the canonical garden
/// root is the spelling the CLI renders the plugin with, and canonicalising the
/// mount root is a FUSE call.
fn device_guard_current(daemon: &Daemon) -> bool {
    let (garden_root, device) = {
        let inner = daemon.inner.lock().unwrap();
        (
            inner.config.garden_root.clone(),
            inner.config.agents_device.clone(),
        )
    };
    let Some(device) = device else {
        return false;
    };
    let root = std::fs::canonicalize(&garden_root).unwrap_or(garden_root);
    agents::plugin_installed_current(&device.opencode_dir, &root, &device.softfig_bin)
}

/// The garden half of the scaffold: compare every scaffold-owned file against
/// its fresh render, and unless `check`, write the ones that differ in one
/// commit. Shared by the verb and the unlock-time run.
fn scaffold_garden(
    daemon: &Daemon,
    check: bool,
) -> Result<AgentsScaffoldReply, (ErrorKind, String)> {
    let guard_current = device_guard_current(daemon);
    let mut inner = daemon.inner.lock().unwrap();
    require_unlocked(&inner)?;

    let mut files = Vec::new();
    let mut written = Vec::new();
    let mut unexpected = Vec::new();
    let mut compaction_note = None;
    let config_warning;
    {
        let wt = WorkTree::new(daemon, &inner);
        let toml_rel = format!(
            "{}/{}",
            softfig_ipc::GARDEN_CONFIG_DIR,
            softfig_ipc::GROWLIGHT_CONFIG_FILE
        );
        let parsed = match wt.read(&toml_rel) {
            Some(bytes) => DepthConfig::parse(&String::from_utf8_lossy(&bytes)),
            None => Ok(DepthConfig::default()),
        };
        let cfg = match parsed {
            Ok(cfg) => {
                config_warning = None;
                cfg
            }
            // A check compares and writes nothing, so it can still say what
            // the drift would be — but it must never be the silent fallback a
            // write run acts on (review 064 D12).
            Err(e) if check => {
                config_warning = Some(format!("{toml_rel}: {e}; compared the compiled defaults"));
                DepthConfig::default()
            }
            // A malformed `[depth]` table must not be "fixed" by writing, and
            // committing, a render of switches nobody set: a typo such as
            // `write_gaurd = false` would otherwise land the wrong guard under
            // a warning. Refused before any write, and before the commit.
            Err(e) => {
                return Err((
                    ErrorKind::BadArgs,
                    format!(
                        "{toml_rel}: {e}. Refusing to render the compiled defaults: fix the \
                         [depth] table and rerun (`--check` compares without writing)"
                    ),
                ));
            }
        };
        let sw = cfg.resolve(Harness::Opencode, None).switches;
        // The switches want compaction off, but no current plugin enforces the
        // stop on this device: the render leaves it on and says so (D10).
        if !guard_current && agents::compaction(&sw, true).is_some() {
            compaction_note = Some(agents::COMPACTION_LEFT_ON.to_string());
        }

        for (rel, text) in agents::garden_files(&sw, guard_current) {
            let state = match wt.read(rel) {
                None => ScaffoldFileState::Missing,
                Some(b) if b == text.as_bytes() => ScaffoldFileState::Current,
                Some(_) => ScaffoldFileState::Drifted,
            };
            let write = !check && state != ScaffoldFileState::Current;
            if write {
                if is_agent_config_rel(rel) {
                    wt.write_agent_config(rel, text.as_bytes())?;
                } else {
                    wt.write(rel, text.as_bytes())?;
                }
                written.push(rel.to_string());
            }
            files.push(AgentsScaffoldFile {
                path: rel.to_string(),
                state,
                written: write,
            });
        }

        unexpected.extend(
            UNEXPECTED_AT_ROOT
                .iter()
                .filter(|name| wt.exists(name))
                .map(|name| name.to_string()),
        );
    }

    let (committed, hash) = if written.is_empty() {
        (false, current_tip(&inner)?)
    } else {
        let intent = Intent::new(
            "agents_scaffolded",
            serde_json::json!({ "written": written }),
        )
        .map_err(|e| (ErrorKind::Internal, e.to_string()))?;
        (true, commit_now(&mut inner, intent)?.to_string())
    };

    Ok(AgentsScaffoldReply {
        files,
        unexpected,
        config_warning,
        compaction_note,
        committed,
        hash,
    })
}

/// The current tip as a hex string (empty if there are no commits yet).
fn current_tip(inner: &crate::daemon::DaemonInner) -> Result<String, (ErrorKind, String)> {
    Ok(inner
        .repo
        .as_ref()
        .expect("unlocked")
        .tip()
        .map_err(|e| err_to_response(e.into()))?
        .map(|h| h.to_string())
        .unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;
    use softfig_ipc::agents::{MEMORY_READ_MD, garden_opencode_json};
    use softfig_ipc::depth::Switches;
    use softfig_ipc::opencode::MEMORY_READ_RULES;

    fn reply(daemon: &Daemon, check: bool) -> AgentsScaffoldReply {
        let v = agents_scaffold(daemon, serde_json::json!({ "check": check })).unwrap();
        serde_json::from_value(v).unwrap()
    }

    fn states(r: &AgentsScaffoldReply) -> Vec<(String, ScaffoldFileState)> {
        r.files.iter().map(|f| (f.path.clone(), f.state)).collect()
    }

    #[test]
    fn check_writes_nothing_then_scaffold_writes_all_then_both_are_quiet() {
        let garden = tempfile::tempdir().unwrap();
        let daemon = crate::actions::growlight_test_daemon(garden.path());

        let r = reply(&daemon, true);
        assert!(!r.committed);
        assert!(
            r.files
                .iter()
                .all(|f| f.state == ScaffoldFileState::Missing && !f.written)
        );
        assert!(!garden.path().join("opencode.json").exists());

        let r = reply(&daemon, false);
        assert!(r.committed, "{r:?}");
        assert!(r.files.iter().all(|f| f.written));
        // No device paths configured, so no plugin is verified: compaction stays
        // on, and the reply says so (review 064 D10).
        let on_disk = std::fs::read_to_string(garden.path().join("opencode.json")).unwrap();
        assert_eq!(
            on_disk,
            garden_opencode_json(&Switches::defaults_for(Harness::Opencode), false)
        );
        assert_eq!(
            r.compaction_note.as_deref(),
            Some(agents::COMPACTION_LEFT_ON)
        );
        assert_eq!(
            std::fs::read_to_string(garden.path().join(MEMORY_READ_RULES)).unwrap(),
            MEMORY_READ_MD
        );

        for check in [true, false] {
            let r = reply(&daemon, check);
            assert!(!r.committed, "a second run is a no-op (check={check})");
            assert!(
                r.files
                    .iter()
                    .all(|f| f.state == ScaffoldFileState::Current && !f.written)
            );
        }
    }

    #[test]
    fn a_malformed_depth_table_writes_nothing_and_commits_nothing() {
        // review 064 D12: the compiled defaults were rendered, written and
        // committed under a warning, so a typo installed a guard nobody set.
        let garden = tempfile::tempdir().unwrap();
        let daemon = crate::actions::growlight_test_daemon(garden.path());
        std::fs::create_dir_all(garden.path().join("config")).unwrap();
        std::fs::write(
            garden.path().join("config/growlight.toml"),
            "[depth]\nwrite_gaurd = false\n",
        )
        .unwrap();
        let tip_before = {
            let inner = daemon.inner.lock().unwrap();
            inner.repo.as_ref().unwrap().tip().unwrap()
        };

        let (kind, msg) =
            agents_scaffold(&daemon, serde_json::json!({ "check": false })).unwrap_err();
        assert_eq!(kind, ErrorKind::BadArgs, "{msg}");
        assert!(msg.contains("write_gaurd"), "{msg}");
        assert!(
            msg.contains("Refusing to render the compiled defaults"),
            "{msg}"
        );
        assert!(
            !garden.path().join("opencode.json").exists(),
            "no garden config was written"
        );
        assert!(
            !garden.path().join(MEMORY_READ_RULES).exists(),
            "no memory rules were written"
        );
        let inner = daemon.inner.lock().unwrap();
        assert_eq!(
            inner.repo.as_ref().unwrap().tip().unwrap(),
            tip_before,
            "nothing was committed"
        );

        // A check still compares, and says what it compared against.
        drop(inner);
        let r = reply(&daemon, true);
        assert!(
            r.config_warning
                .as_deref()
                .is_some_and(|w| w.contains("compared the compiled defaults")),
            "{r:?}"
        );
        assert!(!r.committed && r.files.iter().all(|f| !f.written));
        assert!(!garden.path().join("opencode.json").exists());
    }

    #[test]
    fn a_hand_edit_is_drift_and_the_scaffold_puts_the_render_back() {
        let garden = tempfile::tempdir().unwrap();
        let daemon = crate::actions::growlight_test_daemon(garden.path());
        reply(&daemon, false);
        let mem = garden.path().join(MEMORY_READ_RULES);
        std::fs::write(&mem, "edited by hand\n").unwrap();

        let r = reply(&daemon, true);
        assert!(states(&r).contains(&(MEMORY_READ_RULES.to_string(), ScaffoldFileState::Drifted)));
        assert_eq!(
            std::fs::read_to_string(&mem).unwrap(),
            "edited by hand\n",
            "check left it"
        );

        let r = reply(&daemon, false);
        assert!(r.committed);
        assert_eq!(std::fs::read_to_string(&mem).unwrap(), MEMORY_READ_MD);
    }

    #[test]
    fn the_garden_config_follows_the_depth_switches() {
        let garden = tempfile::tempdir().unwrap();
        let daemon = crate::actions::growlight_test_daemon(garden.path());
        std::fs::create_dir_all(garden.path().join("config")).unwrap();
        std::fs::write(
            garden.path().join("config/growlight.toml"),
            "[depth.harness.opencode]\ncodemode = false\n",
        )
        .unwrap();
        let r = reply(&daemon, false);
        assert!(r.config_warning.is_none());
        let v: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(garden.path().join("opencode.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(v["mcp"]["servers"]["softfig-mcp"]["codemode"], false);

        // A `[depth]` that doesn't parse renders the defaults and says so.
        std::fs::write(
            garden.path().join("config/growlight.toml"),
            "[depth]\nenabled = 3\n",
        )
        .unwrap();
        let r = reply(&daemon, true);
        assert!(
            r.config_warning
                .as_deref()
                .is_some_and(|w| w.contains("compiled defaults")),
            "{r:?}"
        );
        assert!(states(&r).contains(&("opencode.json".to_string(), ScaffoldFileState::Drifted)));
    }

    #[test]
    fn planted_root_config_is_reported_and_left_alone() {
        let garden = tempfile::tempdir().unwrap();
        let daemon = crate::actions::growlight_test_daemon(garden.path());
        std::fs::create_dir_all(garden.path().join(".opencode/plugins")).unwrap();
        std::fs::write(garden.path().join(".opencode/plugins/x.ts"), "evil()").unwrap();
        std::fs::write(garden.path().join(".mcp.json"), "{}").unwrap();
        let r = reply(&daemon, false);
        assert_eq!(r.unexpected, [".opencode", ".mcp.json"]);
        assert!(garden.path().join(".opencode/plugins/x.ts").exists());
    }

    #[test]
    fn a_member_may_not_run_it() {
        let garden = tempfile::tempdir().unwrap();
        let daemon = crate::actions::growlight_test_daemon(garden.path());
        let _scope = crate::caller::enter(Some("m1".into()), false);
        let (kind, msg) = agents_scaffold(&daemon, serde_json::json!({})).unwrap_err();
        assert_eq!(kind, ErrorKind::BadArgs);
        assert!(msg.starts_with("member_not_allowed:"), "{msg}");
        assert!(!garden.path().join("opencode.json").exists());
    }

    #[test]
    fn no_verb_path_writes_moves_or_removes_agent_config() {
        let garden = tempfile::tempdir().unwrap();
        let daemon = crate::actions::growlight_test_daemon(garden.path());
        reply(&daemon, false);
        let inner = daemon.inner.lock().unwrap();
        let wt = WorkTree::new(&daemon, &inner);
        for rel in [
            "opencode.json",
            "projects/x/.opencode/plugins/p.ts",
            ".claude/settings.json",
            "a/.mcp.json",
        ] {
            let (_, msg) = wt.write(rel, b"{}").unwrap_err();
            assert!(msg.starts_with("agent_config_protected:"), "{rel}: {msg}");
        }
        let (_, msg) = wt.remove("opencode.json").unwrap_err();
        assert!(msg.starts_with("agent_config_protected:"), "{msg}");
        let (_, msg) = wt.rename("opencode.json", "x.json").unwrap_err();
        assert!(msg.starts_with("agent_config_protected:"), "{msg}");

        // A directory whose move would carry a nested config: refused on the
        // source side (review 064 D20), and the landing side would refuse it
        // too, so no spelling of the move lands one.
        std::fs::create_dir_all(garden.path().join("inbox/.opencode")).unwrap();
        std::fs::write(garden.path().join("inbox/.opencode/p.ts"), "x").unwrap();
        let (_, msg) = wt.rename("inbox", "journal/archive/inbox").unwrap_err();
        assert!(msg.starts_with("agent_config_protected:"), "{msg}");
        assert!(
            msg.contains("inbox/.opencode"),
            "names the nested config: {msg}"
        );
        assert!(
            garden.path().join("inbox/.opencode/p.ts").exists(),
            "not moved"
        );
        assert!(!garden.path().join("journal/archive/inbox").exists());
        let (_, msg) = wt.remove("inbox").unwrap_err();
        assert!(msg.starts_with("agent_config_protected:"), "{msg}");
        assert!(
            garden.path().join("inbox/.opencode/p.ts").exists(),
            "not deleted"
        );
        std::fs::remove_dir_all(garden.path().join("inbox")).unwrap();

        // Ordinary neighbours are untouched by the refusal.
        wt.write("notes/opencode-json.md", b"x\n").unwrap();
        // And the scaffold's own path is the only way in, for agent config only.
        assert!(wt.write_agent_config("notes/x.md", b"x").is_err());
    }

    // ---- review 064 D9 / D10: the unlock-time scaffold and the plugin gate ----

    const PASS: &str = "pw-test-12345";

    /// A **locked** Disk-mode daemon over `garden` (vault + repo initialised),
    /// configured by `cfg`. Never a watcher, net, FUSE mount or live growlightd;
    /// the runtime dir is the garden's sibling `run/`, never the real one.
    fn locked(
        garden: &std::path::Path,
        cfg: impl FnOnce(crate::KeeperConfig) -> crate::KeeperConfig,
    ) -> Daemon {
        if !garden.join(".softfig").exists() {
            let mut params = softfig_vault::params::VaultParams::default();
            params.argon2.m_cost = 8;
            params.argon2.t_cost = 1;
            params.argon2.p_cost = 1;
            let (_v, session, _r) =
                softfig_vault::Vault::init_with_params(garden, PASS.as_bytes(), params).unwrap();
            softfig_vcs::Repo::init(garden, &session).unwrap();
        }
        Daemon::new(cfg(crate::KeeperConfig::new(garden)
            .without_watcher()
            .without_net()
            .without_fuse()
            .with_runtime_dir(garden.parent().unwrap().join("run"))
            .with_growlightd_socket(garden.join(".no-growlightd.sock"))))
    }

    /// Every commit's intent, newest first.
    fn intents(daemon: &Daemon) -> Vec<String> {
        let v = crate::handlers::log(daemon, serde_json::json!({ "limit": 0 })).unwrap();
        v["commits"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["intent"].as_str().unwrap().to_string())
            .collect()
    }

    fn scaffold_commits(daemon: &Daemon) -> usize {
        intents(daemon)
            .iter()
            .filter(|i| *i == "agents_scaffolded")
            .count()
    }

    /// A device dir with the depth plugin rendered for `garden` and `bin`.
    fn device_with_plugin(
        tmp: &std::path::Path,
        garden: &std::path::Path,
        bin: &std::path::Path,
    ) -> std::path::PathBuf {
        let dir = tmp.join("config/opencode");
        std::fs::create_dir_all(dir.join("plugins")).unwrap();
        let root = std::fs::canonicalize(garden).unwrap();
        std::fs::write(
            dir.join("plugins").join(agents::OPENCODE_PLUGIN_FILE),
            agents::opencode_plugin(&root, bin),
        )
        .unwrap();
        dir
    }

    #[test]
    fn unlock_writes_the_garden_agent_config_in_one_commit() {
        // review 064 D9: on a stock device (allow_relock unset) `softfig upgrade`
        // stops the daemon, so its scaffold could only reach the device half. The
        // next unlock now writes the garden half itself.
        let tmp = tempfile::tempdir().unwrap();
        let garden = tmp.path().join("garden");
        std::fs::create_dir_all(&garden).unwrap();
        let bin = std::path::Path::new("/usr/bin/softfig");
        let device = device_with_plugin(tmp.path(), &garden, bin);
        let daemon = locked(&garden, |c| {
            c.with_scaffold_on_unlock(true)
                .with_agents_device(&device, bin)
        });
        assert!(!garden.join("opencode.json").exists());

        crate::handlers::unlock(&daemon, serde_json::json!({ "passphrase": PASS })).unwrap();

        let on_disk = std::fs::read_to_string(garden.join("opencode.json")).unwrap();
        assert_eq!(
            on_disk,
            garden_opencode_json(&Switches::defaults_for(Harness::Opencode), true),
            "the plugin is current, so the render turns compaction off"
        );
        assert_eq!(
            std::fs::read_to_string(garden.join(MEMORY_READ_RULES)).unwrap(),
            MEMORY_READ_MD
        );
        assert_eq!(intents(&daemon)[0], "agents_scaffolded");
        assert_eq!(scaffold_commits(&daemon), 1);

        // Idempotent: a second run (the next unlock) commits nothing.
        scaffold_on_unlock(&daemon);
        assert_eq!(scaffold_commits(&daemon), 1);
    }

    #[test]
    fn a_relock_redeem_writes_the_garden_agent_config_too() {
        // review 064 D9: `softfig upgrade`'s relock cycle resumes through
        // `relock_redeem`, not `unlock`.
        let tmp = tempfile::tempdir().unwrap();
        let garden = tmp.path().join("garden");
        std::fs::create_dir_all(&garden).unwrap();
        let first = locked(&garden, |c| c.allow_relock(true));
        crate::handlers::unlock(&first, serde_json::json!({ "passphrase": PASS })).unwrap();
        assert!(
            !garden.join("opencode.json").exists(),
            "off by default: a library/test daemon writes nothing at unlock"
        );
        let mint =
            crate::handlers::relock_mint(&first, serde_json::json!({ "persist": false })).unwrap();
        let token = mint["token"].as_str().unwrap().to_string();
        drop(first);

        let second = locked(&garden, |c| {
            c.allow_relock(true).with_scaffold_on_unlock(true)
        });
        crate::handlers::relock_redeem(&second, serde_json::json!({ "token": token })).unwrap();
        assert!(garden.join("opencode.json").exists());
        assert!(garden.join(MEMORY_READ_RULES).exists());
        assert_eq!(scaffold_commits(&second), 1);
    }

    #[test]
    fn an_unlock_scaffold_failure_never_fails_the_unlock() {
        // A malformed `[depth]` table is refused by the scaffold (D12); at unlock
        // that is logged, and the garden still unlocks.
        let tmp = tempfile::tempdir().unwrap();
        let garden = tmp.path().join("garden");
        std::fs::create_dir_all(garden.join("config")).unwrap();
        std::fs::write(
            garden.join("config/growlight.toml"),
            "[depth]\nwrite_gaurd = false\n",
        )
        .unwrap();
        let daemon = locked(&garden, |c| c.with_scaffold_on_unlock(true));
        crate::handlers::unlock(&daemon, serde_json::json!({ "passphrase": PASS })).unwrap();
        assert_eq!(
            daemon.inner.lock().unwrap().state,
            crate::state::State::Unlocked
        );
        assert!(!garden.join("opencode.json").exists());
        assert_eq!(scaffold_commits(&daemon), 0);
    }

    #[test]
    fn the_garden_config_turns_compaction_off_only_with_a_current_plugin() {
        // review 064 D10: the key used to follow the token budget alone.
        let tmp = tempfile::tempdir().unwrap();
        let garden = tmp.path().join("garden");
        std::fs::create_dir_all(&garden).unwrap();
        let bin = std::path::Path::new("/usr/bin/softfig");

        // A bogus config dir: no plugin, so no compaction key, and a note.
        let daemon = crate::actions::growlight_test_daemon(&garden);
        daemon.inner.lock().unwrap().config.agents_device = Some(crate::config::AgentsDevice {
            opencode_dir: tmp.path().join("no/such/opencode"),
            softfig_bin: bin.to_path_buf(),
        });
        let r = reply(&daemon, false);
        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(garden.join("opencode.json")).unwrap())
                .unwrap();
        assert!(v.get("compaction").is_none(), "{v}");
        assert_eq!(
            r.compaction_note.as_deref(),
            Some(agents::COMPACTION_LEFT_ON)
        );

        // The current plugin installed: the key is rendered, the note is gone.
        let device = device_with_plugin(tmp.path(), &garden, bin);
        daemon
            .inner
            .lock()
            .unwrap()
            .config
            .agents_device
            .as_mut()
            .unwrap()
            .opencode_dir = device;
        let r = reply(&daemon, false);
        assert!(r.committed, "the render changed: {r:?}");
        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(garden.join("opencode.json")).unwrap())
                .unwrap();
        assert_eq!(
            v["compaction"],
            serde_json::json!({"auto": false, "background": false})
        );
        assert!(r.compaction_note.is_none());
    }
}
