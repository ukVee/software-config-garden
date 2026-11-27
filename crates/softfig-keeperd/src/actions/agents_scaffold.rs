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

    let mut inner = daemon.inner.lock().unwrap();
    require_unlocked(&inner)?;

    let mut files = Vec::new();
    let mut written = Vec::new();
    let mut unexpected = Vec::new();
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
            Err(e) if args.check => {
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

        for (rel, text) in agents::garden_files(&sw) {
            let state = match wt.read(rel) {
                None => ScaffoldFileState::Missing,
                Some(b) if b == text.as_bytes() => ScaffoldFileState::Current,
                Some(_) => ScaffoldFileState::Drifted,
            };
            let write = !args.check && state != ScaffoldFileState::Current;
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

    Ok(serde_json::to_value(AgentsScaffoldReply {
        files,
        unexpected,
        config_warning,
        committed,
        hash,
    })
    .unwrap())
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
        let on_disk = std::fs::read_to_string(garden.path().join("opencode.json")).unwrap();
        assert_eq!(
            on_disk,
            garden_opencode_json(&Switches::defaults_for(Harness::Opencode))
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

        // A directory whose move would land a nested config somewhere.
        std::fs::create_dir_all(garden.path().join("inbox/.opencode")).unwrap();
        std::fs::write(garden.path().join("inbox/.opencode/p.ts"), "x").unwrap();
        let (_, msg) = wt.rename("inbox", "journal/archive/inbox").unwrap_err();
        assert!(
            msg.contains("journal/archive/inbox/.opencode/p.ts"),
            "{msg}"
        );

        // Ordinary neighbours are untouched by the refusal.
        wt.write("notes/opencode-json.md", b"x\n").unwrap();
        // And the scaffold's own path is the only way in, for agent config only.
        assert!(wt.write_agent_config("notes/x.md", b"x").is_err());
    }
}
