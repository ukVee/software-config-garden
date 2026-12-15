//! Model-candidate enumeration for the interactive `growlight start` picker
//! (growlight-model-picker slice 001).
//!
//! Pulls the selectable model list from the configured sources — claude,
//! opencode (DeepSeek), the local llm-router presets (qwen3.x / qwen4, whose
//! names carry MTP / context / ubatch), and custom OpenAI-compatible servers —
//! into a flat, searchable [`ModelCandidate`] list.
//!
//! Every read is best-effort: a dead router, an unreadable key file, or a
//! malformed config never blocks the picker — the source just yields fewer (or
//! no) candidates. The config itself is the `[models]` table of
//! `config/growlight.toml`, read the same way the `[claude] models` list
//! already is (growlightd ignores both).

// growlight-model-picker slice 001: the enumeration module is wired into the
// picker in slice 003; until then `enumerate` (and everything it composes) is
// reachable only from the tests.
#![allow(dead_code)]

use std::collections::HashSet;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::time::Duration;

use serde::Deserialize;

use softfig_ipc::GROWLIGHT_CONFIG_FILE;

/// The claude alias set, in the order the picker shows them.
pub const CLAUDE_ALIASES: &[&str] = &["opus", "sonnet", "haiku", "fable"];

/// The llm-router's loopback base URL and the consumer key the CLI lists its
/// presets with (the opencode key — every local consumer can read `/v1/models`).
pub const ROUTER_BASE_URL: &str = "http://127.0.0.1:8080";
pub const ROUTER_KEY_FILE: &str = "/var/lib/llm-router-client/opencode.key";

/// The llm-router's provider id in opencode's config: a router candidate's spec
/// is `llm-router/<preset>`, so the generated opencode.json emits a `providers`
/// entry under this key (growlight-model-picker slice 004).
pub const ROUTER_PROVIDER: &str = "llm-router";

// ---- config -----------------------------------------------------------

/// The `[models]` section of `config/growlight.toml`: which sources feed the
/// picker, plus any custom OpenAI-compatible servers.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ModelsConfig {
    /// Source tokens: `claude`, `opencode`, `router`, `custom`, or `all`.
    /// Empty (absent) means `all`. Unknown tokens are ignored.
    #[serde(default)]
    pub sources: Vec<String>,
    /// `[[models.server]]` entries.
    #[serde(default, rename = "server")]
    pub servers: Vec<CustomServer>,
}

/// A custom OpenAI-compatible server the picker may also list.
#[derive(Debug, Clone, Deserialize)]
pub struct CustomServer {
    pub name: String,
    pub base_url: String,
    /// Pointer to a key file (never an inline secret). Omit for a keyless server.
    #[serde(default)]
    pub api_key_file: Option<String>,
    /// Explicit model ids to list; empty/absent = fetch `/v1/models` (slice 004).
    #[serde(default)]
    pub models: Vec<String>,
}

/// The whole `growlight.toml`, of which only the `[models]` table is read —
/// so adding `[models]` can never break the daemon's own parse of the file.
#[derive(Debug, Default, Deserialize)]
struct GrowlightToml {
    #[serde(default)]
    models: ModelsConfig,
}

impl ModelsConfig {
    /// Parse the `[models]` table out of a whole `growlight.toml` body.
    /// Best-effort: a missing/malformed `[models]` section is the default.
    pub fn from_growlight_toml(text: &str) -> Self {
        text.parse::<toml::Value>()
            .ok()
            .and_then(|v| v.get("models").cloned())
            .and_then(|m| m.try_into::<ModelsConfig>().ok())
            .unwrap_or_default()
    }

    /// Whether a source is enabled by the `sources` list. Absent or `all`
    /// enables every source; otherwise only the matching token (and `custom`
    /// gates the `[[models.server]]` entries).
    pub fn enabled(&self, kind: ModelKind) -> bool {
        if self.sources.is_empty() || self.sources.iter().any(|s| s == "all") {
            return true;
        }
        let has = |t: &str| self.sources.iter().any(|s| s == t);
        match kind {
            ModelKind::Claude => has("claude"),
            ModelKind::Opencode => has("opencode"),
            ModelKind::Router => has("router") || has("local"),
            ModelKind::Custom => has("custom"),
            // Auto is the picker's own entry, not a source — always offered.
            ModelKind::Auto => true,
        }
    }
}

// ---- candidates -------------------------------------------------------

/// Which family a candidate came from — determines how its spec resolves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModelKind {
    Claude,
    Opencode,
    Router,
    Custom,
    /// The picker's own "let growlight decide" entry (slice 003) — not a source,
    /// so it is never gated by the `sources` list and never produced by
    /// [`enumerate`]; the caller prepends it.
    Auto,
}

/// One selectable model: a searchable display name and a spec the shared model
/// grammar ([`softfig_ipc::model_choice::parse_model_spec`]) already accepts.
///
/// For the router and custom sources the spec is a plain `provider/model`
/// passthrough (`llm-router/qwen3.6-mtp-96k-ub1024`), so it resolves to the
/// opencode backend on that id without any new grammar; slice 004 emits the
/// matching provider block into the generated opencode config.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelCandidate {
    pub display: String,
    pub spec: String,
    pub kind: ModelKind,
}

/// The claude source: the harness default + the aliases + the account extras
/// (from `.claude.json` / `[claude] models`). `extras` is the deduped list
/// [`claude_picker_extras`] produced.
pub fn claude_candidates(extras: &[String]) -> Vec<ModelCandidate> {
    let mut out = vec![ModelCandidate {
        display: "claude".to_string(),
        spec: "claude".to_string(),
        kind: ModelKind::Claude,
    }];
    for alias in CLAUDE_ALIASES {
        out.push(ModelCandidate {
            display: format!("claude:{alias}"),
            spec: format!("claude:{alias}"),
            kind: ModelKind::Claude,
        });
    }
    for extra in extras {
        out.push(ModelCandidate {
            display: format!("claude:{extra}"),
            spec: format!("claude:{extra}"),
            kind: ModelKind::Claude,
        });
    }
    out
}

/// The opencode source: the two DeepSeek aliases the picker already knows.
pub fn opencode_candidates() -> Vec<ModelCandidate> {
    ["reasoning", "flash"]
        .into_iter()
        .map(|alias| ModelCandidate {
            display: alias.to_string(),
            spec: alias.to_string(),
            kind: ModelKind::Opencode,
        })
        .collect()
}

/// The router source, from a `/v1/models` reply (`{"data": [{id, aliases}, …]}`):
/// every preset id plus each of its aliases, as `llm-router/<id>` candidates.
/// Pure — the HTTP fetch lives in [`fetch_router_models`].
pub fn router_candidates(json: &str) -> Vec<ModelCandidate> {
    let Ok(root) = serde_json::from_str::<serde_json::Value>(json) else {
        return Vec::new();
    };
    let Some(entries) = root.get("data").and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries {
        let Some(id) = entry.get("id").and_then(|v| v.as_str()) else {
            continue;
        };
        let spec = format!("llm-router/{id}");
        out.push(ModelCandidate {
            display: id.to_string(),
            spec: spec.clone(),
            kind: ModelKind::Router,
        });
        if let Some(aliases) = entry.get("aliases").and_then(|v| v.as_array()) {
            for alias in aliases.iter().filter_map(|a| a.as_str()) {
                out.push(ModelCandidate {
                    display: alias.to_string(),
                    spec: spec.clone(),
                    kind: ModelKind::Router,
                });
            }
        }
    }
    out
}

/// The custom source: each server's explicit `models` list as
/// `<server>/<model>` candidates. (A server with an empty `models` list needs a
/// `/v1/models` fetch — deferred to slice 004 with the provider block.)
pub fn custom_candidates(servers: &[CustomServer]) -> Vec<ModelCandidate> {
    servers
        .iter()
        .flat_map(|server| {
            server.models.iter().map(|model| ModelCandidate {
                display: format!("{}/{}", server.name, model),
                spec: format!("{}/{}", server.name, model),
                kind: ModelKind::Custom,
            })
        })
        .collect()
}

// ---- the claude extras (moved from cmd_growlight) ----------------------

/// The claude-alias rows beyond the built-ins: the active slot's `.claude.json`
/// `additionalModelOptionsCache[].value` first, then `config/growlight.toml`'s
/// `[claude] models = [...]`, deduped **first-wins**. Any read / parse error →
/// the source is simply absent (best-effort), because a stale user file must
/// never block the launch picker. An entry duplicating a built-in alias is
/// dropped — the alias already has a row.
pub fn claude_picker_extras(
    claude_json: Option<&Path>,
    growlight_toml: Option<&Path>,
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    if let Some(path) = claude_json {
        out.extend(read_claude_json_models(path));
    }
    if let Some(path) = growlight_toml {
        out.extend(read_growlight_toml_claude_models(path));
    }
    let mut seen: HashSet<String> = HashSet::new();
    out.retain(|v| {
        if CLAUDE_ALIASES.contains(&v.as_str()) {
            return false;
        }
        seen.insert(v.clone())
    });
    out
}

/// Pull `additionalModelOptionsCache[].value` out of a `.claude.json`
/// (claude-login-switcher-aware eventually; today it points at the active slot's
/// `.claude.json`, else `~/.claude.json`). Best-effort: an absent file, an
/// unreadable file, malformed JSON or a missing/wrong-shaped key all yield an
/// empty list — the picker row is quietly absent, never a launch failure.
pub fn read_claude_json_models(path: &Path) -> Vec<String> {
    let Ok(bytes) = fs::read(path) else {
        return Vec::new();
    };
    let Ok(root) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return Vec::new();
    };
    let Some(arr) = root
        .get("additionalModelOptionsCache")
        .and_then(|v| v.as_array())
    else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|entry| entry.get("value").and_then(|v| v.as_str()))
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// Pull `[claude] models = [...]` out of `config/growlight.toml`.
pub fn read_growlight_toml_claude_models(path: &Path) -> Vec<String> {
    read_growlight_toml_models(path, "claude")
}

/// Pull `[<table>] models = [...]` out of `config/growlight.toml` (`claude` or
/// `opencode`). Same best-effort posture as [`read_claude_json_models`]: a
/// missing file / bad TOML / wrong-shaped section is an empty list. The
/// growlightd parse of the same file knows neither table and ignores both (the
/// top-level `Doc` struct has no `deny_unknown_fields`), so adding them cannot
/// disable the fleet.
pub fn read_growlight_toml_models(path: &Path, table: &str) -> Vec<String> {
    let Ok(text) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let Ok(root) = text.parse::<toml::Value>() else {
        return Vec::new();
    };
    let Some(arr) = root
        .get(table)
        .and_then(|c| c.get("models"))
        .and_then(|m| m.as_array())
    else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

// ---- enumeration -------------------------------------------------------

/// The external inputs [`enumerate`] needs. Paths are borrowed so the caller
/// owns them; `router_base_url`/`router_key_file` name the llm-router.
pub struct EnumerateCtx<'a> {
    pub garden_root: &'a Path,
    pub claude_json: Option<&'a Path>,
    pub router_base_url: &'a str,
    pub router_key_file: Option<&'a Path>,
}

/// Enumerate the candidate list from every enabled source. Router/custom reads
/// are best-effort; claude/opencode are local and cheap. Ordering is
/// claude → opencode → router → custom (stable, so the picker renders
/// predictably).
pub fn enumerate(cfg: &ModelsConfig, ctx: &EnumerateCtx<'_>) -> Vec<ModelCandidate> {
    let mut out = Vec::new();
    if cfg.enabled(ModelKind::Claude) {
        let growlight_toml = ctx.garden_root.join("config").join(GROWLIGHT_CONFIG_FILE);
        let extras = claude_picker_extras(ctx.claude_json, Some(&growlight_toml));
        out.extend(claude_candidates(&extras));
    }
    if cfg.enabled(ModelKind::Opencode) {
        out.extend(opencode_candidates());
    }
    if cfg.enabled(ModelKind::Router)
        && let Some(json) = fetch_router_models(ctx.router_base_url, ctx.router_key_file)
    {
        out.extend(router_candidates(&json));
    }
    if cfg.enabled(ModelKind::Custom) {
        out.extend(custom_candidates(&cfg.servers));
    }
    out
}

/// Fetch the router's `/v1/models` body, or `None` on any failure (router down,
/// key unreadable, malformed URL). The picker must degrade gracefully here.
pub fn fetch_router_models(base_url: &str, key_file: Option<&Path>) -> Option<String> {
    let rest = base_url.strip_prefix("http://")?;
    let (authority, path) = rest.split_once('/').unwrap_or((rest, "/v1/models"));
    let (host, port) = authority
        .split_once(':')
        .map(|(h, p)| (h, p.parse::<u16>().ok()))
        .map_or((authority, Some(80)), |(h, p)| (h, p));
    let key = key_file
        .and_then(|p| fs::read_to_string(p).ok())
        .map(|s| s.trim().to_string());
    http_get(host, port?, path, key.as_deref())
}

/// A minimal HTTP/1.1 GET over a raw [`TcpStream`] (no HTTP client dependency),
/// returning the body. `None` on any error. Uses `Connection: close` + a short
/// read timeout so a hung router can't stall the picker.
fn http_get(host: &str, port: u16, path: &str, bearer: Option<&str>) -> Option<String> {
    let mut stream = TcpStream::connect((host, port)).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(3))).ok()?;
    let auth = bearer
        .map(|b| format!("Authorization: Bearer {b}\r\n"))
        .unwrap_or_default();
    let request = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n{auth}Connection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).ok()?;
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).ok()?;
    let body = std::str::from_utf8(&buf)
        .ok()?
        .split_once("\r\n\r\n")
        .map(|(_, body)| body)
        .unwrap_or("");
    Some(body.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(sources: &[&str]) -> ModelsConfig {
        ModelsConfig {
            sources: sources.iter().map(|s| s.to_string()).collect(),
            servers: Vec::new(),
        }
    }

    // ---- config -------------------------------------------------------

    #[test]
    fn absent_models_section_is_the_all_default() {
        assert!(
            ModelsConfig::from_growlight_toml("fleet_enabled = false\n").enabled(ModelKind::Claude)
        );
        assert!(ModelsConfig::from_growlight_toml("").enabled(ModelKind::Router));
    }

    #[test]
    fn explicit_sources_gate_each_kind() {
        let c = cfg(&["claude", "router"]);
        assert!(c.enabled(ModelKind::Claude));
        assert!(!c.enabled(ModelKind::Opencode));
        assert!(c.enabled(ModelKind::Router));
        assert!(!c.enabled(ModelKind::Custom));

        assert!(cfg(&["all"]).enabled(ModelKind::Custom));
        assert!(cfg(&[]).enabled(ModelKind::Opencode), "empty = all");
    }

    #[test]
    fn custom_servers_parse_from_the_models_table() {
        let text = r#"
[models]
sources = ["claude", "opencode", "router"]
[[models.server]]
name = "local-extra"
base_url = "http://127.0.0.1:9999/v1"
models = ["m-a", "m-b"]
"#;
        let c = ModelsConfig::from_growlight_toml(text);
        assert_eq!(c.sources, ["claude", "opencode", "router"]);
        assert_eq!(c.servers.len(), 1);
        assert_eq!(c.servers[0].name, "local-extra");
        assert_eq!(c.servers[0].models, ["m-a", "m-b"]);
        assert!(!c.enabled(ModelKind::Custom), "custom token absent → off");
    }

    // ---- claude / opencode --------------------------------------------

    #[test]
    fn claude_candidates_are_default_plus_aliases_plus_extras() {
        let extras = vec![
            "claude-opus-4-7".to_string(),
            "claude-sonnet-5-5[1m]".to_string(),
        ];
        let cands = claude_candidates(&extras);
        let displays: Vec<&str> = cands.iter().map(|c| c.display.as_str()).collect();
        assert_eq!(
            displays,
            [
                "claude",
                "claude:opus",
                "claude:sonnet",
                "claude:haiku",
                "claude:fable",
                "claude:claude-opus-4-7",
                "claude:claude-sonnet-5-5[1m]",
            ]
        );
        assert!(cands.iter().all(|c| c.kind == ModelKind::Claude));
        assert_eq!(cands[0].spec, "claude");
    }

    #[test]
    fn opencode_candidates_are_reasoning_and_flash() {
        let cands = opencode_candidates();
        assert_eq!(cands[0].display, "reasoning");
        assert_eq!(cands[1].display, "flash");
        assert!(cands.iter().all(|c| c.kind == ModelKind::Opencode));
    }

    // ---- router -------------------------------------------------------

    #[test]
    fn router_candidates_parse_ids_and_aliases() {
        let json = r#"{"data":[
            {"id":"qwen3.6-128k-ub2048","aliases":["qwen3.6"]},
            {"id":"qwen3.6-mtp-96k-ub1024","aliases":[]},
            {"id":"qwen4-128k","aliases":[]}
        ]}"#;
        let cands = router_candidates(json);
        let displays: Vec<&str> = cands.iter().map(|c| c.display.as_str()).collect();
        assert_eq!(
            displays,
            [
                "qwen3.6-128k-ub2048",
                "qwen3.6",
                "qwen3.6-mtp-96k-ub1024",
                "qwen4-128k"
            ]
        );
        assert_eq!(cands[0].spec, "llm-router/qwen3.6-128k-ub2048");
        // The alias resolves to the same preset it names.
        assert_eq!(cands[1].spec, "llm-router/qwen3.6-128k-ub2048");
        assert!(cands.iter().all(|c| c.kind == ModelKind::Router));
    }

    #[test]
    fn router_candidates_ignore_a_malformed_or_unloaded_reply() {
        for bad in ["", "{}", r#"{"data":[]}"#, "not json"] {
            assert!(router_candidates(bad).is_empty(), "{bad:?}");
        }
    }

    // ---- custom -------------------------------------------------------

    #[test]
    fn custom_candidates_list_each_explicit_model() {
        let servers = vec![CustomServer {
            name: "local-extra".into(),
            base_url: "http://127.0.0.1:9999/v1".into(),
            api_key_file: None,
            models: vec!["m-a".into(), "m-b".into()],
        }];
        let cands = custom_candidates(&servers);
        assert_eq!(cands.len(), 2);
        assert_eq!(cands[0].display, "local-extra/m-a");
        assert_eq!(cands[0].spec, "local-extra/m-a");
        assert_eq!(cands[1].display, "local-extra/m-b");
        assert!(cands.iter().all(|c| c.kind == ModelKind::Custom));
    }

    #[test]
    fn claude_picker_extras_dedupes_and_drops_builtin_aliases() {
        let dir = std::env::temp_dir().join(format!("sf-msrc-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let json = dir.join(".claude.json");
        fs::write(
            &json,
            r#"{"additionalModelOptionsCache":[{"value":"claude-opus-4-7"},{"value":"opus"}]}"#,
        )
        .unwrap();
        let toml = dir.join("growlight.toml");
        fs::write(
            &toml,
            "[claude]\nmodels = [\"claude-opus-4-7\", \"claude-sonnet-5-5\"]\n",
        )
        .unwrap();

        let extras = claude_picker_extras(Some(&json), Some(&toml));
        // `opus` (built-in alias) dropped; the duplicate `claude-opus-4-7` first-wins.
        assert_eq!(extras, ["claude-opus-4-7", "claude-sonnet-5-5"]);

        let _ = fs::remove_dir_all(&dir);
    }
}
