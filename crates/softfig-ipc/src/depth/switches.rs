//! The `[depth]` switchboard (garden `meta/spec-depth.md` §8b): every guardrail
//! and every kind of extra detail is a switch, set per harness and per model in
//! `config/growlight.toml`, which is garden content and syncs, so every device
//! runs the same switches. There is no device-local layer on purpose.
//!
//! **Layers, last wins:** the defaults compiled in here ([`Switches::defaults_for`]),
//! then the `[depth]` table's own keys, then `[depth.harness.<name>]`, then every
//! `[depth.model."<pattern>"]` whose pattern matches the session's
//! `provider/model`, least specific first. [`Resolved::origin`] records which
//! layer set each switch, so `softfig depth show` can say why a value is what it is.
//!
//! **Fail loud on a typo.** An unknown switch, harness, provider or value is a
//! parse error naming the table, never a silent default: a misspelled
//! `write_gaurd = false` that quietly kept the guard on would be harmless, but a
//! misspelled `detail = "ful"` that quietly fell back to `lean` is exactly the
//! "behaviour differs and nobody knows why" failure §8 exists to prevent. The
//! hook falls back to the compiled defaults on a parse error and says so on
//! stderr; `softfig agents scaffold` refuses.
//!
//! Switches govern what the harness side injects and gates. They never loosen a
//! keeperd refusal (§8b).

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io::{self, Read};
use std::path::Path;

use toml::Value;

use super::{DEFAULT_CAP_BYTES, Detail, Harness, MAX_FILE_BYTES};

/// How a session's context is budgeted (spec §7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContextBudget {
    /// A share of the window, read from Claude Code's statusline
    /// (`growlight/session-policy.md`).
    Percent,
    /// A token stop: `min(stop_tokens, window − handoff_reserve)` (§7.1).
    Tokens,
}

impl ContextBudget {
    fn as_str(self) -> &'static str {
        match self {
            Self::Percent => "percent",
            Self::Tokens => "tokens",
        }
    }
}

impl Detail {
    fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Lean => "lean",
            Self::Full => "full",
        }
    }
}

impl Harness {
    /// The config spelling, `[depth.harness.<name>]`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Opencode => "opencode",
        }
    }

    /// Every harness the switchboard knows, in a stable order.
    pub const ALL: [Harness; 2] = [Harness::Claude, Harness::Opencode];
}

/// One session's switches (spec §8b). Each field is one config key of the same
/// name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Switches {
    /// The master switch: off injects and gates nothing.
    pub enabled: bool,
    /// Inject each folder's `CLAUDE.md` router (Claude Code loads it itself).
    pub inject_router: bool,
    /// Inject each folder's `rules/`.
    pub inject_rules: bool,
    /// Inject the context provider configured for a folder (§4, slice 7).
    pub inject_context: bool,
    /// How much explanation an injection carries.
    pub detail: Detail,
    /// The cap on one injection, in bytes (§2); past it, levels become pointers.
    pub cap_bytes: usize,
    /// Refuse a built-in edit of a garden file, naming the verb to use (§6).
    pub write_guard: bool,
    /// Deny reads of secret paths and redact secrets from output (§9).
    pub secret_guard: bool,
    /// After three identical failing calls, tell the model to change approach (§7.3).
    pub repeat_nudge: bool,
    /// Keep softfig-mcp behind opencode's Code Mode (`true`, opencode's own
    /// default) or list every verb directly (`false`, ~12.5k prompt tokens on
    /// every request, spec §13). opencode only.
    pub codemode: bool,
    /// Deny the legacy queue verbs under queue v2 (§6).
    pub hide_legacy_verbs: bool,
    /// A token stop (both harnesses by default, owner 2026-11-26) or a share of
    /// the window read from Claude Code's statusline (the older policy).
    pub context_budget: ContextBudget,
    /// The flat token stop, before the window cap (§7.1).
    pub stop_tokens: u64,
    /// Tokens kept free below the window for the handoff (§7.1).
    pub handoff_reserve: u64,
    /// The model's context window in tokens, from the garden (§7.1: one source
    /// for every device, never a device's own preset list). Set per model under
    /// `[depth.model."…"]`; `None` leaves the flat `stop_tokens`.
    pub window: Option<u64>,
    /// After a roll (a successful roll verb, or a plain session's handoff note),
    /// start the next session automatically (§7.2). opencode only: Claude Code
    /// has no way for a hook to start a session, and a fleet member's next
    /// session is always growlightd's to start.
    pub auto_roll: bool,
    /// A stop at or above this many tokens also gets an early roll point
    /// (owner, 2026-11-26): a session allowed that much context is encouraged
    /// to hand off at [`Self::early_roll_percent`] of its stop and to use the
    /// rest only if the task needs it. Below it, a session works up to its stop.
    pub early_roll_from: u64,
    /// Where the early roll point sits, as a percentage of the stop.
    pub early_roll_percent: u64,
    /// Tell the session its context every time it crosses another step of
    /// this many percent of its stop (owner, 2026-11-26: 5), so it always
    /// knows how much it has used and how much is left. 0 turns it off.
    pub notify_percent: u64,
    /// Inject the memory rules: the read half, and the write half where memory
    /// is writable (§8c).
    pub memory_rules: bool,
    /// Inject the memory how-to rule (§8c).
    pub memory_howto: bool,
}

/// Every switch name, in display order. [`set`] and [`get`] cover exactly these.
pub const SWITCH_NAMES: [&str; 21] = [
    "enabled",
    "inject_router",
    "inject_rules",
    "inject_context",
    "detail",
    "cap_bytes",
    "write_guard",
    "secret_guard",
    "repeat_nudge",
    "codemode",
    "hide_legacy_verbs",
    "context_budget",
    "stop_tokens",
    "handoff_reserve",
    "window",
    "auto_roll",
    "early_roll_from",
    "early_roll_percent",
    "notify_percent",
    "memory_rules",
    "memory_howto",
];

/// The default flat token stop (§7.1).
pub const DEFAULT_STOP_TOKENS: u64 = 100_000;
/// The default handoff reserve (§7.1).
pub const DEFAULT_HANDOFF_RESERVE: u64 = 16_000;
/// How far below the stop the one-time warning fires (§7.1: `warn = stop − 10,000`).
pub const WARN_BEFORE_STOP: u64 = 10_000;
/// The default [`Switches::early_roll_from`] (owner, 2026-11-26).
pub const DEFAULT_EARLY_ROLL_FROM: u64 = 200_000;
/// The default [`Switches::early_roll_percent`]: half the stop.
pub const DEFAULT_EARLY_ROLL_PERCENT: u64 = 50;
/// The default [`Switches::notify_percent`] (owner, 2026-11-26).
pub const DEFAULT_NOTIFY_PERCENT: u64 = 5;

impl Switches {
    /// The compiled defaults for `harness`. Claude Code and opencode differ on
    /// purpose: Claude Code loads `CLAUDE.md` on descent, has its own memory
    /// instructions and a percentage budget, and loop sessions there already
    /// carry an edit deny (`loop.json`); opencode has none of those.
    ///
    /// `codemode` stays on for opencode: listing every verb costs ~12.5k prompt
    /// tokens per request (spec §13), and the choice between a curated verb list
    /// and Code Mode plus verb names in the injection is owed to a measurement.
    pub fn defaults_for(harness: Harness) -> Self {
        match harness {
            Harness::Claude => Self {
                enabled: true,
                inject_router: false,
                inject_rules: true,
                inject_context: true,
                detail: Detail::Lean,
                cap_bytes: DEFAULT_CAP_BYTES,
                write_guard: false,
                secret_guard: false,
                repeat_nudge: false,
                codemode: true,
                hide_legacy_verbs: false,
                context_budget: ContextBudget::Tokens,
                stop_tokens: DEFAULT_STOP_TOKENS,
                handoff_reserve: DEFAULT_HANDOFF_RESERVE,
                window: None,
                auto_roll: false,
                early_roll_from: DEFAULT_EARLY_ROLL_FROM,
                early_roll_percent: DEFAULT_EARLY_ROLL_PERCENT,
                notify_percent: DEFAULT_NOTIFY_PERCENT,
                memory_rules: false,
                memory_howto: false,
            },
            Harness::Opencode => Self {
                enabled: true,
                inject_router: true,
                inject_rules: true,
                inject_context: true,
                detail: Detail::Full,
                cap_bytes: DEFAULT_CAP_BYTES,
                write_guard: true,
                secret_guard: true,
                repeat_nudge: true,
                codemode: true,
                hide_legacy_verbs: true,
                context_budget: ContextBudget::Tokens,
                stop_tokens: DEFAULT_STOP_TOKENS,
                handoff_reserve: DEFAULT_HANDOFF_RESERVE,
                window: None,
                auto_roll: true,
                early_roll_from: DEFAULT_EARLY_ROLL_FROM,
                early_roll_percent: DEFAULT_EARLY_ROLL_PERCENT,
                notify_percent: DEFAULT_NOTIFY_PERCENT,
                memory_rules: true,
                memory_howto: true,
            },
        }
    }

    /// The token stop for this session: [`Self::token_stop`] over the garden's
    /// [`Self::window`].
    pub fn stop(&self) -> Option<u64> {
        self.token_stop(self.window)
    }

    /// The warn mark, [`WARN_BEFORE_STOP`] tokens below the stop (§7.1), never
    /// below zero.
    pub fn warn(&self) -> Option<u64> {
        self.stop().map(|s| s.saturating_sub(WARN_BEFORE_STOP))
    }

    /// Which notification step `n` tokens fall in: the largest multiple of
    /// [`Self::notify_percent`] at or below `n`'s share of the stop, e.g. 45
    /// for 47 % at a 5 % step. `None` without a stop or with notices off.
    pub fn notify_band(&self, n: u64) -> Option<u64> {
        let stop = self.stop().filter(|s| *s > 0)?;
        let step = self.notify_percent;
        if step == 0 {
            return None;
        }
        let pct = n.saturating_mul(100) / stop;
        Some(pct / step * step)
    }

    /// The early roll point: [`Self::early_roll_percent`] of a stop at or above
    /// [`Self::early_roll_from`], else `None` (the session works to its stop).
    pub fn roll_point(&self) -> Option<u64> {
        self.stop()
            .filter(|s| *s >= self.early_roll_from)
            .map(|s| s * self.early_roll_percent / 100)
    }

    /// The token stop for a model with `window` tokens of context:
    /// `min(stop_tokens, window − handoff_reserve)` (§7.1), so a flat stop never
    /// lands past a small window. `None` when the budget is a percentage.
    pub fn token_stop(&self, window: Option<u64>) -> Option<u64> {
        if self.context_budget != ContextBudget::Tokens {
            return None;
        }
        Some(match window {
            Some(w) => self.stop_tokens.min(w.saturating_sub(self.handoff_reserve)),
            None => self.stop_tokens,
        })
    }
}

/// Set one switch from a TOML value. `Err` names what was wrong with it.
fn set(sw: &mut Switches, key: &str, v: &Value) -> Result<(), String> {
    fn boolean(v: &Value) -> Result<bool, String> {
        v.as_bool()
            .ok_or_else(|| format!("expects true or false, got {v}"))
    }
    fn count(v: &Value) -> Result<u64, String> {
        v.as_integer()
            .and_then(|n| u64::try_from(n).ok())
            .ok_or_else(|| format!("expects a non-negative integer, got {v}"))
    }
    fn word(v: &Value) -> Result<&str, String> {
        v.as_str()
            .ok_or_else(|| format!("expects a string, got {v}"))
    }
    match key {
        "enabled" => sw.enabled = boolean(v)?,
        "inject_router" => sw.inject_router = boolean(v)?,
        "inject_rules" => sw.inject_rules = boolean(v)?,
        "inject_context" => sw.inject_context = boolean(v)?,
        "detail" => sw.detail = word(v)?.parse()?,
        "cap_bytes" => {
            sw.cap_bytes = usize::try_from(count(v)?).map_err(|_| "is too large".to_string())?
        }
        "write_guard" => sw.write_guard = boolean(v)?,
        "secret_guard" => sw.secret_guard = boolean(v)?,
        "repeat_nudge" => sw.repeat_nudge = boolean(v)?,
        "codemode" => sw.codemode = boolean(v)?,
        "hide_legacy_verbs" => sw.hide_legacy_verbs = boolean(v)?,
        "context_budget" => {
            sw.context_budget = match word(v)? {
                "percent" => ContextBudget::Percent,
                "tokens" => ContextBudget::Tokens,
                other => return Err(format!("unknown budget {other:?} (percent, tokens)")),
            }
        }
        "stop_tokens" => sw.stop_tokens = count(v)?,
        "handoff_reserve" => sw.handoff_reserve = count(v)?,
        "window" => {
            let n = count(v)?;
            if n == 0 {
                return Err("expects a positive token count, got 0".into());
            }
            sw.window = Some(n);
        }
        "auto_roll" => sw.auto_roll = boolean(v)?,
        "early_roll_from" => sw.early_roll_from = count(v)?,
        "early_roll_percent" => {
            let n = count(v)?;
            if !(1..=100).contains(&n) {
                return Err(format!("expects a percentage from 1 to 100, got {n}"));
            }
            sw.early_roll_percent = n;
        }
        "notify_percent" => {
            let n = count(v)?;
            if n > 100 {
                return Err(format!("expects a percentage from 0 (off) to 100, got {n}"));
            }
            sw.notify_percent = n;
        }
        "memory_rules" => sw.memory_rules = boolean(v)?,
        "memory_howto" => sw.memory_howto = boolean(v)?,
        _ => {
            return Err(format!(
                "is not a switch (known: {})",
                SWITCH_NAMES.join(", ")
            ));
        }
    }
    Ok(())
}

/// One switch's value as the config spells it.
pub fn get(sw: &Switches, key: &str) -> Option<String> {
    Some(match key {
        "enabled" => sw.enabled.to_string(),
        "inject_router" => sw.inject_router.to_string(),
        "inject_rules" => sw.inject_rules.to_string(),
        "inject_context" => sw.inject_context.to_string(),
        "detail" => format!("{:?}", sw.detail.as_str()),
        "cap_bytes" => sw.cap_bytes.to_string(),
        "write_guard" => sw.write_guard.to_string(),
        "secret_guard" => sw.secret_guard.to_string(),
        "repeat_nudge" => sw.repeat_nudge.to_string(),
        "codemode" => sw.codemode.to_string(),
        "hide_legacy_verbs" => sw.hide_legacy_verbs.to_string(),
        "context_budget" => format!("{:?}", sw.context_budget.as_str()),
        "stop_tokens" => sw.stop_tokens.to_string(),
        "handoff_reserve" => sw.handoff_reserve.to_string(),
        "window" => sw.window.map_or_else(|| "-".to_string(), |w| w.to_string()),
        "auto_roll" => sw.auto_roll.to_string(),
        "early_roll_from" => sw.early_roll_from.to_string(),
        "early_roll_percent" => sw.early_roll_percent.to_string(),
        "notify_percent" => sw.notify_percent.to_string(),
        "memory_rules" => sw.memory_rules.to_string(),
        "memory_howto" => sw.memory_howto.to_string(),
        _ => return None,
    })
}

/// The layer a switch's value came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Layer {
    /// Compiled into softfig.
    Default,
    /// The `[depth]` table's own keys.
    Depth,
    /// `[depth.harness.<name>]`.
    Harness(Harness),
    /// `[depth.model."<pattern>"]`.
    Model(String),
    /// A command-line override (`softfig depth show --detail`), never config.
    Flag,
}

impl fmt::Display for Layer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Default => f.write_str("default"),
            Self::Flag => f.write_str("--flag"),
            Self::Depth => f.write_str("[depth]"),
            Self::Harness(h) => write!(f, "[depth.harness.{}]", h.as_str()),
            Self::Model(p) => write!(f, "[depth.model.{p:?}]"),
        }
    }
}

/// A session's effective switches, and where each one came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved {
    pub switches: Switches,
    /// Switch name → the layer that set it last. Every name in
    /// [`SWITCH_NAMES`] is present.
    pub origin: BTreeMap<&'static str, Layer>,
}

impl Resolved {
    /// `(name, value, layer)` for every switch, in [`SWITCH_NAMES`] order.
    pub fn rows(&self) -> Vec<(&'static str, String, &Layer)> {
        SWITCH_NAMES
            .iter()
            .map(|k| {
                (
                    *k,
                    get(&self.switches, k).unwrap_or_default(),
                    &self.origin[k],
                )
            })
            .collect()
    }
}

/// A context provider (spec §4): a closed list compiled into softfig, so no
/// config text ever names a command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provider {
    /// A brief `softfig growlight status`.
    GrowlightStatus,
    /// A milestone directory's mission, finish criteria and current slice.
    ItemBrief,
    /// The folder's files whose `Last reviewed` is old.
    Stale,
    /// The first queue rows.
    QueueHead,
}

impl std::str::FromStr for Provider {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(match s {
            "growlight-status" => Self::GrowlightStatus,
            "item-brief" => Self::ItemBrief,
            "stale" => Self::Stale,
            "queue-head" => Self::QueueHead,
            other => {
                return Err(format!(
                    "unknown provider {other:?} (growlight-status, item-brief, stale, queue-head)"
                ));
            }
        })
    }
}

/// A `[depth]` table that can't be read. The message names the table and key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DepthConfigError(pub String);

impl fmt::Display for DepthConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "growlight.toml [depth]: {}", self.0)
    }
}

impl std::error::Error for DepthConfigError {}

/// The parsed `[depth]` table. Every override is validated at parse, so
/// [`DepthConfig::resolve`] cannot fail.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct DepthConfig {
    base: Vec<(String, Value)>,
    harness: BTreeMap<&'static str, Vec<(String, Value)>>,
    /// `(pattern, overrides)`, least specific first.
    models: Vec<(String, Vec<(String, Value)>)>,
    /// `[depth.context]`: path pattern → provider, in key order.
    pub context: Vec<(String, Provider)>,
}

impl DepthConfig {
    /// Parse the `[depth]` table out of a whole `growlight.toml`. A document
    /// without one is the compiled defaults.
    pub fn parse(growlight_toml: &str) -> Result<Self, DepthConfigError> {
        let doc: toml::Table = growlight_toml
            .parse()
            .map_err(|e| DepthConfigError(format!("the file does not parse: {e}")))?;
        let Some(depth) = doc.get("depth") else {
            return Ok(Self::default());
        };
        let depth = depth
            .as_table()
            .ok_or_else(|| DepthConfigError("[depth] is not a table".into()))?;

        let mut cfg = Self::default();
        for (key, v) in depth {
            match key.as_str() {
                "harness" => {
                    let t = table(v, "[depth.harness]")?;
                    for (name, v) in t {
                        let h: Harness = name.parse().map_err(|e: String| {
                            DepthConfigError(format!("[depth.harness.{name}]: {e}"))
                        })?;
                        let label = format!("[depth.harness.{name}]");
                        cfg.harness
                            .insert(h.as_str(), overrides(table(v, &label)?, &label)?);
                    }
                }
                "model" => {
                    let t = table(v, "[depth.model]")?;
                    for (pattern, v) in t {
                        let label = format!("[depth.model.{pattern:?}]");
                        if pattern.is_empty() {
                            return Err(DepthConfigError(format!("{label}: an empty pattern")));
                        }
                        cfg.models
                            .push((pattern.clone(), overrides(table(v, &label)?, &label)?));
                    }
                }
                "context" => {
                    for (pattern, v) in table(v, "[depth.context]")? {
                        let name = v.as_str().ok_or_else(|| {
                            DepthConfigError(format!(
                                "[depth.context] {pattern:?}: expects a provider name, got {v}"
                            ))
                        })?;
                        let p = name.parse().map_err(|e: String| {
                            DepthConfigError(format!("[depth.context] {pattern:?}: {e}"))
                        })?;
                        cfg.context.push((pattern.clone(), p));
                    }
                }
                _ => {
                    let mut probe = Switches::defaults_for(Harness::Opencode);
                    set(&mut probe, key, v)
                        .map_err(|e| DepthConfigError(format!("[depth] {key} {e}")))?;
                    cfg.base.push((key.clone(), v.clone()));
                }
            }
        }
        // Least specific first, so the most specific match is applied last and
        // wins; ties break on the pattern text, so the order never depends on
        // how the file happens to be laid out.
        cfg.models
            .sort_by(|a, b| (specificity(&a.0), &a.0).cmp(&(specificity(&b.0), &b.0)));
        Ok(cfg)
    }

    /// Read `<garden_root>/config/growlight.toml`. A missing file is the
    /// compiled defaults; an unreadable or malformed one is an error. Bounded
    /// to [`MAX_FILE_BYTES`] like every other depth read: a file past the cap
    /// is refused by name rather than parsed, because the switchboard is the
    /// one thing a planted write could use to loosen every guard at once
    /// (review 064 D23).
    pub fn load(garden_root: &Path) -> Result<Self, DepthConfigError> {
        let path = garden_root
            .join(crate::GARDEN_CONFIG_DIR)
            .join(crate::GROWLIGHT_CONFIG_FILE);
        let file = match fs::File::open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => {
                return Err(DepthConfigError(format!("reading {}: {e}", path.display())));
            }
        };
        let mut bytes = Vec::new();
        file.take(MAX_FILE_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| DepthConfigError(format!("reading {}: {e}", path.display())))?;
        if bytes.len() as u64 > MAX_FILE_BYTES {
            return Err(DepthConfigError(format!(
                "{} is larger than the {MAX_FILE_BYTES}-byte cap on a config read; the \
                 switchboard is not read past it",
                path.display()
            )));
        }
        let text = String::from_utf8(bytes)
            .map_err(|e| DepthConfigError(format!("{} is not UTF-8: {e}", path.display())))?;
        Self::parse(&text)
    }

    /// The effective switches for a session on `harness`, running `model`
    /// (`provider/model`) when known.
    pub fn resolve(&self, harness: Harness, model: Option<&str>) -> Resolved {
        let mut switches = Switches::defaults_for(harness);
        let mut origin: BTreeMap<&'static str, Layer> =
            SWITCH_NAMES.iter().map(|k| (*k, Layer::Default)).collect();
        let mut apply = |ov: &[(String, Value)], layer: Layer| {
            for (k, v) in ov {
                // Validated at parse; a failure here is unreachable.
                if set(&mut switches, k, v).is_ok()
                    && let Some(name) = SWITCH_NAMES.iter().find(|n| **n == k)
                {
                    origin.insert(name, layer.clone());
                }
            }
        };
        apply(&self.base, Layer::Depth);
        if let Some(ov) = self.harness.get(harness.as_str()) {
            apply(ov, Layer::Harness(harness));
        }
        if let Some(model) = model {
            for (pattern, ov) in &self.models {
                if glob(pattern, model) {
                    apply(ov, Layer::Model(pattern.clone()));
                }
            }
        }
        Resolved { switches, origin }
    }
}

fn table<'a>(v: &'a Value, label: &str) -> Result<&'a toml::Table, DepthConfigError> {
    v.as_table()
        .ok_or_else(|| DepthConfigError(format!("{label} is not a table")))
}

/// Validate a table of switch overrides, keeping them in key order.
fn overrides(t: &toml::Table, label: &str) -> Result<Vec<(String, Value)>, DepthConfigError> {
    let mut probe = Switches::defaults_for(Harness::Opencode);
    t.iter()
        .map(|(k, v)| {
            set(&mut probe, k, v)
                .map(|()| (k.clone(), v.clone()))
                .map_err(|e| DepthConfigError(format!("{label} {k} {e}")))
        })
        .collect()
}

/// How specific a model pattern is: its literal (non-`*`) characters.
fn specificity(pattern: &str) -> usize {
    pattern.chars().filter(|c| *c != '*').count()
}

/// Whole-string match where `*` matches any run of characters (including `/`)
/// and every other character matches itself.
pub fn glob(pattern: &str, text: &str) -> bool {
    let (p, t): (Vec<char>, Vec<char>) = (pattern.chars().collect(), text.chars().collect());
    let (mut pi, mut ti) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while ti < t.len() {
        if pi < p.len() && p[pi] == '*' {
            star = Some((pi, ti));
            pi += 1;
        } else if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if let Some((sp, st)) = star {
            pi = sp + 1;
            ti = st + 1;
            star = Some((sp, st + 1));
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|c| *c == '*')
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPEC_EXAMPLE: &str = r#"
fleet_enabled = true

[depth]
enabled = true

[depth.harness.claude]
inject_router  = false
detail         = "lean"
context_budget = "percent"

[depth.harness.opencode]
detail          = "full"
codemode        = false
stop_tokens     = 100000
handoff_reserve = 16000

[depth.model."llm-router/qwen3.6-*"]
detail = "full"
stop_tokens = 80000

[depth.model."llm-router/*"]
detail = "lean"
repeat_nudge = false

[depth.context]
"growlight/" = "growlight-status"
"growlight/backlog/milestones/*/" = "item-brief"
"#;

    #[test]
    fn a_document_without_depth_resolves_to_the_compiled_defaults() {
        let cfg = DepthConfig::parse("fleet_enabled = true\n[opencode]\nmodels = []\n").unwrap();
        for h in Harness::ALL {
            let r = cfg.resolve(h, Some("x/y"));
            assert_eq!(r.switches, Switches::defaults_for(h));
            assert!(r.origin.values().all(|l| *l == Layer::Default));
            assert_eq!(r.origin.len(), SWITCH_NAMES.len());
        }
    }

    #[test]
    fn layers_apply_defaults_then_depth_then_harness_then_models_by_specificity() {
        let cfg = DepthConfig::parse(SPEC_EXAMPLE).unwrap();
        let r = cfg.resolve(Harness::Opencode, Some("llm-router/qwen3.6-mtp-96k"));
        // Both model patterns match; the more specific qwen one is applied last.
        assert_eq!(r.switches.detail, Detail::Full);
        assert_eq!(
            r.origin["detail"],
            Layer::Model("llm-router/qwen3.6-*".into())
        );
        assert_eq!(r.switches.stop_tokens, 80_000);
        // Only the broad pattern sets repeat_nudge, so it survives.
        assert!(!r.switches.repeat_nudge);
        assert_eq!(
            r.origin["repeat_nudge"],
            Layer::Model("llm-router/*".into())
        );
        assert!(!r.switches.codemode);
        assert_eq!(r.origin["codemode"], Layer::Harness(Harness::Opencode));
        assert_eq!(r.origin["enabled"], Layer::Depth);
        assert_eq!(r.origin["write_guard"], Layer::Default);

        // Another router model gets only the broad pattern.
        let r = cfg.resolve(Harness::Opencode, Some("llm-router/gemma"));
        assert_eq!(r.switches.detail, Detail::Lean);
        assert_eq!(r.switches.stop_tokens, 100_000);
        // No model: harness layer only.
        let r = cfg.resolve(Harness::Opencode, None);
        assert_eq!(r.switches.detail, Detail::Full);
        assert_eq!(r.origin["detail"], Layer::Harness(Harness::Opencode));
        // The claude table never reaches opencode, and vice versa.
        let c = cfg.resolve(Harness::Claude, None);
        assert!(c.switches.codemode, "{c:?}");
        assert_eq!(c.switches.context_budget, ContextBudget::Percent);
    }

    #[test]
    fn the_file_order_of_model_tables_does_not_change_the_winner() {
        let a = DepthConfig::parse(
            "[depth.model.\"r/*\"]\ndetail = \"lean\"\n[depth.model.\"r/q*\"]\ndetail = \"full\"\n",
        )
        .unwrap();
        let b = DepthConfig::parse(
            "[depth.model.\"r/q*\"]\ndetail = \"full\"\n[depth.model.\"r/*\"]\ndetail = \"lean\"\n",
        )
        .unwrap();
        for cfg in [a, b] {
            assert_eq!(
                cfg.resolve(Harness::Claude, Some("r/qwen")).switches.detail,
                Detail::Full
            );
        }
    }

    #[test]
    fn the_context_table_parses_to_the_closed_provider_list() {
        let cfg = DepthConfig::parse(SPEC_EXAMPLE).unwrap();
        assert_eq!(
            cfg.context,
            vec![
                ("growlight/".into(), Provider::GrowlightStatus),
                (
                    "growlight/backlog/milestones/*/".into(),
                    Provider::ItemBrief
                ),
            ]
        );
    }

    #[test]
    fn typos_are_errors_that_name_the_table_and_key() {
        for (doc, needle) in [
            (
                "[depth]\nwrite_gaurd = false\n",
                "[depth] write_gaurd is not a switch",
            ),
            (
                "[depth.harness.opencode]\ndetail = \"ful\"\n",
                "[depth.harness.opencode] detail unknown detail \"ful\"",
            ),
            (
                "[depth.harness.codex]\ndetail = \"lean\"\n",
                "[depth.harness.codex]: unknown harness",
            ),
            (
                "[depth.model.\"x/*\"]\nstop_tokens = -1\n",
                "[depth.model.\"x/*\"] stop_tokens expects a non-negative integer",
            ),
            (
                "[depth.harness.claude]\ncontext_budget = \"pct\"\n",
                "unknown budget \"pct\"",
            ),
            (
                "[depth]\nenabled = \"yes\"\n",
                "[depth] enabled expects true or false",
            ),
            (
                "[depth.context]\n\"growlight/\" = \"run-this\"\n",
                "[depth.context] \"growlight/\": unknown provider \"run-this\"",
            ),
            ("[depth.context]\n\"g/\" = 3\n", "expects a provider name"),
            ("depth = 3\n", "[depth] is not a table"),
            ("[depth\n", "does not parse"),
        ] {
            let err = DepthConfig::parse(doc).unwrap_err().to_string();
            assert!(err.starts_with("growlight.toml [depth]: "), "{err}");
            assert!(err.contains(needle), "{doc:?}: {err}");
        }
    }

    #[test]
    fn load_reads_the_garden_config_and_treats_a_missing_file_as_defaults() {
        let t = tempfile::tempdir().unwrap();
        assert_eq!(DepthConfig::load(t.path()).unwrap(), DepthConfig::default());
        fs::create_dir_all(t.path().join("config")).unwrap();
        fs::write(
            t.path().join("config/growlight.toml"),
            "[depth.harness.claude]\ndetail = \"full\"\n",
        )
        .unwrap();
        let cfg = DepthConfig::load(t.path()).unwrap();
        assert_eq!(
            cfg.resolve(Harness::Claude, None).switches.detail,
            Detail::Full
        );
    }

    #[test]
    fn a_config_past_the_read_cap_is_refused_not_parsed() {
        // review 064 D23: every depth read is bounded, and the switchboard is
        // the last one a planted file could use to loosen every guard at once.
        let t = tempfile::tempdir().unwrap();
        fs::create_dir_all(t.path().join("config")).unwrap();
        let pad = "x".repeat(MAX_FILE_BYTES as usize);
        fs::write(
            t.path().join("config/growlight.toml"),
            format!("# {pad}\n[depth]\nenabled = false\n"),
        )
        .unwrap();
        let err = DepthConfig::load(t.path()).unwrap_err().to_string();
        assert!(err.contains("larger than the 65536-byte cap"), "{err}");
        // A config at the cap still loads, so the cap is the file's size, not
        // the [depth] table's.
        let room = "x".repeat(MAX_FILE_BYTES as usize - 40);
        fs::write(
            t.path().join("config/growlight.toml"),
            format!("# {room}\n[depth]\nenabled = false\n"),
        )
        .unwrap();
        assert!(
            !DepthConfig::load(t.path())
                .unwrap()
                .resolve(Harness::Opencode, None)
                .switches
                .enabled
        );
    }

    #[test]
    fn the_token_stop_never_lands_past_a_small_window() {
        let sw = Switches::defaults_for(Harness::Opencode);
        assert_eq!(sw.token_stop(None), Some(100_000));
        assert_eq!(sw.token_stop(Some(131_072)), Some(100_000));
        // The 96k preset: 98,304 − 16,000.
        assert_eq!(sw.token_stop(Some(98_304)), Some(82_304));
        assert_eq!(sw.token_stop(Some(65_536)), Some(49_536));
        assert_eq!(sw.token_stop(Some(1_000)), Some(0));
        let mut pct = Switches::defaults_for(Harness::Claude);
        pct.context_budget = ContextBudget::Percent;
        assert_eq!(pct.token_stop(Some(200_000)), None);
    }

    #[test]
    fn the_window_comes_from_the_garden_per_model_and_sets_stop_and_warn() {
        let cfg = DepthConfig::parse(
            "[depth.model.\"llm-router/qwen3.6-*\"]\nwindow = 98304\n\n[depth.harness.opencode]\nauto_roll = false\n",
        )
        .unwrap();
        let qwen = cfg.resolve(Harness::Opencode, Some("llm-router/qwen3.6-35b"));
        assert_eq!(qwen.switches.window, Some(98_304));
        assert_eq!(qwen.switches.stop(), Some(82_304));
        assert_eq!(qwen.switches.warn(), Some(72_304));
        assert!(!qwen.switches.auto_roll);
        assert_eq!(
            qwen.origin["window"],
            Layer::Model("llm-router/qwen3.6-*".into())
        );
        assert!(qwen.rows().contains(&(
            "window",
            "98304".into(),
            &Layer::Model("llm-router/qwen3.6-*".into())
        )));

        // Another model keeps the flat stop; the row says there is no window.
        let flash = cfg
            .resolve(Harness::Opencode, Some("deepseek/deepseek-flash"))
            .switches;
        assert_eq!(
            (flash.window, flash.stop(), flash.warn()),
            (None, Some(100_000), Some(90_000))
        );
        assert_eq!(get(&flash, "window").as_deref(), Some("-"));

        // Claude Code budgets by tokens too (owner, 2026-11-26), but a hook can't
        // start a session, so it never auto-rolls.
        let claude = Switches::defaults_for(Harness::Claude);
        assert_eq!(
            (claude.stop(), claude.warn(), claude.auto_roll),
            (Some(100_000), Some(90_000), false)
        );
        assert!(Switches::defaults_for(Harness::Opencode).auto_roll);

        let err = DepthConfig::parse("[depth.model.\"x/*\"]\nwindow = 0\n").unwrap_err();
        assert!(
            err.to_string()
                .contains("window expects a positive token count"),
            "{err}"
        );
    }

    #[test]
    fn stops_of_200k_and_up_get_a_roll_point_at_half_and_every_stop_notifies_by_5_percent() {
        let cfg = DepthConfig::parse(
            r#"
[depth.model."llm-router/qwen3.6-128k-ub2048"]
window = 131072
stop_tokens = 100000

[depth.model."llm-router/qwen3.6-mtp-96k-ub1024"]
window = 98304

[depth.model."deepseek/deepseek-v4-pro"]
stop_tokens = 200000

[depth.model."claude:*sonnet*"]
stop_tokens = 400000
"#,
        )
        .unwrap();
        let at = |h, m| cfg.resolve(h, Some(m)).switches;
        let qwen = at(Harness::Opencode, "llm-router/qwen3.6-128k-ub2048");
        assert_eq!(
            (qwen.stop(), qwen.roll_point()),
            (Some(100_000), None),
            "under 200k: work to the stop"
        );
        let small = at(Harness::Opencode, "llm-router/qwen3.6-mtp-96k-ub1024");
        assert_eq!(
            (small.stop(), small.roll_point()),
            (Some(82_304), None),
            "window − 16k"
        );
        let pro = at(Harness::Opencode, "deepseek/deepseek-v4-pro");
        assert_eq!(
            (pro.stop(), pro.roll_point()),
            (Some(200_000), Some(100_000)),
            "exactly 200k counts"
        );
        let sonnet = at(Harness::Claude, "claude:claude-sonnet-5-5");
        assert_eq!(
            (sonnet.stop(), sonnet.roll_point(), sonnet.warn()),
            (Some(400_000), Some(200_000), Some(390_000))
        );

        assert_eq!(qwen.notify_band(0), Some(0));
        assert_eq!(qwen.notify_band(4_999), Some(0));
        assert_eq!(qwen.notify_band(5_000), Some(5));
        assert_eq!(qwen.notify_band(47_300), Some(45));
        assert_eq!(qwen.notify_band(100_000), Some(100));
        assert_eq!(
            qwen.notify_band(123_000),
            Some(120),
            "past the stop keeps counting"
        );
        let mut off = qwen.clone();
        off.notify_percent = 0;
        assert_eq!(off.notify_band(50_000), None);
        let mut ten = qwen.clone();
        ten.early_roll_from = 50_000;
        ten.early_roll_percent = 70;
        assert_eq!(ten.roll_point(), Some(70_000));

        for (doc, needle) in [
            (
                "[depth]\nearly_roll_percent = 0\n",
                "early_roll_percent expects a percentage from 1 to 100",
            ),
            (
                "[depth]\nnotify_percent = 101\n",
                "notify_percent expects a percentage from 0 (off) to 100",
            ),
        ] {
            let err = DepthConfig::parse(doc).unwrap_err().to_string();
            assert!(err.contains(needle), "{err}");
        }
    }

    #[test]
    fn rows_cover_every_switch_with_its_layer() {
        let cfg = DepthConfig::parse(SPEC_EXAMPLE).unwrap();
        let r = cfg.resolve(Harness::Opencode, Some("llm-router/qwen3.6-x"));
        let rows = r.rows();
        assert_eq!(rows.len(), SWITCH_NAMES.len());
        assert!(rows.contains(&(
            "detail",
            "\"full\"".into(),
            &Layer::Model("llm-router/qwen3.6-*".into())
        )));
        assert_eq!(
            Layer::Model("llm-router/qwen3.6-*".into()).to_string(),
            "[depth.model.\"llm-router/qwen3.6-*\"]"
        );
        assert_eq!(
            Layer::Harness(Harness::Claude).to_string(),
            "[depth.harness.claude]"
        );
    }

    #[test]
    fn glob_matches_whole_strings_with_star_spanning_slashes() {
        assert!(glob(
            "llm-router/qwen3.6-*",
            "llm-router/qwen3.6-mtp-96k-ub1024"
        ));
        assert!(glob("*", ""));
        assert!(glob("*/*", "a/b/c"));
        assert!(glob("a*c", "abbbc"));
        assert!(!glob("a*c", "abbbd"));
        assert!(!glob("llm-router/qwen3.6-*", "llm-router/gemma"));
        assert!(!glob("abc", "abcd"));
        assert!(glob("a**b", "ab"));
    }
}
