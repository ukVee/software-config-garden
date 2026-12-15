//! Best-effort TUI-local interface preferences.
//!
//! What the user shapes by hand and expects to persist: the classic front's
//! menu-button position and views, which front starts, and the stage front's
//! theme, density, pins, habits and read mark. These are *interface*
//! preferences only — no garden content, no file paths beyond the user's own,
//! no secrets. The file lives under the XDG state dir, outside both the garden
//! and its vault, and every operation is best-effort: an unreadable or corrupt
//! file falls back to defaults, and a failed save never interrupts the session
//! (a UI preference is not worth an error dialog).
//!
//! Both fronts share the file, so a front never writes back the copy it loaded:
//! [`update_at`] re-reads it and changes only the fields that are that front's.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::event_loop::FrontKind;

/// The persisted UI preferences. `Default` = default corner, raw source.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UiPrefs {
    /// Floating menu button top-left cell; `None` = the default corner.
    pub fab: Option<(u16, u16)>,
    /// The editor view new files open in (the last one the user selected):
    /// `true` = bionic reading view, `false` = raw source.
    pub editor_bionic: bool,
    /// The Browse/History preview pane rendered as the bionic reading view
    /// (the last toggle choice).
    pub preview_bionic: bool,
    /// The front to start when `--front` names none; `None` = the built-in
    /// default.
    pub front: Option<FrontKind>,
    /// What the stage front remembers.
    pub stage: StagePrefs,
}

/// The stage front's preferences. Subjects are the stable strings of
/// [`Model::key`](crate::stage::model::Model::key), never indices.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StagePrefs {
    /// The theme's name; `None` = the front's default.
    pub theme: Option<String>,
    /// `Some(true)` = always compact, `Some(false)` = always finger-sized,
    /// `None` = follow the input in use.
    pub dense: Option<bool>,
    /// The pinned watch tiles, in pin order.
    pub pins: Vec<String>,
    /// How often each subject was opened.
    pub habits: BTreeMap<String, u32>,
    /// The highest bus number the bell marked read.
    pub seen: u32,
}

#[derive(Serialize, Deserialize)]
struct Wire {
    fab_col: Option<u16>,
    fab_row: Option<u16>,
    #[serde(default)]
    editor_bionic: bool,
    #[serde(default)]
    preview_bionic: bool,
    /// A string, so a front this build doesn't know costs only this field.
    #[serde(default)]
    front: Option<String>,
    #[serde(default)]
    theme: Option<String>,
    #[serde(default)]
    dense: Option<bool>,
    #[serde(default)]
    pins: Vec<String>,
    #[serde(default)]
    habits: BTreeMap<String, u32>,
    #[serde(default)]
    seen: u32,
}

/// The state file path, when the environment gives us a home.
pub fn path() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/state")))?;
    Some(base.join("softfig").join("tui-ui.json"))
}

pub fn load() -> UiPrefs {
    match path() {
        Some(p) => load_from(&p),
        None => UiPrefs::default(),
    }
}

/// Re-read `path`, apply `change` to what is there now, and write it back if
/// that changed anything.
pub fn update_at(path: &Path, change: impl FnOnce(&mut UiPrefs)) {
    let mut prefs = load_from(path);
    let before = prefs.clone();
    change(&mut prefs);
    if prefs != before {
        save_to(path, &prefs);
    }
}

pub fn load_from(path: &Path) -> UiPrefs {
    let Ok(text) = std::fs::read_to_string(path) else {
        return UiPrefs::default();
    };
    let Ok(wire) = serde_json::from_str::<Wire>(&text) else {
        return UiPrefs::default();
    };
    UiPrefs {
        fab: wire.fab_col.zip(wire.fab_row),
        editor_bionic: wire.editor_bionic,
        preview_bionic: wire.preview_bionic,
        front: wire.front.as_deref().and_then(FrontKind::from_name),
        stage: StagePrefs {
            theme: wire.theme,
            dense: wire.dense,
            pins: wire.pins,
            habits: wire.habits,
            seen: wire.seen,
        },
    }
}

fn save_to(path: &Path, prefs: &UiPrefs) {
    let wire = Wire {
        fab_col: prefs.fab.map(|f| f.0),
        fab_row: prefs.fab.map(|f| f.1),
        editor_bionic: prefs.editor_bionic,
        preview_bionic: prefs.preview_bionic,
        front: prefs.front.map(|f| f.name().to_string()),
        theme: prefs.stage.theme.clone(),
        dense: prefs.stage.dense,
        pins: prefs.stage.pins.clone(),
        habits: prefs.stage.habits.clone(),
        seen: prefs.stage.seen,
    };
    let Ok(json) = serde_json::to_string_pretty(&wire) else {
        return;
    };
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    // Temp + rename so a torn write can never leave a half-file behind.
    let tmp = path.with_extension("json.tmp");
    if std::fs::write(&tmp, json).is_ok() {
        let _ = std::fs::rename(&tmp, path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_path(tag: &str) -> PathBuf {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!("softfig-prefs-{tag}-{nonce}.json"))
    }

    #[test]
    fn round_trips_through_the_state_file() {
        let p = temp_path("roundtrip");
        let prefs = UiPrefs {
            fab: Some((12, 7)),
            editor_bionic: true,
            preview_bionic: true,
            front: Some(FrontKind::Stage),
            stage: StagePrefs {
                theme: Some("tokyo".into()),
                dense: Some(false),
                pins: vec!["source:fleet".into(), "metric:fleet.spend".into()],
                habits: BTreeMap::from([("agent:a1".into(), 3)]),
                seen: 41,
            },
        };
        save_to(&p, &prefs);
        assert_eq!(load_from(&p), prefs);
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn absent_and_corrupt_files_fall_back_to_defaults() {
        assert_eq!(
            load_from(Path::new("/nonexistent/tui-ui.json")),
            UiPrefs::default()
        );
        let p = temp_path("corrupt");
        std::fs::write(&p, "{ not json").unwrap();
        assert_eq!(load_from(&p), UiPrefs::default());
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn a_file_from_before_the_stage_loads_with_defaults() {
        let p = temp_path("old");
        let old = r#"{"fab_col": 4, "fab_row": 5, "editor_bionic": true, "preview_bionic": false}"#;
        std::fs::write(&p, old).unwrap();
        let prefs = load_from(&p);
        assert_eq!(prefs.fab, Some((4, 5)));
        assert!(prefs.editor_bionic);
        assert_eq!(prefs.front, None);
        assert_eq!(prefs.stage, StagePrefs::default());
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn an_unknown_front_costs_only_that_field() {
        let p = temp_path("front");
        std::fs::write(&p, r#"{"front": "hologram", "seen": 9}"#).unwrap();
        let prefs = load_from(&p);
        assert_eq!((prefs.front, prefs.stage.seen), (None, 9));
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn an_update_keeps_what_another_front_wrote_meanwhile() {
        let p = temp_path("update");
        // The classic front holds what it loaded while the stage pins.
        let classic = UiPrefs {
            editor_bionic: true,
            ..load_from(&p)
        };
        update_at(&p, |u| u.stage.pins = vec!["source:fleet".into()]);
        update_at(&p, |u| u.editor_bionic = classic.editor_bionic);
        let prefs = load_from(&p);
        assert!(prefs.editor_bionic);
        assert_eq!(prefs.stage.pins, ["source:fleet"]);
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn a_half_written_fab_position_is_not_a_position() {
        let p = temp_path("half");
        std::fs::write(&p, r#"{"fab_col": 4, "editor_bionic": true}"#).unwrap();
        let prefs = load_from(&p);
        assert_eq!(prefs.fab, None, "a column without a row is not usable");
        assert!(prefs.editor_bionic, "the other field still loads");
        assert!(!prefs.preview_bionic, "an absent field defaults off");
        let _ = std::fs::remove_file(&p);
    }
}
