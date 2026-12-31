//! The stage front's state: how feeds and input reach it, and what the frame
//! holds (the hints, the dock's acts). How the frame is laid out and painted
//! lives in [`draw`].
//!
//! The front reads no clock and owns no socket. The event loop hands it the
//! time, the keeperd replies and the growlightd frames.

use std::path::PathBuf;
use std::time::Instant;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseEvent};
use ratatui::layout::Rect;
use serde_json::{Value, json};
use softfig_client::usage::UsageSnapshot;
use softfig_growlightd_client::ClientEvent;
use softfig_protocol_keeperd::ErrorKind;

use super::content::{self, Scene};
use super::dock;
use super::kit::Theme;
use super::model::{Act, Listing, Model, Subject};
use super::overlay::{self, Command, Out, Overlay, Palette, Unlock};
use super::overview::{self, View};
use super::rail;
use super::registry::Source;
use super::sheet::{self, Sheet};
use super::state::{Hint, Hit, Hits, Pane, Target, Toast, UiCmd, hint};
use super::touch::{Dir, Gesture, Modality, Recognizer};
use super::watch::{self, WatchList};
use crate::ipc::{IpcClient, Reply, Tag};
use crate::prefs::{self, StagePrefs};

mod draw;

/// Where each part of the frame goes at one size, as [`draw`] lays it out.
#[derive(Clone, Copy, Debug)]
struct Frame {
    rail: Rect,
    /// The stage column, and the column a sheet covers.
    stage: Rect,
    sheet: Rect,
    /// The watch list: a column beside the stage, or the shelf under it.
    list: Rect,
    shelf: bool,
    dock: Rect,
    hints: Rect,
    /// What an overlay may cover: everything above the hints.
    over: Rect,
    /// Too small to show the shelf unasked.
    tucked: bool,
}

/// Whether two taps are near enough to be one double tap, as the recognizer
/// judges it.
fn same_spot((ax, ay): (u16, u16), (bx, by): (u16, u16)) -> bool {
    ax.abs_diff(bx) <= 2 && ay.abs_diff(by) <= 1
}

/// Move the selection to the row above or below, staying in its column when
/// cards sit side by side. With nothing that way, scroll instead.
fn move_row(pane: &mut Pane<Subject>, d: i32) {
    let Some(&(y, _)) = pane.item_y.get(pane.cursor) else {
        pane.scroll_by(d);
        return;
    };
    let beyond = pane
        .item_y
        .iter()
        .map(|&(iy, _)| iy)
        .filter(|&iy| if d > 0 { iy > y } else { iy < y });
    let Some(row) = (if d > 0 { beyond.min() } else { beyond.max() }) else {
        pane.scroll_by(d);
        return;
    };
    let column = pane.item_y[..pane.cursor]
        .iter()
        .filter(|&&(iy, _)| iy == y)
        .count();
    let in_row: Vec<usize> = (0..pane.item_y.len())
        .filter(|&i| pane.item_y[i].0 == row)
        .collect();
    pane.cursor = in_row[column.min(in_row.len() - 1)];
    pane.follow = true;
}

/// A press that is sliding, and where it went down.
#[derive(Clone, Copy, Debug)]
struct Drag {
    origin: (u16, u16),
    kind: DragKind,
}

#[derive(Clone, Copy, Debug)]
enum DragKind {
    /// The stage pane's scroll when the drag began.
    Scroll(i32),
    /// The watch list's.
    List(i32),
    /// A tile sliding out of the list, and how far.
    Tile(Subject, i32),
    /// A card or row on its way to the list, and where the pointer is.
    Toss(Subject, u16, u16),
    /// The sheet's handle, taken at this height.
    Sheet(f32),
}

/// The stage front: the model, the pointer state and the last frame's hit map.
pub struct StageFront {
    pub model: Model,
    pub th: Theme,
    rec: Recognizer,
    hits: Hits<Subject>,
    toast: Toast,
    /// `usage.json`, the only live source of the 5h/7d windows.
    usage_path: Option<PathBuf>,
    /// Unix seconds as of the last [`Self::expire`].
    now: i64,
    /// The stage column's view, and the ones it displaced.
    pane: Pane<Subject>,
    back: Vec<Pane<Subject>>,
    /// What is drilled into, over the stage column.
    sheet: Option<Sheet>,
    /// What the pointer selected on this view; a second tap on it opens it.
    picked: Option<Subject>,
    /// Where a tap just acted: the double tap that may follow there is spent.
    spent: Option<(u16, u16)>,
    /// The tile the last tap selected and where it landed. The second tap of a
    /// double tap means that tile, wherever the list has moved it since.
    tapped: Option<((u16, u16), Subject)>,
    drag: Option<Drag>,
    pub watch: WatchList,
    /// The last frame was too small to show the shelf unasked.
    tucked: bool,
    /// What lies over everything and takes all input.
    overlay: Option<Overlay>,
    /// Refresh was asked for; [`Self::send_requests`] sends it.
    refresh: bool,
    /// Likewise the listings a sheet asks for as it opens.
    ask_sealed: bool,
    ask_peers: bool,
    /// A submitted passphrase on its way to [`Self::send_requests`].
    passphrase: Option<String>,
    /// An `unlock` has no reply yet. No second one goes out meanwhile, even
    /// from a form closed and opened again.
    unlocking: bool,
    pub should_quit: bool,
    /// `Some(true)` = always compact, `Some(false)` = always finger-sized;
    /// `None` follows the input in use.
    dense: Option<bool>,
    /// Where the preferences persist, and what is known to be there.
    prefs: Option<(PathBuf, StagePrefs)>,
}

impl Default for StageFront {
    fn default() -> Self {
        Self::new()
    }
}

impl StageFront {
    pub fn new() -> Self {
        Self {
            model: Model::new(),
            th: Theme::crimson(),
            rec: Recognizer::new(),
            hits: Hits::default(),
            toast: Toast::default(),
            usage_path: None,
            now: 0,
            pane: Pane::new(Subject::Overview),
            back: Vec::new(),
            sheet: None,
            picked: None,
            spent: None,
            tapped: None,
            drag: None,
            watch: WatchList::default(),
            tucked: false,
            overlay: None,
            refresh: false,
            ask_sealed: false,
            ask_peers: false,
            passphrase: None,
            unlocking: false,
            should_quit: false,
            dense: None,
            prefs: None,
        }
    }

    pub fn with_usage_path(mut self, path: PathBuf) -> Self {
        self.usage_path = Some(path);
        self
    }

    /// Take up what an earlier run left in `path`, and save changes there.
    /// A subject this build can't name is dropped.
    pub fn with_prefs_path(mut self, path: PathBuf) -> Self {
        let saved = prefs::load_from(&path).stage;
        if let Some(th) = saved.theme.as_deref().and_then(Theme::by_name) {
            self.th = th;
        }
        self.dense = saved.dense;
        self.model.set_seen_bus(saved.seen);
        for (key, n) in &saved.habits {
            if let Some(s) = self.model.subject_for(key) {
                self.model.habits.opens.insert(s, *n);
            }
        }
        for key in &saved.pins {
            match self.model.subject_for(key) {
                Some(Subject::Overview) | None => {}
                Some(s) if self.model.habits.pinned(s) => {}
                Some(s) => {
                    self.model.habits.pins.push(s);
                    self.watch.restore(s, &self.model);
                }
            }
        }
        self.prefs = Some((path, self.stage_prefs()));
        self
    }

    /// The preferences as they stand.
    fn stage_prefs(&self) -> StagePrefs {
        let m = &self.model;
        StagePrefs {
            theme: Some(self.th.name.to_string()),
            dense: self.dense,
            pins: m.habits.pins.iter().filter_map(|s| m.key(*s)).collect(),
            habits: m
                .habits
                .opens
                .iter()
                .filter_map(|(s, n)| Some((m.key(*s)?, *n)))
                .collect(),
            seen: m.seen_bus(),
        }
    }

    /// Save the preferences if the last input changed one.
    fn save_prefs(&mut self) {
        let now = self.stage_prefs();
        let Some((path, saved)) = &mut self.prefs else {
            return;
        };
        if *saved != now {
            prefs::update_at(path, |p| p.stage = now.clone());
            *saved = now;
        }
    }

    /// Whether targets are drawn a finger's size.
    fn finger(&self) -> bool {
        self.dense
            .map_or(self.rec.modality == Modality::Touch, |dense| !dense)
    }

    pub fn modality(&self) -> Modality {
        self.rec.modality
    }

    // ─── feeds ──────────────────────────────────────────────────────

    /// First contact: ask keeperd for its state.
    pub fn bootstrap(&mut self, ipc: &mut IpcClient) {
        ipc.send("status", json!({}), Tag::Status);
    }

    /// Send what the input since the last call asked keeperd for.
    pub fn send_requests(&mut self, ipc: &mut IpcClient) {
        if std::mem::take(&mut self.refresh) {
            ipc.send("status", json!({}), Tag::Status);
        }
        if std::mem::take(&mut self.ask_sealed) {
            ipc.send("vault_list_sealed", json!({}), Tag::VaultList);
        }
        if std::mem::take(&mut self.ask_peers) {
            ipc.send("pair_list", json!({}), Tag::PairList);
        }
        if let Some(passphrase) = self.passphrase.take() {
            let args = json!({ "passphrase": passphrase });
            ipc.send("unlock", args, Tag::Unlock);
        }
    }

    /// Whether the event loop should hold the growlightd subscription: keeperd
    /// is unlocked and says growlight is on.
    pub fn should_stream_fleet(&self) -> bool {
        self.model
            .keeper()
            .is_some_and(|k| k.state == "unlocked" && k.growlight_enabled)
    }

    /// A keeperd reply that arrived at `at` (unix seconds).
    pub fn apply_reply(&mut self, at: i64, reply: Reply) {
        match (reply.tag, reply.result) {
            (Tag::Status, Ok(v)) => {
                self.model.apply_status(at, &v);
            }
            (Tag::Status, Err((_, m))) => {
                self.model.status_failed(at, &m);
                self.toast.show(format!("status failed: {m}"));
            }
            (Tag::VaultList, Ok(v)) => {
                if !self.model.apply_sealed(&v) {
                    self.model.sealed_failed("unreadable reply".into());
                }
            }
            (Tag::VaultList, Err((_, m))) => self.model.sealed_failed(m),
            (Tag::PairList, Ok(v)) => {
                if !self.model.apply_peers(&v) {
                    self.model.peers_failed("unreadable reply".into());
                }
            }
            (Tag::PairList, Err((_, m))) => self.model.peers_failed(m),
            (Tag::Unlock, result) => self.unlock_replied(result),
            _ => {}
        }
    }

    /// Success closes the form and asks keeperd again; failure leaves it up
    /// for another try.
    fn unlock_replied(&mut self, result: Result<Value, (ErrorKind, String)>) {
        self.unlocking = false;
        match result {
            Ok(_) => {
                if matches!(self.overlay, Some(Overlay::Unlock(_))) {
                    self.overlay = None;
                }
                self.toast.show("garden unlocked");
                self.refresh = true;
                // A listing in view could not be read while locked.
                let sheet = self.sheet_up().map(|s| s.top().subject);
                for s in [Some(self.pane.subject), sheet].into_iter().flatten() {
                    self.ask(s);
                }
            }
            Err((_, m)) => match &mut self.overlay {
                Some(Overlay::Unlock(form)) => form.failed(m),
                _ => self.toast.show(format!("unlock failed: {m}")),
            },
        }
    }

    /// One growlightd stream observation. Returns whether to redraw.
    pub fn apply_fleet(&mut self, at: i64, ev: &ClientEvent) -> bool {
        self.model.apply_fleet(at, ev)
    }

    /// Re-read `usage.json`. Returns whether a reading changed. An absent or
    /// unreadable file leaves the readings as they are; [`Self::expire`] drops
    /// them when their windows reset.
    pub fn refresh_usage(&mut self, now: i64) -> bool {
        let Some(path) = &self.usage_path else {
            return false;
        };
        match UsageSnapshot::load(path) {
            Ok(Some(usage)) => self.model.apply_usage(now, &usage),
            _ => false,
        }
    }

    /// Take `now` and drop readings that stopped being true by it. Returns
    /// whether the frame changed: a reading left, or the keeperd card's age
    /// ticked over.
    pub fn expire(&mut self, now: i64) -> bool {
        let at = self.model.as_of(Source::Keeperd);
        let aged = content::age(at, self.now) != content::age(at, now);
        self.now = now;
        self.model.expire(now) || aged
    }

    // ─── input ──────────────────────────────────────────────────────

    pub fn key(&mut self, key: KeyEvent) {
        self.on_key(key);
        self.save_prefs();
    }

    fn on_key(&mut self, key: KeyEvent) {
        self.rec.key();
        self.drop_drag();
        self.tapped = None;
        self.spent = None;
        // No chords: one must not pass for its letter.
        if key
            .modifiers
            .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT)
        {
            return;
        }
        if let Some(overlay) = &mut self.overlay {
            let out = overlay.key(key.code, &self.model);
            self.overlay_did(out);
            return;
        }
        if let KeyCode::Char(c) = key.code
            && let Some(a) = Act::all(&self.model).into_iter().find(|a| a.key() == c)
        {
            self.act(a);
            return;
        }
        match key.code {
            KeyCode::Char('q') => self.should_quit = true,
            KeyCode::Char(':') => self.open_palette(),
            KeyCode::Char('?') => self.overlay = Some(Overlay::Help),
            KeyCode::Char('n') => self.open(Subject::Notifs),
            KeyCode::Tab | KeyCode::BackTab => self.toggle_list(),
            KeyCode::PageDown if self.watch.active => {
                self.watch.scroll_by(self.watch.page());
            }
            KeyCode::PageUp if self.watch.active => {
                self.watch.scroll_by(-self.watch.page());
            }
            code if self.watch.active => self.watch_key(code),
            // Esc pops one level and never quits; at the root there is none.
            KeyCode::Esc | KeyCode::Backspace => {
                self.back_one();
            }
            KeyCode::Char('h') | KeyCode::Left => self.front_pane_mut().move_cursor(-1),
            KeyCode::Char('l') | KeyCode::Right => self.front_pane_mut().move_cursor(1),
            KeyCode::Char('j') | KeyCode::Down => move_row(self.front_pane_mut(), 1),
            KeyCode::Char('k') | KeyCode::Up => move_row(self.front_pane_mut(), -1),
            KeyCode::PageDown => {
                let pane = self.front_pane_mut();
                pane.scroll_by(i32::from(pane.view_h / 2));
            }
            KeyCode::PageUp => {
                let pane = self.front_pane_mut();
                pane.scroll_by(-i32::from(pane.view_h / 2));
            }
            KeyCode::Enter => {
                if let Some(s) = self.front_pane().current() {
                    self.open(s);
                }
            }
            // A view with no rows of its own stands for itself.
            KeyCode::Char('s') => {
                let pane = self.front_pane();
                let s = pane.current().unwrap_or(pane.subject);
                self.watch_subject(s);
            }
            KeyCode::Char('o') => {
                if let Some(sheet) = self.sheet_up() {
                    let s = sheet.top().subject;
                    self.promote(s);
                }
            }
            KeyCode::Char(c @ '1'..='3') => {
                self.front_pane_mut().range = c as u8 - b'1';
            }
            KeyCode::Char('f') => {
                if let Some(sheet) = self.sheet_up_mut() {
                    sheet.toggle_tall();
                }
            }
            _ => {}
        }
    }

    /// Whether a sheet lies over the watch list: a narrow one takes the full
    /// width, shelf and all.
    fn list_covered(&self) -> bool {
        self.watch.shelf() && self.sheet_up().is_some()
    }

    /// Whether a point is on the watch list and can reach it.
    fn on_list(&self, x: u16, y: u16) -> bool {
        !self.list_covered() && self.watch.covers(x, y)
    }

    /// Move the keys between the stage and the watch list, showing or hiding a
    /// tucked shelf.
    fn toggle_list(&mut self) {
        if self.list_covered() {
            return;
        }
        if self.watch.active {
            self.watch.active = false;
        } else if !self.watch.focus(&self.model, self.now) && self.tucked {
            self.toast.show("nothing watched yet");
        }
    }

    /// A key while the watch list has them.
    fn watch_key(&mut self, code: KeyCode) {
        let cursor = self.watch.cursor();
        match code {
            // The list is one level: Esc gives the keys back to the stage.
            KeyCode::Esc | KeyCode::Backspace => self.watch.active = false,
            KeyCode::Char('o') => {
                if let Some(s) = cursor {
                    self.promote(s);
                }
            }
            KeyCode::Char('j' | 'l') | KeyCode::Down | KeyCode::Right => {
                self.watch.move_cursor(1, &self.model, self.now);
            }
            KeyCode::Char('k' | 'h') | KeyCode::Up | KeyCode::Left => {
                self.watch.move_cursor(-1, &self.model, self.now);
            }
            KeyCode::Enter => {
                if let Some(s) = cursor {
                    self.open(s);
                }
            }
            KeyCode::Char('x') => {
                if let Some(s) = cursor {
                    self.dismiss(s);
                }
            }
            KeyCode::Char('p') => {
                if let Some(s) = cursor {
                    self.pin(s);
                }
            }
            _ => {}
        }
    }

    // ─── acts and overlays ──────────────────────────────────────────

    /// What the dock acts on: the tile that has the keys, else the sheet's
    /// subject, else the selected row or the view itself. Touch selects only
    /// what was tapped.
    fn focused(&self) -> Subject {
        if self.watch.active
            && let Some(s) = self.watch.cursor()
        {
            return s;
        }
        if let Some(sheet) = self.sheet_up() {
            return sheet.top().subject;
        }
        let selected = if self.rec.modality == Modality::Touch {
            self.picked
        } else {
            self.pane.current()
        };
        selected.unwrap_or(self.pane.subject)
    }

    /// Ask for `a`: unlocking takes a passphrase, and anything else that
    /// changes something is confirmed first.
    fn act(&mut self, a: Act) {
        if a.mutating() {
            self.drop_drag();
            self.overlay = Some(match a {
                Act::Unlock => Overlay::Unlock(Unlock::new(self.unlocking)),
                _ => Overlay::Confirm(a),
            });
        } else {
            self.refresh = true;
            self.toast.show("refreshing keeperd status");
        }
    }

    /// The only way a confirmed act leaves the front. It sends nothing until
    /// directord's grant model exists; unlocking needs no grant and has its
    /// own form.
    fn dispatch_act(&mut self, a: Act) {
        let why = "needs directord grants (stubbed)";
        self.toast.show(format!("{} · {why}", a.label()));
    }

    fn submit_unlock(&mut self) {
        if let Some(Overlay::Unlock(form)) = &mut self.overlay
            && !self.unlocking
        {
            self.passphrase = Some(form.submit());
            self.unlocking = true;
        }
    }

    fn open_palette(&mut self) {
        self.drop_drag();
        let ctx = self.focused();
        self.overlay = Some(Overlay::Palette(Palette::new(ctx)));
    }

    fn overlay_did(&mut self, out: Out) {
        match out {
            Out::Stay => return,
            Out::Submit => return self.submit_unlock(),
            _ => self.overlay = None,
        }
        match out {
            Out::Stay | Out::Submit | Out::Close => {}
            Out::Confirm(a) => self.dispatch_act(a),
            Out::Run(Command::Act(a)) => self.act(a),
            Out::Run(Command::Open(s)) => self.open(s),
            Out::Run(Command::Theme) => {
                self.th = self.th.next();
                self.toast.show(format!("theme · {}", self.th.name));
            }
            Out::Run(Command::Density) => {
                let (dense, name) = match self.dense {
                    None => (Some(true), "compact"),
                    Some(true) => (Some(false), "roomy"),
                    Some(false) => (None, "auto"),
                };
                self.dense = dense;
                self.toast.show(format!("density · {name}"));
            }
            Out::Run(Command::Help) => self.overlay = Some(Overlay::Help),
            Out::Run(Command::Quit) => self.should_quit = true,
        }
    }

    /// A gesture while an overlay is up: nothing under it hears it.
    fn overlay_gesture(&mut self, g: Gesture) -> bool {
        match g {
            Gesture::Tap { x, y } | Gesture::DoubleTap { x, y } => {
                let double = matches!(g, Gesture::DoubleTap { .. });
                if self.take_spent(x, y, double) {
                    return false;
                }
                let t = self.hits.at(x, y).map(|h| h.t);
                let Some(overlay) = &mut self.overlay else {
                    return false;
                };
                let out = overlay.tap(t, &self.model);
                if out != Out::Stay {
                    self.spent = (!double).then_some((x, y));
                }
                self.overlay_did(out);
                out != Out::Stay
            }
            Gesture::Scroll { dx, dy, .. } => {
                let d = if dx != 0 { dx } else { dy };
                self.overlay.as_mut().is_some_and(|o| o.scroll(d))
            }
            Gesture::Pan { y0, dy, .. } => {
                self.spent = None;
                self.overlay.as_mut().is_some_and(|o| o.pan(y0, dy))
            }
            Gesture::PanEnd { x0, y0, swipe, .. } => {
                let on_handle = self
                    .hits
                    .all_at(x0, y0)
                    .iter()
                    .any(|h| h.t == Target::Handle);
                let Some(overlay) = &mut self.overlay else {
                    return false;
                };
                let out = overlay.pan_end(on_handle, swipe);
                self.overlay_did(out);
                out != Out::Stay
            }
            Gesture::Hold { .. } | Gesture::Hover { .. } => false,
        }
    }

    /// Whether this is the second tap of a double tap whose first already
    /// acted here.
    fn take_spent(&mut self, x: u16, y: u16, double: bool) -> bool {
        self.spent
            .take()
            .is_some_and(|at| double && same_spot(at, (x, y)))
    }

    // ─── the watch list ─────────────────────────────────────────────

    /// Put `s` on the watch list.
    fn watch_subject(&mut self, s: Subject) {
        if s == Subject::Notifs {
            self.toast.show("the notifications live on the bell");
        } else if s == Subject::Overview {
            self.toast.show("the overview lives on the stage");
        } else if self.watch.add(s, &self.model, self.now) {
            self.model.habits.opened(s);
            self.toast
                .show(format!("watching · {}", self.model.title(s)));
        } else {
            self.toast.show("already watching");
        }
    }

    fn dismiss(&mut self, s: Subject) {
        if self.model.habits.pinned(s) {
            self.toast.show("pinned — unpin ★ to dismiss");
            self.watch.flash(s);
        } else {
            self.watch.remove(s, &self.model, self.now);
        }
    }

    fn pin(&mut self, s: Subject) {
        let pinned = self.model.habits.toggle_pin(s);
        self.toast.show(if pinned { "pinned" } else { "unpinned" });
    }

    /// Give `s` the stage, closing the sheet. A pinned tile stays on the list;
    /// any other leaves it, and a drilled view it displaces takes its place.
    fn promote(&mut self, s: Subject) {
        if s == Subject::Notifs {
            return;
        }
        self.watch.active = false;
        if let Some(sheet) = &mut self.sheet {
            sheet.close();
        }
        let old = self.pane.subject;
        // A tile can reach the stage without a sheet having listed it.
        let unasked = match s {
            Subject::Source(Source::Vault) => {
                matches!(self.model.sealed_listing(), Listing::Unasked)
            }
            Subject::Source(Source::Net) => matches!(self.model.peer_listing(), Listing::Unasked),
            _ => false,
        };
        if unasked {
            self.ask(s);
        }
        if s == old {
            return;
        }
        let pinned = self.model.habits.pinned(s);
        let swaps = !pinned && old != Subject::Overview && self.watch.holds(s);
        if swaps {
            self.watch.swap(s, old, &self.model, self.now);
        } else if !pinned {
            self.watch.remove(s, &self.model, self.now);
        }
        if self.back.last().is_some_and(|below| below.subject == s) {
            self.pop();
        } else if swaps {
            self.pane = Pane::new(s);
            self.picked = None;
        } else {
            self.drill(s);
            return;
        }
        self.model.habits.opened(s);
    }

    // ─── the sheet ──────────────────────────────────────────────────

    /// The sheet, unless it is on its way out.
    fn sheet_up(&self) -> Option<&Sheet> {
        self.sheet.as_ref().filter(|s| s.is_up())
    }

    fn sheet_up_mut(&mut self) -> Option<&mut Sheet> {
        self.sheet.as_mut().filter(|s| s.is_up())
    }

    /// The view the keys, the wheel and a drag act on: the sheet's, else the
    /// stage's.
    fn front_pane(&self) -> &Pane<Subject> {
        match &self.sheet {
            Some(sheet) if sheet.is_up() => sheet.top(),
            _ => &self.pane,
        }
    }

    fn front_pane_mut(&mut self) -> &mut Pane<Subject> {
        match &mut self.sheet {
            Some(sheet) if sheet.is_up() => sheet.top_mut(),
            _ => &mut self.pane,
        }
    }

    /// Drill into `s`: raise a sheet on it, or go a level further in the one
    /// that is up.
    fn open(&mut self, s: Subject) {
        if s == Subject::Overview {
            return;
        }
        self.watch.active = false;
        if self
            .sheet_up()
            .is_some_and(|sheet| sheet.top().subject == s)
        {
            return;
        }
        if s == Subject::Notifs {
            self.model.open_notifs();
        }
        match self.sheet_up_mut() {
            Some(sheet) => sheet.push(s),
            None => self.sheet = Some(Sheet::new(s)),
        }
        self.picked = None;
        self.model.habits.opened(s);
        self.ask(s);
    }

    /// Ask keeperd for what `s` lists, once per opening of it.
    fn ask(&mut self, s: Subject) {
        match s {
            Subject::Source(Source::Vault) => {
                self.model.ask_sealed();
                self.ask_sealed = true;
            }
            Subject::Source(Source::Net) => {
                self.model.ask_peers();
                self.ask_peers = true;
            }
            _ => {}
        }
    }

    /// One level back, in the sheet if one is up, else down the stage. Returns
    /// whether there was one.
    fn back_one(&mut self) -> bool {
        let Some(sheet) = self.sheet_up_mut() else {
            return self.pop();
        };
        sheet.back();
        self.picked = None;
        true
    }

    /// Break off a drag, leaving the sheet where it was taken.
    fn drop_drag(&mut self) {
        if let Some(Drag {
            kind: DragKind::Sheet(from),
            ..
        }) = self.drag.take()
            && let Some(sheet) = &mut self.sheet
        {
            sheet.settle_at(from);
        }
    }

    /// Give `s` the stage column, over what is there.
    fn drill(&mut self, s: Subject) {
        if s == self.pane.subject {
            return;
        }
        let below = std::mem::replace(&mut self.pane, Pane::new(s));
        self.back.push(below);
        self.picked = None;
        self.watch.active = false;
        self.model.habits.opened(s);
    }

    /// One level back. Returns whether there was one.
    fn pop(&mut self) -> bool {
        let Some(below) = self.back.pop() else {
            return false;
        };
        self.pane = below;
        self.picked = None;
        true
    }

    /// Returns whether to redraw: a gesture did something, or the hint bar's
    /// modality changed.
    pub fn mouse(&mut self, ev: MouseEvent, now: Instant) -> bool {
        let before = self.rec.modality;
        let mut changed = false;
        for g in self.rec.mouse(ev, now) {
            changed |= self.gesture(g);
            self.save_prefs();
        }
        changed || self.rec.modality != before
    }

    /// Fire the timer-driven gestures. Returns whether to redraw.
    pub fn poll(&mut self, now: Instant) -> bool {
        let Some(g) = self.rec.poll(now) else {
            return false;
        };
        let changed = self.gesture(g);
        self.save_prefs();
        changed
    }

    fn gesture(&mut self, g: Gesture) -> bool {
        if self.overlay.is_some() {
            return self.overlay_gesture(g);
        }
        match g {
            Gesture::Tap { x, y } => self.press(x, y, false),
            Gesture::DoubleTap { x, y } => self.press(x, y, true),
            Gesture::Scroll { x, y, dx, dy } => {
                if self.on_list(x, y) {
                    self.watch.scroll_by(3 * if dx != 0 { dx } else { dy })
                } else {
                    self.over_pane(x, y) && self.scroll_to_by(dy * 3)
                }
            }
            Gesture::Pan { x0, y0, dx, dy } => self.pan((x0, y0), dx, dy),
            Gesture::PanEnd {
                x0,
                y0,
                dx,
                dy,
                swipe,
                ..
            } => {
                let to = |at: u16, d: i32| (i32::from(at) + d).clamp(0, i32::from(u16::MAX)) as u16;
                self.pan_end(to(x0, dx), to(y0, dy), dx, swipe)
            }
            // A toss begins with the slide: a press that stays put does nothing.
            Gesture::Hold { .. } | Gesture::Hover { .. } => false,
        }
    }

    /// What a slide from `origin` that began by moving `dx`, `dy` takes hold of.
    fn grab(&self, origin: (u16, u16), dx: i32, dy: i32) -> Option<DragKind> {
        let (x, y) = origin;
        let sideways = dx.abs() >= dy.abs() * 2;
        let hits = self.hits.all_at(x, y);
        if let Some(sheet) = self.sheet_up()
            && hits.iter().any(|h| h.t == Target::Handle)
        {
            return Some(DragKind::Sheet(sheet.height()));
        }
        let tile = hits.iter().find_map(|h| match h.t {
            Target::Slot | Target::SlotClose | Target::Pin(_) => self.watch.subject(h.slot),
            _ => None,
        });
        if let Some(s) = tile {
            // Across the list, not along it.
            let out = if self.watch.shelf() {
                !sideways && dy > 0
            } else {
                sideways
            };
            return Some(if out {
                DragKind::Tile(s, 0)
            } else {
                DragKind::List(self.watch.scroll())
            });
        }
        if self.on_list(x, y) {
            return Some(DragKind::List(self.watch.scroll()));
        }
        let card = hits.iter().find_map(|h| match h.t {
            Target::Open(s) => Some(s),
            _ => None,
        });
        match card {
            Some(s) if sideways && dx > 0 => Some(DragKind::Toss(s, x, y)),
            _ => self
                .over_pane(x, y)
                .then_some(DragKind::Scroll(self.front_pane().scroll)),
        }
    }

    fn pan(&mut self, origin: (u16, u16), dx: i32, dy: i32) -> bool {
        // A slide ends any run of taps.
        self.tapped = None;
        self.spent = None;
        if self.drag.is_none_or(|d| d.origin != origin) {
            self.drag = self.grab(origin, dx, dy).map(|kind| Drag { origin, kind });
        }
        let Some(mut drag) = self.drag else {
            return false;
        };
        let shelf = self.watch.shelf();
        let moved = match &mut drag.kind {
            DragKind::Scroll(start) => {
                let d = *start - dy - self.front_pane().scroll;
                self.scroll_to_by(d)
            }
            DragKind::List(start) => self.watch.scroll_to(*start - if shelf { dx } else { dy }),
            DragKind::Tile(_, d) => {
                let to = if shelf { dy } else { dx };
                std::mem::replace(d, to) != to
            }
            DragKind::Sheet(from) => self.sheet_up_mut().is_some_and(|s| s.drag_to(*from, dy)),
            DragKind::Toss(_, x, y) => {
                *x = (i32::from(origin.0) + dx).clamp(0, i32::from(u16::MAX)) as u16;
                *y = (i32::from(origin.1) + dy).clamp(0, i32::from(u16::MAX)) as u16;
                true
            }
        };
        self.drag = Some(drag);
        moved
    }

    /// The slide was let go at `x`, `y`.
    fn pan_end(&mut self, x: u16, y: u16, dx: i32, swipe: Option<Dir>) -> bool {
        let Some(drag) = self.drag.take() else {
            return false;
        };
        match drag.kind {
            DragKind::Tile(s, d) => {
                let far = if self.watch.shelf() {
                    d >= 2 || swipe == Some(Dir::Down)
                } else {
                    d.abs() >= 10 || matches!(swipe, Some(Dir::Left | Dir::Right))
                };
                if far {
                    self.dismiss(s);
                }
                true
            }
            DragKind::Toss(s, ..) => {
                if dx >= 8 || self.on_list(x, y) {
                    self.watch_subject(s);
                }
                true
            }
            DragKind::Sheet(_) => {
                if let Some(sheet) = self.sheet_up_mut() {
                    sheet.release(swipe);
                }
                true
            }
            DragKind::Scroll(_) | DragKind::List(_) => false,
        }
    }

    fn over_pane(&self, x: u16, y: u16) -> bool {
        self.hits
            .all_at(x, y)
            .iter()
            .any(|h| h.slot != watch::PANE_SLOT && matches!(h.t, Target::Pane))
    }

    fn scroll_to_by(&mut self, d: i32) -> bool {
        let pane = self.front_pane_mut();
        let before = pane.scroll;
        pane.scroll_by(d);
        pane.scroll != before
    }

    /// Tap selects; a double tap, or a tap on the selection, opens. A tile's
    /// ★ and ✕ act at once.
    fn press(&mut self, x: u16, y: u16, double: bool) -> bool {
        self.drop_drag();
        let tapped = self.tapped.take();
        if self.take_spent(x, y, double) {
            return false;
        }
        if double
            && let Some((at, s)) = tapped
            && same_spot(at, (x, y))
        {
            self.open(s);
            return true;
        }
        let Some(hit) = self.hits.near(x, y, 1, 1) else {
            return false;
        };
        match hit.t {
            Target::Open(s) => {
                let idx = usize::from(hit.slot);
                let again = self.picked == Some(s) && self.front_pane().cursor == idx;
                self.watch.active = false;
                self.front_pane_mut().cursor = idx;
                self.picked = Some(s);
                if double || again {
                    self.open(s);
                    self.spent = (!double).then_some((x, y));
                }
                true
            }
            Target::Slot => {
                let Some(s) = self.watch.subject(hit.slot) else {
                    return false;
                };
                let again = self.watch.active && self.watch.cursor() == Some(s);
                self.picked = None;
                self.watch.select(s);
                if double || again {
                    self.open(s);
                    self.spent = (!double).then_some((x, y));
                } else {
                    self.tapped = Some(((x, y), s));
                }
                true
            }
            // A second tap here would hit whatever slid into the place.
            Target::SlotClose if !double => {
                let Some(s) = self.watch.subject(hit.slot) else {
                    return false;
                };
                self.dismiss(s);
                self.spent = Some((x, y));
                true
            }
            Target::Pin(s) if !double => {
                self.pin(s);
                self.spent = Some((x, y));
                true
            }
            Target::Source(s) => {
                self.open(Subject::Source(s));
                true
            }
            Target::Back => self.back_one(),
            Target::Ui(UiCmd::Notifs) => {
                self.spent = (!double).then_some((x, y));
                self.open(Subject::Notifs);
                true
            }
            Target::Range(k) => {
                self.front_pane_mut().range = k;
                true
            }
            // What a tap here changes, the second tap of a double must not.
            Target::Scrim => {
                self.spent = (!double).then_some((x, y));
                self.back_one()
            }
            Target::Close => {
                self.spent = (!double).then_some((x, y));
                if let Some(sheet) = self.sheet_up_mut() {
                    sheet.close();
                }
                true
            }
            Target::Handle if double => {
                if let Some(sheet) = self.sheet_up_mut() {
                    sheet.toggle_tall();
                }
                true
            }
            Target::Ui(UiCmd::Stage) => {
                self.spent = (!double).then_some((x, y));
                if let Some(sheet) = self.sheet_up() {
                    let s = sheet.top().subject;
                    self.promote(s);
                }
                true
            }
            Target::Act(a) => {
                self.spent = (!double).then_some((x, y));
                self.act(a);
                true
            }
            Target::Ui(UiCmd::Watch) => {
                self.spent = (!double).then_some((x, y));
                self.toggle_list();
                true
            }
            Target::Menu => {
                self.spent = (!double).then_some((x, y));
                self.open_palette();
                true
            }
            Target::Ui(UiCmd::Quit) => {
                self.should_quit = true;
                true
            }
            _ => false,
        }
    }

    /// Advance animations by `dt` seconds. Returns whether anything moved.
    pub fn step(&mut self, dt: f32) -> bool {
        let sheet = self.sheet.as_mut().is_some_and(|s| s.step(dt));
        if self.sheet.as_ref().is_some_and(Sheet::gone) {
            self.sheet = None;
        }
        sheet | self.toast.step(dt) | self.watch.step(&self.model, self.now, dt)
    }

    /// Take on what the frame decided at this size. With no frame, no overlay
    /// stays up: nothing can be confirmed that cannot be seen. A sheet over a
    /// shelved frame takes the full width, so the keys cannot stay under it.
    fn fit_frame(&mut self, f: Option<&Frame>) {
        let Some(f) = f else {
            self.overlay = None;
            return;
        };
        self.tucked = f.tucked;
        if f.shelf && self.sheet_up().is_some() {
            self.watch.active = false;
        }
    }

    /// The hints: only what works from where the keys are.
    fn hint_items(&self) -> Vec<Hint> {
        if let Some(overlay) = &self.overlay {
            return overlay.hints();
        }
        // A tucked shelf is reached and left by its dock button.
        let (to_list, to_click) = match self.tucked {
            true => ("tap ≡", "click ≡"),
            false => ("tap tile", "click tile"),
        };
        let (to_stage, stage_click) = match self.tucked {
            true => ("tap ≡", "click ≡"),
            false => ("tap stage", "click stage"),
        };
        let mut items = if self.watch.active {
            vec![
                hint("hjkl", "tap", "click", "select"),
                hint("⏎", "tap twice", "double-click", "open"),
                hint("o", "", "", "to stage"),
                hint("x", "✕ · slide", "✕ · drag", "dismiss"),
                hint("p", "★", "click ★", "pin"),
                hint("esc", to_stage, stage_click, "stage"),
            ]
        } else if let Some(sheet) = self.sheet_up() {
            let back = if sheet.depth() > 1 {
                hint("esc", "tap ◂", "click ◂", "back")
            } else {
                hint("esc", "tap above", "click above", "close")
            };
            let mut items = vec![
                hint("hjkl", "tap", "click", "select"),
                hint("⏎", "tap twice", "double-click", "open"),
                back,
                hint("f", "drag handle", "drag handle", "height"),
            ];
            if sheet.top().subject != Subject::Notifs {
                items.push(hint("o", "tap ⇱", "click ⇱", "to stage"));
            }
            items.push(hint("s", "hold + slide →", "drag →", "watch"));
            items
        } else {
            let mut items = vec![
                hint("hjkl", "tap", "click", "select"),
                hint("⏎", "tap twice", "double-click", "open"),
                hint("s", "hold + slide →", "drag →", "watch"),
            ];
            if !self.watch.is_empty() {
                items.push(hint("tab", to_list, to_click, "list"));
            }
            if !self.back.is_empty() {
                items.push(hint("esc", "tap ◂", "click ◂", "back"));
            }
            items
        };
        items.push(hint(":", "☰", "click ☰", "more"));
        items.push(hint("?", "", "", "help"));
        items.push(hint("q", "tap ✕", "click ✕", "quit"));
        items
    }

    /// The dock: the acts of what is in focus, and the list's button when the
    /// shelf is tucked away.
    fn dock_items(&self) -> (Vec<Act>, Option<dock::ListButton>) {
        // A sheet with an action row of its own needs no second one under it.
        let shown = !self.watch.active && self.sheet_up().is_some_and(Sheet::shows_acts);
        let acts = if shown {
            Vec::new()
        } else {
            Act::for_subject(&self.model, self.focused())
        };
        let list = (self.tucked && self.sheet_up().is_none()).then(|| dock::ListButton {
            tiles: self.watch.len(),
            open: self.watch.active,
        });
        (acts, list)
    }
}

#[cfg(test)]
mod tests {
    mod audit;
    mod split_guard;

    use super::*;
    use crate::stage::content::{Content, Kind};
    use crate::stage::detail;
    use crate::stage::model::Why;
    use crate::stage::registry::{Level, key_metrics_of, metric_index, metrics_of};
    use crossterm::event::{KeyModifiers, MouseButton, MouseEventKind};
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use ratatui::buffer::Buffer;
    use std::time::Duration;

    /// The frame as one string per row.
    fn render(front: &mut StageFront, w: u16, h: u16) -> Vec<String> {
        let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
        term.draw(|f| {
            let area = f.area();
            front.draw(f.buffer_mut(), area);
        })
        .unwrap();
        let buf = term.backend().buffer();
        (0..h)
            .map(|y| (0..w).map(|x| buf[(x, y)].symbol()).collect())
            .collect()
    }

    /// Row and column (in cells) of the first occurrence of `needle`.
    fn find(rows: &[String], needle: &str) -> (usize, usize) {
        rows.iter()
            .enumerate()
            .find_map(|(y, r)| r.find(needle).map(|i| (y, r[..i].chars().count())))
            .unwrap_or_else(|| panic!("{needle:?} not drawn:\n{}", rows.join("\n")))
    }

    /// A fresh front's shell, through the hit map and the front's state: a
    /// pill on the rail per fed source, the bell, quit, the overview on the
    /// stage, nothing watched, touch first.
    fn assert_shell(front: &StageFront) {
        for s in Source::ALL {
            let pill = front.hits.rect_of(|h| h.t == Target::Source(s));
            if s.fed() {
                assert_eq!(pill.map(|r| r.y), Some(0), "{} pill on the rail", s.name());
            } else {
                assert!(pill.is_none(), "{} has no feed", s.name());
            }
        }
        zone(front, Target::Ui(UiCmd::Notifs));
        zone(front, Target::Ui(UiCmd::Quit));
        assert_eq!(front.pane.subject, Subject::Overview);
        assert!(front.watch.is_empty());
        assert_eq!(front.modality(), Modality::Touch);
    }

    /// The regions the front's last `w`×`h` frame laid out, from the pure
    /// layout `draw::frame`, so a test of where things go reads rects, not
    /// text. It reads the front's state after the draw, which only differs
    /// from before it when a sheet over the shelf took the keys.
    fn layout(front: &StageFront, w: u16, h: u16) -> Frame {
        let area = Rect::new(0, 0, w, h);
        let sheet_up = front.sheet_up().is_some();
        draw::frame(area, front.finger(), sheet_up, front.watch.active)
            .unwrap_or_else(|| panic!("{w}x{h} is too small for a frame"))
    }

    use crate::stage::registry::Source;

    #[test]
    fn wide_shell_puts_the_watch_list_beside_the_stage() {
        let mut front = StageFront::new();
        render(&mut front, 200, 62);
        assert_shell(&front);
        let f = layout(&front, 200, 62);
        assert!(!f.shelf);
        assert_eq!(f.list.y, f.stage.y, "same top row");
        assert!(f.list.x >= f.stage.right(), "right of the stage: {f:?}");
        assert!(f.list.x > 120, "{f:?}");
    }

    #[test]
    fn narrow_shell_puts_the_watch_list_under_the_stage() {
        let mut front = StageFront::new();
        render(&mut front, 100, 40);
        assert_shell(&front);
        let f = layout(&front, 100, 40);
        assert!(f.shelf);
        assert!(f.list.y > f.stage.y + 10, "below the stage: {f:?}");
        assert!(f.list.x < 5, "{f:?}");
    }

    #[test]
    fn any_size_draws_without_panicking() {
        let mut front = StageFront::new();
        front
            .toast
            .show("status failed: a long message for a small screen");
        let mut drilled = alerting();
        drilled.drill(Subject::Source(Source::Keeperd));
        let mut sheeted = alerting();
        sheeted.open(source(Source::Keeperd));
        sheeted.open(source(Source::Vault));
        sheeted.step(10.0);
        let mut tossing = five_tiles();
        tossing.drag = Some(Drag {
            origin: (1, 1),
            kind: DragKind::Toss(Subject::Source(Source::Usage), 200, 60),
        });
        for w in [1, 2, 10, 20, 21, 40, 60, 109, 110, 250] {
            for h in [1, 2, 5, 6, 7, 10, 29, 30, 70] {
                render(&mut front, w, h);
                render(&mut alerting(), w, h);
                render(&mut drilled, w, h);
                render(&mut sheeted, w, h);
                render(&mut tossing, w, h);
            }
        }
    }

    fn mouse(kind: MouseEventKind, x: u16, y: u16) -> MouseEvent {
        MouseEvent {
            kind,
            column: x,
            row: y,
            modifiers: KeyModifiers::NONE,
        }
    }

    /// The subject of the sheet that is up.
    fn raised(front: &StageFront) -> Option<Subject> {
        front.sheet_up().map(|s| s.top().subject)
    }

    #[test]
    fn q_and_the_quit_button_quit_and_esc_does_not() {
        let key = |c| KeyEvent::new(c, KeyModifiers::NONE);
        let mut front = StageFront::new();
        front.key(key(KeyCode::Esc));
        assert!(!front.should_quit);
        assert_eq!(front.modality(), Modality::Keys);
        front.key(key(KeyCode::Char('q')));
        assert!(front.should_quit);

        let mut front = StageFront::new();
        render(&mut front, 100, 40);
        let (y, x) = zone(&front, Target::Ui(UiCmd::Quit));
        let down = MouseEventKind::Down(MouseButton::Left);
        front.mouse(mouse(down, x as u16, y as u16), Instant::now());
        let up = MouseEventKind::Up(MouseButton::Left);
        front.mouse(mouse(up, x as u16, y as u16), Instant::now());
        assert!(front.should_quit);
    }

    #[test]
    fn a_hover_lights_the_mouse_hints_once() {
        let mut front = StageFront::new();
        let now = Instant::now();
        let mut hover = |x| front.mouse(mouse(MouseEventKind::Moved, x, 1), now);
        // The recognizer wants three hovers before it believes in a mouse.
        assert_eq!(
            [hover(1), hover(2), hover(3), hover(4)],
            [false, false, true, false]
        );
        let rows = render(&mut front, 100, 40);
        assert!(rows.last().unwrap().contains("MOUSE"));
    }

    #[test]
    fn a_failed_status_shows_a_toast_that_expires() {
        let mut front = StageFront::new();
        front.apply_reply(
            1,
            Reply {
                id: 1,
                tag: Tag::Status,
                result: Err((softfig_protocol_keeperd::ErrorKind::Io, "scripted".into())),
            },
        );
        find(&render(&mut front, 100, 40), "status failed: scripted");
        assert!(front.step(10.0), "the frame that clears it");
        assert!(!front.step(0.1), "then nothing moves");
    }

    fn status(state: &str) -> Reply {
        Reply {
            id: 1,
            tag: Tag::Status,
            result: Ok(json!({
                "state": state,
                "tip": "0123456789abcdef",
                "garden_root": "/g",
                "protocol_version": 1,
                "shared_key_divergence": null,
            })),
        }
    }

    fn fleet(agent: &str, held: &[&str]) -> ClientEvent {
        let held: Vec<_> = held
            .iter()
            .map(|p| json!({"queue": "default", "part": p, "reason": "human only"}))
            .collect();
        let reply = serde_json::from_value(json!({
            "state": "ready",
            "garden_root": "/g",
            "protocol_version": 1,
            "fleet_enabled": true,
            "paused": false,
            "policy": {
                "max_concurrent_agents": 2, "ctx_roll_pct": 50, "ctx_handoff_pct": 60,
                "session_5h_halt_pct": 85, "session_7d_halt_pct": 70
            },
            "agents": [{"id": "fx", "status": agent, "running": agent == "running"}],
            "held": held,
        }))
        .unwrap();
        ClientEvent::Event(softfig_protocol_growlightd::Event::FleetStatus {
            status: Box::new(reply),
        })
    }

    fn healthy() -> StageFront {
        let mut front = StageFront::new();
        front.apply_reply(100, status("unlocked"));
        front.apply_fleet(100, &fleet("running", &[]));
        front.expire(100);
        front
    }

    fn alerting() -> StageFront {
        let mut front = StageFront::new();
        front.apply_reply(100, status("locked"));
        front.apply_fleet(100, &fleet("crashed", &["task-9"]));
        front.expire(100);
        front
    }

    fn click(front: &mut StageFront, (y, x): (usize, usize), now: Instant) {
        let (x, y) = (x as u16, y as u16);
        front.mouse(mouse(MouseEventKind::Down(MouseButton::Left), x, y), now);
        front.mouse(mouse(MouseEventKind::Up(MouseButton::Left), x, y), now);
    }

    fn press(front: &mut StageFront, c: KeyCode) {
        front.key(KeyEvent::new(c, KeyModifiers::NONE));
    }

    /// The first row of the stage's card of `s`, found through the hit map of
    /// the last frame, so a restyle or a reworded card does not move it.
    fn card_title(front: &StageFront, s: Source) -> (usize, usize) {
        // A pane's `slot` is the item's index in it, not the pane's. The stage
        // is drawn before any sheet, so its card's zone comes first.
        let (r, _) = front
            .hits
            .zones()
            .find(|(_, h)| h.t == Target::Open(source(s)))
            .unwrap_or_else(|| panic!("no card for {} on the stage", s.name()));
        (usize::from(r.y), usize::from(r.x + 1))
    }

    /// The blocks `subject` shows for the front's model, from the content
    /// builder the views draw from, so a content check reads blocks, not rows.
    fn blocks(front: &StageFront, subject: Subject) -> Vec<Kind> {
        let scene = Scene {
            model: &front.model,
            now: front.now,
            modality: front.rec.modality,
            finger: front.finger(),
            picked: front.picked,
            active: true,
        };
        let mut c = Content::default();
        detail::build(&mut c, &scene, subject, 0);
        c.kinds
    }

    /// Whether `b` holds a text block saying `text`.
    fn says(b: &[Kind], text: &str) -> bool {
        b.iter()
            .any(|k| matches!(k, Kind::Text { text: t, .. } if t == text))
    }

    #[test]
    fn a_healthy_overview_is_all_clear_with_a_card_per_fed_source() {
        let mut front = healthy();
        render(&mut front, 200, 62);
        let b = blocks(&front, Subject::Overview);
        assert_eq!(b[0], Kind::Heading("NEEDS YOU", "0".into()));
        assert!(says(&b, "all clear"), "{b:#?}");
        let m = &front.model;
        assert_eq!(m.summary(Source::Keeperd), "unlocked · tip 0123456");
        assert_eq!(m.summary(Source::Growlightd), "armed · 1/2 running");
        let aged = content::age(m.as_of(Source::Keeperd), front.now);
        assert_eq!(aged.as_deref(), Some("as of <1m"));
        for s in Source::ALL.into_iter().filter(|s| s.fed()) {
            assert!(b.contains(&Kind::Card(s)), "no card for {}", s.name());
            card_title(&front, s);
        }
    }

    #[test]
    fn an_alerting_overview_names_what_needs_you_and_why() {
        let mut front = alerting();
        render(&mut front, 200, 62);
        let b = blocks(&front, Subject::Overview);
        let needs: Vec<_> = b
            .iter()
            .filter_map(|k| match k {
                Kind::Need(s, why) => Some((*s, *why)),
                _ => None,
            })
            .collect();
        // Loudest first. The held part and the failed member explain their
        // systems, so neither the held metric nor the fleet is listed.
        let fx = Subject::Agent(front.model.intern("fx"));
        let held = Subject::Held(front.model.intern("task-9"));
        let want = [
            (source(Source::Keeperd), Why::Alert(Level::Crit)),
            (fx, Why::Failed),
            (held, Why::Held),
        ];
        assert_eq!(needs, want);
        assert!(!says(&b, "all clear"));
    }

    #[test]
    fn every_key_metric_in_the_registry_has_a_card_row() {
        let mut front = healthy();
        render(&mut front, 200, 62);
        let b = blocks(&front, Subject::Overview);
        for d in crate::stage::registry::REGISTRY.iter().filter(|d| d.key) {
            assert!(b.contains(&Kind::Card(d.source)), "{}", d.label);
            // The card is tall enough for its title, summary and key rows.
            let card = front
                .hits
                .rect_of(|h| h.t == Target::Open(source(d.source)));
            let rows = 2 + key_metrics_of(d.source).len();
            assert!(usize::from(card.unwrap().height) >= rows, "{}", d.label);
        }
    }

    #[test]
    fn a_tap_selects_a_card_and_a_double_tap_drills_it() {
        for s in Source::ALL.into_iter().filter(|s| s.fed()) {
            let mut front = healthy();
            render(&mut front, 200, 62);
            let at = card_title(&front, s);
            let t0 = Instant::now();
            click(&mut front, at, t0);
            assert_eq!(front.picked, Some(Subject::Source(s)));
            assert_eq!(front.pane.current(), Some(Subject::Source(s)));
            assert_eq!(front.pane.subject, Subject::Overview);
            render(&mut front, 200, 62);
            click(&mut front, at, t0 + Duration::from_millis(100));
            assert_eq!(raised(&front), Some(Subject::Source(s)));
            settle(&mut front, 200, 62);
            press(&mut front, KeyCode::Esc);
            assert_eq!(raised(&front), None);
            assert_eq!(front.pane.subject, Subject::Overview);
            assert_eq!(front.pane.current(), Some(Subject::Source(s)), "kept");
        }
    }

    #[test]
    fn tapping_the_selection_again_opens_it_once() {
        let mut front = healthy();
        render(&mut front, 200, 62);
        let at = card_title(&front, Source::Fleet);
        let t0 = Instant::now();
        click(&mut front, at, t0);
        // Too late to be a double tap.
        let t1 = t0 + Duration::from_secs(1);
        click(&mut front, at, t1);
        assert_eq!(raised(&front), Some(Subject::Source(Source::Fleet)));
        // The quick tap after it opens nothing on the new view.
        render(&mut front, 200, 62);
        click(&mut front, at, t1 + Duration::from_millis(100));
        assert_eq!(front.sheet_up().map(Sheet::depth), Some(1));
    }

    #[test]
    fn the_back_button_and_a_rail_pill_navigate() {
        let mut front = healthy();
        render(&mut front, 200, 62);
        let r = front.hits.rect_of(|h| h.t == Target::Source(Source::Usage));
        assert_eq!(r.map(|r| r.y), Some(0), "the pill is on the rail");
        let pill = zone(&front, Target::Source(Source::Usage));
        click(&mut front, pill, Instant::now());
        assert_eq!(raised(&front), Some(source(Source::Usage)));
        // A view put on the stage goes back with the stage's own button.
        press(&mut front, KeyCode::Char('o'));
        assert_eq!(front.pane.subject, source(Source::Usage));
        settle(&mut front, 200, 62);
        let back = zone(&front, Target::Back);
        click(&mut front, back, Instant::now());
        assert_eq!(front.pane.subject, Subject::Overview);
    }

    #[test]
    fn keys_move_between_cards_open_and_pop_one_level_at_a_time() {
        let mut front = alerting();
        render(&mut front, 200, 62);
        let first = front.pane.current().unwrap();
        assert_eq!(first, Subject::Source(Source::Keeperd));
        // Three NEEDS YOU rows, then the cards side by side.
        for _ in 0..3 {
            press(&mut front, KeyCode::Down);
        }
        assert_eq!(front.pane.current(), Some(Subject::Source(Source::Keeperd)));
        assert_eq!(front.pane.cursor, 3, "the card, not the strip row");
        press(&mut front, KeyCode::Char('l'));
        assert_eq!(
            front.pane.current(),
            Some(Subject::Source(Source::Growlightd))
        );
        press(&mut front, KeyCode::Char('k'));
        assert_eq!(front.pane.cursor, 2, "back up into the strip");
        press(&mut front, KeyCode::Char('j'));
        press(&mut front, KeyCode::Char('l'));
        press(&mut front, KeyCode::Enter);
        assert_eq!(raised(&front), Some(source(Source::Growlightd)));
        render(&mut front, 200, 62);
        settle(&mut front, 200, 62);
        press(&mut front, KeyCode::Enter);
        assert!(matches!(raised(&front), Some(Subject::Metric(_))));
        press(&mut front, KeyCode::Esc);
        assert_eq!(raised(&front), Some(source(Source::Growlightd)));
        press(&mut front, KeyCode::Esc);
        assert_eq!(raised(&front), None);
        press(&mut front, KeyCode::Esc);
        assert_eq!(front.pane.subject, Subject::Overview);
        assert!(!front.should_quit);
    }

    #[test]
    fn a_short_stage_scrolls_to_the_selection_and_by_wheel_and_drag() {
        let mut front = healthy();
        render(&mut front, 100, 13);
        let usage = Target::Open(source(Source::Usage));
        assert!(front.hits.rect_of(|h| h.t == usage).is_none());
        for _ in 0..3 {
            press(&mut front, KeyCode::Right);
        }
        render(&mut front, 100, 13);
        assert!(front.pane.scroll > 0);

        let (y, x) = card_title(&front, Source::Usage);
        let (x, y) = (x as u16, y as u16);
        let now = Instant::now();
        front.mouse(mouse(MouseEventKind::ScrollUp, x, y), now);
        assert!(front.pane.scroll < front.pane.content_h - i32::from(front.pane.view_h));

        front.pane.scroll = 0;
        render(&mut front, 100, 13);
        let drag = MouseEventKind::Drag(MouseButton::Left);
        front.mouse(mouse(MouseEventKind::Down(MouseButton::Left), 5, 8), now);
        let later = now + Duration::from_millis(300);
        front.mouse(mouse(drag, 5, 7), later);
        front.mouse(mouse(drag, 5, 5), later);
        assert_eq!(front.pane.scroll, 3, "content follows the finger");
    }

    #[test]
    fn the_keeperd_age_redraws_only_when_its_text_changes() {
        let mut front = healthy();
        assert!(!front.expire(130));
        assert!(front.expire(170), "a minute old");
        assert!(!front.expire(200));
        find(&render(&mut front, 200, 62), "as of 1m");
    }

    // ─── the watch list ─────────────────────────────────────────────

    const W: u16 = 200;
    const H: u16 = 62;
    /// The first column of the watch list in a [`W`]-wide frame.
    const LIST: usize = 129;

    fn source(s: Source) -> Subject {
        Subject::Source(s)
    }

    /// Run the animations out and draw what they end on.
    fn settle(front: &mut StageFront, w: u16, h: u16) -> Vec<String> {
        render(front, w, h);
        while front.step(1.0) {
            render(front, w, h);
        }
        render(front, w, h)
    }

    /// The zone `t` of the watch tile of `s` in the last frame: the one
    /// sharing the slot of the tile's pin, which only a tile pushes.
    fn tile_zone(front: &StageFront, s: Subject, t: Target<Subject>) -> Rect {
        let (_, pin) = front
            .hits
            .zones()
            .find(|(_, h)| h.t == Target::Pin(s))
            .unwrap_or_else(|| panic!("no tile for {s:?}"));
        front
            .hits
            .rect_of(|h| h.slot == pin.slot && h.t == t)
            .unwrap_or_else(|| panic!("no {t:?} on the tile of {s:?}"))
    }

    /// The top left of the tile of `s`, through the hit map. Not its middle:
    /// the pin and close zones, pushed later, win the hit test there.
    fn tile(front: &StageFront, s: Subject) -> (usize, usize) {
        let r = tile_zone(front, s, Target::Slot);
        (usize::from(r.y), usize::from(r.x + 1))
    }

    /// The middle of a zone of the last frame.
    fn mid(r: Rect) -> (usize, usize) {
        (
            usize::from(r.y + r.height / 2),
            usize::from(r.x + r.width / 2),
        )
    }

    /// The middle of the first zone of the last frame that `t` hits, so a
    /// test taps a button by what it does, not by its label or glyph.
    fn zone(front: &StageFront, t: Target<Subject>) -> (usize, usize) {
        let r = front.hits.rect_of(|h| h.t == t);
        mid(r.unwrap_or_else(|| panic!("no {t:?} in the last frame")))
    }

    /// The middle of the last zone `t` hits: the one a tap there reaches,
    /// over anything drawn before it.
    fn top_zone(front: &StageFront, t: Target<Subject>) -> (usize, usize) {
        let r = front
            .hits
            .zones()
            .filter(|(_, h)| h.t == t)
            .map(|(r, _)| r)
            .last();
        mid(r.unwrap_or_else(|| panic!("no {t:?} in the last frame")))
    }

    /// The highest button of `a`: a sheet's action row, above the dock.
    fn top_act(front: &StageFront, a: Act) -> (usize, usize) {
        let r = front
            .hits
            .zones()
            .filter(|(_, h)| h.t == Target::Act(a))
            .map(|(r, _)| r)
            .min_by_key(|r| r.y);
        mid(r.unwrap_or_else(|| panic!("no button for {a:?}")))
    }

    /// The palette row of `c`: its `Cmd` zone carries its index in the
    /// palette's items.
    fn palette_row(front: &StageFront, c: Command) -> (usize, usize) {
        let Some(Overlay::Palette(p)) = &front.overlay else {
            panic!("no palette open");
        };
        let k = p.items(&front.model).iter().position(|&x| x == c);
        let k = k.unwrap_or_else(|| panic!("{c:?} not in the palette"));
        zone(front, Target::Cmd(k as u16))
    }

    /// Whether the last frame drew any watch tile: only a tile has a pin.
    fn any_tile(front: &StageFront) -> bool {
        front
            .hits
            .zones()
            .any(|(_, h)| matches!(h.t, Target::Pin(_)))
    }

    /// The pin button of the tile of `s`, through the hit map.
    fn tile_pin(front: &StageFront, s: Source) -> (usize, usize) {
        let r = front.hits.rect_of(|h| h.t == Target::Pin(source(s)));
        mid(r.unwrap_or_else(|| panic!("no tile for {}", s.name())))
    }

    /// The close button of the tile of `s`, through the hit map.
    fn tile_close(front: &StageFront, s: Source) -> (usize, usize) {
        mid(tile_zone(front, source(s), Target::SlotClose))
    }

    /// Stage subject, the list as it stands, and the pins.
    fn watched(front: &StageFront) -> (Subject, Vec<Subject>, Vec<Subject>) {
        (
            front.pane.subject,
            front.watch.order(&front.model, front.now),
            front.model.habits.pins.clone(),
        )
    }

    /// Press, hold for a moment, slide and let go.
    fn slide(front: &mut StageFront, from: (usize, usize), to: (usize, usize), now: Instant) {
        let at = |(y, x): (usize, usize)| (x as u16, y as u16);
        let ((x0, y0), (x1, y1)) = (at(from), at(to));
        let drag = MouseEventKind::Drag(MouseButton::Left);
        front.mouse(mouse(MouseEventKind::Down(MouseButton::Left), x0, y0), now);
        let later = now + Duration::from_millis(250);
        // The first cell of travel says which way the slide goes.
        let step =
            |a: u16, b: u16| (i32::from(a) + (i32::from(b) - i32::from(a)).signum() * 2) as u16;
        let first_y = if x0 == x1 { step(y0, y1) } else { y0 };
        front.mouse(mouse(drag, step(x0, x1), first_y), later);
        front.mouse(mouse(drag, x1, y1), later);
        front.mouse(mouse(MouseEventKind::Up(MouseButton::Left), x1, y1), later);
    }

    /// Put the stage's cursor on the card of `s` with the keys.
    fn select_card(front: &mut StageFront, s: Source) {
        render(front, W, H);
        for _ in 0..8 {
            press(front, KeyCode::Char('h'));
        }
        for _ in 0..8 {
            if front.pane.current() == Some(source(s)) {
                return;
            }
            press(front, KeyCode::Char('l'));
        }
        panic!("no card for {}", s.name());
    }

    fn select_tile(front: &mut StageFront, s: Source) {
        for _ in 0..8 {
            press(front, KeyCode::Char('k'));
        }
        for _ in 0..8 {
            if front.watch.cursor() == Some(source(s)) {
                return;
            }
            press(front, KeyCode::Char('j'));
        }
        panic!("no tile for {}", s.name());
    }

    /// Watch fleet and usage, pin fleet, dismiss usage, watch growlightd and
    /// give it the stage.
    fn expected() -> (Subject, Vec<Subject>, Vec<Subject>) {
        let fleet = source(Source::Fleet);
        (source(Source::Growlightd), vec![fleet], vec![fleet])
    }

    #[test]
    fn the_watch_list_works_by_finger() {
        let mut front = healthy();
        let t = Instant::now();
        let secs = |n| t + Duration::from_secs(n);
        let drop = (20, LIST + 30);
        for (n, s) in [Source::Fleet, Source::Usage].into_iter().enumerate() {
            settle(&mut front, W, H);
            let at = card_title(&front, s);
            slide(&mut front, at, drop, secs(n as u64));
        }
        settle(&mut front, W, H);
        let at = tile_pin(&front, Source::Fleet);
        click(&mut front, at, secs(2));
        settle(&mut front, W, H);
        let (y, x) = tile(&front, source(Source::Usage));
        slide(&mut front, (y, x), (y, x + 14), secs(3));
        settle(&mut front, W, H);
        let at = card_title(&front, Source::Growlightd);
        slide(&mut front, at, drop, secs(4));
        settle(&mut front, W, H);
        let at = tile(&front, source(Source::Growlightd));
        click(&mut front, at, secs(5));
        assert_eq!(front.pane.subject, Subject::Overview, "one tap selects");
        settle(&mut front, W, H);
        click(&mut front, at, secs(5) + Duration::from_millis(100));
        settle(&mut front, W, H);
        let stage = zone(&front, Target::Ui(UiCmd::Stage));
        click(&mut front, stage, secs(6));
        assert_eq!(front.modality(), Modality::Touch);
        assert_eq!(watched(&front), expected());
    }

    #[test]
    fn the_watch_list_works_by_mouse() {
        let mut front = healthy();
        let t = Instant::now();
        let secs = |n| t + Duration::from_secs(n);
        let hover = |front: &mut StageFront, now| {
            for x in 0..3 {
                front.mouse(mouse(MouseEventKind::Moved, x, 1), now);
            }
        };
        let drop = (20, LIST + 30);
        for (n, s) in [Source::Fleet, Source::Usage].into_iter().enumerate() {
            settle(&mut front, W, H);
            hover(&mut front, secs(n as u64));
            let at = card_title(&front, s);
            slide(&mut front, at, drop, secs(n as u64));
        }
        hover(&mut front, secs(2));
        settle(&mut front, W, H);
        let at = tile_pin(&front, Source::Fleet);
        click(&mut front, at, secs(2));
        hover(&mut front, secs(3));
        settle(&mut front, W, H);
        let at = tile_close(&front, Source::Usage);
        click(&mut front, at, secs(3));
        hover(&mut front, secs(4));
        settle(&mut front, W, H);
        let at = card_title(&front, Source::Growlightd);
        slide(&mut front, at, drop, secs(4));
        hover(&mut front, secs(5));
        settle(&mut front, W, H);
        let (y, x) = tile(&front, source(Source::Growlightd));
        let right = MouseEventKind::Down(MouseButton::Right);
        front.mouse(mouse(right, x as u16, y as u16), secs(5));
        hover(&mut front, secs(6));
        settle(&mut front, W, H);
        let stage = zone(&front, Target::Ui(UiCmd::Stage));
        click(&mut front, stage, secs(6));
        assert_eq!(front.modality(), Modality::Mouse);
        assert_eq!(watched(&front), expected());
    }

    #[test]
    fn the_watch_list_works_by_keys() {
        let mut front = healthy();
        for s in [Source::Fleet, Source::Usage] {
            select_card(&mut front, s);
            press(&mut front, KeyCode::Char('s'));
        }
        press(&mut front, KeyCode::Tab);
        assert!(front.watch.active);
        select_tile(&mut front, Source::Fleet);
        press(&mut front, KeyCode::Char('p'));
        select_tile(&mut front, Source::Usage);
        press(&mut front, KeyCode::Char('x'));
        press(&mut front, KeyCode::Esc);
        assert!(!front.watch.active, "Esc gives the keys back");
        select_card(&mut front, Source::Growlightd);
        press(&mut front, KeyCode::Char('s'));
        press(&mut front, KeyCode::Tab);
        press(&mut front, KeyCode::Enter);
        assert_eq!(raised(&front), Some(source(Source::Growlightd)));
        press(&mut front, KeyCode::Char('o'));
        assert_eq!(watched(&front), expected());
        assert!(!front.watch.active);
        press(&mut front, KeyCode::Esc);
        assert_eq!(front.pane.subject, Subject::Overview);
    }

    /// Keeperd locked, a crashed member and a held part, all watched along
    /// with two quiet subjects.
    fn five_tiles() -> StageFront {
        let mut front = alerting();
        let fx = Subject::Agent(front.model.intern("fx"));
        let held = Subject::Held(front.model.intern("task-9"));
        let phone = Subject::Peer(front.model.intern("phone"));
        for s in [
            source(Source::Usage),
            held,
            source(Source::Keeperd),
            fx,
            phone,
        ] {
            front.watch_subject(s);
        }
        front
    }

    #[test]
    fn pinned_tiles_lead_and_the_rest_rank_by_attention() {
        let mut front = five_tiles();
        let fx = Subject::Agent(front.model.intern("fx"));
        let held = Subject::Held(front.model.intern("task-9"));
        let phone = Subject::Peer(front.model.intern("phone"));
        let (keeperd, usage) = (source(Source::Keeperd), source(Source::Usage));
        // Two quiet ones tie: the newest first.
        assert_eq!(watched(&front).1, [keeperd, fx, held, phone, usage]);
        front.pin(usage);
        front.pin(held);
        assert_eq!(watched(&front).1, [usage, held, keeperd, fx, phone]);
        front.pin(usage);
        assert_eq!(watched(&front).1, [held, keeperd, fx, phone, usage]);
        // Watching one twice adds nothing.
        front.watch_subject(phone);
        assert_eq!(front.watch.len(), 5);
        front.watch_subject(Subject::Overview);
        assert_eq!(front.watch.len(), 5);
    }

    #[test]
    fn a_five_tile_list() {
        let mut front = five_tiles();
        let held = Subject::Held(front.model.intern("task-9"));
        front.pin(held);
        press(&mut front, KeyCode::PageUp); // dense tiles
        let rows = settle(&mut front, W, H);
        let list: Vec<String> = rows[3..33]
            .iter()
            .map(|r| {
                r.chars()
                    .skip(LIST)
                    .collect::<String>()
                    .trim_end()
                    .to_string()
            })
            .collect();
        assert_eq!(list, FIVE_TILES, "\n{}", list.join("\n"));
    }

    const FIVE_TILES: [&str; 30] = [
        " WATCHING 5",
        "",
        "▌ ✦ task-9",
        "▌   growlightd · held part                                    ★     ✕",
        "▌ human only",
        "▌",
        "▌",
        "",
        "▌ ◆ keeperd",
        "▌   system                                                    ☆     ✕",
        "▌ LOCKED · garden read-only",
        "▌ ● key split                                     —",
        "▌",
        "",
        "▌ ◉ agent fx",
        "▌   fleet · agent                                             ☆     ✕",
        "▌ crashed",
        "▌ context —",
        "▌ claude",
        "",
        "▌ ⇄ phone",
        "▌   net · peer                                                ☆     ✕",
        "▌",
        "▌",
        "▌",
        "",
        "▌ ◔ usage",
        "▌   system                                                    ☆     ✕",
        "▌ 5h — · 7d —",
        "▌ ● claude 5h                                     —",
    ];

    #[test]
    fn a_tile_lights_when_its_attention_jumps() {
        let mut front = healthy();
        front.watch_subject(source(Source::Keeperd));
        settle(&mut front, W, H);
        assert!(!front.step(0.1), "at rest");
        front.apply_reply(101, status("locked"));
        assert!(front.step(0.1), "lit");
        assert!(!front.step(0.1), "stays lit without redrawing");
        assert!(front.step(1.0), "goes out");
        assert!(!front.step(0.1));
    }

    #[test]
    fn a_double_tap_means_the_tile_the_first_tap_selected() {
        let mut front = five_tiles();
        let held = Subject::Held(front.model.intern("task-9"));
        settle(&mut front, W, H);
        let t = Instant::now();
        // Grow the top tile, so that selecting a lower one shrinks it and
        // moves everything under it up.
        let at = tile(&front, source(Source::Keeperd));
        click(&mut front, at, t);
        settle(&mut front, W, H);
        let at = tile(&front, held);
        let later = t + Duration::from_secs(1);
        click(&mut front, at, later);
        settle(&mut front, W, H);
        assert_ne!(tile(&front, held), at, "it moved");
        click(&mut front, at, later + Duration::from_millis(100));
        assert_eq!(raised(&front), Some(held));
    }

    #[test]
    fn tapping_the_close_button_twice_removes_one_tile_and_opens_none() {
        let mut front = five_tiles();
        settle(&mut front, W, H);
        let at = tile_close(&front, Source::Keeperd);
        let t = Instant::now();
        click(&mut front, at, t);
        settle(&mut front, W, H);
        click(&mut front, at, t + Duration::from_millis(100));
        assert_eq!(front.watch.len(), 4);
        assert_eq!(front.pane.subject, Subject::Overview);
    }

    #[test]
    fn a_pinned_tile_is_neither_dismissed_nor_taken_off_the_list() {
        let mut front = healthy();
        let fleet = source(Source::Fleet);
        front.watch_subject(fleet);
        front.pin(fleet);
        front.dismiss(fleet);
        assert_eq!(front.watch.len(), 1);
        front.promote(fleet);
        assert_eq!(front.pane.subject, fleet);
        assert_eq!(front.watch.len(), 1);
        press(&mut front, KeyCode::Esc);
        assert_eq!(front.pane.subject, Subject::Overview);
    }

    #[test]
    fn promoting_over_a_drilled_view_swaps_it_into_the_tile() {
        let mut front = healthy();
        let (fleet, usage) = (source(Source::Fleet), source(Source::Usage));
        front.watch_subject(usage);
        front.drill(fleet);
        front.promote(usage);
        assert_eq!(watched(&front), (usage, vec![fleet], vec![]));
        // Back down the stage skips nothing and repeats nothing.
        press(&mut front, KeyCode::Esc);
        assert_eq!(front.pane.subject, Subject::Overview);
        // The tile under the stage's own view goes back a level.
        front.drill(fleet);
        front.drill(usage);
        front.promote(fleet);
        assert_eq!(watched(&front), (fleet, vec![usage], vec![]));
        assert_eq!(front.back.len(), 1);
    }

    #[test]
    fn a_slide_that_stays_on_the_stage_tosses_nothing() {
        let mut front = healthy();
        settle(&mut front, W, H);
        let (y, x) = card_title(&front, Source::Keeperd);
        slide(&mut front, (y, x), (y, x + 5), Instant::now());
        assert!(front.watch.is_empty());
        assert!(front.drag.is_none());
    }

    #[test]
    fn the_shelf_holds_chips_and_a_slide_down_dismisses_one() {
        let mut front = healthy();
        front.watch_subject(source(Source::Usage));
        front.watch_subject(source(Source::Fleet));
        settle(&mut front, 100, 40);
        assert!(layout(&front, 100, 40).shelf);
        let fleet = tile_zone(&front, source(Source::Fleet), Target::Slot);
        let usage = tile_zone(&front, source(Source::Usage), Target::Slot);
        assert_eq!(fleet.y, usage.y, "side by side");
        let from = tile(&front, source(Source::Usage));
        slide(&mut front, from, (from.0 + 2, from.1), Instant::now());
        assert_eq!(watched(&front).1, [source(Source::Fleet)]);
    }

    #[test]
    fn a_long_list_scrolls_by_wheel_drag_and_with_the_keys() {
        let mut front = five_tiles();
        settle(&mut front, W, 20);
        assert!(front.watch.scroll() > 0, "at the tile watched last");
        front.watch.scroll_to(0);
        settle(&mut front, W, 20);
        let list = layout(&front, W, 20).list;
        let (x, y) = (list.x + 1, list.y + 4);
        front.mouse(mouse(MouseEventKind::ScrollDown, x, y), Instant::now());
        assert_eq!(front.watch.scroll(), 3);
        assert_eq!(front.pane.scroll, 0, "the stage stays");
        front.mouse(mouse(MouseEventKind::ScrollUp, x, y), Instant::now());
        slide(
            &mut front,
            (usize::from(y) + 5, usize::from(x)),
            (usize::from(y), usize::from(x)),
            Instant::now(),
        );
        assert_eq!(front.watch.scroll(), 5, "tiles follow the finger");
        press(&mut front, KeyCode::Tab);
        for _ in 0..4 {
            press(&mut front, KeyCode::Down);
        }
        settle(&mut front, W, 20);
        tile(&front, source(Source::Usage));
    }

    // ─── narrow layout ──────────────────────────────────────────────

    /// Two tiles on the shelf of a healthy front.
    fn shelved() -> StageFront {
        let mut front = healthy();
        front.watch_subject(source(Source::Usage));
        front.watch_subject(source(Source::Fleet));
        front
    }

    /// The last `n` rows, without their trailing blanks.
    fn foot(rows: &[String], n: usize) -> Vec<&str> {
        rows[rows.len() - n..]
            .iter()
            .map(|r| r.trim_end())
            .collect()
    }

    fn hit_at(front: &StageFront, x: u16, y: u16, t: Target<Subject>) -> bool {
        front.hits.all_at(x, y).iter().any(|h| h.t == t)
    }

    /// The shelf, the dock and the hints of each size; the stage above them
    /// takes the whole width.
    #[test]
    fn narrow_snapshots() {
        let want_109x40 = [
            "            ▌ ◉ fleet                         ▌ ◔ usage",
            " WATCHING 2 ▌ fx● · ctx —              ☆   ✕  ▌ 5h — · 7d —              ☆   ✕",
            "            ▌ system                          ▌ system",
            "",
            "   ‖ pause fleet     ⇥ stop after slice     ■ disarm fleet     ↻ refresh                   ☰ more    ✕ quit",
            "",
            "  TOUCH   tap select · tap twice open · hold + slide → watch · tap tile list · ☰ more · tap ✕ quit   crimson",
        ];
        let want_100x60 = [
            "            ▌ ◉ fleet                         ▌ ◔ usage",
            " WATCHING 2 ▌ fx● · ctx —              ☆   ✕  ▌ 5h — · 7d —              ☆   ✕",
            "            ▌ system                          ▌ system",
            "",
            "   ‖ pause fleet     ⇥ stop after slice     ■ disarm fleet     ↻ refresh          ☰ more    ✕ quit",
            "",
            "  TOUCH   tap select · tap twice open · hold + slide → watch · tap tile list · ☰ more       crimson",
        ];
        let want_80x24 = [
            "            ▌ ◉ fleet                         ▌ ◔ usage",
            " WATCHING 2 ▌ fx● · ctx —              ☆   ✕  ▌ 5h — · 7d —              ☆   ✕",
            "            ▌ system                          ▌ system",
            "",
            "   ‖ pause fleet     ⇥ stop after slice                       ☰ more    ✕ quit",
            "",
            "  TOUCH   tap select · tap twice open · hold + slide → watch            crimson",
        ];
        for (w, h, want) in [
            (109, 40, want_109x40),
            (100, 60, want_100x60),
            (80, 24, want_80x24),
        ] {
            let mut front = shelved();
            let rows = settle(&mut front, w, h);
            let got = foot(&rows, 7);
            assert_eq!(got, want, "{w}x{h}\n{}", got.join("\n"));
            let (title, _) = find(&rows, "OVERVIEW");
            assert_eq!(rows[title + 1], "━".repeat(usize::from(w)), "{w}x{h}");
        }
    }

    #[test]
    fn a_shelf_chip_is_a_finger_tall_and_taps_select_and_open() {
        let mut front = shelved();
        settle(&mut front, 100, 40);
        let chip = tile_zone(&front, source(Source::Usage), Target::Slot);
        let (label, x) = (chip.y + 1, chip.x + 1);
        for y in chip.y..chip.y + 3 {
            assert!(hit_at(&front, x, y, Target::Slot), "row {y}");
        }
        let now = Instant::now();
        click(&mut front, (usize::from(label), usize::from(x)), now);
        assert!(front.watch.active);
        assert_eq!(front.watch.cursor(), Some(source(Source::Usage)));
        assert!(front.sheet.is_none(), "a tap only selects");
        render(&mut front, 100, 40);
        click(
            &mut front,
            (usize::from(label), usize::from(x)),
            now + Duration::from_secs(1),
        );
        assert_eq!(raised(&front), Some(source(Source::Usage)));
    }

    #[test]
    fn a_narrow_sheet_takes_the_full_width_and_covers_the_shelf() {
        let mut front = shelved();
        settle(&mut front, 100, 40);
        let chip = tile_zone(&front, source(Source::Usage), Target::Slot);
        front.open(source(Source::Keeperd));
        settle(&mut front, 100, 40);
        assert!(
            zone(&front, Target::Close).1 > 90,
            "close at the right edge"
        );
        assert_eq!(layout(&front, 100, 40).sheet.width, 100);
        assert!(!hit_at(&front, chip.x + 1, chip.y + 1, Target::Slot));
        assert!(front.list_covered());
        assert!(!front.on_list(chip.x + 1, chip.y + 1));
        press(&mut front, KeyCode::Tab);
        assert!(!front.watch.active, "no keys on a list out of sight");
        press(&mut front, KeyCode::Esc);
        settle(&mut front, 100, 40);
        press(&mut front, KeyCode::Tab);
        assert!(front.watch.active);
    }

    #[test]
    fn the_shelf_is_tucked_behind_a_dock_button_on_a_small_frame() {
        // (size, whether it has the button, whether tiles show unasked)
        for (w, h, button, tiles) in [
            (59, 40, true, false),
            (80, 19, true, false),
            (60, 20, false, true),
            (109, 20, false, true),
            // Wide frames have the column, however short.
            (110, 19, false, true),
        ] {
            let rows = settle(&mut shelved(), w, h);
            let seen = |s: &str| rows.iter().any(|r| r.contains(s));
            let frame = rows.join("\n");
            assert_eq!(seen("≡ watch 2"), button, "{w}x{h}\n{frame}");
            assert_eq!(seen("☆"), tiles, "{w}x{h}\n{frame}");
        }
        let mut front = shelved();
        let now = Instant::now();
        settle(&mut front, 59, 24);
        assert!(!front.watch.active);
        let button = zone(&front, Target::Ui(UiCmd::Watch));
        assert!(!any_tile(&front), "no tiles yet");
        click(&mut front, button, now);
        settle(&mut front, 59, 24);
        assert!(front.watch.active);
        assert!(any_tile(&front));
        click(&mut front, button, now + Duration::from_secs(1));
        let rows = settle(&mut front, 59, 24);
        assert!(!front.watch.active);
        assert!(!rows.iter().any(|r| r.contains("☆")));
        press(&mut front, KeyCode::Tab);
        find(&settle(&mut front, 59, 24), "☆");
        press(&mut front, KeyCode::Esc);
        assert!(!front.watch.active);
    }

    #[test]
    fn an_empty_tucked_list_says_so_and_every_dock_button_fits() {
        let mut front = healthy();
        settle(&mut front, 59, 24);
        let button = zone(&front, Target::Ui(UiCmd::Watch));
        click(&mut front, button, Instant::now());
        // A toast, which a long step would have expired.
        find(&render(&mut front, 59, 24), "nothing watched yet");
        // At the narrowest all three are still there to be tapped.
        settle(&mut front, 20, 6);
        for t in [
            Target::Ui(UiCmd::Watch),
            Target::Menu,
            Target::Ui(UiCmd::Quit),
        ] {
            assert!((0..20).any(|x| hit_at(&front, x, 4, t)), "{t:?}");
        }
    }

    /// Draw each size with a sheet, an overlay and a long watch list up; where
    /// the shelf is tucked, also with the keys on the list, which shows it.
    fn sweep(sizes: impl Iterator<Item = (u16, u16)>) {
        fn crowded() -> StageFront {
            let mut front = five_tiles();
            for s in Source::ALL {
                front.watch_subject(source(s));
                for i in metrics_of(s) {
                    front.watch_subject(Subject::Metric(i));
                }
            }
            front
        }
        // Straight into a buffer: a terminal per size costs far more.
        fn draw(front: &mut StageFront, w: u16, h: u16) {
            let area = Rect::new(0, 0, w, h);
            front.draw(&mut Buffer::empty(area), area);
        }
        let mut sheeted = crowded();
        sheeted.open(source(Source::Keeperd));
        sheeted.step(10.0);
        let mut listing = crowded();
        for (w, h) in sizes {
            let mut form = Unlock::default();
            form.failed("no".repeat(60));
            for over in [Overlay::Confirm(Act::Disarm), Overlay::Unlock(form)] {
                sheeted.overlay = Some(over);
                draw(&mut sheeted, w, h);
            }
            if w < draw::SHELF_FITS.0 || h < draw::SHELF_FITS.1 {
                listing.watch.focus(&listing.model, listing.now);
                draw(&mut listing, w, h);
            }
        }
    }

    /// Either side of each layout boundary (`CARD_W` 36, `SHELF_FITS.0` 60,
    /// `WIDE` 110, and the 20-column floor) plus a spread between and the
    /// largest.
    const SAMPLED_WIDTHS: [u16; 17] = [
        20, 21, 29, 30, 35, 36, 37, 59, 60, 61, 85, 109, 110, 111, 150, 200, 250,
    ];
    /// Likewise for heights (`TOUCH_H` 15, `SHELF_FITS.1` 20, `ROOMY` 30, and
    /// the 6-row floor).
    const SAMPLED_HEIGHTS: [u16; 15] = [6, 7, 12, 13, 14, 15, 16, 19, 20, 21, 29, 30, 31, 45, 70];

    #[test]
    fn every_width_and_height_draws_without_panicking() {
        let wide = SAMPLED_WIDTHS
            .into_iter()
            .flat_map(|w| [6, 20, 40].map(|h| (w, h)));
        let tall = SAMPLED_HEIGHTS
            .into_iter()
            .flat_map(|h| [20, 59, 60, 109, 110, 250].map(|w| (w, h)));
        sweep(wide.chain(tall));
    }

    #[test]
    #[ignore = "about 3 000 draws take minutes in a debug build; the sampled test covers each boundary"]
    fn every_width_with_a_few_heights_draws_without_panicking() {
        let wide = (20..=250).flat_map(|w| [6, 20, 40].map(|h| (w, h)));
        let tall = (6..=70).flat_map(|h| [20, 59, 60, 109, 110, 250].map(|w| (w, h)));
        sweep(wide.chain(tall));
    }

    #[test]
    #[ignore = "15k draws take over ten minutes in a debug build"]
    fn every_size_from_20x6_to_250x70_draws_without_panicking() {
        sweep((20..=250).flat_map(|w| (6..=70).map(move |h| (w, h))));
    }

    // ─── sheets ─────────────────────────────────────────────────────

    /// The handle of the sheet in the last frame: its grab line's row.
    fn handle(front: &StageFront) -> (usize, usize) {
        let r = front.hits.rect_of(|h| h.t == Target::Handle).unwrap();
        (usize::from(r.y) + 1, usize::from(r.width / 2))
    }

    fn sheet_height(front: &StageFront) -> f32 {
        front.sheet_up().map_or(0.0, Sheet::height)
    }

    fn depth(front: &StageFront) -> usize {
        front.sheet_up().map_or(0, Sheet::depth)
    }

    /// A sheet on the keeperd card, raised by a double tap and at rest.
    fn tapped_open(front: &mut StageFront, now: Instant) -> Vec<String> {
        settle(front, W, H);
        let at = card_title(front, Source::Keeperd);
        click(front, at, now);
        render(front, W, H);
        click(front, at, now + Duration::from_millis(100));
        assert_eq!(raised(front), Some(source(Source::Keeperd)));
        settle(front, W, H)
    }

    #[test]
    fn a_sheet_is_dragged_and_dismissed_by_finger() {
        let mut front = healthy();
        let t = Instant::now();
        let secs = |n| t + Duration::from_secs(n);
        tapped_open(&mut front, t);
        let rest = sheet_height(&front);

        // Up to full height, where no scrim is left.
        let (y, x) = handle(&front);
        slide(&mut front, (y, x), (4, x), secs(1));
        settle(&mut front, W, H);
        assert_eq!(sheet_height(&front), 1.0);
        // A short way down it settles back.
        let (y, x) = handle(&front);
        slide(&mut front, (y, x), (y + 14, x), secs(2));
        assert_eq!(raised(&front), None, "a flick down dismisses");
        settle(&mut front, W, H);
        assert!(front.sheet.is_none(), "slid out");

        tapped_open(&mut front, secs(3));
        assert_eq!(sheet_height(&front), rest);
        let (y, x) = handle(&front);
        slide(&mut front, (y, x), (y + 2, x), secs(4));
        settle(&mut front, W, H);
        assert_eq!(sheet_height(&front), rest, "not far enough");
        let (y, x) = handle(&front);
        slide(&mut front, (y, x), (55, x), secs(5));
        assert_eq!(raised(&front), None);
        assert_eq!(front.pane.subject, Subject::Overview);
        assert_eq!(front.modality(), Modality::Touch);
    }

    #[test]
    fn a_finger_drills_inside_a_sheet_and_comes_back_a_level_at_a_time() {
        let mut front = healthy();
        let t = Instant::now();
        let secs = |n| t + Duration::from_secs(n);
        tapped_open(&mut front, t);
        // The card behind the sheet shows the same metric: the sheet's row
        // is drawn last.
        let split = metric_index("keeperd.divergence").unwrap();
        let row = top_zone(&front, Target::Open(Subject::Metric(split)));
        click(&mut front, row, secs(1));
        assert_eq!(depth(&front), 1, "one tap selects");
        render(&mut front, W, H);
        click(&mut front, row, secs(1) + Duration::from_millis(100));
        assert_eq!(depth(&front), 2);
        settle(&mut front, W, H);
        let back = zone(&front, Target::Back);
        click(&mut front, back, secs(2));
        assert_eq!(depth(&front), 1);

        render(&mut front, W, H);
        click(&mut front, row, secs(3));
        click(&mut front, row, secs(5));
        assert_eq!(depth(&front), 2, "a tap on the selection opens it too");
        // The scrim pops one level per tap, a double tap included.
        render(&mut front, W, H);
        click(&mut front, (8, 40), secs(6));
        render(&mut front, W, H);
        click(&mut front, (8, 40), secs(6) + Duration::from_millis(100));
        assert_eq!(depth(&front), 1);
        click(&mut front, (8, 40), secs(8));
        assert_eq!(depth(&front), 0);
        // The second tap of that one finds the stage again and does nothing.
        render(&mut front, W, H);
        click(&mut front, (8, 40), secs(8) + Duration::from_millis(100));
        assert_eq!((depth(&front), front.picked), (0, None));
    }

    #[test]
    fn a_sheet_works_by_mouse() {
        let mut front = healthy();
        let t = Instant::now();
        let secs = |n| t + Duration::from_secs(n);
        let right = MouseEventKind::Down(MouseButton::Right);
        let right_click = |front: &mut StageFront, (y, x): (usize, usize), now| {
            front.mouse(mouse(right, x as u16, y as u16), now);
        };
        hover(&mut front, t);
        settle(&mut front, W, H);
        let at = card_title(&front, Source::Fleet);
        right_click(&mut front, at, t);
        assert_eq!(raised(&front), Some(source(Source::Fleet)));
        settle(&mut front, W, H);
        let rest = sheet_height(&front);
        let at = handle(&front);
        right_click(&mut front, at, secs(1));
        settle(&mut front, W, H);
        assert_eq!(sheet_height(&front), 1.0);
        let at = handle(&front);
        right_click(&mut front, at, secs(2));
        settle(&mut front, W, H);
        assert_eq!(sheet_height(&front), rest);
        let (y, x) = handle(&front);
        slide(&mut front, (y, x), (4, x), secs(3));
        settle(&mut front, W, H);
        assert_eq!(sheet_height(&front), 1.0, "dragged up");
        let close = zone(&front, Target::Close);
        click(&mut front, close, secs(4));
        assert_eq!(raised(&front), None);

        hover(&mut front, secs(5));
        settle(&mut front, W, H);
        let at = card_title(&front, Source::Usage);
        right_click(&mut front, at, secs(5));
        settle(&mut front, W, H);
        hover(&mut front, secs(6));
        click(&mut front, (8, 40), secs(6));
        assert_eq!(raised(&front), None);
        assert_eq!(front.modality(), Modality::Mouse);
    }

    #[test]
    fn a_sheet_works_by_keys_and_esc_closes_one_level_only() {
        let mut front = healthy();
        front.watch_subject(source(Source::Usage));
        select_card(&mut front, Source::Fleet);
        press(&mut front, KeyCode::Enter);
        settle(&mut front, W, H);
        let rest = sheet_height(&front);
        press(&mut front, KeyCode::Char('f'));
        settle(&mut front, W, H);
        assert_eq!(sheet_height(&front), 1.0);
        press(&mut front, KeyCode::Char('f'));
        settle(&mut front, W, H);
        assert_eq!(sheet_height(&front), rest);
        press(&mut front, KeyCode::Enter);
        assert_eq!(depth(&front), 2);
        // Out of the list first, then one level per press.
        press(&mut front, KeyCode::Tab);
        assert!(front.watch.active);
        for (list, left) in [(false, 2), (false, 1), (false, 0), (false, 0)] {
            press(&mut front, KeyCode::Esc);
            assert_eq!((front.watch.active, depth(&front)), (list, left));
        }
        assert!(!front.should_quit);
        assert_eq!(front.pane.subject, Subject::Overview);
    }

    #[test]
    fn the_rail_and_watch_list_stay_live_behind_a_sheet() {
        let mut front = healthy();
        front.watch_subject(source(Source::Usage));
        front.watch_subject(source(Source::Fleet));
        let t = Instant::now();
        let secs = |n| t + Duration::from_secs(n);
        tapped_open(&mut front, t);
        let at = tile(&front, source(Source::Usage));
        click(&mut front, at, secs(1));
        assert_eq!(front.watch.cursor(), Some(source(Source::Usage)));
        assert_eq!(depth(&front), 1, "one tap selects");
        settle(&mut front, W, H);
        click(&mut front, at, secs(1) + Duration::from_millis(100));
        assert_eq!(raised(&front), Some(source(Source::Usage)));
        assert_eq!(depth(&front), 2);

        settle(&mut front, W, H);
        let pill = zone(&front, Target::Source(Source::Growlightd));
        click(&mut front, pill, secs(2));
        assert_eq!(raised(&front), Some(source(Source::Growlightd)));
        assert_eq!(depth(&front), 3);

        settle(&mut front, W, H);
        let at = tile_close(&front, Source::Fleet);
        click(&mut front, at, secs(3));
        assert_eq!(front.watch.len(), 1);
        assert_eq!(depth(&front), 3);
    }

    #[test]
    fn a_covered_stage_hears_nothing_and_the_dock_follows_the_sheet() {
        let mut front = with_fleet("unlocked", true, false);
        settle(&mut front, W, H);
        let usage = card_title(&front, Source::Usage);
        front.open(source(Source::Keeperd));
        let rows = settle(&mut front, W, H);
        // The sheet's own row carries them, so the dock under it does not.
        let foot = rows[55..61].join("\n");
        assert_eq!(foot.matches("cycle daemon").count(), 1, "{foot}");
        assert!(!foot.contains("pause fleet"), "{foot}");
        assert!(
            !front
                .hits
                .all_at(usage.1 as u16, usage.0 as u16)
                .iter()
                .any(|h| h.t == Target::Open(source(Source::Usage))),
            "the card under the sheet"
        );
    }

    #[test]
    fn a_broken_off_handle_drag_leaves_the_sheet_where_it_was() {
        let mut front = healthy();
        let t = Instant::now();
        tapped_open(&mut front, t);
        let rest = sheet_height(&front);
        let (y, x) = handle(&front);
        let (x, y) = (x as u16, y as u16);
        let later = t + Duration::from_secs(1);
        front.mouse(mouse(MouseEventKind::Down(MouseButton::Left), x, y), later);
        let drag = MouseEventKind::Drag(MouseButton::Left);
        front.mouse(mouse(drag, x, y + 3), later + Duration::from_millis(300));
        front.mouse(mouse(drag, x, y + 9), later + Duration::from_millis(300));
        assert!(sheet_height(&front) < rest);
        press(&mut front, KeyCode::Char('?'));
        settle(&mut front, W, H);
        assert_eq!(sheet_height(&front), rest);
    }

    #[test]
    fn an_open_sheet_at_full_size() {
        let mut front = healthy();
        front.open(source(Source::Keeperd));
        let rows = settle(&mut front, W, H);
        let column: Vec<String> = rows[24..57]
            .iter()
            .map(|r| {
                r.chars()
                    .take(LIST - 1)
                    .collect::<String>()
                    .trim_end()
                    .to_string()
            })
            .collect();
        assert_eq!(column, SHEET_TOP, "\n{}", column.join("\n"));
    }

    const SHEET_TOP: [&str; 33] = [
        "▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁",
        "                                                             ━━━━━━",
        "  ◆ keeperd                                                                                                   ⇱ stage      ✕",
        "",
        " unlocked · tip 0123456",
        " as of <1m",
        " state       unlocked",
        " tip         0123456",
        " garden      /g",
        " protocol    v1",
        " relock      off",
        "",
        " METRICS ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────  2h",
        "",
        "   30m       2h       6h",
        "",
        " ● key split                                                                                              0 →                ▂",
        "   2 │",
        "     │⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀",
        "   1 │",
        "   0 │                                                                                                                       ⢀",
        "     └────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────",
        "   -2h                                                                                                                     now",
        "",
        " GARDEN ────────────────────────────────────────────────────────────────────────────────────────────────────────────────────",
        "",
        " ● vault                                                                                                                  open",
        "",
        "",
        " ● peers                                                                                                                  open",
        "",
        "",
        "   ↻ cycle daemon     ▣ lock garden     ↻ refresh",
    ];

    /// A listing is asked for as its sheet opens, and never by a redraw.
    #[test]
    fn a_listing_sheet_asks_once_per_opening() {
        for (s, op, reply, row) in [
            (
                Source::Vault,
                "vault_list_sealed",
                json!({"globs": ["personal/**"], "matching_files": ["personal/a.md"]}),
                "personal/a.md",
            ),
            (
                Source::Net,
                "pair_list",
                json!({"peers": [{
                    "fingerprint": "ab", "name": "phone", "transport_pubkey": "ff",
                    "endpoints": [], "paired_at": 40,
                }]}),
                "phone",
            ),
        ] {
            let (mut ipc, _replies, sent) = IpcClient::detached_logged();
            let mut front = healthy();
            front.open(source(Source::Keeperd));
            front.open(source(s));
            front.open(source(s));
            front.send_requests(&mut ipc);
            assert_eq!(sent.take(), [op]);
            settle(&mut front, W, H);
            assert_eq!(raised(&front), Some(Subject::Source(s)));
            assert!(says(&blocks(&front, Subject::Source(s)), "asking keeperd…"));

            let tag = match s {
                Source::Vault => Tag::VaultList,
                _ => Tag::PairList,
            };
            front.apply_reply(
                101,
                Reply {
                    id: 2,
                    tag,
                    result: Ok(reply),
                },
            );
            // A vault file is a text block; a peer is a row that drills.
            let lists = |b: &[Kind]| {
                b.iter().any(|k| {
                    matches!(k, Kind::Text { text: t, .. } | Kind::Row { title: t, .. } if t == row)
                })
            };
            for _ in 0..3 {
                settle(&mut front, W, H);
                assert!(lists(&blocks(&front, Subject::Source(s))), "{row}");
                front.send_requests(&mut ipc);
            }
            // Coming back to it is not opening it.
            if s == Source::Net {
                press(&mut front, KeyCode::Enter);
                assert_eq!(depth(&front), 3, "a peer row drills");
                press(&mut front, KeyCode::Esc);
            }
            front.send_requests(&mut ipc);
            assert!(sent.take().is_empty(), "{op} sent again");

            press(&mut front, KeyCode::Esc);
            front.open(source(s));
            front.send_requests(&mut ipc);
            assert_eq!(sent.take(), [op]);
        }
    }

    #[test]
    fn a_range_is_picked_by_tap_click_and_key() {
        let mut front = healthy();
        front.open(source(Source::Keeperd));
        settle(&mut front, W, H);
        assert_eq!(front.front_pane().range, 1);
        let range = zone(&front, Target::Range(0));
        click(&mut front, range, Instant::now());
        assert_eq!(front.front_pane().range, 0);
        press(&mut front, KeyCode::Char('3'));
        assert_eq!(front.front_pane().range, 2);
        find(&settle(&mut front, W, H), "-6h");
        assert_eq!(depth(&front), 1, "a range button opens nothing");
    }

    #[test]
    fn a_sheets_action_row_confirms_like_the_dock() {
        let mut front = with_fleet("unlocked", true, false);
        front.open(source(Source::Fleet));
        settle(&mut front, W, H);
        let at = top_act(&front, Act::Pause);
        click(&mut front, at, Instant::now());
        assert_eq!(confirming(&front), Some(Act::Pause));
    }

    // ─── dock and overlays ──────────────────────────────────────────

    /// One way to leave a confirm sheet.
    type Way = &'static dyn Fn(&mut StageFront, Instant);

    /// A front over a garden that is `state`, with a fleet armed and paused as
    /// asked.
    fn with_fleet(state: &str, enabled: bool, paused: bool) -> StageFront {
        let mut front = StageFront::new();
        front.apply_reply(100, status(state));
        let mut ev = fleet("running", &[]);
        if let ClientEvent::Event(softfig_protocol_growlightd::Event::FleetStatus { status }) =
            &mut ev
        {
            status.fleet_enabled = enabled;
            status.paused = paused;
        }
        front.apply_fleet(100, &ev);
        front.expire(100);
        front
    }

    /// States that between them offer every act.
    fn every_state() -> [StageFront; 4] {
        [
            with_fleet("unlocked", false, false),
            with_fleet("unlocked", true, false),
            with_fleet("unlocked", true, true),
            with_fleet("locked", true, false),
        ]
    }

    /// Every mutating act but Unlock, which takes a passphrase instead.
    const CONFIRMED: usize = 8;

    fn confirmed(a: Act) -> bool {
        a.mutating() && a != Act::Unlock
    }

    fn confirming(front: &StageFront) -> Option<Act> {
        match front.overlay {
            Some(Overlay::Confirm(a)) => Some(a),
            _ => None,
        }
    }

    /// The dock button of `a` in a wide frame, through the hit map: the
    /// lowest zone of `a`, since a sheet's action row has acts too.
    fn dock_button(front: &mut StageFront, a: Act) -> (usize, usize) {
        render(front, 200, 62);
        let r = front
            .hits
            .zones()
            .filter(|(_, h)| h.t == Target::Act(a))
            .map(|(r, _)| r)
            .max_by_key(|r| r.y);
        mid(r.unwrap_or_else(|| panic!("no dock button for {a:?}")))
    }

    fn hover(front: &mut StageFront, now: Instant) {
        for x in 1..=3 {
            front.mouse(mouse(MouseEventKind::Moved, x, 1), now);
        }
    }

    #[test]
    fn every_mutating_act_reaches_its_confirm_sheet_by_tap_click_and_key() {
        let mut seen = std::collections::HashSet::new();
        for mut front in every_state() {
            // The Usage view has no acts of its own, so its dock offers all.
            front.drill(Subject::Source(Source::Usage));
            let now = Instant::now();
            for (k, a) in Act::all(&front.model).into_iter().enumerate() {
                if !confirmed(a) {
                    continue;
                }
                seen.insert(a);
                // Far enough apart that no two taps are one double tap.
                let at = now + Duration::from_secs(k as u64 * 3);
                for way in ["tap", "click", "key"] {
                    match way {
                        "key" => press(&mut front, KeyCode::Char(a.key())),
                        _ => {
                            let target = dock_button(&mut front, a);
                            let at = if way == "tap" {
                                at
                            } else {
                                hover(&mut front, at + Duration::from_secs(1));
                                at + Duration::from_secs(1)
                            };
                            click(&mut front, target, at);
                        }
                    }
                    assert_eq!(confirming(&front), Some(a), "{} by {way}", a.label());
                    // The sheet's title and "goes to" line are drawn from
                    // the act alone: what holds is the overlay and its button.
                    render(&mut front, 200, 62);
                    assert_eq!(confirming(&front), Some(a), "{} drawn", a.label());
                    assert!(["growlightd", "keeperd"].contains(&a.daemon()));
                    zone(&front, Target::Confirm);
                    press(&mut front, KeyCode::Esc);
                    assert!(front.overlay.is_none());
                }
            }
        }
        assert_eq!(seen.len(), CONFIRMED, "{seen:?}");
    }

    #[test]
    fn the_keys_of_the_acts_offered_together_are_distinct() {
        let taken = [
            'q', 's', 'x', 'p', 'o', 'f', 'h', 'j', 'k', 'l', 'n', ':', '?',
        ];
        for front in every_state() {
            let keys: Vec<char> = Act::all(&front.model).iter().map(|a| a.key()).collect();
            let distinct: std::collections::HashSet<_> = keys.iter().collect();
            assert_eq!(distinct.len(), keys.len(), "{keys:?}");
            assert!(keys.iter().all(|k| !taken.contains(k)), "{keys:?}");
        }
    }

    #[test]
    fn a_chord_is_not_its_letter() {
        let mut front = with_fleet("unlocked", true, false);
        for m in [KeyModifiers::CONTROL, KeyModifiers::ALT] {
            front.key(KeyEvent::new(KeyCode::Char('c'), m));
            front.key(KeyEvent::new(KeyCode::Char('q'), m));
        }
        assert!(front.overlay.is_none());
        assert!(!front.should_quit);
    }

    #[test]
    fn esc_the_scrim_and_cancel_close_without_dispatch_or_popping() {
        let mut front = with_fleet("unlocked", true, false);
        front.drill(Subject::Source(Source::Keeperd));
        let now = Instant::now();
        let ways: [Way; 4] = [
            &|f, _| press(f, KeyCode::Esc),
            &|f, _| press(f, KeyCode::Char('n')),
            // Above the sheet is the scrim.
            &|f, at| click(f, (5, 40), at),
            &|f, at| {
                render(f, 200, 62);
                let cancel = zone(f, Target::Cancel);
                click(f, cancel, at);
            },
        ];
        for (k, way) in ways.into_iter().enumerate() {
            press(&mut front, KeyCode::Char('c'));
            render(&mut front, 200, 62);
            way(&mut front, now + Duration::from_secs(k as u64));
            assert!(front.overlay.is_none(), "way {k}");
            assert_eq!(front.back.len(), 1, "way {k} popped the stage");
            assert!(!front.toast.msg.contains("stubbed"), "way {k} dispatched");
        }
    }

    #[test]
    fn a_confirmed_act_sends_nothing() {
        let (mut ipc, _replies, sent) = IpcClient::detached_logged();
        let mut seen = std::collections::HashSet::new();
        for mut front in every_state() {
            for a in Act::all(&front.model) {
                if !confirmed(a) {
                    continue;
                }
                seen.insert(a);
                press(&mut front, KeyCode::Char(a.key()));
                press(&mut front, KeyCode::Enter);
                assert!(front.overlay.is_none());
                assert!(
                    front.toast.msg.starts_with(a.label()),
                    "{}",
                    front.toast.msg
                );
                front.toast.msg.clear();

                press(&mut front, KeyCode::Char(a.key()));
                render(&mut front, 200, 62);
                let button = format!("{} {}", a.glyph(), a.label());
                let ok = zone(&front, Target::Confirm);
                click(&mut front, ok, Instant::now());
                assert!(front.overlay.is_none(), "{button} confirms");
                assert!(
                    front.toast.msg.starts_with(a.label()),
                    "{}",
                    front.toast.msg
                );
                front.send_requests(&mut ipc);
                assert_eq!(sent.take(), Vec::<String>::new(), "{}", a.label());
            }
        }
        assert_eq!(seen.len(), CONFIRMED);
    }

    #[test]
    fn refresh_sends_exactly_one_status() {
        let (mut ipc, _replies, sent) = IpcClient::detached_logged();
        let mut front = with_fleet("unlocked", true, false);
        let now = Instant::now();

        // A double tap is one request.
        let at = dock_button(&mut front, Act::Refresh);
        click(&mut front, at, now);
        click(&mut front, at, now + Duration::from_millis(100));
        front.send_requests(&mut ipc);
        front.send_requests(&mut ipc);
        assert_eq!(sent.take(), ["status"]);

        press(&mut front, KeyCode::Char('r'));
        front.send_requests(&mut ipc);
        assert_eq!(sent.take(), ["status"]);
        assert!(front.overlay.is_none(), "refresh asks no confirmation");
    }

    #[test]
    fn a_second_tap_on_the_dock_neither_confirms_nor_cancels_the_wrong_thing() {
        let mut front = with_fleet("unlocked", true, false);
        let now = Instant::now();
        let at = dock_button(&mut front, Act::Disarm);
        click(&mut front, at, now);
        render(&mut front, 200, 62);
        click(&mut front, at, now + Duration::from_millis(100));
        assert_eq!(confirming(&front), Some(Act::Disarm), "a double tap");
        // Later, the sheet's margin covers the button that raised it.
        click(&mut front, at, now + Duration::from_secs(2));
        assert_eq!(confirming(&front), Some(Act::Disarm), "a slow second tap");
        assert!(!front.toast.msg.contains("stubbed"));

        // The tap that closes a sheet is spent too: nothing under it acts.
        render(&mut front, 200, 62);
        let quit_side = (5, zone(&front, Target::Cancel).1);
        click(&mut front, quit_side, now + Duration::from_secs(4));
        assert!(front.overlay.is_none());
        render(&mut front, 200, 62);
        click(&mut front, quit_side, now + Duration::from_millis(4100));
        assert!(front.back.is_empty() && front.picked.is_none());
    }

    #[test]
    fn the_dock_acts_on_what_is_in_focus() {
        let mut front = with_fleet("unlocked", true, false);
        let dock = |f: &mut StageFront| render(f, 200, 62)[58..61].join("\n");
        assert!(dock(&mut front).contains("pause fleet"));

        select_card(&mut front, Source::Keeperd);
        let text = dock(&mut front);
        assert!(
            text.contains("cycle daemon") && text.contains("lock garden"),
            "{text}"
        );
        assert!(!text.contains("pause fleet"), "{text}");
    }

    #[test]
    fn the_palette_opens_by_tap_click_and_key_and_runs_what_is_typed_or_tapped() {
        let mut front = with_fleet("unlocked", true, false);
        let now = Instant::now();
        render(&mut front, 200, 62);
        let more = zone(&front, Target::Menu);
        click(&mut front, more, now);
        assert!(matches!(front.overlay, Some(Overlay::Palette(_))));
        // A row.
        render(&mut front, 200, 62);
        let row = palette_row(&front, Command::Act(Act::Disarm));
        click(&mut front, row, now + Duration::from_secs(1));
        assert_eq!(confirming(&front), Some(Act::Disarm));
        press(&mut front, KeyCode::Esc);

        hover(&mut front, now + Duration::from_secs(2));
        render(&mut front, 200, 62);
        let more = zone(&front, Target::Menu);
        click(&mut front, more, now + Duration::from_secs(2));
        assert!(matches!(front.overlay, Some(Overlay::Palette(_))));
        press(&mut front, KeyCode::Esc);
        assert!(front.overlay.is_none());

        // Typed: `q` and `j` are letters here, not commands.
        press(&mut front, KeyCode::Char(':'));
        for c in "qj".chars() {
            press(&mut front, KeyCode::Char(c));
        }
        find(&render(&mut front, 200, 62), "nothing matches");
        assert!(!front.should_quit);
        press(&mut front, KeyCode::Backspace);
        press(&mut front, KeyCode::Backspace);
        for c in "open keeperd".chars() {
            press(&mut front, KeyCode::Char(c));
        }
        press(&mut front, KeyCode::Enter);
        assert!(front.overlay.is_none());
        assert_eq!(raised(&front), Some(source(Source::Keeperd)));
    }

    #[test]
    fn the_palette_list_scrolls_by_finger_wheel_and_keys() {
        let mut front = with_fleet("unlocked", true, false);
        let now = Instant::now();
        press(&mut front, KeyCode::Char(':'));
        // Touch rows again after the keys.
        front.rec.modality = Modality::Touch;
        let first = |f: &mut StageFront| {
            f.rec.modality = Modality::Touch;
            render(f, 100, 40)
        };
        first(&mut front);
        let pause = palette_row(&front, Command::Act(Act::Pause));
        slide(&mut front, (pause.0 + 9, pause.1), (pause.0, pause.1), now);
        assert!(front.overlay.is_some(), "a slide on the rows scrolls");
        assert!(!first(&mut front).join("").contains("‖ pause fleet  "));

        let (x, y) = (pause.1 as u16, pause.0 as u16);
        for _ in 0..3 {
            front.mouse(mouse(MouseEventKind::ScrollUp, x, y), now);
        }
        find(&first(&mut front), "pause fleet");

        for _ in 0..40 {
            press(&mut front, KeyCode::Down);
        }
        find(&render(&mut front, 100, 40), "quit");

        // A swipe down from the handle closes it.
        first(&mut front);
        let grab = front.hits.rect_of(|h| h.t == Target::Handle).unwrap();
        let handle = (usize::from(grab.y) + 1, usize::from(grab.width / 2));
        slide(&mut front, handle, (handle.0 + 8, handle.1), now);
        assert!(front.overlay.is_none());
    }

    #[test]
    fn help_opens_by_key_and_from_the_palette_and_any_input_closes_it() {
        let mut front = StageFront::new();
        press(&mut front, KeyCode::Char('?'));
        render(&mut front, 100, 40);
        assert!(matches!(front.overlay, Some(Overlay::Help)), "a drawn help");
        press(&mut front, KeyCode::Esc);
        assert!(front.overlay.is_none());

        let now = Instant::now();
        render(&mut front, 100, 40);
        let more = zone(&front, Target::Menu);
        click(&mut front, more, now);
        press(&mut front, KeyCode::Char('h'));
        press(&mut front, KeyCode::Char('e'));
        press(&mut front, KeyCode::Char('l'));
        press(&mut front, KeyCode::Char('p'));
        press(&mut front, KeyCode::Enter);
        assert!(matches!(front.overlay, Some(Overlay::Help)));
        render(&mut front, 100, 40);
        click(&mut front, (2, 2), now + Duration::from_secs(1));
        assert!(front.overlay.is_none());
    }

    /// Draw each overlay at every width and height given, in both modalities.
    fn overlay_sweep(widths: &[u16], heights: impl Iterator<Item = u16> + Clone) {
        let states = [
            Overlay::Help,
            Overlay::Confirm(Act::Disarm),
            Overlay::Palette(Palette::new(Subject::Overview)),
        ];
        let mut front = alerting();
        for overlay in states {
            front.overlay = Some(overlay);
            for &w in widths {
                for h in heights.clone() {
                    for touch in [Modality::Touch, Modality::Keys] {
                        front.rec.modality = touch;
                        render(&mut front, w, h);
                    }
                }
            }
        }
        render(&mut front, 19, 5);
        assert!(
            front.overlay.is_none(),
            "an unseen sheet cannot be confirmed"
        );
    }

    #[test]
    fn every_overlay_draws_at_any_size() {
        // The smallest size, either side of the overlays' own breakpoints
        // (`MARGINED` 12, `CONFIRM_H` 13, `SHELF_FITS` 20) and a few between.
        let heights = [6, 7, 11, 12, 13, 14, 19, 20, 21, 30, 40];
        overlay_sweep(&[20, 21, 40, 60, 110, 250], heights.into_iter());
    }

    #[test]
    #[ignore = "1 260 overlay draws; the sampled test covers each breakpoint"]
    fn every_overlay_draws_at_every_height() {
        overlay_sweep(&[20, 21, 40, 60, 110, 250], 6..=40);
    }

    fn bus(number: u32, from: &str, kind: &str, body: &str) -> ClientEvent {
        ClientEvent::Event(softfig_protocol_growlightd::Event::bus_message_numbered(
            number, from, "@human", kind, body,
        ))
    }

    /// One subject-less message and one alert from the member `fx`.
    fn with_messages() -> StageFront {
        let mut front = healthy();
        front.apply_fleet(100, &bus(1, "@sched", "info", "window closed"));
        front.apply_fleet(100, &bus(2, "@fx", "alert", "gate is red"));
        front
    }

    /// The bell's cell on the rail.
    fn bell(rows: &[String]) -> (usize, usize) {
        find(rows, "\u{f0f3}")
    }

    #[test]
    fn the_badge_counts_and_colours_what_is_unread() {
        let mut front = healthy();
        let rows = render(&mut front, W, H);
        let (y, x) = bell(&rows);
        assert_eq!(front.model.unread(), 0);
        front.apply_fleet(100, &bus(1, "@sched", "info", "one"));
        front.apply_fleet(100, &bus(2, "@sched", "info", "two"));
        // A replayed frame is not a new message.
        front.apply_fleet(100, &bus(2, "@sched", "info", "two"));
        assert_eq!(front.model.unread_max_level(), Level::Info);
        let rows = render(&mut front, W, H);
        assert!(rows[y].chars().skip(x).collect::<String>().contains(" 2 "));
        front.apply_fleet(100, &bus(3, "@fx", "alert", "three"));
        assert_eq!(front.model.unread_max_level(), Level::Crit);
        let rows = render(&mut front, W, H);
        assert!(rows[y].chars().skip(x).collect::<String>().contains(" 3 "));
    }

    #[test]
    fn opening_the_bell_marks_all_read_and_keeps_the_new_ones_marked() {
        let now = Instant::now();
        let mut front = with_messages();
        settle(&mut front, W, H);
        let at = zone(&front, Target::Ui(UiCmd::Notifs));
        click(&mut front, at, now);
        assert_eq!(raised(&front), Some(Subject::Notifs));
        assert_eq!(front.model.unread(), 0);
        settle(&mut front, W, H);
        // Newest first, both new; the one with nowhere to go shows its text.
        let b = blocks(&front, Subject::Notifs);
        let rows: Vec<_> = b
            .iter()
            .filter_map(|k| match k {
                Kind::Row {
                    to, title, note, ..
                } => Some((*to, title.as_str(), note.starts_with("new · "))),
                _ => None,
            })
            .collect();
        let fx = Subject::Agent(front.model.intern("fx"));
        let want = [
            (Some(fx), "@fx → @human: alert", true),
            (None, "@sched → @human: info", true),
        ];
        assert_eq!(rows, want);
        assert!(says(&b, "window closed"), "{b:#?}");
        let stage = Target::Ui(UiCmd::Stage);
        let staged = front.hits.rect_of(|h| h.t == stage);
        assert!(staged.is_none(), "not stageable");
        press(&mut front, KeyCode::Esc);
        assert_eq!(raised(&front), None);
        settle(&mut front, W, H);
        press(&mut front, KeyCode::Char('n'));
        let rows = settle(&mut front, W, H);
        find(&rows, "@sched → @human: info");
        assert!(!rows.iter().any(|r| r.contains("new · ")));
    }

    #[test]
    fn a_notification_about_something_drills_and_one_about_nothing_does_not() {
        let now = Instant::now();
        let mut front = with_messages();
        settle(&mut front, W, H);
        // Opened by finger, so the rows are the touch layout's from the start.
        let rows = settle(&mut front, W, H);
        click(&mut front, bell(&rows), now);
        let rows = settle(&mut front, W, H);
        // The subject-less one is not a row: two taps on it go nowhere.
        let at = find(&rows, "@sched → @human: info");
        let first = now + Duration::from_secs(1);
        click(&mut front, at, first);
        render(&mut front, W, H);
        click(&mut front, at, first + Duration::from_millis(100));
        assert_eq!(depth(&front), 1);
        // The member's drills to the member, and back is one level each.
        settle(&mut front, W, H);
        let fx = Subject::Agent(front.model.intern("fx"));
        let at = top_zone(&front, Target::Open(fx));
        let later = now + Duration::from_secs(2);
        click(&mut front, at, later);
        render(&mut front, W, H);
        click(&mut front, at, later + Duration::from_millis(100));
        assert_eq!(depth(&front), 2);
        assert!(matches!(raised(&front), Some(Subject::Agent(_))));
        settle(&mut front, W, H);
        press(&mut front, KeyCode::Esc);
        assert_eq!(raised(&front), Some(Subject::Notifs));
        settle(&mut front, W, H);
        press(&mut front, KeyCode::Esc);
        assert_eq!(raised(&front), None);
    }

    #[test]
    fn a_failed_status_is_a_notification_and_the_list_is_never_a_tile() {
        let mut front = healthy();
        front.apply_reply(
            100,
            Reply {
                id: 2,
                tag: Tag::Status,
                result: Err((softfig_protocol_keeperd::ErrorKind::Io, "boom".into())),
            },
        );
        assert_eq!(front.model.unread_max_level(), Level::Warn);
        press(&mut front, KeyCode::Char('n'));
        settle(&mut front, W, H);
        assert_eq!(raised(&front), Some(Subject::Notifs));
        let b = blocks(&front, Subject::Notifs);
        let failed = |k: &Kind| matches!(k, Kind::Row { title, .. } if title == "status failed");
        assert!(b.iter().any(failed), "{b:#?}");
        // Neither onto the stage nor onto the watch list.
        press(&mut front, KeyCode::Char('o'));
        assert_eq!(raised(&front), Some(Subject::Notifs));
        assert_eq!(front.pane.subject, Subject::Overview);
        front.watch_subject(Subject::Notifs);
        assert!(!front.watch.holds(Subject::Notifs));
    }

    // ─── preferences ────────────────────────────────────────────────

    /// A preferences file of this test's own, removed when it ends.
    struct PrefsFile(PathBuf);

    impl PrefsFile {
        fn new(tag: &str) -> Self {
            let pid = std::process::id();
            let p = std::env::temp_dir().join(format!("softfig-stage-{tag}-{pid}.json"));
            let _ = std::fs::remove_file(&p);
            Self(p)
        }

        /// A front that starts on what the file holds.
        fn front(&self) -> StageFront {
            StageFront::new().with_prefs_path(self.0.clone())
        }

        fn saved(&self) -> StagePrefs {
            prefs::load_from(&self.0).stage
        }
    }

    impl Drop for PrefsFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    /// Run the palette command that `query` narrows to.
    fn command(front: &mut StageFront, query: &str) {
        press(front, KeyCode::Char(':'));
        for c in query.chars() {
            press(front, KeyCode::Char(c));
        }
        press(front, KeyCode::Enter);
    }

    #[test]
    fn the_theme_and_density_picked_come_back() {
        let file = PrefsFile::new("theme");
        let mut front = file.front();
        command(&mut front, "cycle theme");
        command(&mut front, "density");
        assert_eq!((front.th.name, front.dense), ("tokyo", Some(true)));

        let mut again = file.front();
        assert_eq!((again.th.name, again.dense), ("tokyo", Some(true)));
        command(&mut again, "density");
        command(&mut again, "density");
        assert_eq!(file.saved().dense, None, "compact, roomy, then auto again");
    }

    #[test]
    fn the_density_picked_beats_the_input_in_use() {
        let mut front = shelved();
        assert_eq!(front.modality(), Modality::Touch);
        let auto = settle(&mut front, 120, 40);
        front.dense = Some(true);
        assert!(!front.finger());
        assert_ne!(settle(&mut front, 120, 40), auto);
        front.dense = Some(false);
        press(&mut front, KeyCode::Char('j'));
        assert!(front.finger(), "keys, but the person asked for roomy");
    }

    #[test]
    fn pins_habits_and_the_seen_mark_come_back() {
        let file = PrefsFile::new("pins");
        let fleet = source(Source::Fleet);
        let usage = source(Source::Usage);
        let mut front = file.front();
        front.watch_subject(usage);
        front.watch_subject(fleet);
        press(&mut front, KeyCode::Tab);
        front.watch.select(usage);
        press(&mut front, KeyCode::Char('p'));
        front.watch.select(fleet);
        press(&mut front, KeyCode::Char('p'));
        press(&mut front, KeyCode::Enter);
        front.apply_fleet(5, &bus(6, "growlightd", "alert", "hot"));
        press(&mut front, KeyCode::Char('n'));
        let saved = file.saved();
        assert_eq!(saved.pins, ["source:usage", "source:fleet"]);
        assert_eq!(saved.seen, 6);
        assert_eq!(saved.habits.get("source:fleet"), Some(&2));

        let mut again = file.front();
        assert_eq!(again.model.habits.pins, [usage, fleet]);
        assert_eq!(again.watch.order(&again.model, 9), [usage, fleet]);
        assert!(!again.watch.active);
        assert_eq!(again.model.habits.opens.get(&fleet), Some(&2));
        // The bus replays: what was read stays read.
        again.apply_fleet(9, &bus(6, "growlightd", "alert", "hot"));
        again.apply_fleet(9, &bus(7, "growlightd", "alert", "hot"));
        assert_eq!(again.model.unread(), 1);
    }

    #[test]
    fn a_subject_this_build_cannot_name_is_dropped() {
        let file = PrefsFile::new("gone");
        let stale = [
            "metric:gone.away",
            "source:fleet",
            "nonsense",
            "overview",
            "source:fleet",
            "agent:gone",
        ];
        prefs::update_at(&file.0, |p| {
            p.stage.pins = stale.map(String::from).to_vec();
            p.stage.habits.insert("metric:gone.away".into(), 4);
            p.stage.theme = Some("sepia".into());
        });
        let mut front = file.front();
        assert_eq!(front.th.name, "crimson", "an unknown theme is the default");
        assert_eq!(front.watch.len(), 2, "fleet, and a member that may return");
        assert!(front.model.habits.opens.is_empty());
        // Loading alone writes nothing; the next change drops them.
        assert_eq!(file.saved().pins.len(), stale.len());
        settle(&mut front, 120, 40);
        command(&mut front, "cycle theme");
        assert_eq!(file.saved().pins, ["source:fleet", "agent:gone"]);
        assert!(file.saved().habits.is_empty());
    }

    #[test]
    fn input_that_changes_no_preference_writes_no_file() {
        let file = PrefsFile::new("quiet");
        let mut front = file.front();
        render(&mut front, 120, 40);
        press(&mut front, KeyCode::Char('j'));
        press(&mut front, KeyCode::Esc);
        assert!(!file.0.exists());
    }

    // ─── unlock ─────────────────────────────────────────────────────

    /// Holds keys that mean something anywhere else.
    const PASS: &str = "q:n?u xq";

    fn form(front: &StageFront) -> Option<&Unlock> {
        match &front.overlay {
            Some(Overlay::Unlock(u)) => Some(u),
            _ => None,
        }
    }

    fn type_in(front: &mut StageFront, text: &str) {
        for c in text.chars() {
            press(front, KeyCode::Char(c));
        }
    }

    /// A locked front with the form up and `PASS` typed.
    fn filled() -> StageFront {
        let mut front = with_fleet("locked", true, false);
        press(&mut front, KeyCode::Char('u'));
        type_in(&mut front, PASS);
        front
    }

    fn unlock_reply(result: Result<Value, (ErrorKind, String)>) -> Reply {
        Reply {
            id: 1,
            tag: Tag::Unlock,
            result,
        }
    }

    fn refused() -> Reply {
        unlock_reply(Err((ErrorKind::Io, "wrong passphrase".into())))
    }

    /// The form's passphrase field. It has no zone of its own (a tap on it
    /// only has to not close the form), so it is found by its text.
    fn form_field(front: &mut StageFront) -> (usize, usize) {
        let rows = render(front, 200, 62);
        find(&rows[..rows.len() - 1], "passphrase ")
    }

    #[test]
    fn unlock_opens_the_form_by_tap_click_key_and_palette() {
        let mut front = with_fleet("locked", true, false);
        let now = Instant::now();
        let at = dock_button(&mut front, Act::Unlock);
        click(&mut front, at, now);
        assert!(form(&front).is_some(), "tap");
        press(&mut front, KeyCode::Esc);

        let later = now + Duration::from_secs(5);
        let at = dock_button(&mut front, Act::Unlock);
        hover(&mut front, later);
        click(&mut front, at, later);
        assert!(form(&front).is_some(), "click");
        press(&mut front, KeyCode::Esc);

        press(&mut front, KeyCode::Char('u'));
        assert!(form(&front).is_some(), "key");
        press(&mut front, KeyCode::Esc);

        command(&mut front, "unlock garden");
        assert!(form(&front).is_some(), "palette");
    }

    #[test]
    fn a_small_locked_garden_reaches_unlock_from_needs_you() {
        let (w, h) = (36, 30);
        let mut front = with_fleet("locked", true, false);
        let now = Instant::now();
        render(&mut front, w, h);
        let row = zone(&front, Target::Open(source(Source::Keeperd)));
        click(&mut front, row, now);
        render(&mut front, w, h);
        click(&mut front, row, now + Duration::from_secs(2));
        let rows = settle(&mut front, w, h);
        let at = top_act(&front, Act::Unlock);
        click(&mut front, at, now + Duration::from_secs(4));
        assert!(form(&front).is_some(), "{}", rows.join("\n"));
    }

    #[test]
    fn typing_is_masked_and_every_printable_key_goes_to_the_field() {
        let mut front = filled();
        assert!(!front.should_quit);
        assert_eq!(form(&front).unwrap().typed(), PASS);
        let rows = render(&mut front, 200, 62);
        find(&rows, &format!("passphrase {}▏", "*".repeat(PASS.len())));
        assert!(!rows.join("\n").contains(PASS));
        assert!(!format!("{:?}", front.overlay).contains(PASS));
        press(&mut front, KeyCode::Backspace);
        assert_eq!(form(&front).unwrap().typed(), &PASS[..PASS.len() - 1]);
        for m in [KeyModifiers::CONTROL, KeyModifiers::ALT] {
            front.key(KeyEvent::new(KeyCode::Char('z'), m));
        }
        assert_eq!(form(&front).unwrap().typed(), &PASS[..PASS.len() - 1]);
    }

    #[test]
    fn enter_sends_one_unlock_and_nothing_while_it_is_pending() {
        let (mut ipc, _replies, sent) = IpcClient::detached_logged();
        let mut front = filled();
        press(&mut front, KeyCode::Enter);
        front.send_requests(&mut ipc);
        let want = ("unlock".to_string(), json!({ "passphrase": PASS }));
        assert_eq!(sent.take_args(), [want]);
        assert_eq!(form(&front).unwrap().typed(), "", "cleared on send");

        type_in(&mut front, "more");
        press(&mut front, KeyCode::Enter);
        front.send_requests(&mut ipc);
        render(&mut front, 200, 62);
        assert!(form(&front).unwrap().pending(), "the form shows unlocking…");

        // Nor from a form closed and opened again.
        press(&mut front, KeyCode::Esc);
        press(&mut front, KeyCode::Char('u'));
        type_in(&mut front, "again");
        press(&mut front, KeyCode::Enter);
        front.send_requests(&mut ipc);
        assert_eq!(sent.take(), Vec::<String>::new());
    }

    #[test]
    fn closing_the_form_sends_nothing_and_drops_what_was_typed() {
        let (mut ipc, _replies, sent) = IpcClient::detached_logged();
        let ways: [Way; 4] = [
            &|f, _| press(f, KeyCode::Esc),
            // Above the sheet is the scrim.
            &|f, at| click(f, (5, 40), at),
            &|f, at| {
                render(f, 200, 62);
                let cancel = zone(f, Target::Cancel);
                click(f, cancel, at);
            },
            &|f, at| {
                render(f, 200, 62);
                let from = top_zone(f, Target::Handle);
                slide(f, from, (from.0 + 12, from.1), at);
            },
        ];
        for (k, way) in ways.into_iter().enumerate() {
            let mut front = filled();
            front.drill(Subject::Source(Source::Keeperd));
            render(&mut front, 200, 62);
            way(&mut front, Instant::now() + Duration::from_secs(k as u64));
            assert!(front.overlay.is_none(), "way {k}");
            assert_eq!(front.back.len(), 1, "way {k} popped the stage");
            press(&mut front, KeyCode::Char('u'));
            assert_eq!(form(&front).unwrap().typed(), "", "way {k}");
            front.send_requests(&mut ipc);
            assert_eq!(sent.take(), Vec::<String>::new(), "way {k}");
        }
    }

    #[test]
    fn the_field_keeps_the_form_and_the_buttons_are_a_finger_tall() {
        let (mut ipc, _replies, sent) = IpcClient::detached_logged();
        let mut front = with_fleet("locked", true, false);
        let now = Instant::now();
        let at = dock_button(&mut front, Act::Unlock);
        click(&mut front, at, now);
        let field = form_field(&mut front);
        click(&mut front, field, now + Duration::from_secs(2));
        assert!(form(&front).is_some());

        for t in [Target::Cancel, Target::Confirm] {
            assert_eq!(front.hits.rect_of(|h| h.t == t).unwrap().height, 3);
        }
        let ok = front.hits.rect_of(|h| h.t == Target::Confirm).unwrap();
        let at = (usize::from(ok.y), usize::from(ok.x + ok.width / 2));
        click(&mut front, at, now + Duration::from_secs(4));
        front.send_requests(&mut ipc);
        assert_eq!(sent.take(), ["unlock"]);
    }

    #[test]
    fn a_refused_passphrase_keeps_the_form_for_another_try() {
        let (mut ipc, _replies, sent) = IpcClient::detached_logged();
        let mut front = filled();
        press(&mut front, KeyCode::Enter);
        front.send_requests(&mut ipc);
        front.apply_reply(101, refused());
        let u = form(&front).unwrap();
        assert_eq!(u.typed(), "");
        assert_eq!(u.error(), Some("wrong passphrase"));
        assert!(!u.pending(), "the field takes the next try");
        render(&mut front, 200, 62);

        type_in(&mut front, "second");
        press(&mut front, KeyCode::Enter);
        front.send_requests(&mut ipc);
        assert_eq!(sent.take(), ["unlock", "unlock"]);
    }

    #[test]
    fn an_unlock_closes_the_form_and_asks_keeperd_again() {
        let (mut ipc, _replies, sent) = IpcClient::detached_logged();
        let mut front = with_fleet("locked", true, false);
        front.open(Subject::Source(Source::Vault));
        front.send_requests(&mut ipc);
        sent.take();
        press(&mut front, KeyCode::Char('u'));
        type_in(&mut front, PASS);
        press(&mut front, KeyCode::Enter);
        front.send_requests(&mut ipc);
        sent.take();

        front.apply_reply(101, unlock_reply(Ok(json!({}))));
        assert!(front.overlay.is_none());
        assert_eq!(front.toast.msg, "garden unlocked");
        front.send_requests(&mut ipc);
        assert_eq!(sent.take(), ["status", "vault_list_sealed"]);
    }

    #[test]
    fn a_refusal_after_the_form_closed_is_a_toast() {
        let mut front = filled();
        press(&mut front, KeyCode::Enter);
        press(&mut front, KeyCode::Esc);
        front.apply_reply(101, refused());
        assert!(front.overlay.is_none());
        assert_eq!(front.toast.msg, "unlock failed: wrong passphrase");
    }
}
