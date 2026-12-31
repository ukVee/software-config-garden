//! The grammar, audited over the whole front: every kind of target answers to
//! touch, mouse and keys; no key works with Ctrl or Alt; and Esc takes back
//! exactly one level and sends nothing.

use std::collections::BTreeSet;

use super::*;
use crate::stage::state::UiCmd;

/// Every kind of target there is. A new variant does not compile until it is
/// named here, and the audit fails until a case covers it.
fn kind(t: Target<Subject>) -> &'static str {
    match t {
        Target::Open(_) => "row",
        Target::Range(_) => "range",
        Target::Act(_) => "act",
        Target::Pin(_) => "pin",
        Target::Source(_) => "pill",
        Target::Slot => "tile",
        Target::SlotClose => "tile close",
        Target::Pane => "pane",
        Target::Handle => "handle",
        Target::Scrim => "scrim",
        Target::Close => "close",
        Target::Back => "back",
        Target::Menu => "menu",
        Target::Cmd(_) => "command",
        Target::Confirm => "confirm",
        Target::Cancel => "cancel",
        Target::Dismiss => "backdrop",
        Target::Ui(UiCmd::Stage) => "to stage",
        Target::Ui(UiCmd::Watch) => "list button",
        Target::Ui(UiCmd::Notifs) => "bell",
        Target::Ui(UiCmd::Quit) => "quit",
    }
}

/// The arms of [`kind`].
const KINDS: usize = 21;

/// Everything an input can change, short of which row is selected: the ways
/// in differ in that and in nothing else.
fn state_of(f: &StageFront) -> String {
    let sheet = f
        .sheet_up()
        .map(|s| (s.depth(), s.top().subject, s.top().range, s.height()));
    let overlay = f.overlay.as_ref().map(|o| match o {
        Overlay::Confirm(a) => format!("confirm {a:?}"),
        Overlay::Unlock(u) => format!("unlock, {} typed", u.typed().len()),
        Overlay::Help => "help".into(),
        Overlay::Palette(_) => "palette".into(),
    });
    format!(
        "stage {:?} on {} below, range {}\nsheet {sheet:?}\nlist {:?}, pins {:?}, \
         has the keys {}\noverlay {overlay:?}\ntoast {:?}, theme {}, dense {:?}\n\
         refresh {}, unlock {:?}, quit {}",
        f.pane.subject,
        f.back.len(),
        f.pane.range,
        f.watch.order(&f.model, f.now),
        f.model.habits.pins,
        f.watch.active,
        f.toast.msg,
        f.th.name,
        f.dense,
        f.refresh,
        (f.passphrase.is_some(), f.unlocking),
        f.should_quit,
    )
}

/// One target and the three ways to it.
struct Case {
    name: String,
    size: (u16, u16),
    setup: Box<dyn Fn() -> StageFront>,
    zone: Box<dyn Fn(Target<Subject>) -> bool>,
    /// Two for what a double tap or double click does.
    taps: u64,
    keys: Box<dyn Fn(&mut StageFront)>,
}

fn case(
    name: impl Into<String>,
    setup: impl Fn() -> StageFront + 'static,
    zone: impl Fn(Target<Subject>) -> bool + 'static,
    keys: impl Fn(&mut StageFront) + 'static,
) -> Case {
    Case {
        name: name.into(),
        size: (W, H),
        setup: Box::new(setup),
        zone: Box::new(zone),
        taps: 1,
        keys: Box::new(keys),
    }
}

/// Run the animations out and draw what they end on. [`settle`] without the
/// frames in between, which the audit draws far too many states to afford.
fn still(front: &mut StageFront, w: u16, h: u16) {
    render(front, w, h);
    while front.step(1.0) {}
    render(front, w, h);
}

/// A cell, as (row, column), where a press lands on the zone.
fn spot(f: &StageFront, case: &Case) -> (usize, usize) {
    f.hits
        .zones()
        .filter(|(_, hit)| (case.zone)(hit.t))
        .flat_map(|(r, _)| r.positions())
        .find(|&p| f.hits.at(p.x, p.y).is_some_and(|hit| (case.zone)(hit.t)))
        .map(|p| (usize::from(p.y), usize::from(p.x)))
        .unwrap_or_else(|| panic!("{}: not drawn", case.name))
}

/// The kinds of target anywhere in the last frame, covered ones included.
fn drawn(f: &StageFront, into: &mut BTreeSet<&'static str>) {
    into.extend(f.hits.zones().map(|(_, hit)| kind(hit.t)));
}

/// Press the zone of `case`, by finger or by mouse, and report the outcome.
fn pointed(case: &Case, mouse_in_hand: bool) -> String {
    let (w, h) = case.size;
    let mut front = (case.setup)();
    let now = Instant::now();
    if mouse_in_hand {
        hover(&mut front, now);
    }
    for k in 0..case.taps {
        still(&mut front, w, h);
        let at = spot(&front, case);
        click(&mut front, at, now + Duration::from_millis(100 * k));
    }
    still(&mut front, w, h);
    state_of(&front)
}

/// A healthy front with keeperd on the watch list.
fn one_tile() -> StageFront {
    let mut front = healthy();
    front.watch_subject(source(Source::Keeperd));
    front.toast.msg.clear();
    front
}

/// A front with a sheet raised on each of `on` in turn.
fn sheeted(on: &[Source]) -> StageFront {
    let mut front = healthy();
    for s in on {
        front.open(source(*s));
    }
    front
}

fn pressed(c: KeyCode) -> impl Fn(&mut StageFront) {
    move |f| press(f, c)
}

fn letter(c: char) -> impl Fn(&mut StageFront) {
    pressed(KeyCode::Char(c))
}

/// Drive the watch list's one tile and give the keys back.
fn on_the_list(c: KeyCode) -> impl Fn(&mut StageFront) {
    move |f| {
        press(f, KeyCode::Tab);
        press(f, c);
        if f.watch.active {
            press(f, KeyCode::Esc);
        }
    }
}

fn confirming_disarm() -> StageFront {
    let mut front = with_fleet("unlocked", true, false);
    press(&mut front, KeyCode::Char('d'));
    front
}

fn cases() -> Vec<Case> {
    let keeperd = source(Source::Keeperd);
    let open_keeperd = |f: &mut StageFront| {
        select_card(f, Source::Keeperd);
        press(f, KeyCode::Enter);
    };
    let mut v = vec![
        Case {
            taps: 2,
            ..case(
                "a card",
                healthy,
                move |t| t == Target::Open(keeperd),
                open_keeperd,
            )
        },
        case(
            "a rail pill",
            healthy,
            |t| t == Target::Source(Source::Keeperd),
            open_keeperd,
        ),
        case(
            "a chart range",
            || sheeted(&[Source::Fleet]),
            |t| t == Target::Range(2),
            letter('3'),
        ),
        case(
            "a tile's star",
            one_tile,
            |t| matches!(t, Target::Pin(_)),
            on_the_list(KeyCode::Char('p')),
        ),
        case(
            "a tile's close",
            one_tile,
            |t| t == Target::SlotClose,
            on_the_list(KeyCode::Char('x')),
        ),
        Case {
            taps: 2,
            ..case(
                "a tile",
                one_tile,
                |t| t == Target::Slot,
                on_the_list(KeyCode::Enter),
            )
        },
        case(
            "a sheet's close",
            || sheeted(&[Source::Keeperd]),
            |t| t == Target::Close,
            pressed(KeyCode::Esc),
        ),
        case(
            "the scrim",
            || sheeted(&[Source::Keeperd]),
            |t| t == Target::Scrim,
            pressed(KeyCode::Esc),
        ),
        case(
            "back in a sheet",
            || sheeted(&[Source::Keeperd, Source::Vault]),
            |t| t == Target::Back,
            pressed(KeyCode::Esc),
        ),
        case(
            "back on the stage",
            || {
                let mut front = healthy();
                front.drill(Subject::Source(Source::Keeperd));
                front
            },
            |t| t == Target::Back,
            pressed(KeyCode::Esc),
        ),
        Case {
            taps: 2,
            ..case(
                "the handle",
                || sheeted(&[Source::Keeperd]),
                |t| t == Target::Handle,
                letter('f'),
            )
        },
        case(
            "to stage",
            || sheeted(&[Source::Keeperd]),
            |t| t == Target::Ui(UiCmd::Stage),
            letter('o'),
        ),
        case(
            "the bell",
            healthy,
            |t| t == Target::Ui(UiCmd::Notifs),
            letter('n'),
        ),
        Case {
            size: (59, 30),
            ..case(
                "the list button",
                one_tile,
                |t| t == Target::Ui(UiCmd::Watch),
                pressed(KeyCode::Tab),
            )
        },
        case(
            "quit",
            healthy,
            |t| t == Target::Ui(UiCmd::Quit),
            letter('q'),
        ),
        case("more", healthy, |t| t == Target::Menu, letter(':')),
        case(
            "a palette row",
            || {
                let mut front = healthy();
                press(&mut front, KeyCode::Char(':'));
                front
            },
            |t| t == Target::Cmd(0),
            pressed(KeyCode::Enter),
        ),
        case(
            "confirm",
            confirming_disarm,
            |t| t == Target::Confirm,
            pressed(KeyCode::Enter),
        ),
        case(
            "cancel",
            confirming_disarm,
            |t| t == Target::Cancel,
            pressed(KeyCode::Esc),
        ),
        case(
            "the unlock button",
            filled,
            |t| t == Target::Confirm,
            pressed(KeyCode::Enter),
        ),
        case(
            "the help backdrop",
            || {
                let mut front = healthy();
                press(&mut front, KeyCode::Char('?'));
                front
            },
            |t| t == Target::Dismiss,
            pressed(KeyCode::Esc),
        ),
    ];
    // Every act each state offers. The usage view has none of its own, so its
    // dock offers them all.
    for k in 0..every_state().len() {
        let state = move || {
            let mut front = every_state().into_iter().nth(k).unwrap();
            front.drill(Subject::Source(Source::Usage));
            front
        };
        for a in Act::all(&state().model) {
            v.push(case(
                format!("{} (state {k})", a.label()),
                state,
                move |t| t == Target::Act(a),
                letter(a.key()),
            ));
        }
    }
    v
}

#[test]
fn every_target_has_a_touch_hit_a_mouse_path_and_a_key() {
    let mut seen = BTreeSet::new();
    let mut covered = BTreeSet::new();
    for case in cases() {
        let (w, h) = case.size;
        let mut front = (case.setup)();
        still(&mut front, w, h);
        let before = state_of(&front);
        drawn(&front, &mut seen);
        let (y, x) = spot(&front, &case);
        covered.insert(kind(front.hits.at(x as u16, y as u16).unwrap().t));

        let touched = pointed(&case, false);
        assert_ne!(touched, before, "{}: a tap did nothing", case.name);
        assert_eq!(pointed(&case, true), touched, "{}: by mouse", case.name);
        (case.keys)(&mut front);
        still(&mut front, w, h);
        assert_eq!(state_of(&front), touched, "{}: by key", case.name);
    }

    // The pane is not pressed, it is scrolled.
    let (w, h) = (100, 20);
    let ways: [(&str, Scroll); 3] = [
        ("finger", &|f, (y, x)| {
            slide(f, (y, x), (y - 4, x), Instant::now())
        }),
        ("mouse", &|f, (y, x)| {
            let ev = mouse(MouseEventKind::ScrollDown, x as u16, y as u16);
            f.mouse(ev, Instant::now());
        }),
        ("key", &|f, _| press(f, KeyCode::PageDown)),
    ];
    for (name, way) in ways {
        let mut front = healthy();
        still(&mut front, w, h);
        drawn(&front, &mut seen);
        // Low in the frame, so that a finger has room to slide up.
        let at = (0..usize::from(h))
            .rev()
            .find(|&y| {
                // Slot 0 is the stage's pane; the shelf under it has its own.
                let hit = front.hits.at(4, y as u16);
                hit.is_some_and(|hit| hit.t == Target::Pane && hit.slot == 0)
            })
            .map(|y| (y, 4))
            .expect("a bare patch of the pane");
        way(&mut front, at);
        assert!(front.pane.scroll > 0, "the pane does not scroll by {name}");
    }
    covered.insert(kind(Target::Pane));

    assert_eq!(covered.len(), KINDS, "kinds with a case: {covered:?}");
    assert!(seen.is_subset(&covered), "drawn: {seen:?}");
}

type Scroll = &'static dyn Fn(&mut StageFront, (usize, usize));
type Setup = fn() -> StageFront;

/// Every key the front reads.
fn every_key() -> Vec<KeyCode> {
    let mut keys: Vec<KeyCode> = (' '..='~').map(KeyCode::Char).collect();
    keys.extend([
        KeyCode::Enter,
        KeyCode::Esc,
        KeyCode::Backspace,
        KeyCode::Tab,
        KeyCode::BackTab,
        KeyCode::Up,
        KeyCode::Down,
        KeyCode::Left,
        KeyCode::Right,
        KeyCode::PageUp,
        KeyCode::PageDown,
    ]);
    keys
}

#[test]
fn no_key_binding_takes_ctrl_or_alt() {
    let setups: [(&str, Setup); 7] = [
        ("the root", one_tile),
        ("a sheet", || sheeted(&[Source::Keeperd, Source::Vault])),
        ("the list", || {
            let mut front = one_tile();
            press(&mut front, KeyCode::Tab);
            front
        }),
        ("a confirm sheet", confirming_disarm),
        ("the unlock form", filled),
        ("help", || {
            let mut front = healthy();
            press(&mut front, KeyCode::Char('?'));
            front
        }),
        ("the palette", || {
            let mut front = healthy();
            press(&mut front, KeyCode::Char(':'));
            front
        }),
    ];
    let chords = [
        KeyModifiers::CONTROL,
        KeyModifiers::ALT,
        KeyModifiers::CONTROL | KeyModifiers::ALT,
    ];
    for (name, setup) in setups {
        let mut front = setup();
        still(&mut front, W, H);
        let before = state_of(&front);
        for code in every_key() {
            for mods in chords {
                front.key(KeyEvent::new(code, mods));
                let after = state_of(&front);
                assert_eq!(after, before, "{name}: {mods:?} {code:?}");
            }
        }
    }
}

/// What Esc can take back: an overlay, the list's hold on the keys, the
/// sheet's levels and the stage's.
fn levels(f: &StageFront) -> [usize; 4] {
    [
        usize::from(f.overlay.is_some()),
        usize::from(f.watch.active),
        f.sheet_up().map_or(0, |s| s.depth()),
        f.back.len(),
    ]
}

#[test]
fn esc_from_every_state_pops_exactly_one_level_and_dispatches_nothing() {
    let (mut ipc, _replies, sent) = IpcClient::detached_logged();
    let sheets = [Source::Keeperd, Source::Vault, Source::Net];
    let mut reached = BTreeSet::new();
    // Both layouts: a narrow sheet covers the list.
    for (w, h) in [(120, 40), (100, 40)] {
        for drilled in 0..3 {
            for raised in 0..=sheets.len() {
                for list in [false, true] {
                    for over in ["", "d", "u", "?", ":"] {
                        // Only a locked garden asks for the passphrase.
                        let state = if over == "u" { "locked" } else { "unlocked" };
                        let mut front = with_fleet(state, true, false);
                        front.watch_subject(source(Source::Usage));
                        for s in [Source::Growlightd, Source::Fleet].iter().take(drilled) {
                            front.drill(source(*s));
                        }
                        for s in sheets.iter().take(raised) {
                            front.open(source(*s));
                        }
                        front.toast.msg.clear();
                        render(&mut front, w, h);
                        if list {
                            press(&mut front, KeyCode::Tab);
                        }
                        for c in over.chars() {
                            press(&mut front, KeyCode::Char(c));
                        }
                        front.send_requests(&mut ipc);
                        sent.take();

                        let start = levels(&front);
                        reached.insert(start);
                        let at = format!("{w}x{h} {start:?} {over:?}");
                        let mut left = start;
                        // Outermost first: each Esc takes one from the first
                        // level that has any.
                        while let Some(i) = left.iter().position(|n| *n > 0) {
                            left[i] -= 1;
                            press(&mut front, KeyCode::Esc);
                            render(&mut front, w, h);
                            assert_eq!(levels(&front), left, "{at}");
                        }
                        let root = state_of(&front);
                        press(&mut front, KeyCode::Esc);
                        assert_eq!(state_of(&front), root, "{at}: Esc at the root");

                        front.send_requests(&mut ipc);
                        assert_eq!(sent.take(), Vec::<String>::new(), "{at}");
                        assert!(!front.toast.msg.contains("stubbed"), "{at}");
                        assert!(!front.should_quit, "{at}");
                    }
                }
            }
        }
    }
    // Every level was stacked on every other.
    assert!(reached.contains(&[1, 1, 3, 2]), "{reached:?}");
    assert!(reached.contains(&[0, 0, 0, 0]), "{reached:?}");
}
