//! The raw-mode (crossterm) incremental model picker (growlight-model-picker
//! slice 003). Replaces the old numbered `backend + model` menu: the candidate
//! list — [`model_sources::enumerate`] plus the caller's leading
//! `growlight-auto(…)` entry — is filtered live as the human types, and a
//! unique prefix match auto-selects with no Enter.
//!
//! The terminal loop ([`run`]) is deliberately thin: it owns raw-mode entry/exit
//! and the render + crossterm event loop. The decision logic lives in [`Picker`],
//! a pure state machine unit-tested without a terminal (the same split the
//! softfig-tui crate uses — logic in a testable module, the terminal lifecycle
//! in `main`).

use std::io::{self, Write};

use crossterm::cursor;
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{self, ClearType};

use crate::model_match::match_models;
use crate::model_sources::ModelCandidate;

/// One keypress's effect on the picker. Pure — no terminal I/O.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// The filter changed — redraw the list.
    Redraw,
    /// Select `matches[index]` and finish.
    Select(usize),
    /// The human cancelled (Ctrl-C).
    Abort,
    /// No visible change.
    Nothing,
}

/// The picker's incremental filter state: the candidate list (owned, cloned from
/// the caller's slice — the list is small), the typed prefix, and the last
/// [`match_models`] result. Pure — no terminal I/O.
pub struct Picker {
    candidates: Vec<ModelCandidate>,
    prefix: String,
    matches: Vec<ModelCandidate>,
    unique: bool,
    /// The highlighted row of `matches` — what Enter takes. Back to the top
    /// whenever the filter changes.
    selected: usize,
}

/// The candidate rows a frame renders. The list is small (claude + opencode +
/// router + custom is a couple of dozen); the cap only guards a pathological
/// source.
const MAX_ROWS: usize = 50;

impl Picker {
    /// A picker over `candidates` with an empty prefix (the full list).
    pub fn new(candidates: &[ModelCandidate]) -> Self {
        let mut picker = Picker {
            candidates: candidates.to_vec(),
            prefix: String::new(),
            matches: Vec::new(),
            unique: false,
            selected: 0,
        };
        picker.recompute();
        picker
    }

    fn recompute(&mut self) {
        let state = match_models(&self.candidates, &self.prefix);
        self.matches = state.matches;
        self.unique = state.unique;
        self.selected = 0;
    }

    /// The highlighted row of [`Picker::matches`].
    pub fn selected(&self) -> usize {
        self.selected
    }

    /// Highlight row `to`, staying on the rows a frame actually draws.
    fn highlight(&mut self, to: usize) -> Step {
        let last = self.matches.len().min(MAX_ROWS).saturating_sub(1);
        let to = to.min(last);
        if to == self.selected {
            return Step::Nothing;
        }
        self.selected = to;
        Step::Redraw
    }

    /// The typed prefix so far.
    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    /// The candidates matching the current prefix, in input order.
    pub fn matches(&self) -> &[ModelCandidate] {
        &self.matches
    }

    /// True exactly when one candidate remains (the auto-select signal). The
    /// terminal loop acts on this via [`Picker::step`]'s `Select`; the accessor
    /// serves the tests and any caller that wants to pre-check the signal.
    #[allow(dead_code)]
    pub fn unique(&self) -> bool {
        self.unique
    }

    /// Apply one keypress. Ctrl-C aborts regardless of the key code; a printable
    /// character narrows the filter (auto-selecting when it becomes unique);
    /// Backspace pops the last character; Escape clears the prefix; Up/Down move
    /// the highlight; Enter selects the highlighted match.
    pub fn step(&mut self, key: &KeyEvent) -> Step {
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            return Step::Abort;
        }
        match key.code {
            KeyCode::Char(c) => {
                self.prefix.push(c);
                self.recompute();
                // Auto-select only on a NON-empty prefix that uniquely matches —
                // the full (empty-prefix) list never self-selects.
                if self.unique && !self.prefix.is_empty() {
                    Step::Select(0)
                } else {
                    Step::Redraw
                }
            }
            KeyCode::Backspace => {
                if self.prefix.pop().is_some() {
                    self.recompute();
                    Step::Redraw
                } else {
                    Step::Nothing
                }
            }
            KeyCode::Esc => {
                if self.prefix.is_empty() {
                    Step::Nothing
                } else {
                    self.prefix.clear();
                    self.recompute();
                    Step::Redraw
                }
            }
            KeyCode::Enter => {
                if self.matches.is_empty() {
                    Step::Nothing
                } else {
                    Step::Select(self.selected)
                }
            }
            KeyCode::Up => self.highlight(self.selected.saturating_sub(1)),
            KeyCode::Down => self.highlight(self.selected + 1),
            _ => Step::Nothing,
        }
    }
}

/// Run the raw-mode picker over `candidates`. Returns the chosen candidate, or
/// `None` on cancel (Ctrl-C) or a read failure (a closed stdin is "give up",
/// never a launch failure). Owns raw-mode entry/exit.
pub fn run(candidates: &[ModelCandidate]) -> io::Result<Option<ModelCandidate>> {
    let mut picker = Picker::new(candidates);
    let mut stdout = io::stdout();
    terminal::enable_raw_mode()?;
    let _ = execute!(stdout, cursor::Hide);
    let result = run_loop(&mut picker, &mut stdout);
    // Restore the terminal however the loop ended.
    let _ = terminal::disable_raw_mode();
    let _ = execute!(stdout, cursor::Show);
    result
}

fn run_loop(picker: &mut Picker, stdout: &mut io::Stdout) -> io::Result<Option<ModelCandidate>> {
    loop {
        render(stdout, picker)?;
        match event::read() {
            Ok(Event::Key(key)) if key.kind == KeyEventKind::Press => match picker.step(&key) {
                Step::Select(i) => return Ok(Some(picker.matches()[i].clone())),
                Step::Abort => return Ok(None),
                Step::Redraw | Step::Nothing => {}
            },
            Ok(_) => {}
            // A read error (closed stdin, a lost terminal) is a cancel, never a
            // launch failure — the picker must never block or fail the launch.
            Err(_) => return Ok(None),
        }
    }
}

/// Draw one frame: the prompt line, the live prefix, and the filtered list with
/// the highlighted row marked.
///
/// Every line ends in `\r\n`, never `writeln!`'s bare `\n`: raw mode turns off
/// the terminal's newline translation, so a lone `\n` moves down without going
/// back to column 0 and the list stair-steps across the screen.
fn render(out: &mut impl Write, picker: &Picker) -> io::Result<()> {
    execute!(out, terminal::Clear(ClearType::All), cursor::MoveTo(0, 0),)?;
    write!(
        out,
        "model — type to narrow, ↑/↓ move, Enter selects, Esc clears, Ctrl-C cancels:\r\n"
    )?;
    write!(out, "> {}\r\n", picker.prefix())?;
    for (i, candidate) in picker.matches().iter().take(MAX_ROWS).enumerate() {
        let mark = if i == picker.selected() { "▸" } else { " " };
        write!(out, "{mark} {}\r\n", candidate.display)?;
    }
    if picker.matches().is_empty() {
        write!(out, "  (no match)\r\n")?;
    }
    out.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cand(display: &str) -> ModelCandidate {
        ModelCandidate {
            display: display.to_string(),
            spec: display.to_string(),
            kind: crate::model_sources::ModelKind::Router,
        }
    }

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    /// The candidate list every test types against: the leading auto entry, the
    /// two DeepSeek aliases, claude, and three router presets.
    fn cands() -> Vec<ModelCandidate> {
        [
            "growlight-auto(deepseek/deepseek-flash)",
            "claude",
            "reasoning",
            "flash",
            "qwen3.6-128k-ub2048",
            "qwen3.6-mtp-96k-ub1024",
            "qwen4-128k",
        ]
        .iter()
        .map(|s| cand(s))
        .collect()
    }

    /// The claude rows `growlight start` really offers: the bare name plus the
    /// aliases that extend it.
    fn claude_cands() -> Vec<ModelCandidate> {
        [
            "growlight-auto(x)",
            "claude",
            "claude:opus",
            "claude:sonnet",
        ]
        .iter()
        .map(|s| cand(s))
        .collect()
    }

    #[test]
    fn typing_claude_waits_so_an_alias_can_still_be_typed() {
        let mut p = Picker::new(&claude_cands());
        for ch in "claude:".chars() {
            assert_eq!(p.step(&key(KeyCode::Char(ch))), Step::Redraw, "at {ch:?}");
        }
        assert_eq!(p.step(&key(KeyCode::Char('o'))), Step::Select(0));
        assert_eq!(p.matches()[0].display, "claude:opus");
    }

    #[test]
    fn enter_on_the_bare_name_takes_it_over_the_aliases() {
        let mut p = Picker::new(&claude_cands());
        for ch in "claude".chars() {
            p.step(&key(KeyCode::Char(ch)));
        }
        assert_eq!(p.step(&key(KeyCode::Enter)), Step::Select(0));
        assert_eq!(p.matches()[0].display, "claude");
    }

    #[test]
    fn arrows_move_the_highlight_within_the_list_and_enter_takes_it() {
        let mut p = Picker::new(&claude_cands());
        assert_eq!(
            p.step(&key(KeyCode::Up)),
            Step::Nothing,
            "already at the top"
        );
        p.step(&key(KeyCode::Down));
        p.step(&key(KeyCode::Down));
        assert_eq!(p.step(&key(KeyCode::Enter)), Step::Select(2));
        p.step(&key(KeyCode::Down));
        assert_eq!(p.step(&key(KeyCode::Down)), Step::Nothing, "at the bottom");
        assert_eq!(p.selected(), 3);
        // Narrowing puts the highlight back on the top match.
        p.step(&key(KeyCode::Char('c')));
        assert_eq!(p.selected(), 0);
    }

    #[test]
    fn a_frame_returns_to_column_zero_on_every_line() {
        let mut p = Picker::new(&claude_cands());
        p.step(&key(KeyCode::Down));
        let mut out = Vec::new();
        render(&mut out, &p).unwrap();
        let frame = String::from_utf8(out).unwrap();
        assert_eq!(frame.matches('\n').count(), 6);
        assert_eq!(
            frame.matches("\r\n").count(),
            6,
            "bare newline in {frame:?}"
        );
        assert!(frame.contains("▸ claude\r\n"), "{frame:?}");
    }

    #[test]
    fn starts_with_the_full_list_and_no_prefix() {
        let p = Picker::new(&cands());
        assert_eq!(p.prefix(), "");
        assert_eq!(p.matches().len(), 7);
        assert!(!p.unique(), "empty prefix never auto-selects");
    }

    #[test]
    fn typing_to_a_unique_prefix_auto_selects() {
        let mut p = Picker::new(&cands());
        assert_eq!(p.step(&key(KeyCode::Char('q'))), Step::Redraw);
        // `q` matches all three qwen entries — not unique.
        assert_eq!(p.matches().len(), 3);
        assert_eq!(p.step(&key(KeyCode::Char('w'))), Step::Redraw); // "qw"
        assert_eq!(p.matches().len(), 3);
        assert_eq!(p.step(&key(KeyCode::Char('e'))), Step::Redraw); // "qwe"
        // "qwe" → qwen3.6-* and qwen4-* — still three.
        assert_eq!(p.matches().len(), 3);
        assert_eq!(p.step(&key(KeyCode::Char('n'))), Step::Redraw); // "qwen"
        assert_eq!(p.step(&key(KeyCode::Char('4'))), Step::Select(0)); // "qwen4"
        assert!(p.unique());
        assert_eq!(p.matches()[0].display, "qwen4-128k");
    }

    #[test]
    fn a_unique_word_auto_selects_on_its_last_character() {
        let mut p = Picker::new(&cands());
        for ch in "flash".chars() {
            p.step(&key(KeyCode::Char(ch)));
        }
        assert_eq!(p.matches().len(), 1);
        assert_eq!(p.matches()[0].display, "flash");
        assert!(p.unique());
    }

    #[test]
    fn the_auto_entry_matches_its_own_name() {
        let mut p = Picker::new(&cands());
        // Type enough to isolate `growlight-auto(...)` uniquely.
        for ch in "growlight".chars() {
            p.step(&key(KeyCode::Char(ch)));
        }
        assert_eq!(p.matches().len(), 1);
        assert_eq!(
            p.matches()[0].display,
            "growlight-auto(deepseek/deepseek-flash)"
        );
    }

    #[test]
    fn backspace_widens_the_filter() {
        let mut p = Picker::new(&cands());
        for ch in "qwen4".chars() {
            p.step(&key(KeyCode::Char(ch)));
        }
        assert!(p.unique());
        assert_eq!(p.step(&key(KeyCode::Backspace)), Step::Redraw);
        assert_eq!(p.matches().len(), 3, "back to `qwen`");
        // Backspace on an empty prefix is a no-op.
        let mut empty = Picker::new(&cands());
        assert_eq!(empty.step(&key(KeyCode::Backspace)), Step::Nothing);
    }

    #[test]
    fn escape_clears_the_prefix_and_a_second_escape_is_a_noop() {
        let mut p = Picker::new(&cands());
        for ch in "qwen4".chars() {
            p.step(&key(KeyCode::Char(ch)));
        }
        assert_eq!(p.step(&key(KeyCode::Esc)), Step::Redraw);
        assert_eq!(p.prefix(), "");
        assert_eq!(p.matches().len(), 7);
        assert_eq!(p.step(&key(KeyCode::Esc)), Step::Nothing);
    }

    #[test]
    fn enter_selects_the_top_match_and_no_match_is_a_noop() {
        let mut p = Picker::new(&cands());
        for ch in "qwe".chars() {
            p.step(&key(KeyCode::Char(ch)));
        }
        // `qwe` has three matches; Enter takes the top (qwen3.6-128k).
        assert_eq!(p.step(&key(KeyCode::Enter)), Step::Select(0));
        assert_eq!(p.matches()[0].display, "qwen3.6-128k-ub2048");

        let mut none = Picker::new(&cands());
        for ch in "zzz".chars() {
            none.step(&key(KeyCode::Char(ch)));
        }
        assert!(none.matches().is_empty());
        assert_eq!(none.step(&key(KeyCode::Enter)), Step::Nothing);
    }

    #[test]
    fn ctrl_c_aborts_whatever_the_filter() {
        let mut p = Picker::new(&cands());
        let ctrl_c = KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL);
        assert_eq!(p.step(&ctrl_c), Step::Abort);
    }

    #[test]
    fn matching_is_case_insensitive() {
        let mut p = Picker::new(&cands());
        for ch in "CLAUDE".chars() {
            p.step(&key(KeyCode::Char(ch)));
        }
        assert_eq!(p.matches().len(), 1);
        assert_eq!(p.matches()[0].display, "claude");
        assert!(p.unique());
    }
}
