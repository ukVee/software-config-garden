//! soft-fig terminal UI (M3b).
//!
//! A ratatui frontend over `softfig-keeperd`: browse the garden, read
//! history, run the M3a write actions, and unlock the vault — all over the
//! existing IPC verbs plus the M3b read-only `list_tree`/`read_file`. The
//! daemon enforces redaction server-side, so the TUI never sees sealed
//! plaintext.

use std::io::{self, Stdout};
use std::path::PathBuf;

use anyhow::Result;
use crossterm::event::{self, DisableMouseCapture, EnableMouseCapture, Event};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;

use softfig_tui::app::App;
use softfig_tui::event_loop::{EventLoop, Front, FrontArgs, FrontKind, INPUT_POLL_INTERVAL};
use softfig_tui::ipc::IpcClient;
use softfig_tui::stage::front::StageFront;
use softfig_tui::{prefs, ui};

type Term = Terminal<CrosstermBackend<Stdout>>;

fn main() -> Result<()> {
    if matches!(std::env::args().nth(1).as_deref(), Some("--version" | "-V")) {
        println!("softfig-tui {}", softfig_client::compat::binary_version());
        return Ok(());
    }
    let args = FrontArgs::parse(std::env::args().skip(1))?;
    let prefs_path = prefs::path();
    let saved = prefs_path
        .as_deref()
        .and_then(|p| prefs::load_from(p).front);
    let kind = args.resolve(saved);
    let socket = softfig_client::runtime_socket_path()?;
    // release-pipeline slice 002: refuse to start against a daemon of another
    // build, before the terminal is taken over, so the message stays readable.
    // A daemon that is absent or unreachable is not a refusal: the TUI starts
    // and reports it as before.
    if let Some(mismatch) = softfig_client::compat::daemon_mismatch(&socket) {
        anyhow::bail!("{mismatch}");
    }
    // Saved only once the daemon check has let this run start.
    if args.remember
        && let Some(path) = &prefs_path
    {
        prefs::update_at(path, |p| p.front = args.front);
    }
    let mut ipc = IpcClient::spawn(socket);
    // growlightd's runtime baton, fleet header and live bus frames ride its
    // `subscribe` stream, held by the event loop.
    let growlightd_socket = softfig_client::growlightd_runtime_socket_path()?;
    let mut front = match kind {
        FrontKind::Classic => {
            let mut app = App::new();
            // Interface preferences (menu-button position, last editor view)
            // are best-effort and live outside the garden; load once, persist
            // on change and on exit.
            app.load_prefs();
            app.bootstrap(&mut ipc);
            Front::Classic(Box::new(app))
        }
        FrontKind::Stage => {
            let mut stage = StageFront::new();
            if let Some(path) = usage_path() {
                stage = stage.with_usage_path(path);
            }
            if let Some(path) = &prefs_path {
                stage = stage.with_prefs_path(path.clone());
            }
            stage.bootstrap(&mut ipc);
            Front::Stage(Box::new(stage))
        }
    };

    install_panic_hook();
    let mut terminal = setup_terminal()?;
    let res = match &mut front {
        Front::Classic(app) => {
            // A second request channel to growlightd, kept apart from the
            // keeperd garden reads: it carries only the one-shot `queue_show`.
            // An unreachable socket soft-fails in the header.
            let mut growlightd = IpcClient::spawn(growlightd_socket.clone());
            let res = run(
                &mut terminal,
                app,
                &mut ipc,
                &mut growlightd,
                growlightd_socket,
            );
            app.save_prefs();
            res
        }
        Front::Stage(stage) => run_stage(&mut terminal, stage, &mut ipc, growlightd_socket),
    };
    restore_terminal(&mut terminal)?;
    res
}

/// `$XDG_CONFIG_HOME/softfig/growlight/usage.json`, when the environment gives
/// us a home.
fn usage_path() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))?;
    Some(base.join("softfig/growlight/usage.json"))
}

fn setup_terminal() -> Result<Term> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    // Mouse capture lets the wheel scroll the preview; it also means terminal
    // text selection is taken over while the TUI runs, which is the usual
    // trade-off for a mouse-driven full-screen app.
    execute!(stdout, EnterAlternateScreen, EnableMouseCapture)?;
    Ok(Terminal::new(CrosstermBackend::new(stdout))?)
}

fn restore_terminal(terminal: &mut Term) -> Result<()> {
    disable_raw_mode()?;
    execute!(
        terminal.backend_mut(),
        LeaveAlternateScreen,
        DisableMouseCapture
    )?;
    terminal.show_cursor()?;
    Ok(())
}

/// Best-effort terminal restore on panic, so a crash doesn't leave the
/// user's terminal in raw mode / the alternate screen.
fn install_panic_hook() {
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen, DisableMouseCapture);
        prev(info);
    }));
}

fn run(
    terminal: &mut Term,
    app: &mut App,
    ipc: &mut IpcClient,
    growlightd: &mut IpcClient,
    growlightd_socket: PathBuf,
) -> Result<()> {
    let mut event_loop = EventLoop::with_fleet_socket(growlightd_socket);
    while event_loop.step(
        app,
        ipc,
        growlightd,
        |app| {
            terminal.draw(|f| ui::render(f, app))?;
            Ok(())
        },
        next_event,
    )? {}
    Ok(())
}

fn run_stage(
    terminal: &mut Term,
    stage: &mut StageFront,
    ipc: &mut IpcClient,
    growlightd_socket: PathBuf,
) -> Result<()> {
    let mut event_loop = EventLoop::with_fleet_socket(growlightd_socket);
    while event_loop.step_stage(
        stage,
        ipc,
        |stage| {
            terminal.draw(|f| {
                let area = f.area();
                stage.draw(f.buffer_mut(), area);
            })?;
            Ok(())
        },
        next_event,
    )? {}
    Ok(())
}

fn next_event() -> Result<Option<Event>> {
    Ok(if event::poll(INPUT_POLL_INTERVAL)? {
        Some(event::read()?)
    } else {
        None
    })
}
