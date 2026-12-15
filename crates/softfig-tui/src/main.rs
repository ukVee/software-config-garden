//! soft-fig terminal UI (M3b).
//!
//! A ratatui frontend over `softfig-keeperd`: browse the garden, read
//! history, run the M3a write actions, and unlock the vault — all over the
//! existing IPC verbs plus the M3b read-only `list_tree`/`read_file`. The
//! daemon enforces redaction server-side, so the TUI never sees sealed
//! plaintext.

use std::io::{self, Stdout};

use anyhow::Result;
use crossterm::event::{self, DisableMouseCapture, EnableMouseCapture};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;

use softfig_tui::app::App;
use softfig_tui::event_loop::{EventLoop, INPUT_POLL_INTERVAL};
use softfig_tui::ipc::IpcClient;
use softfig_tui::ui;

type Term = Terminal<CrosstermBackend<Stdout>>;

fn main() -> Result<()> {
    if matches!(std::env::args().nth(1).as_deref(), Some("--version" | "-V")) {
        println!("softfig-tui {}", softfig_client::compat::binary_version());
        return Ok(());
    }
    let socket = softfig_client::runtime_socket_path()?;
    // release-pipeline slice 002: refuse to start against a daemon of another
    // build, before the terminal is taken over, so the message stays readable.
    // A daemon that is absent or unreachable is not a refusal: the TUI starts
    // and reports it as before.
    if let Some(mismatch) = softfig_client::compat::daemon_mismatch(&socket) {
        anyhow::bail!("{mismatch}");
    }
    let mut ipc = IpcClient::spawn(socket);
    // growlightd's own socket, kept apart from the keeperd garden reads:
    // process-state is the one permanent growlightd read. The fleet header,
    // runtime baton and live bus frames ride its `subscribe` stream, held by
    // the event loop while the Growlight tab is active. This second request
    // channel carries only the one-shot `queue_show`. An unreachable socket
    // soft-fails in the header.
    let growlightd_socket = softfig_client::growlightd_runtime_socket_path()?;
    let mut growlightd = IpcClient::spawn(growlightd_socket.clone());
    let mut app = App::new();
    // Interface preferences (menu-button position, last editor view) are
    // best-effort and live outside the garden; load once, persist on exit.
    app.load_prefs();
    app.bootstrap(&mut ipc);

    install_panic_hook();
    let mut terminal = setup_terminal()?;
    let res = run(
        &mut terminal,
        &mut app,
        &mut ipc,
        &mut growlightd,
        growlightd_socket,
    );
    app.save_prefs();
    restore_terminal(&mut terminal)?;
    res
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
    growlightd_socket: std::path::PathBuf,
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
        || {
            Ok(if event::poll(INPUT_POLL_INTERVAL)? {
                Some(event::read()?)
            } else {
                None
            })
        },
    )? {}
    Ok(())
}
