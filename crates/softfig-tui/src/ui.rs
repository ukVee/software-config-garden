//! Rendering. Master/detail: left tree (or history list), right preview,
//! a header tab bar and a footer status line, with centered overlays for
//! the palette, unlock prompt, action forms, and help.

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, ListState, Paragraph, Wrap};
use softfig_client_core::command::command_menu;

use crate::app::{
    App, BackupRow, BusRow, CeremonyState, CoordRow, FleetHeader, Overlay, PairField, PeerRow,
    View, baton_headline, ceremony_state, runtime_baton_head, short_fp,
};
use crate::editor::EditorMode;
use crate::forms::{ActionForm, FieldValue};
use crate::hit::{self, Hit, HitMap, ListId};
use crate::queue_v2_view::{HumanStatus, StatusTarget, V2Action, V2RowKind};
use crate::tree::BacklogKind;
use softfig_protocol_keeperd::{DeployAction, human_age_secs};

/// One member's cell on the fleet panel's `agents ·` line: `id:status`, the
/// backend serving it, and — only when that backend is metered — its model and
/// what it has cost this session.
///
/// A claude member ends at its backend name. Its cost is the shared Anthropic
/// 5h/7d reserve, a FLEET-level reading already on the `budgets` line below, not a
/// per-member figure; so this line carries no reserve column that a metered member
/// would then show empty. That empty gauge against a working opencode member — the
/// "looks broken" display — is what the spend accounting replaces.
///
/// Deliberately terser than `growlight status`: no step count, no "this session".
/// This is a one-line panel on a small screen, and the dollar figure is the part
/// the operator scans for.
fn fleet_agent_cell(a: &softfig_protocol_growlightd::AgentSummary) -> String {
    let mut cell = format!("{}:{} · {}", a.id, a.status, a.backend);
    if let Some(model) = &a.model {
        cell.push_str(" · ");
        cell.push_str(model);
    }
    // Claude-login profile slot the member's last spawn ran under
    // (claude-login-switcher slice 003). Rendered as `profile:<slot>` so it
    // is distinct at a glance from the model id, and left off entirely on an
    // unpinned claude member (shared top-level credential) or any opencode
    // member — a reader scanning for rotation only cares when it is on.
    if let Some(profile) = &a.profile {
        cell.push_str(" · profile:");
        cell.push_str(profile);
    }
    if let Some(spend) = &a.spend {
        cell.push_str(" · ");
        cell.push_str(&spend.dollars());
    }
    cell
}

fn sel_style() -> Style {
    Style::default().add_modifier(Modifier::REVERSED)
}

pub fn render(f: &mut Frame, app: &mut App) {
    let area = f.area();
    // Drag clamping needs the terminal size before render has recorded zones.
    app.screen = area;
    // Geometry recording takes the previous frame's map out (and reuses its
    // allocation); every zone is rebuilt from this frame's layout.
    let mut hits = std::mem::take(&mut app.hits);
    hits.clear();

    // While a modal overlay is open the page underneath must not receive
    // taps (a tab chip replaying `1` would type into an open form): page
    // zones go to a scratch map, overlay zones to the real one.
    let modal = !matches!(app.overlay, Overlay::None);
    let mut page_scratch = HitMap::new();
    let page_hits: &mut HitMap = if modal { &mut page_scratch } else { &mut hits };

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Min(1),
            Constraint::Length(1),
        ])
        .split(area);

    render_header(f, app, page_hits, chunks[0]);
    render_body(f, app, page_hits, chunks[1]);
    render_footer(f, app, chunks[2]);
    // The floating menu button is page layer: it sits above content, below any
    // modal, and holds still wherever the user left it.
    render_fab(f, app, page_hits, area);
    // The selection magnifier is feedback, not a target: no hit zones, and any
    // modal covers it.
    render_magnifier(f, app, area);

    match &app.overlay {
        Overlay::None => {}
        Overlay::Menu { selected } => render_menu(f, app, *selected, &mut hits, area),
        Overlay::Palette(buf) => render_palette(f, buf, app.palette_scroll, &mut hits, area),
        Overlay::Unlock { buf, error } => render_unlock(f, buf, error.as_deref(), &mut hits, area),
        Overlay::Reveal {
            path,
            buf,
            error,
            id,
        } => render_reveal(
            f,
            path,
            id.as_deref(),
            buf,
            error.as_deref(),
            &mut hits,
            area,
        ),
        Overlay::RevealRegion {
            path,
            ids,
            selected,
        } => render_reveal_region(f, path, ids, *selected, &mut hits, area),
        Overlay::Form(form) => render_form(f, form, &mut hits, area),
        Overlay::PairBegin {
            fingerprint,
            endpoint,
            focus,
            error,
        } => render_pair_begin(
            f,
            fingerprint,
            endpoint,
            *focus,
            error.as_deref(),
            &mut hits,
            area,
        ),
        Overlay::PairConfirm {
            sas,
            fingerprint,
            name,
            error,
            ..
        } => render_pair_confirm(f, sas, fingerprint, name, error.as_deref(), &mut hits, area),
        Overlay::Unpair {
            fingerprint,
            name,
            error,
        } => render_unpair(f, fingerprint, name, error.as_deref(), &mut hits, area),
        Overlay::ReplicaGrant { fingerprint, error } => {
            render_replica_grant(f, fingerprint, error.as_deref(), &mut hits, area)
        }
        Overlay::ReplicaRevoke {
            fingerprint,
            name,
            error,
        } => render_replica_revoke(
            f,
            fingerprint,
            name.as_deref(),
            error.as_deref(),
            &mut hits,
            area,
        ),
        Overlay::DeployForce { error } => render_deploy_force(f, error.as_deref(), &mut hits, area),
        Overlay::QueueConfirm {
            action,
            preview,
            error,
        } => render_queue_confirm(f, action, preview, error.as_deref(), &mut hits, area),
        Overlay::QueueStatusPick {
            target,
            current,
            selected,
        } => render_queue_status_pick(f, target, current, *selected, &mut hits, area),
        Overlay::QueueEditAfter { buf, entry, error } => {
            render_queue_edit_after(f, entry, buf, error.as_deref(), &mut hits, area)
        }
        Overlay::QueueDrop { buf, entry, error } => {
            render_queue_drop(f, entry, buf, error.as_deref(), &mut hits, area)
        }
        Overlay::AddShare { mount_path, error } => {
            render_add_share(f, mount_path, error.as_deref(), &mut hits, area)
        }
        Overlay::RemoveShare {
            id,
            mount_path,
            error,
        } => render_remove_share(f, id, mount_path, error.as_deref(), &mut hits, area),
        // M3c: leaving a dirty editor asks save/discard first.
        Overlay::EditorDiscard => render_editor_discard(f, &mut hits, area),
        Overlay::Help => render_help(f, &mut hits, area),
    }

    app.hits = hits;
}

/// The inner content rect of a bordered pane (the border takes one cell on
/// each side) — where list rows actually start.
fn pane_inner(area: Rect) -> Rect {
    Rect {
        x: area.x + 1,
        y: area.y + 1,
        width: area.width.saturating_sub(2),
        height: area.height.saturating_sub(2),
    }
}

/// A fixed-size rect centered in `area` (the percentage helper cannot express
/// "as big as this content needs").
fn centered_fixed(w: u16, h: u16, area: Rect) -> Rect {
    let w = w.min(area.width);
    let h = h.min(area.height);
    Rect::new(
        area.x + area.width.saturating_sub(w) / 2,
        area.y + area.height.saturating_sub(h) / 2,
        w,
        h,
    )
}

/// The floating menu button's default spot: bottom-right, one row above the
/// footer.
fn default_fab_pos(area: Rect) -> (u16, u16) {
    let col = area.right().saturating_sub(hit::FAB_W + 2).max(area.x);
    let row = area.bottom().saturating_sub(hit::FAB_H + 1).max(area.y);
    (col, row)
}

/// The floating menu button: a deliberately large touch target that stays put.
/// A tap (press-release, no motion) opens the action menu; press-and-move
/// repositions it and the position persists in the UI prefs. Drawn on the page
/// layer — above content, below modals.
fn render_fab(f: &mut Frame, app: &mut App, hits: &mut HitMap, area: Rect) {
    let (col, row) = app.prefs.fab.unwrap_or_else(|| default_fab_pos(area));
    let col = col.min(area.right().saturating_sub(hit::FAB_W).max(area.x));
    let row = row.min(area.bottom().saturating_sub(hit::FAB_H).max(area.y));
    if app.prefs.fab != Some((col, row)) {
        app.prefs.fab = Some((col, row));
    }
    let rect = Rect::new(col, row, hit::FAB_W, hit::FAB_H);
    if rect.right() > area.right() || rect.bottom() > area.bottom() {
        // Terminal too small for the button; the keyboard path (`m`) remains.
        return;
    }
    let button = Paragraph::new("menu")
        .centered()
        .style(Style::default().fg(Color::Black).bg(Color::Cyan))
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Cyan))
                .style(Style::default().bg(Color::Cyan)),
        );
    f.render_widget(Clear, rect);
    f.render_widget(button, rect);
    hits.push(rect, Hit::Fab);
}

/// The floating action menu: a large checklist of the current view's actions.
/// Tap a row to run it (the menu closes first, so the action lands on the
/// page), tap outside or Esc to close. `selected` is the keyboard highlight,
/// shown as the checked row.
fn render_menu(f: &mut Frame, app: &App, selected: usize, hits: &mut HitMap, area: Rect) {
    // Backdrop first: any tap outside the card dismisses. Recorded before the
    // card's own zones, so the card and its rows win the reverse scan.
    hits.push(area, Hit::Dismiss);
    let actions = app.menu_actions();
    let width = 58u16.min(area.width);
    let height = (actions.len() as u16 + 4).min(area.height * 4 / 5);
    let rect = centered_fixed(width, height, area);
    f.render_widget(Clear, rect);
    let inner = pane_inner(rect);
    let mut lines: Vec<Line> = Vec::new();
    let row_budget = inner.height.saturating_sub(2) as usize;
    for (i, (label, _)) in actions.iter().enumerate().take(row_budget) {
        let checked = if i == selected { "[x]" } else { "[ ]" };
        let style = if i == selected {
            sel_style()
        } else {
            Style::default()
        };
        hits.push(
            Rect::new(inner.x, inner.y + i as u16, inner.width, 1),
            Hit::MenuRow(i),
        );
        lines.push(Line::styled(format!("{checked} {label}"), style));
    }
    lines.push(Line::raw(""));
    lines.push(Line::styled(
        "tap an action · tap outside or Esc closes",
        Style::default().fg(Color::DarkGray),
    ));
    let title = format!("actions — {}", app.view.title());
    let p = Paragraph::new(lines)
        .block(Block::default().borders(Borders::ALL).title(title))
        .wrap(Wrap { trim: false });
    f.render_widget(p, rect);
}

/// Record one tap zone per *visible* row of a selection list, so a tap lands
/// on the row it points at for any scroll offset. `selectable` may be smaller
/// than `len` when trailing rows are informational (shares' offers). Called
/// after the list state has been offset by the same [`hit::list_window`] the
/// renderer used, so drawing and hit-testing share one scroll rule.
fn record_list_rows(
    hits: &mut HitMap,
    area: Rect,
    list: ListId,
    len: usize,
    selectable: usize,
    selected: usize,
) {
    let inner = pane_inner(area);
    let window = hit::list_window(len, selected, inner.height as usize);
    let end = (window + inner.height as usize).min(selectable);
    for index in window..end {
        hits.push(
            Rect::new(inner.x, inner.y + (index - window) as u16, inner.width, 1),
            Hit::Row { list, index },
        );
    }
}

/// A tappable overlay chip row: `[label] [label] …`, each bracketed span a hit
/// zone replaying its key. Returns the composed line; `y` is the row the line
/// will occupy, which the caller knows while assembling the overlay body.
fn chip_line(
    hits: &mut HitMap,
    x: u16,
    y: u16,
    chips: &[(&'static str, KeyEvent)],
) -> Line<'static> {
    let mut spans: Vec<Span<'static>> = Vec::new();
    let mut cx = x;
    for (label, key) in chips {
        let text = format!("[{label}] ");
        let width = text.chars().count() as u16;
        hits.push(Rect::new(cx, y, width, 1), Hit::Key(*key));
        spans.push(Span::styled(
            text,
            Style::default().fg(Color::Black).bg(Color::DarkGray),
        ));
        cx += width;
    }
    Line::from(spans)
}

/// The standard confirm pair — a destructive/irreversible y/n prompt gets the
/// same two chips everywhere, so touch users learn one shape.
fn yes_no_chips(
    hits: &mut HitMap,
    x: u16,
    y: u16,
    yes: &'static str,
    no: &'static str,
) -> Line<'static> {
    chip_line(
        hits,
        x,
        y,
        &[
            (yes, hit::key(KeyCode::Char('y'))),
            (no, hit::key(KeyCode::Esc)),
        ],
    )
}

fn render_header(f: &mut Frame, app: &App, hits: &mut HitMap, area: Rect) {
    let active = Style::default()
        .fg(Color::Black)
        .bg(Color::Cyan)
        .add_modifier(Modifier::BOLD);
    let dim = Style::default().fg(Color::Gray);
    let state = if app.locked { "locked" } else { "unlocked" };
    let tip = app
        .tip
        .as_deref()
        .map(|h| h.chars().take(10).collect::<String>())
        .unwrap_or_else(|| "—".into());
    let mut spans = vec![Span::styled(
        "softfig-tui ",
        Style::default().add_modifier(Modifier::BOLD),
    )];
    // Tabs are tappable: each drawn label records a zone replaying its number
    // key, so touch switches views exactly the keyboard does (including the
    // growlight gate — an absent tab records nothing, so it can't be reached).
    let mut x = area.x + "softfig-tui ".len() as u16;
    let mut record_tab =
        |spans: &mut Vec<Span<'static>>, label: &'static str, on: bool, digit: char| {
            let text = format!(" {label} ");
            let width = text.chars().count() as u16;
            let style = if on { active } else { dim };
            hits.push(
                Rect::new(x, area.y, width, 1),
                Hit::Key(hit::key(KeyCode::Char(digit))),
            );
            spans.push(Span::styled(text, style));
            x += width;
        };
    record_tab(&mut spans, "1:Browse", app.view == View::Browse, '1');
    record_tab(&mut spans, "2:History", app.view == View::History, '2');
    record_tab(&mut spans, "3:Vault", app.view == View::Vault, '3');
    record_tab(&mut spans, "4:Peers", app.view == View::Peers, '4');
    record_tab(&mut spans, "5:Backup", app.view == View::Backup, '5');
    record_tab(&mut spans, "6:Deploy", app.view == View::Deploy, '6');
    record_tab(&mut spans, "7:Shares", app.view == View::Shares, '7');
    // The Growlight tab appears ONLY when growlight is enabled on this garden —
    // no tab, no empty pane, no error otherwise (the load-bearing gate).
    if app.growlight_enabled == Some(true) {
        record_tab(&mut spans, "8:Growlight", app.view == View::Growlight, '8');
    }
    // Coordination (M5e) is ungated — always shown, unlike the growlight tab.
    record_tab(&mut spans, "9:Coord", app.view == View::Coordination, '9');
    spans.push(Span::raw("  "));
    spans.push(Span::styled(format!("[{state}] tip:{tip}"), dim));
    f.render_widget(Paragraph::new(Line::from(spans)), area);
}

fn render_body(f: &mut Frame, app: &mut App, hits: &mut HitMap, area: Rect) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(38), Constraint::Percentage(62)])
        .split(area);

    match app.view {
        View::Browse => {
            render_tree(f, app, hits, cols[0]);
            render_preview(f, app, hits, cols[1]);
        }
        View::History => {
            render_history(f, app, hits, cols[0]);
            render_preview(f, app, hits, cols[1]);
        }
        View::Vault => {
            render_vault(f, app, hits, cols[0]);
            render_vault_detail(f, app, cols[1]);
        }
        View::Peers => {
            render_peers(f, app, hits, cols[0]);
            render_peers_detail(f, app, cols[1]);
        }
        View::Backup => {
            render_backup(f, app, hits, cols[0]);
            render_backup_detail(f, app, cols[1]);
        }
        View::Deploy => {
            render_deploy(f, app, hits, cols[0]);
            render_deploy_detail(f, app, cols[1]);
        }
        View::Shares => {
            render_shares(f, app, hits, cols[0]);
            render_shares_detail(f, app, cols[1]);
        }
        View::Growlight => {
            if app.growlight_v2_view {
                render_growlight_v2(f, app, hits, cols[0]);
                render_growlight_v2_detail(f, app, hits, cols[1]);
            } else {
                render_growlight(f, app, hits, cols[0]);
                render_growlight_detail(f, app, hits, cols[1]);
            }
        }
        View::Coordination => {
            render_coordination(f, app, hits, cols[0]);
            render_coordination_detail(f, app, cols[1]);
        }
        // M3c: the editor takes the full body width (a focused edit surface;
        // the Browse tree is one Esc away).
        View::Editor => render_editor(f, app, hits, cols[1]),
    }
}

fn render_tree(f: &mut Frame, app: &App, hits: &mut HitMap, area: Rect) {
    let rows = app.tree.visible();
    let items: Vec<ListItem> = rows
        .iter()
        .map(|r| {
            let indent = "  ".repeat(r.depth);
            let marker = if r.is_dir {
                if r.expanded { "- " } else { "+ " }
            } else {
                "  "
            };
            ListItem::new(format!("{indent}{marker}{}", r.name))
        })
        .collect();

    let mut st = ListState::default();
    if !rows.is_empty() {
        st.select(Some(app.tree.selected.min(rows.len() - 1)));
    }
    *st.offset_mut() = hit::list_window(
        rows.len(),
        app.tree.selected,
        pane_inner(area).height as usize,
    );
    let title = if app.garden_root.is_empty() {
        "browse".to_string()
    } else {
        format!("browse — {}", app.garden_root)
    };
    let list = List::new(items)
        .block(Block::default().borders(Borders::ALL).title(title))
        .highlight_style(sel_style());
    f.render_stateful_widget(list, area, &mut st);
    record_list_rows(
        hits,
        area,
        ListId::Browse,
        rows.len(),
        rows.len(),
        app.tree.selected,
    );
}

fn render_history(f: &mut Frame, app: &App, hits: &mut HitMap, area: Rect) {
    let items: Vec<ListItem> = app
        .history
        .iter()
        .map(|h| {
            let hash = h.hash.chars().take(8).collect::<String>();
            ListItem::new(format!("{hash} {:<16} {}", h.intent, h.summary))
        })
        .collect();
    let mut st = ListState::default();
    if !app.history.is_empty() {
        st.select(Some(app.history_selected.min(app.history.len() - 1)));
    }
    *st.offset_mut() = hit::list_window(
        app.history.len(),
        app.history_selected,
        pane_inner(area).height as usize,
    );
    let list = List::new(items)
        .block(Block::default().borders(Borders::ALL).title("history"))
        .highlight_style(sel_style());
    f.render_stateful_widget(list, area, &mut st);
    record_list_rows(
        hits,
        area,
        ListId::History,
        app.history.len(),
        app.history.len(),
        app.history_selected,
    );
}

fn render_vault(f: &mut Frame, app: &App, hits: &mut HitMap, area: Rect) {
    let items: Vec<ListItem> = if app.vault.items.is_empty() {
        vec![ListItem::new(
            "(no sealed files — :seal a pattern to start)",
        )]
    } else {
        app.vault
            .items
            .iter()
            .map(|p| ListItem::new(format!("🔒 {p}")))
            .collect()
    };
    let mut st = ListState::default();
    if !app.vault.items.is_empty() {
        st.select(Some(app.vault.selected.min(app.vault.items.len() - 1)));
    }
    *st.offset_mut() = hit::list_window(
        app.vault.items.len(),
        app.vault.selected,
        pane_inner(area).height as usize,
    );
    let list = List::new(items)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title("vault — sealed files"),
        )
        .highlight_style(sel_style());
    f.render_stateful_widget(list, area, &mut st);
    record_list_rows(
        hits,
        area,
        ListId::Vault,
        app.vault.items.len(),
        app.vault.items.len(),
        app.vault.selected,
    );
}

fn render_vault_detail(f: &mut Frame, app: &App, area: Rect) {
    let mut lines: Vec<Line> = Vec::new();
    lines.push(Line::styled(
        "sealed globs",
        Style::default()
            .add_modifier(Modifier::BOLD)
            .fg(Color::Cyan),
    ));
    if app.vault_globs.is_empty() {
        lines.push(Line::raw("  (none)"));
    } else {
        for g in &app.vault_globs {
            lines.push(Line::raw(format!("  {g}")));
        }
    }
    lines.push(Line::raw(""));

    if let Some(info) = &app.reveal {
        lines.push(Line::styled(
            "last reveal",
            Style::default()
                .add_modifier(Modifier::BOLD)
                .fg(Color::Green),
        ));
        lines.push(Line::raw(format!("  path:    {}", info.path)));
        lines.push(Line::raw(format!("  temp:    {}", info.temp_path)));
        lines.push(Line::raw(format!(
            "  re-auth: expires at {} (unix)",
            info.expires_at
        )));
        lines.push(Line::raw(""));
        lines.push(Line::styled(
            "  c copy value to clipboard · plaintext is never shown here",
            Style::default().fg(Color::DarkGray),
        ));
    } else {
        lines.push(Line::styled(
            "Enter / x reveal selected · plaintext goes to a 0600 temp file, never this pane",
            Style::default().fg(Color::DarkGray),
        ));
    }

    let p = Paragraph::new(lines)
        .block(Block::default().borders(Borders::ALL).title("vault detail"))
        .wrap(Wrap { trim: false });
    f.render_widget(p, area);
}

fn render_peers(f: &mut Frame, app: &App, hits: &mut HitMap, area: Rect) {
    let items: Vec<ListItem> = if app.peer_list.items.is_empty() {
        vec![ListItem::new("(no paired devices — p to pair)")]
    } else {
        app.peer_list
            .items
            .iter()
            .map(|row| match row {
                PeerRow::Peer(i) => {
                    let p = &app.peers[*i];
                    ListItem::new(format!("🔗 {}  {}", p.name, short_fp(&p.fingerprint)))
                }
                PeerRow::Pending(i) => {
                    let p = &app.pending[*i];
                    ListItem::new(Line::styled(
                        format!("⏳ {}  SAS {}", p.name, p.sas),
                        Style::default().fg(Color::Yellow),
                    ))
                }
                PeerRow::Discovered(i) => {
                    let d = &app.discovered[*i];
                    let name = d.name.as_deref().unwrap_or("(unnamed)");
                    ListItem::new(Line::styled(
                        format!("📡 {}  {}", name, short_fp(&d.fingerprint)),
                        Style::default().fg(Color::Cyan),
                    ))
                }
            })
            .collect()
    };
    let mut st = ListState::default();
    if !app.peer_list.items.is_empty() {
        st.select(Some(
            app.peer_list.selected.min(app.peer_list.items.len() - 1),
        ));
    }
    *st.offset_mut() = hit::list_window(
        app.peer_list.items.len(),
        app.peer_list.selected,
        pane_inner(area).height as usize,
    );
    let title = format!(
        "peers — {} paired · {} pending · {} nearby",
        app.peers.len(),
        app.pending.len(),
        app.discovered.len()
    );
    let list = List::new(items)
        .block(Block::default().borders(Borders::ALL).title(title))
        .highlight_style(sel_style());
    f.render_stateful_widget(list, area, &mut st);
    record_list_rows(
        hits,
        area,
        ListId::Peers,
        app.peer_list.items.len(),
        app.peer_list.items.len(),
        app.peer_list.selected,
    );
}

fn render_peers_detail(f: &mut Frame, app: &App, area: Rect) {
    let mut lines: Vec<Line> = Vec::new();
    match app.selected_peer_row() {
        Some(PeerRow::Peer(i)) => {
            let p = &app.peers[i];
            lines.push(Line::styled(
                "ring member",
                Style::default()
                    .add_modifier(Modifier::BOLD)
                    .fg(Color::Cyan),
            ));
            lines.push(Line::raw(format!("  name:        {}", p.name)));
            lines.push(Line::raw(format!("  fingerprint: {}", p.fingerprint)));
            lines.push(Line::raw(format!("  transport:   {}", p.transport_pubkey)));
            let endpoints = if p.endpoints.is_empty() {
                "(none discovered)".to_string()
            } else {
                p.endpoints.join(", ")
            };
            lines.push(Line::raw(format!("  endpoints:   {endpoints}")));
            lines.push(Line::raw(format!("  paired at:   {} (unix)", p.paired_at)));
            lines.push(Line::raw(""));
            lines.push(Line::styled(
                "  D unpair this device",
                Style::default().fg(Color::DarkGray),
            ));
        }
        Some(PeerRow::Pending(i)) => {
            let p = &app.pending[i];
            lines.push(Line::styled(
                "pending — awaiting SAS confirmation",
                Style::default()
                    .add_modifier(Modifier::BOLD)
                    .fg(Color::Yellow),
            ));
            lines.push(Line::raw(format!("  name:        {}", p.name)));
            lines.push(Line::raw(format!("  fingerprint: {}", p.fingerprint)));
            lines.push(Line::raw(""));
            lines.push(Line::styled(
                format!("  SAS  {}", p.sas),
                Style::default()
                    .add_modifier(Modifier::BOLD)
                    .fg(Color::Green),
            ));
            lines.push(Line::raw(""));
            lines.push(Line::styled(
                "  compare the SAS on both devices, then Enter to confirm",
                Style::default().fg(Color::DarkGray),
            ));
        }
        Some(PeerRow::Discovered(i)) => {
            let d = &app.discovered[i];
            lines.push(Line::styled(
                "discovered nearby — not yet paired",
                Style::default()
                    .add_modifier(Modifier::BOLD)
                    .fg(Color::Cyan),
            ));
            lines.push(Line::raw(format!(
                "  name:        {}",
                d.name.as_deref().unwrap_or("(unnamed)")
            )));
            lines.push(Line::raw(format!("  fingerprint: {}", d.fingerprint)));
            lines.push(Line::raw(format!(
                "  endpoint:    {}",
                d.endpoint.as_deref().unwrap_or("(none)")
            )));
            lines.push(Line::raw(format!(
                "  last seen:   {}s ago",
                d.last_seen_secs
            )));
            lines.push(Line::raw(""));
            lines.push(Line::styled(
                "  p / Enter to pair (then compare the SAS)",
                Style::default().fg(Color::DarkGray),
            ));
        }
        None => {
            lines.push(Line::styled(
                "no devices",
                Style::default()
                    .add_modifier(Modifier::BOLD)
                    .fg(Color::Cyan),
            ));
            lines.push(Line::raw(""));
            lines.push(Line::styled(
                "  p initiate pairing with a peer's fingerprint",
                Style::default().fg(Color::DarkGray),
            ));
        }
    }
    lines.push(Line::raw(""));
    lines.push(Line::styled(
        "p pair · Enter confirm/pair · D unpair · r refresh",
        Style::default().fg(Color::DarkGray),
    ));

    let p = Paragraph::new(lines)
        .block(Block::default().borders(Borders::ALL).title("peer detail"))
        .wrap(Wrap { trim: false });
    f.render_widget(p, area);
}

fn render_backup(f: &mut Frame, app: &App, hits: &mut HitMap, area: Rect) {
    let items: Vec<ListItem> = if app.backup.items.is_empty() {
        vec![ListItem::new(
            "(no backup grants — g to grant a paired host)",
        )]
    } else {
        app.backup
            .items
            .iter()
            .map(|row| match row {
                BackupRow::PushTo(i) => {
                    let t = &app.replica_push_to[*i];
                    let label = t
                        .name
                        .as_deref()
                        .or_else(|| app.peer_name_for(&t.fingerprint))
                        .unwrap_or_else(|| short_fp(&t.fingerprint));
                    // A stopped backup must be visible without opening the
                    // detail pane — it is the failure a user otherwise finds
                    // out about at the worst possible moment (task 058).
                    ListItem::new(Line::styled(
                        format!("⬆ {label}  hosts me{}", stale_tag(t.stale)),
                        Style::default().fg(if t.stale { Color::Red } else { Color::Cyan }),
                    ))
                }
                BackupRow::Hosted(i) => {
                    let c = &app.hosted[*i];
                    let label = c
                        .name
                        .as_deref()
                        .unwrap_or_else(|| short_fp(&c.fingerprint));
                    ListItem::new(Line::styled(
                        format!("⬇ {label}  I host  (h{}){}", c.height, stale_tag(c.stale)),
                        Style::default().fg(if c.stale { Color::Red } else { Color::Green }),
                    ))
                }
            })
            .collect()
    };
    let mut st = ListState::default();
    if !app.backup.items.is_empty() {
        st.select(Some(app.backup.selected.min(app.backup.items.len() - 1)));
    }
    *st.offset_mut() = hit::list_window(
        app.backup.items.len(),
        app.backup.selected,
        pane_inner(area).height as usize,
    );
    let stale = app.replica_push_to.iter().filter(|t| t.stale).count()
        + app.hosted.iter().filter(|h| h.stale).count();
    let title = format!(
        "backup — {} host me · {} I host · host:{}{}",
        app.replica_push_to.len(),
        app.hosted.len(),
        if app.replica_host { "on" } else { "off" },
        if stale > 0 {
            format!(" · {stale} STALE")
        } else {
            String::new()
        },
    );
    let list = List::new(items)
        .block(Block::default().borders(Borders::ALL).title(title))
        .highlight_style(sel_style());
    f.render_stateful_widget(list, area, &mut st);
    record_list_rows(
        hits,
        area,
        ListId::Backup,
        app.backup.items.len(),
        app.backup.items.len(),
        app.backup.selected,
    );
}

/// `  ⚠ STALE` when a backup has gone quiet past the daemon's threshold — the
/// row-level marker, so a stopped backup is visible in the list itself (task
/// `058`). The judgement is the daemon's; this only renders it.
fn stale_tag(stale: bool) -> &'static str {
    if stale { "  ⚠ STALE" } else { "" }
}

fn stale_style(stale: bool) -> Style {
    if stale {
        Style::default().fg(Color::Red)
    } else {
        Style::default()
    }
}

/// "4h ago" / "3w ago" / "never" — a sync age a reader can judge at a glance,
/// instead of a raw unix number they have to age by hand.
fn age_phrase(age_secs: Option<u64>) -> String {
    match age_secs {
        Some(age) => format!("{} ago", human_age_secs(age)),
        None => "never".to_string(),
    }
}

/// The unhealthy reachability classes, spelled out with their fix. `None` for a
/// healthy host (or one the daemon has not observed yet) — nothing to explain.
fn push_state_reason(state: &str, detail: Option<&str>) -> Option<String> {
    match state {
        "" | "ok" => None,
        "no-route" => Some("no route — no LAN endpoint and no relay".into()),
        "unpaired" => Some("unpaired — granted but not a ring member".into()),
        "error" => Some(format!(
            "push failing — {}",
            detail.unwrap_or("route exists, push failed")
        )),
        other => Some(other.to_string()),
    }
}

fn render_backup_detail(f: &mut Frame, app: &App, area: Rect) {
    let mut lines: Vec<Line> = Vec::new();
    match app.selected_backup_row() {
        Some(BackupRow::PushTo(i)) => {
            let t = &app.replica_push_to[i];
            let fp = &t.fingerprint;
            lines.push(Line::styled(
                "host — backs up my chain",
                Style::default()
                    .add_modifier(Modifier::BOLD)
                    .fg(Color::Cyan),
            ));
            if let Some(name) = t.name.as_deref().or_else(|| app.peer_name_for(fp)) {
                lines.push(Line::raw(format!("  name:        {name}")));
            }
            lines.push(Line::raw(format!("  fingerprint: {fp}")));
            lines.push(Line::styled(
                format!("  last push:   {}", age_phrase(t.last_ok_age_secs)),
                stale_style(t.stale),
            ));
            // Named, not just flagged: "no route" is fixed in discovery or the
            // endpoint cache, "push failing" in transport or auth.
            if let Some(reason) = push_state_reason(&t.state, t.detail.as_deref()) {
                lines.push(Line::styled(
                    format!("  state:       {reason}"),
                    stale_style(true),
                ));
            }
            lines.push(Line::raw(""));
            lines.push(Line::styled(
                "  I push my signed ciphertext here; this host verifies + stores",
                Style::default().fg(Color::DarkGray),
            ));
            lines.push(Line::raw(""));
            lines.push(Line::styled(
                "  D revoke this grant (the host keeps what it already holds)",
                Style::default().fg(Color::DarkGray),
            ));
        }
        Some(BackupRow::Hosted(i)) => {
            let c = &app.hosted[i];
            lines.push(Line::styled(
                "hosted chain — opaque mirror",
                Style::default()
                    .add_modifier(Modifier::BOLD)
                    .fg(Color::Green),
            ));
            if let Some(name) = &c.name {
                lines.push(Line::raw(format!("  owner:       {name}")));
            }
            lines.push(Line::raw(format!("  fingerprint: {}", c.fingerprint)));
            let tip = c.tip.as_deref().unwrap_or("(nothing synced yet)");
            lines.push(Line::raw(format!("  tip:         {tip}")));
            lines.push(Line::raw(format!("  height:      {}", c.height)));
            lines.push(Line::raw(format!("  objects:     {}", c.objects)));
            lines.push(Line::raw(format!("  bytes:       {}", c.bytes)));
            lines.push(Line::styled(
                format!("  last sync:   {}", age_phrase(c.last_sync_age_secs)),
                stale_style(c.stale),
            ));
            lines.push(Line::raw(""));
            lines.push(Line::styled(
                "  ciphertext only — I verify + store it but cannot read it",
                Style::default().fg(Color::DarkGray),
            ));
        }
        None => {
            lines.push(Line::styled(
                "no backup grants",
                Style::default()
                    .add_modifier(Modifier::BOLD)
                    .fg(Color::Cyan),
            ));
            lines.push(Line::raw(""));
            lines.push(Line::raw(format!(
                "  this device {} host peer chains",
                if app.replica_host { "does" } else { "does not" },
            )));
            lines.push(Line::raw(""));
            lines.push(Line::styled(
                "  g grant a paired device to back up this chain",
                Style::default().fg(Color::DarkGray),
            ));
        }
    }
    lines.push(Line::raw(""));
    lines.push(Line::styled(
        "g grant · D revoke · r refresh",
        Style::default().fg(Color::DarkGray),
    ));

    let p = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title("backup detail"),
        )
        .wrap(Wrap { trim: false });
    f.render_widget(p, area);
}

/// A deploy action's compact verb + display colour (green create, yellow
/// replace, dim skip, red conflict) — shared by the list + detail panes.
fn deploy_action_style(a: DeployAction) -> (&'static str, Color) {
    // The verb string is shared with the CLI via the wire enum's `verb()`;
    // only the colour is a TUI concern, so it stays local here.
    let color = match a {
        DeployAction::CreateSymlink => Color::Green,
        DeployAction::ReplaceManaged => Color::Yellow,
        DeployAction::CopyStamped => Color::Green,
        DeployAction::SkipUnchanged => Color::DarkGray,
        DeployAction::Conflict => Color::Red,
    };
    (a.verb(), color)
}

fn render_deploy(f: &mut Frame, app: &App, hits: &mut HitMap, area: Rect) {
    let items: Vec<ListItem> = if app.deploy.items.is_empty() {
        vec![ListItem::new("(no dots in config/deploy.toml)")]
    } else {
        app.deploy
            .items
            .iter()
            .map(|e| {
                let (verb, color) = deploy_action_style(e.action);
                ListItem::new(Line::styled(
                    format!("{verb:>8}  {}", e.name),
                    Style::default().fg(color),
                ))
            })
            .collect()
    };
    let mut st = ListState::default();
    if !app.deploy.items.is_empty() {
        st.select(Some(app.deploy.selected.min(app.deploy.items.len() - 1)));
    }
    *st.offset_mut() = hit::list_window(
        app.deploy.items.len(),
        app.deploy.selected,
        pane_inner(area).height as usize,
    );
    let title = format!(
        "deploy — {} dot(s){}",
        app.deploy.items.len(),
        if app.deploy_has_conflicts() {
            " · conflicts!"
        } else {
            ""
        },
    );
    let list = List::new(items)
        .block(Block::default().borders(Borders::ALL).title(title))
        .highlight_style(sel_style());
    f.render_stateful_widget(list, area, &mut st);
    record_list_rows(
        hits,
        area,
        ListId::Deploy,
        app.deploy.items.len(),
        app.deploy.items.len(),
        app.deploy.selected,
    );
}

fn render_deploy_detail(f: &mut Frame, app: &App, area: Rect) {
    let mut lines: Vec<Line> = Vec::new();
    match app.selected_deploy_entry() {
        Some(e) => {
            let (verb, color) = deploy_action_style(e.action);
            lines.push(Line::styled(
                format!("{}  —  {verb}", e.name),
                Style::default().add_modifier(Modifier::BOLD).fg(color),
            ));
            lines.push(Line::raw(""));
            lines.push(Line::raw(format!("  target: {}", e.target)));
            if let Some(reason) = &e.conflict_reason {
                lines.push(Line::raw(""));
                lines.push(Line::styled(
                    format!("  conflict: {reason}"),
                    Style::default().fg(Color::Red),
                ));
                lines.push(Line::styled(
                    "  a leaves it alone · F backs it up (.softfig-bak) + overwrites",
                    Style::default().fg(Color::DarkGray),
                ));
            }
        }
        None => {
            lines.push(Line::styled(
                "nothing to deploy",
                Style::default().add_modifier(Modifier::BOLD),
            ));
            lines.push(Line::raw(""));
            lines.push(Line::styled(
                "  config/deploy.toml has no dots (or the garden is locked)",
                Style::default().fg(Color::DarkGray),
            ));
        }
    }
    lines.push(Line::raw(""));
    lines.push(Line::styled(
        "a apply · F force · r refresh",
        Style::default().fg(Color::DarkGray),
    ));

    let p = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title("deploy detail"),
        )
        .wrap(Wrap { trim: false });
    f.render_widget(p, area);
}

/// M5d slice 004: the collaborative-key ceremony status verb + colour for one
/// share, from its [`CeremonyState`]. Shared by the Shares list + detail panes.
fn ceremony_label(state: CeremonyState) -> (&'static str, Color) {
    match state {
        CeremonyState::Keyed => ("keyed", Color::Green),
        CeremonyState::Pending => ("ceremony pending", Color::Yellow),
    }
}

fn render_shares(f: &mut Frame, app: &App, hits: &mut HitMap, area: Rect) {
    let mut items: Vec<ListItem> = app
        .shares
        .iter()
        .map(|info| {
            let toggle = if info.enabled { "●" } else { "○" };
            let (verb, color) = ceremony_label(ceremony_state(info));
            // A disabled share falls back to the device chain locally, so
            // dim it regardless of its (still-tracked) ceremony state.
            let color = if info.enabled { color } else { Color::DarkGray };
            ListItem::new(Line::styled(
                format!("{toggle} {}  {verb}", info.mount_path),
                Style::default().fg(color),
            ))
        })
        .collect();

    // M5f slice 006: pending offers as visually distinct trailing rows (⇣ +
    // magenta). They are NOT selectable — the detail pane tracks the mounted
    // selection, which clamps to `shares.len()` — and accept stays a CLI verb.
    for o in &app.share_offers {
        let rec = o.recommended_path.as_deref().unwrap_or("no path hint");
        items.push(ListItem::new(Line::styled(
            format!("⇣ {}  offer · recommends {rec}", o.id),
            Style::default().fg(Color::Magenta),
        )));
    }

    if items.is_empty() {
        items.push(ListItem::new("(nothing shared — a to share a folder)"));
    }

    let mut st = ListState::default();
    if !app.shares.is_empty() {
        st.select(Some(app.shares_selected.min(app.shares.len() - 1)));
    }
    *st.offset_mut() = hit::list_window(
        items.len(),
        app.shares_selected,
        pane_inner(area).height as usize,
    );
    let title = if app.share_offers.is_empty() {
        format!("shares — {} folder(s)", app.shares.len())
    } else {
        format!(
            "shares — {} folder(s), {} offer(s)",
            app.shares.len(),
            app.share_offers.len()
        )
    };
    let list = List::new(items)
        .block(Block::default().borders(Borders::ALL).title(title))
        .highlight_style(sel_style());
    f.render_stateful_widget(list, area, &mut st);
    // Trailing offer rows are informational: only mounted shares are tappable.
    record_list_rows(
        hits,
        area,
        ListId::Shares,
        app.shares.len() + app.share_offers.len(),
        app.shares.len(),
        app.shares_selected,
    );
}

fn render_shares_detail(f: &mut Frame, app: &App, area: Rect) {
    let mut lines: Vec<Line> = Vec::new();

    // A ceremony divergence is a one-key-per-chain violation (slice 006) — the
    // loudest thing on this surface, shown regardless of the current selection.
    if let Some(msg) = &app.shared_key_divergence {
        lines.push(Line::styled(
            "⚠ shared-key divergence",
            Style::default().add_modifier(Modifier::BOLD).fg(Color::Red),
        ));
        lines.push(Line::styled(
            format!("  {msg}"),
            Style::default().fg(Color::Red),
        ));
        lines.push(Line::raw(""));
    }

    // Task 059: a membership split, shown regardless of the selection for the
    // same reason as the key divergence above — it is a property of the ring, not
    // of the row under the cursor, and it is the one failure here that can run
    // for weeks without anything else looking wrong.
    for d in &app.share_divergences {
        let colour = if d.terminal {
            Color::Red
        } else {
            Color::Yellow
        };
        lines.push(Line::styled(
            format!(
                "{}membership disagreement · {}",
                if d.terminal { "⚠ " } else { "" },
                d.chain
            ),
            Style::default().add_modifier(Modifier::BOLD).fg(colour),
        ));
        lines.push(Line::styled(
            format!(
                "  {} {} for {} ({}, {} pushes)",
                d.verb,
                d.peer_name
                    .as_deref()
                    .unwrap_or_else(|| d.peer.get(..12).unwrap_or(&d.peer)),
                human_age_secs(d.age_secs),
                d.reason,
                d.count,
            ),
            Style::default().fg(colour),
        ));
        lines.push(Line::raw(""));
    }

    match app.selected_share() {
        Some(info) => {
            lines.push(Line::styled(
                info.mount_path.clone(),
                Style::default()
                    .add_modifier(Modifier::BOLD)
                    .fg(Color::Cyan),
            ));
            lines.push(Line::raw(format!("  id:       {}", info.id)));
            lines.push(Line::raw(format!("  ref:      {}", info.ref_name)));
            // Placement is per-device (M5f). Surface the sharer's advisory
            // recommendation only when this device chose a different path.
            if let Some(rec) = info.recommended_path.as_deref()
                && rec != info.mount_path
            {
                lines.push(Line::styled(
                    format!("  placed here; sharer recommended {rec}"),
                    Style::default().fg(Color::DarkGray),
                ));
            }
            lines.push(Line::raw(format!(
                "  local:    {}",
                if info.enabled {
                    "enabled (composed into the mount)"
                } else {
                    "disabled (falls back to the device chain)"
                }
            )));
            lines.push(Line::raw(""));
            let (verb, color) = ceremony_label(ceremony_state(info));
            lines.push(Line::from(vec![
                Span::styled(
                    "  ceremony: ",
                    Style::default().add_modifier(Modifier::BOLD),
                ),
                Span::styled(verb, Style::default().fg(color)),
            ]));
            match ceremony_state(info) {
                CeremonyState::Keyed => {
                    // `key_id` is the one-way `S-<hex>` handle, never `S` itself.
                    lines.push(Line::raw(format!(
                        "  key:      {}",
                        info.key_id.as_deref().unwrap_or("—")
                    )));
                    lines.push(Line::styled(
                        "  S collaboratively derived · transcript verified on this device",
                        Style::default().fg(Color::DarkGray),
                    ));
                }
                CeremonyState::Pending => {
                    lines.push(Line::styled(
                        "  awaiting the commit-reveal ceremony — runs once ≥2 members are online",
                        Style::default().fg(Color::DarkGray),
                    ));
                }
            }
        }
        None => {
            lines.push(Line::styled(
                "no shared folders",
                Style::default()
                    .add_modifier(Modifier::BOLD)
                    .fg(Color::Cyan),
            ));
            lines.push(Line::raw(""));
            lines.push(Line::styled(
                "  a share a folder across your paired devices",
                Style::default().fg(Color::DarkGray),
            ));
        }
    }

    // M5f slice 006: pending offers detail — the accept command lives on the
    // CLI, so name it here rather than implying a TUI mutation.
    if !app.share_offers.is_empty() {
        lines.push(Line::raw(""));
        lines.push(Line::styled(
            format!(
                "⇣ {} pending offer(s) — accept from the CLI",
                app.share_offers.len()
            ),
            Style::default()
                .add_modifier(Modifier::BOLD)
                .fg(Color::Magenta),
        ));
        for o in &app.share_offers {
            let rec = o
                .recommended_path
                .as_deref()
                .unwrap_or("no hint — name a path");
            lines.push(Line::styled(
                format!("  {} · recommends {rec}", o.id),
                Style::default().fg(Color::Magenta),
            ));
        }
    }

    lines.push(Line::raw(""));
    lines.push(Line::styled(
        "a share · e enable/disable · D un-share · r refresh",
        Style::default().fg(Color::DarkGray),
    ));

    let p = Paragraph::new(lines)
        .block(Block::default().borders(Borders::ALL).title("share detail"))
        .wrap(Wrap { trim: false });
    f.render_widget(p, area);
}

/// A backlog item's status colour — active stands out, done recedes, blocked is
/// loud. Shared by the queue list + the detail pane's active line.
fn growlight_status_color(status: &str) -> Color {
    match status {
        "active" => Color::Cyan,
        "awaiting-smoke" => Color::Magenta,
        "done" => Color::DarkGray,
        "blocked" => Color::Red,
        "deferred" => Color::Yellow,
        "context" => Color::Blue, // loop-context section leaves
        _ => Color::Gray,         // queued / unknown
    }
}

/// Left pane of the read-only Growlight section: the backlog as a navigable
/// tree — milestone/task items in drain order, each milestone expandable to its
/// slices (`+`/`-`), rows coloured by status (queue status, or a slice's
/// derived status), the active item bold.
fn render_growlight(f: &mut Frame, app: &App, hits: &mut HitMap, area: Rect) {
    let rows = app.growlight_tree.visible();
    let items: Vec<ListItem> = if rows.is_empty() {
        vec![ListItem::new("(queue empty or not loaded)")]
    } else {
        rows.iter()
            .map(|r| {
                let indent = "  ".repeat(r.depth);
                let marker = if r.expandable {
                    if r.expanded { "- " } else { "+ " }
                } else {
                    "  "
                };
                let mut style = Style::default().fg(growlight_status_color(&r.status));
                if r.status == "active" {
                    style = style.add_modifier(Modifier::BOLD);
                }
                ListItem::new(Line::styled(
                    format!("{indent}{marker}{:<14} {}", r.status, r.label),
                    style,
                ))
            })
            .collect()
    };
    let mut st = ListState::default();
    if !rows.is_empty() {
        st.select(Some(app.growlight_tree.selected.min(rows.len() - 1)));
    }
    *st.offset_mut() = hit::list_window(
        rows.len(),
        app.growlight_tree.selected,
        pane_inner(area).height as usize,
    );
    let title = format!("growlight — {} row(s)", rows.len());
    let list = List::new(items)
        .block(Block::default().borders(Borders::ALL).title(title))
        .highlight_style(sel_style());
    f.render_stateful_widget(list, area, &mut st);
    record_list_rows(
        hits,
        area,
        ListId::Growlight,
        rows.len(),
        rows.len(),
        app.growlight_tree.selected,
    );
}

/// Right pane of the Growlight section: a fleet-header strip above a scrollable
/// markdown viewer of the selected tree node. Read-only — this section never
/// controls the loop.
fn render_growlight_detail(f: &mut Frame, app: &mut App, hits: &mut HitMap, area: Rect) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(6), Constraint::Min(1)])
        .split(area);
    render_growlight_header(f, app, rows[0]);

    let selected_kind = app.growlight_tree.selected_row().map(|r| r.kind);

    // The live runtime-baton node is a growlightd read, not a garden `read_file`:
    // render it straight from the polled `BatonReply` (so it stays live between
    // polls) instead of the keeperd-sourced `growlight_preview`.
    if selected_kind == Some(BacklogKind::RuntimeBaton) {
        let (title, content) = app.runtime_baton_view();
        render_scroll_body(
            f,
            rows[1],
            &content,
            &title,
            &mut app.preview_scroll,
            &mut app.preview_viewport,
            &mut app.preview_total,
            hits,
        );
        return;
    }

    // The bus-history node is a keeperd `tail_bus` read, eagerly loaded into
    // `growlight_bus`: render the parsed rows (newest first, alerts loud) straight
    // from that state through the styled scroll core — a keeper-sourced page that
    // works even with growlightd down.
    if selected_kind == Some(BacklogKind::Bus) {
        let lines = bus_lines(&app.growlight_bus);
        render_scroll_text(
            f,
            rows[1],
            Text::from(lines),
            "coordination bus — newest first  (read-only)",
            &mut app.preview_scroll,
            &mut app.preview_viewport,
            &mut app.preview_total,
            0,
            hits,
        );
        return;
    }

    // The injected-context node is an ASSEMBLED view: the protocol half (a keeperd
    // read cached in `growlight_injected_protocol`) + the live runtime baton (the
    // polled growlightd reply), concatenated in `inject.sh` boot framing. Render it
    // straight from that assembled text so it stays live between polls, and so it
    // works garden-only (protocol half + a placeholder) with growlightd down.
    if selected_kind == Some(BacklogKind::InjectedContext) {
        let (title, content) = app.injected_context_view();
        render_scroll_body(
            f,
            rows[1],
            &content,
            &title,
            &mut app.preview_scroll,
            &mut app.preview_viewport,
            &mut app.preview_total,
            hits,
        );
        return;
    }

    let placeholder = "(select a node — milestone · slice · task · loop context · live baton · bus · injected-context — to view it)";
    let title = if app.growlight_preview.is_empty() {
        "growlight detail (read-only)".to_string()
    } else {
        format!("{}  (read-only)", app.growlight_preview_title)
    };
    let content: &str = if app.growlight_preview.is_empty() {
        placeholder
    } else {
        app.growlight_preview.as_str()
    };
    render_scroll_body(
        f,
        rows[1],
        content,
        &title,
        &mut app.preview_scroll,
        &mut app.preview_viewport,
        &mut app.preview_total,
        hits,
    );
}

/// Left pane of the Growlight section's queue-v2 two-lane view (slice 007):
/// the urgent lane first, then the normal lane, then the collapsed archive —
/// each entry showing status + project + `after` links, milestones expanding to
/// their slice list. `v` toggles back to the legacy backlog tree.
fn render_growlight_v2(f: &mut Frame, app: &App, hits: &mut HitMap, area: Rect) {
    let Some(reply) = &app.growlight_queue_v2 else {
        let list = List::new(vec![ListItem::new("(queue-v2 list not loaded)")])
            .block(Block::default().borders(Borders::ALL).title("queue v2"));
        f.render_widget(list, area);
        return;
    };
    let rows = app.growlight_v2.rows(reply);
    let items: Vec<ListItem> = if rows.is_empty() {
        vec![ListItem::new("(queue-v2 list is empty)")]
    } else {
        rows.iter()
            .map(|r| {
                let indent = "  ".repeat(r.depth);
                let marker = if r.expandable {
                    if r.expanded { "- " } else { "+ " }
                } else {
                    "  "
                };
                let lane = match r.kind {
                    V2RowKind::Urgent => "U ",
                    V2RowKind::Normal => "N ",
                    _ => "  ",
                };
                let style = Style::default().fg(growlight_status_color(&r.status));
                ListItem::new(Line::styled(
                    format!("{indent}{lane}{marker}{:<14} {}", r.status, r.label),
                    style,
                ))
            })
            .collect()
    };
    let mut st = ListState::default();
    if !rows.is_empty() {
        st.select(Some(app.growlight_v2.selected.min(rows.len() - 1)));
    }
    *st.offset_mut() = hit::list_window(
        rows.len(),
        app.growlight_v2.selected,
        pane_inner(area).height as usize,
    );
    let title = format!("queue v2 — {} row(s)  (v back to backlog)", rows.len());
    let list = List::new(items)
        .block(Block::default().borders(Borders::ALL).title(title))
        .highlight_style(sel_style());
    f.render_stateful_widget(list, area, &mut st);
    record_list_rows(
        hits,
        area,
        ListId::GrowlightV2,
        rows.len(),
        rows.len(),
        app.growlight_v2.selected,
    );
}

/// Right pane of the queue-v2 view: the fleet header strip above the selected
/// row's detail (entry fields + session log, or a slice's status).
fn render_growlight_v2_detail(f: &mut Frame, app: &mut App, hits: &mut HitMap, area: Rect) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(6), Constraint::Min(1)])
        .split(area);
    render_growlight_header(f, app, rows[0]);
    let (title, content) = app.v2_detail_view();
    render_scroll_body(
        f,
        rows[1],
        &content,
        &title,
        &mut app.preview_scroll,
        &mut app.preview_viewport,
        &mut app.preview_total,
        hits,
    );
}

/// Pick a human status for one entry or slice. Each option carries a line on
/// what it does, because `done` on an entry archives it.
fn render_queue_status_pick(
    f: &mut Frame,
    target: &StatusTarget,
    current: &str,
    selected: usize,
    hits: &mut HitMap,
    area: Rect,
) {
    let rect = centered_rect(70, 40, area);
    f.render_widget(Clear, rect);
    let mut lines: Vec<Line> = vec![
        Line::from(vec![
            Span::styled(
                format!("{}  ", target.describe()),
                Style::default()
                    .add_modifier(Modifier::BOLD)
                    .fg(Color::Cyan),
            ),
            Span::raw(format!("(now: {current})")),
        ]),
        Line::raw(""),
    ];
    for (i, status) in HumanStatus::ALL.iter().enumerate() {
        let style = if i == selected {
            sel_style()
        } else {
            Style::default()
        };
        lines.push(Line::styled(
            format!(
                "{} {} {:<9} {}",
                if i == selected { ">" } else { " " },
                i + 1,
                status.word(),
                target.hint(*status)
            ),
            style,
        ));
    }
    lines.push(Line::raw(""));
    let y = rect.y + 1 + lines.len() as u16;
    lines.push(chip_line(
        hits,
        rect.x + 2,
        y,
        &[
            ("1 queued", hit::key(KeyCode::Char('1'))),
            ("2 blocked", hit::key(KeyCode::Char('2'))),
            ("3 deferred", hit::key(KeyCode::Char('3'))),
            ("4 done", hit::key(KeyCode::Char('4'))),
            ("Esc cancel", hit::key(KeyCode::Esc)),
        ],
    ));
    let p = Paragraph::new(lines)
        .block(Block::default().borders(Borders::ALL).title("set status"))
        .wrap(Wrap { trim: false });
    f.render_widget(p, rect);
}

/// Confirm a §6.9 mutating action: show the dry-run `view` (capped) and ask y/n.
fn render_queue_confirm(
    f: &mut Frame,
    action: &V2Action,
    preview: &str,
    error: Option<&str>,
    hits: &mut HitMap,
    area: Rect,
) {
    let rect = centered_rect(80, 60, area);
    f.render_widget(Clear, rect);
    let mut preview_lines: Vec<&str> = preview.lines().collect();
    let truncated = preview_lines.len() > 18;
    if truncated {
        preview_lines.truncate(18);
    }
    let mut lines: Vec<Line> = vec![
        Line::raw("Apply this queue-v2 change?"),
        Line::styled(
            format!("{}  →  {}", action.op(), action.target()),
            Style::default().add_modifier(Modifier::BOLD),
        ),
        Line::raw(action.change()),
        Line::raw(""),
        Line::styled(
            "dry-run result (the list as it would be):",
            Style::default().fg(Color::DarkGray),
        ),
    ];
    for l in preview_lines {
        lines.push(Line::raw(l.to_string()));
    }
    if truncated {
        lines.push(Line::styled(
            "… (preview truncated)",
            Style::default().fg(Color::DarkGray),
        ));
    }
    if let Some(e) = error {
        lines.push(Line::styled(
            format!("error: {e}"),
            Style::default().fg(Color::Red),
        ));
    }
    lines.push(Line::raw(""));
    let y = rect.y + 1 + lines.len() as u16;
    lines.push(yes_no_chips(hits, rect.x + 2, y, "y apply", "n cancel"));

    let p = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title("queue v2 — confirm"),
        )
        .wrap(Wrap { trim: false });
    f.render_widget(p, rect);
}

/// Collect the comma-separated `after` link list (`a`).
fn render_queue_edit_after(
    f: &mut Frame,
    entry: &str,
    buf: &str,
    error: Option<&str>,
    hits: &mut HitMap,
    area: Rect,
) {
    let rect = centered_rect(75, 40, area);
    f.render_widget(Clear, rect);
    let mut lines: Vec<Line> = vec![
        Line::from(vec![
            Span::styled(
                "entry: ",
                Style::default()
                    .add_modifier(Modifier::BOLD)
                    .fg(Color::Cyan),
            ),
            Span::raw(entry.to_string()),
        ]),
        Line::from(vec![
            Span::styled(
                "after: ",
                Style::default()
                    .add_modifier(Modifier::BOLD)
                    .fg(Color::Cyan),
            ),
            Span::raw(buf.to_string()),
        ]),
        Line::styled(
            "  (comma-separated ids; empty clears the links)",
            Style::default().fg(Color::DarkGray),
        ),
        Line::raw(""),
        Line::styled(
            "Replace the entry's `after` links — a linked entry waits for every id to be archived `done`.",
            Style::default().fg(Color::DarkGray),
        ),
    ];
    if let Some(e) = error {
        lines.push(Line::styled(
            format!("error: {e}"),
            Style::default().fg(Color::Red),
        ));
    }
    let y = rect.y + 1 + lines.len() as u16;
    lines.push(chip_line(
        hits,
        rect.x + 2,
        y,
        &[
            ("Enter edit", hit::key(KeyCode::Enter)),
            ("Esc cancel", hit::key(KeyCode::Esc)),
        ],
    ));

    let p = Paragraph::new(lines)
        .block(Block::default().borders(Borders::ALL).title("edit links"))
        .wrap(Wrap { trim: false });
    f.render_widget(p, rect);
}

/// Collect the `--reason` for a `queue_drop` (`d`).
fn render_queue_drop(
    f: &mut Frame,
    entry: &str,
    buf: &str,
    error: Option<&str>,
    hits: &mut HitMap,
    area: Rect,
) {
    let rect = centered_rect(75, 40, area);
    f.render_widget(Clear, rect);
    let mut lines: Vec<Line> = vec![
        Line::from(vec![
            Span::styled(
                "entry: ",
                Style::default()
                    .add_modifier(Modifier::BOLD)
                    .fg(Color::Cyan),
            ),
            Span::raw(entry.to_string()),
        ]),
        Line::from(vec![
            Span::styled(
                "reason: ",
                Style::default()
                    .add_modifier(Modifier::BOLD)
                    .fg(Color::Cyan),
            ),
            Span::raw(buf.to_string()),
        ]),
        Line::styled(
            "  (why the work is abandoned — recorded on the archived row)",
            Style::default().fg(Color::DarkGray),
        ),
        Line::raw(""),
        Line::styled(
            "Drops the entry to the archive as `dropped`; a live `after` naming it refuses the drop.",
            Style::default().fg(Color::DarkGray),
        ),
    ];
    if let Some(e) = error {
        lines.push(Line::styled(
            format!("error: {e}"),
            Style::default().fg(Color::Red),
        ));
    }
    let y = rect.y + 1 + lines.len() as u16;
    lines.push(chip_line(
        hits,
        rect.x + 2,
        y,
        &[
            ("Enter drop", hit::key(KeyCode::Enter)),
            ("Esc cancel", hit::key(KeyCode::Esc)),
        ],
    ));

    let p = Paragraph::new(lines)
        .block(Block::default().borders(Borders::ALL).title("drop entry"))
        .wrap(Wrap { trim: false });
    f.render_widget(p, rect);
}

/// The always-visible fleet header strip. Slice 003 renders live growlightd
/// process-state from the `status` poll ([`App::fleet`]): the admission gate,
/// running agents, and policy budgets. Below them, slice 004 shows the LIVE
/// runtime baton headline (the growlightd `baton` verb, [`App::growlight_runtime_baton`]),
/// falling back to the garden baton-LOG headline when growlightd is unreachable.
/// Soft-fails: an unreachable growlightd collapses the live lines to a single dim
/// "unreachable" line, but the garden baton-log headline still shows, so the
/// header is useful even with growlightd down.
///
/// The header comes from growlightd's `subscribe` stream (`FleetStatus` frames).
/// It still shows no *live* budget %: that per-agent reading rides the
/// `BudgetChanged` deltas, which the TUI does not fold yet. The header surfaces
/// the policy budget THRESHOLDS the status frame carries.
fn render_growlight_header(f: &mut Frame, app: &App, area: Rect) {
    let mut lines: Vec<Line> = Vec::new();
    match &app.fleet {
        FleetHeader::Live(s) => {
            let (arm, arm_color) = if s.fleet_enabled {
                ("armed", Color::Green)
            } else {
                ("disarmed", Color::DarkGray)
            };
            let (gate, gate_color) = if s.paused {
                ("paused", Color::Yellow)
            } else {
                ("active", arm_color)
            };
            // Line 1: the fleet gate + running-agent count.
            lines.push(Line::from(vec![
                Span::styled("fleet · ", Style::default().add_modifier(Modifier::BOLD)),
                Span::styled(
                    arm,
                    Style::default().fg(arm_color).add_modifier(Modifier::BOLD),
                ),
                Span::raw(" · "),
                Span::styled(gate, Style::default().fg(gate_color)),
                // Count the LIVE members, not the rows: an armed fleet lists every
                // roster member here, including ones that are idle (never spawned)
                // or exited, and calling those "running" is the overcount the
                // machine-readable `running` flag exists to prevent.
                Span::raw(format!(
                    " · {} agent(s) running",
                    s.agents.iter().filter(|a| a.running).count()
                )),
            ]));
            // Line 2: which agents are running (or the configured roster when the
            // fleet is idle/disarmed and nothing has spawned).
            let agents = if !s.agents.is_empty() {
                s.agents
                    .iter()
                    .map(fleet_agent_cell)
                    .collect::<Vec<_>>()
                    .join("  |  ")
            } else if !s.roster.is_empty() {
                let names = s
                    .roster
                    .iter()
                    .map(|m| m.agent.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                format!("none running (roster: {names})")
            } else {
                "none running".to_string()
            };
            lines.push(Line::styled(
                format!("agents · {agents}"),
                Style::default().fg(Color::Gray),
            ));
            // Line 3: the policy budget thresholds this device runs under.
            let p = &s.policy;
            lines.push(Line::styled(
                format!(
                    "budgets · ctx roll {}% / handoff {}% · halt 5h {}% 7d {}% · ≤{} concurrent",
                    p.ctx_roll_pct,
                    p.ctx_handoff_pct,
                    p.session_5h_halt_pct,
                    p.session_7d_halt_pct,
                    p.max_concurrent_agents,
                ),
                Style::default().fg(Color::DarkGray),
            ));
        }
        FleetHeader::Unreachable => lines.push(Line::styled(
            "growlightd unreachable — fleet status unavailable",
            Style::default().fg(Color::DarkGray),
        )),
        FleetHeader::Unknown => lines.push(Line::styled(
            "growlightd · fleet status not yet polled",
            Style::default().fg(Color::DarkGray),
        )),
    }
    // The baton headline. Prefer the LIVE runtime baton (slice 004, via the
    // growlightd `baton` verb) — the loop's actual carried state. Fall back to the
    // garden baton-LOG headline (a keeperd read, slice 003) when growlightd is
    // unreachable, so the header degrades but never blanks.
    match app
        .growlight_runtime_baton
        .as_ref()
        .filter(|b| !b.text.trim().is_empty())
    {
        Some(b) => {
            let head = runtime_baton_head(&b.text);
            let line = if head.is_empty() {
                // No parseable frontmatter head — show the first body line instead.
                baton_headline(&b.text)
                    .map(|h| format!("runtime baton · {h}"))
                    .unwrap_or_else(|| "runtime baton · (live)".to_string())
            } else {
                format!("runtime baton · {head}")
            };
            lines.push(Line::styled(line, Style::default().fg(Color::Cyan)));
        }
        None => {
            let title = app.growlight_baton_title.as_deref().unwrap_or("(none yet)");
            match app.growlight_baton.as_deref().and_then(baton_headline) {
                Some(h) => lines.push(Line::styled(
                    format!("loop baton · {title} — {h}"),
                    Style::default().fg(Color::Cyan),
                )),
                None => lines.push(Line::styled(
                    "loop baton · (no baton-log entries yet)",
                    Style::default().fg(Color::DarkGray),
                )),
            }
        }
    }
    let p = Paragraph::new(lines)
        .block(Block::default().borders(Borders::ALL).title("fleet"))
        .wrap(Wrap { trim: false });
    f.render_widget(p, area);
}

/// A coordination device-state's colour — the active writer stands out, idle is
/// calm, offline recedes. Shared by the peer list + the detail pane.
fn coord_state_color(state: &str) -> Color {
    match state {
        "online-active" => Color::Cyan,
        "online-idle" => Color::Green,
        "offline" => Color::DarkGray,
        _ => Color::Gray, // unknown / future label
    }
}

/// Left pane of the read-only Coordination section (M5e slice 004): this
/// device's live state in the title, then the flattened selection list — each
/// peer's device state, each shared chain's write-turn holder, then the conflict
/// sidecars. Read-only throughout.
fn render_coordination(f: &mut Frame, app: &App, hits: &mut HitMap, area: Rect) {
    let (title, items): (String, Vec<ListItem>) = match &app.coordination {
        None => (
            "coordination — (loading…)".to_string(),
            vec![ListItem::new("(loading coordination status…)")],
        ),
        Some(c) => {
            let title = format!(
                "coordination — this: {} [{}]",
                c.local_state,
                short_fp(&c.local_device_id),
            );
            let items: Vec<ListItem> = if app.coordination_rows.is_empty() {
                vec![ListItem::new("(no peers, turns, or conflicts)")]
            } else {
                app.coordination_rows
                    .iter()
                    .map(|row| match *row {
                        CoordRow::Peer(i) => match c.peers.get(i) {
                            Some(p) => ListItem::new(Line::styled(
                                format!("peer      {:>13}  {}", p.state, short_fp(&p.device_id)),
                                Style::default().fg(coord_state_color(&p.state)),
                            )),
                            None => ListItem::new(""),
                        },
                        CoordRow::Turn(i) => match c.turns.get(i) {
                            Some(t) => {
                                let holder = t
                                    .holder_device_id
                                    .as_deref()
                                    .map(short_fp)
                                    .unwrap_or("(free)");
                                ListItem::new(Line::raw(format!(
                                    "turn      {} → {}",
                                    t.chain, holder
                                )))
                            }
                            None => ListItem::new(""),
                        },
                        CoordRow::Sidecar(i) => match app.coordination_sidecars.get(i) {
                            Some(e) => ListItem::new(Line::styled(
                                format!("conflict  {}", e.name),
                                Style::default().fg(Color::Red),
                            )),
                            None => ListItem::new(""),
                        },
                    })
                    .collect()
            };
            (title, items)
        }
    };
    let mut st = ListState::default();
    if !app.coordination_rows.is_empty() {
        st.select(Some(
            app.coordination_selected
                .min(app.coordination_rows.len() - 1),
        ));
    }
    *st.offset_mut() = hit::list_window(
        app.coordination_rows.len(),
        app.coordination_selected,
        pane_inner(area).height as usize,
    );
    let list = List::new(items)
        .block(Block::default().borders(Borders::ALL).title(title))
        .highlight_style(sel_style());
    f.render_stateful_widget(list, area, &mut st);
    record_list_rows(
        hits,
        area,
        ListId::Coordination,
        app.coordination_rows.len(),
        app.coordination_rows.len(),
        app.coordination_selected,
    );
}

/// Right pane of the read-only Coordination section: a summary line, then the
/// selected row's detail — a peer/turn line, or the selected conflict sidecar's
/// contents (loaded via `read_file` on Enter). Read-only; never mutates.
fn render_coordination_detail(f: &mut Frame, app: &App, area: Rect) {
    let mut lines: Vec<Line> = Vec::new();
    match &app.coordination {
        None => lines.push(Line::raw("(loading coordination status…)")),
        Some(c) => {
            lines.push(Line::styled(
                format!(
                    "this device: {} [{}]",
                    c.local_state,
                    short_fp(&c.local_device_id)
                ),
                Style::default().add_modifier(Modifier::BOLD),
            ));
            lines.push(Line::raw(format!(
                "{} peer(s) · {} turn(s) · {} conflict(s)",
                c.peers.len(),
                c.turns.len(),
                app.coordination_sidecars.len(),
            )));
            lines.push(Line::raw(""));
            match app.selected_coordination_row() {
                Some(CoordRow::Peer(i)) => {
                    if let Some(p) = c.peers.get(i) {
                        lines.push(Line::styled(
                            "peer",
                            Style::default().add_modifier(Modifier::BOLD),
                        ));
                        lines.push(Line::raw(format!("device: {}", p.device_id)));
                        lines.push(Line::styled(
                            format!("state:  {}", p.state),
                            Style::default().fg(coord_state_color(&p.state)),
                        ));
                    }
                }
                Some(CoordRow::Turn(i)) => {
                    if let Some(t) = c.turns.get(i) {
                        lines.push(Line::styled(
                            "write-turn",
                            Style::default().add_modifier(Modifier::BOLD),
                        ));
                        lines.push(Line::raw(format!("chain:  {}", t.chain)));
                        match &t.holder_device_id {
                            Some(h) => lines.push(Line::raw(format!("holder: {h}"))),
                            None => lines.push(Line::styled(
                                "holder: (free — no device holds the turn)",
                                Style::default().fg(Color::DarkGray),
                            )),
                        }
                    }
                }
                Some(CoordRow::Sidecar(i)) => {
                    if let Some(e) = app.coordination_sidecars.get(i) {
                        lines.push(Line::styled(
                            format!("conflict sidecar — {}", e.name),
                            Style::default().add_modifier(Modifier::BOLD).fg(Color::Red),
                        ));
                        match &app.coordination_preview {
                            Some(body) => {
                                for l in body.lines() {
                                    lines.push(Line::raw(l.to_string()));
                                }
                            }
                            None => lines.push(Line::styled(
                                "  (press Enter to load this conflict's contents)",
                                Style::default().fg(Color::DarkGray),
                            )),
                        }
                    }
                }
                None => lines.push(Line::styled(
                    "(read-only — nothing to coordinate yet)",
                    Style::default().fg(Color::DarkGray),
                )),
            }
        }
    }
    let p = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title("coordination detail (read-only)"),
        )
        .wrap(Wrap { trim: false });
    f.render_widget(p, area);
}

fn render_deploy_force(f: &mut Frame, error: Option<&str>, hits: &mut HitMap, area: Rect) {
    let rect = centered_rect(70, 40, area);
    f.render_widget(Clear, rect);
    let mut lines: Vec<Line> = vec![
        Line::raw("Force-apply the deploy plan?"),
        Line::raw(""),
        Line::styled(
            "Each conflicting target is moved to <target>.softfig-bak, then overwritten.",
            Style::default().fg(Color::DarkGray),
        ),
    ];
    if let Some(e) = error {
        lines.push(Line::raw(""));
        lines.push(Line::styled(
            format!("error: {e}"),
            Style::default().fg(Color::Red),
        ));
    }
    lines.push(Line::raw(""));
    let y = rect.y + 1 + lines.len() as u16;
    lines.push(yes_no_chips(hits, rect.x + 2, y, "y force", "n cancel"));

    let p = Paragraph::new(lines)
        .block(Block::default().borders(Borders::ALL).title("force deploy"))
        .wrap(Wrap { trim: false });
    f.render_widget(p, rect);
}

/// Render `content` into `area` as a bordered, wrapped, vertically-scrollable
/// `Paragraph`, recording the live viewport + total wrapped-line count so the
/// shared scroll keys can page and clamp, and clamping `scroll` to the real
/// bottom. `title_base` gains a ` [NN%]` suffix when the content overflows the
/// viewport. Shared by the Browse preview and the growlight detail body so both
/// scroll byte-identically (the scroll keys drive the same `preview_*` fields).
#[allow(clippy::too_many_arguments)]
fn render_scroll_body(
    f: &mut Frame,
    area: Rect,
    content: &str,
    title_base: &str,
    scroll: &mut u16,
    viewport: &mut u16,
    total_out: &mut u16,
    hits: &mut HitMap,
) {
    render_scroll_text(
        f,
        area,
        Text::from(content),
        title_base,
        scroll,
        viewport,
        total_out,
        0,
        hits,
    );
}

/// The scroll core behind [`render_scroll_body`], taking pre-styled [`Text`] so a
/// caller can colour individual lines (the bus history renders `alert` rows loud).
/// Records the live viewport + wrapped-line total and clamps `scroll` to the real
/// bottom exactly as the `&str` path does, so every scrollable pane pages
/// identically. `top_pad` reserves fixed control row(s) inside the border above
/// the scrolling body (the preview's bionic toggle); callers without one pass 0.
#[allow(clippy::too_many_arguments)]
fn render_scroll_text(
    f: &mut Frame,
    area: Rect,
    text: Text<'_>,
    title_base: &str,
    scroll: &mut u16,
    viewport: &mut u16,
    total_out: &mut u16,
    top_pad: u16,
    hits: &mut HitMap,
) {
    // A press here starts a drag-scroll gesture (and a two-finger drag over
    // it arrives as wheel events, routed to the same offset).
    hits.push(area, Hit::Preview);
    // The border takes one row/column on each side; `top_pad` reserves the
    // pane's fixed control row(s) above the scrolling body.
    let inner = pane_inner(area);
    let body = Rect {
        x: inner.x,
        y: inner.y + top_pad.min(inner.height),
        width: inner.width,
        height: inner.height.saturating_sub(top_pad),
    };
    let inner_w = body.width;
    let inner_h = body.height;

    let para = Paragraph::new(text).wrap(Wrap { trim: false });
    let total = para.line_count(inner_w) as u16;

    *viewport = inner_h;
    *total_out = total;
    let max = total.saturating_sub(inner_h);
    let offset = (*scroll).min(max);
    *scroll = offset;

    let title = if total > inner_h {
        let pct = if max == 0 {
            100
        } else {
            (offset as u32 * 100 / max as u32) as u16
        };
        format!("{title_base}  [{pct}%]")
    } else {
        title_base.to_string()
    };

    // The frame is drawn separately from the body so the body can start below
    // any reserved control row while sharing the outer border and title.
    f.render_widget(Block::default().borders(Borders::ALL).title(title), area);
    let p = para.scroll((offset, 0));
    f.render_widget(p, body);
}

/// Build the styled history lines for the bus pane (slice 005): newest-first rows,
/// each `from → to  [kind]  body` (body newlines flattened to keep one row per
/// message), with `alert` rows rendered LOUD (bold red). Empty → a calm dim
/// placeholder. Pure (a `Vec<Line>`), so the alert emphasis is unit-testable.
fn bus_lines(rows: &[BusRow]) -> Vec<Line<'static>> {
    if rows.is_empty() {
        return vec![Line::styled(
            "(no coordination-bus messages yet)",
            Style::default().fg(Color::DarkGray),
        )];
    }
    rows.iter()
        .map(|r| {
            let body = r.body.replace('\n', " ");
            let text = format!("{} → {}  [{}]  {}", r.from, r.to, r.kind, body);
            let style = if r.is_alert {
                Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)
            } else {
                Style::default()
            };
            Line::styled(text, style)
        })
        .collect()
}

fn render_add_share(
    f: &mut Frame,
    mount_path: &str,
    error: Option<&str>,
    hits: &mut HitMap,
    area: Rect,
) {
    let rect = centered_rect(75, 40, area);
    f.render_widget(Clear, rect);
    let mut lines: Vec<Line> = vec![
        Line::from(vec![
            Span::styled(
                "folder: ",
                Style::default()
                    .add_modifier(Modifier::BOLD)
                    .fg(Color::Cyan),
            ),
            Span::raw(mount_path.to_string()),
        ]),
        Line::styled(
            "  (garden-relative, /-separated — e.g. projects/journals)",
            Style::default().fg(Color::DarkGray),
        ),
        Line::raw(""),
        Line::raw("Share this folder across your paired devices."),
        Line::styled(
            "The collaborative key ceremony runs once ≥2 members are online.",
            Style::default().fg(Color::DarkGray),
        ),
        Line::raw(""),
    ];
    if let Some(e) = error {
        lines.push(Line::styled(
            format!("error: {e}"),
            Style::default().fg(Color::Red),
        ));
    }
    let y = rect.y + 1 + lines.len() as u16;
    lines.push(chip_line(
        hits,
        rect.x + 2,
        y,
        &[
            ("Enter share", hit::key(KeyCode::Enter)),
            ("Esc cancel", hit::key(KeyCode::Esc)),
        ],
    ));

    let p = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title("share a folder"),
        )
        .wrap(Wrap { trim: false });
    f.render_widget(p, rect);
}

fn render_remove_share(
    f: &mut Frame,
    id: &str,
    mount_path: &str,
    error: Option<&str>,
    hits: &mut HitMap,
    area: Rect,
) {
    let rect = centered_rect(70, 40, area);
    f.render_widget(Clear, rect);
    let mut lines: Vec<Line> = vec![
        Line::raw(format!("Un-share {mount_path}?")),
        Line::raw(format!("  id {id}")),
        Line::raw(""),
        Line::styled(
            "Drops this device's membership row; the chain's objects stay until gc.",
            Style::default().fg(Color::DarkGray),
        ),
    ];
    if let Some(e) = error {
        lines.push(Line::raw(""));
        lines.push(Line::styled(
            format!("error: {e}"),
            Style::default().fg(Color::Red),
        ));
    }
    lines.push(Line::raw(""));
    let y = rect.y + 1 + lines.len() as u16;
    lines.push(yes_no_chips(hits, rect.x + 2, y, "y un-share", "n cancel"));

    let p = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title("un-share folder"),
        )
        .wrap(Wrap { trim: false });
    f.render_widget(p, rect);
}

/// M3c: the full-body editor pane. Renders only the visible viewport slice of
/// the cached styled lines (raw source or bionic), keeps the cursor row in
/// view, and parks the terminal cursor on the editing position in raw mode.
fn render_editor(f: &mut Frame, app: &mut App, hits: &mut HitMap, area: Rect) {
    let inner = pane_inner(area);
    let Some(ed) = app.editor.as_mut() else {
        let p = Paragraph::new("(no file open)")
            .block(Block::default().borders(Borders::ALL).title("editor"));
        f.render_widget(p, area);
        return;
    };
    // One pane row is the touch view switch; the rest is text. On a pane too
    // short for both, the switch yields (keyboard `Tab` still toggles).
    let switch_h: u16 = if inner.height >= 2 { 1 } else { 0 };
    let text_h = inner.height.saturating_sub(switch_h);
    ed.set_viewport(text_h);
    if ed.mode == EditorMode::Raw {
        ed.scroll_to_cursor();
    }

    let mode = match ed.mode {
        EditorMode::Raw => "raw",
        EditorMode::Bionic => "bionic (read-only)",
    };
    let (row, col) = ed.position();
    let mut title = format!("edit {}  · {mode}", ed.path);
    if ed.dirty {
        title.push_str("  · modified");
    }
    if ed.read_only.is_some() {
        title.push_str("  · READ-ONLY");
    }
    title.push_str(&format!(
        "  · {row}:{col}  · Tab toggle · Ctrl+S save · Esc exit"
    ));

    let start = ed.scroll as usize;
    let shown: Vec<Line> = {
        let doc = ed.doc();
        let end = (start + text_h as usize).min(doc.len());
        if start < end {
            doc[start..end].to_vec()
        } else {
            Vec::new()
        }
    };
    // Selection highlight: patch the visible slice so the selected char range
    // reads reversed. Only the visible lines are touched, and only while a
    // selection exists.
    let bounds = ed.selection_bounds();
    let shown: Vec<Line> = shown
        .into_iter()
        .enumerate()
        .map(|(i, line)| {
            let logical = start + i;
            match bounds.and_then(|(s, e)| selection_in_line(logical, s, e)) {
                Some((from, to)) => highlight_line(&line, from, to),
                None => line,
            }
        })
        .collect();
    let mut body: Vec<Line> = Vec::with_capacity(shown.len() + 1);
    if switch_h == 1 {
        body.push(Line::raw("")); // make room for the switch row
    }
    body.extend(shown);
    let p = Paragraph::new(body).block(Block::default().borders(Borders::ALL).title(title));
    f.render_widget(p, area);

    // The touch view switch: `raw [█───] bionic` / `raw [───█] bionic`.
    // Tapping either word selects that view directly; the track toggles.
    let dim = Style::default().fg(Color::DarkGray);
    if switch_h == 1 {
        let y = inner.y;
        let mut x = inner.x;
        let mut spans: Vec<Span<'static>> = Vec::new();
        spans.push(Span::styled("view ", dim));
        x += 5;
        spans.push(Span::styled(
            "raw",
            if ed.mode == EditorMode::Raw {
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD)
            } else {
                dim
            },
        ));
        hits.push(Rect::new(x, y, 3, 1), Hit::EditorView(false));
        x += 3;
        spans.push(Span::raw(" "));
        x += 1;
        let track = if ed.mode == EditorMode::Bionic {
            "[───█]"
        } else {
            "[█───]"
        };
        spans.push(Span::styled(
            track,
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ));
        hits.push(
            Rect::new(x, y, 6, 1),
            Hit::EditorView(ed.mode == EditorMode::Raw),
        );
        x += 6;
        spans.push(Span::raw(" "));
        x += 1;
        spans.push(Span::styled(
            "bionic",
            if ed.mode == EditorMode::Bionic {
                Style::default()
                    .fg(Color::Magenta)
                    .add_modifier(Modifier::BOLD)
            } else {
                dim
            },
        ));
        hits.push(Rect::new(x, y, 6, 1), Hit::EditorView(true));
        f.render_widget(
            Paragraph::new(Line::from(spans)),
            Rect::new(inner.x, y, inner.width, 1),
        );
    }

    // Tap-to-place-caret zones (raw mode) + a drag/wheel body zone under them.
    let text_top = inner.y + switch_h;
    if text_h > 0 {
        hits.push(
            Rect::new(inner.x, text_top, inner.width, text_h),
            Hit::EditorBody,
        );
        // Line zones exist in both modes: raw uses them for tap-to-caret and
        // drag-select, bionic for the double-tap word selection + extend
        // (plain bionic drags still free-scroll — decided in `drag_to`).
        for i in 0..text_h {
            let line = start + i as usize;
            if line >= ed.line_count() {
                break;
            }
            hits.push(
                Rect::new(inner.x, text_top + i, inner.width, 1),
                Hit::EditorLine {
                    row: line,
                    x0: inner.x,
                },
            );
        }
    }

    // Park the terminal cursor on the editing position in raw mode; bionic is
    // a read-only reading view.
    if ed.mode == EditorMode::Raw && text_h > 0 && area.width > 2 {
        let visible_row = ed.cursor().0.saturating_sub(ed.scroll as usize) as u16;
        if visible_row < text_h {
            let x = inner.x + (col.saturating_sub(1) as u16).min(inner.width.saturating_sub(1));
            let y = text_top + visible_row;
            f.set_cursor_position((x, y));
        }
    }
}

/// The inclusive char range of the selection within `line`, if it intersects
/// that line at all. `to_incl` is capped by the caller's `highlight_line`.
fn selection_in_line(
    line: usize,
    (sr, sc): (usize, usize),
    (er, ec): (usize, usize),
) -> Option<(usize, usize)> {
    if line < sr || line > er {
        return None;
    }
    let from = if line == sr { sc } else { 0 };
    let to_incl = if line == er { ec } else { usize::MAX };
    Some((from, to_incl))
}

/// Rebuild a line's spans with the inclusive char range `from..=to_incl`
/// marked REVERSED, splitting spans at the range edges so the raw/bionic
/// syntax colours survive the patch.
fn highlight_line(line: &Line<'static>, from: usize, to_incl: usize) -> Line<'static> {
    let mut out: Vec<Span<'static>> = Vec::new();
    let mut idx = 0usize;
    for span in &line.spans {
        let chars: Vec<char> = span.content.chars().collect();
        let start = idx;
        let end = idx + chars.len(); // exclusive
        idx = end;
        let sel_end = to_incl.saturating_add(1); // exclusive
        let pieces = [
            (start, end.min(from), false),
            (start.max(from), end.min(sel_end), true),
            (start.max(sel_end), end, false),
        ];
        for (s, e, selected) in pieces {
            let (s, e) = (s.max(start), e.min(end));
            if e <= s {
                continue;
            }
            let text: String = chars[s - start..e - start].iter().collect();
            let style = if selected {
                span.style.add_modifier(Modifier::REVERSED)
            } else {
                span.style
            };
            out.push(Span::styled(text, style));
        }
    }
    Line::from(out)
}

/// The text-selection magnifier: while a finger is down and dragging a
/// selection in the editor, a small card floats just above the touch point
/// showing the line around the caret with the caret char marked and the
/// selected chars reversed — so the finger never hides what is being
/// selected. Feedback only: it records no hit zones.
fn render_magnifier(f: &mut Frame, app: &App, area: Rect) {
    if app.view != View::Editor {
        return;
    }
    let Some((px, py)) = app.selection_pointer() else {
        return;
    };
    let Some(ed) = app.editor.as_ref() else {
        return;
    };
    let width = 34u16.min(area.width.saturating_sub(2)).max(12);
    let height = 3u16;
    let x = px
        .saturating_sub(width / 2)
        .min(area.right().saturating_sub(width))
        .max(area.x);
    // Float it above the finger; flip below only when there is no room above.
    let above = py.saturating_sub(height + 1);
    let y = if above > area.y {
        above
    } else {
        (py + 2).min(area.bottom().saturating_sub(height))
    };
    let rect = Rect::new(x, y, width, height);
    f.render_widget(Clear, rect);

    let (row, col) = ed.cursor();
    let chars: Vec<char> = ed.line_text(row).chars().collect();
    let inner_w = width.saturating_sub(2) as usize;
    let from = col.saturating_sub(inner_w / 2).min(chars.len());
    let to = (from + inner_w).min(chars.len());
    let mut spans: Vec<Span<'static>> = Vec::new();
    for (i, c) in chars.iter().enumerate().take(to).skip(from) {
        let at_caret = i == col;
        let selected = ed.selection_contains(row, i);
        let mut style = Style::default();
        if selected {
            style = style.add_modifier(Modifier::REVERSED);
        }
        if at_caret {
            style = style.fg(Color::Black).bg(Color::Yellow);
        }
        spans.push(Span::styled(c.to_string(), style));
    }
    if col >= chars.len() {
        spans.push(Span::styled("▏", Style::default().fg(Color::Yellow)));
    }
    let selected = ed.selected_text().map_or(0, |t| t.chars().count());
    let title = if selected > 0 {
        format!("cursor {}:{} · sel {selected}", row + 1, col + 1)
    } else {
        format!("cursor {}:{}", row + 1, col + 1)
    };
    let p = Paragraph::new(Line::from(spans)).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Yellow))
            .title(title),
    );
    f.render_widget(p, rect);
}

/// M3c: the unsaved-changes confirm shown when leaving a dirty editor.
fn render_editor_discard(f: &mut Frame, hits: &mut HitMap, area: Rect) {
    let rect = centered_rect(60, 30, area);
    f.render_widget(Clear, rect);
    let mut lines: Vec<Line> = vec![Line::raw("This file has unsaved changes."), Line::raw("")];
    let y = rect.y + 1 + lines.len() as u16;
    lines.push(chip_line(
        hits,
        rect.x + 2,
        y,
        &[
            ("s save", hit::key(KeyCode::Char('s'))),
            ("d discard", hit::key(KeyCode::Char('d'))),
            ("Esc back", hit::key(KeyCode::Esc)),
        ],
    ));
    let p = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title("unsaved changes"),
        )
        .wrap(Wrap { trim: false });
    f.render_widget(p, rect);
}

fn render_preview(f: &mut Frame, app: &mut App, hits: &mut HitMap, area: Rect) {
    let mut title = app.preview_title.clone();
    // M2c: flag inline `<vault id=…>` regions so the user knows `x` opens the
    // per-region reveal picker for this file.
    if !app.regions.is_empty() {
        let n = app.regions.len();
        let plural = if n == 1 { "region" } else { "regions" };
        title.push_str(&format!("  · {n} vault {plural} (x)"));
    }

    // The touch toggle owns one fixed row just inside the top border; the
    // body scrolls below it. A tiny pane yields no chip (the `b` key still
    // toggles). The chip zone is recorded after the body's so it wins.
    let inner = pane_inner(area);
    let show_chip = inner.height >= 2 && inner.width >= 12;
    let top_pad = u16::from(show_chip);
    let chip = show_chip.then(|| {
        let (label, style) = if app.preview_bionic {
            (
                "[ bionic ✓ ]",
                Style::default()
                    .fg(Color::Magenta)
                    .add_modifier(Modifier::BOLD),
            )
        } else {
            ("[ bionic ]", Style::default().fg(Color::DarkGray))
        };
        (
            label,
            style,
            Rect::new(inner.x, inner.y, label.chars().count() as u16, 1),
        )
    });
    if let Some((label, style, _)) = chip {
        f.render_widget(
            Paragraph::new(Line::from(vec![
                Span::styled(label, style),
                Span::styled("  tap or b", Style::default().fg(Color::DarkGray)),
            ])),
            Rect::new(inner.x, inner.y, inner.width, 1),
        );
    }

    let text = if app.preview_bionic {
        Text::from(app.preview_bionic_lines().unwrap_or(&[]).to_vec())
    } else {
        Text::from(app.preview.as_str())
    };
    render_scroll_text(
        f,
        area,
        text,
        &title,
        &mut app.preview_scroll,
        &mut app.preview_viewport,
        &mut app.preview_total,
        top_pad,
        hits,
    );
    // Recorded after the body's whole-pane zone so a tap on the chip
    // resolves to the toggle, not the drag-scroll anchor.
    if let Some((_, _, rect)) = chip {
        hits.push(rect, Hit::PreviewBionic);
    }
}

fn render_footer(f: &mut Frame, app: &App, area: Rect) {
    // The action chips moved into the floating menu button, so the footer is
    // status + one dim hint again.
    let line = Line::from(vec![
        Span::styled(
            format!(" {} ", app.status),
            Style::default().fg(Color::Black).bg(Color::Gray),
        ),
        Span::raw(" "),
        Span::styled(
            "☰ menu — tap to open · hold & move to reposition",
            Style::default().fg(Color::DarkGray),
        ),
    ]);
    f.render_widget(Paragraph::new(line), area);
}

fn centered_rect(px: u16, py: u16, area: Rect) -> Rect {
    let v = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - py) / 2),
            Constraint::Percentage(py),
            Constraint::Percentage((100 - py) / 2),
        ])
        .split(area);
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - px) / 2),
            Constraint::Percentage(px),
            Constraint::Percentage((100 - px) / 2),
        ])
        .split(v[1])[1]
}

fn render_palette(f: &mut Frame, buf: &str, scroll: usize, hits: &mut HitMap, area: Rect) {
    let rect = centered_rect(80, 85, area);
    f.render_widget(Clear, rect);
    let inner = pane_inner(rect);
    let mut lines: Vec<Line> = vec![Line::raw(format!(":{buf}")), Line::raw("")];
    let y = rect.y + 1 + lines.len() as u16;
    lines.push(chip_line(
        hits,
        rect.x + 2,
        y,
        &[
            ("Enter run", hit::key(KeyCode::Enter)),
            ("Esc cancel", hit::key(KeyCode::Esc)),
        ],
    ));
    lines.push(Line::raw(""));
    // Tappable command rows: a touch user picks a command instead of typing.
    // The list scrolls (wheel/drag) so rows past the visible budget stay
    // reachable; the list-area zone is recorded first so row zones win taps.
    let rows = command_menu();
    let total = rows.len();
    let budget = inner.height.saturating_sub(3) as usize;
    let offset = scroll.min(total.saturating_sub(1));
    if budget > 0 {
        hits.push(
            Rect::new(inner.x, inner.y + 3, inner.width, budget as u16),
            Hit::PaletteBody,
        );
    }
    for (i, (name, description)) in rows.into_iter().skip(offset).take(budget).enumerate() {
        let row_y = inner.y + 3 + i as u16;
        hits.push(
            Rect::new(inner.x, row_y, inner.width, 1),
            Hit::PalettePick(name),
        );
        lines.push(Line::from(vec![
            Span::styled(format!("  {name:<12}"), Style::default().fg(Color::Cyan)),
            Span::styled(
                description.to_string(),
                Style::default().fg(Color::DarkGray),
            ),
        ]));
    }
    let title = if total > budget {
        format!(
            "commands — type or tap · {}–{}/{total}",
            offset + 1,
            (offset + budget).min(total)
        )
    } else {
        "commands — type or tap".to_string()
    };
    let p = Paragraph::new(lines)
        .block(Block::default().borders(Borders::ALL).title(title))
        .wrap(Wrap { trim: false });
    f.render_widget(p, rect);
}

fn render_unlock(f: &mut Frame, buf: &str, error: Option<&str>, hits: &mut HitMap, area: Rect) {
    let rect = centered_rect(60, 30, area);
    f.render_widget(Clear, rect);
    let masked: String = "*".repeat(buf.chars().count());
    let mut lines: Vec<Line> = vec![Line::raw(format!("passphrase: {masked}")), Line::raw("")];
    let y = rect.y + 1 + lines.len() as u16;
    lines.push(chip_line(
        hits,
        rect.x + 2,
        y,
        &[
            ("Enter unlock", hit::key(KeyCode::Enter)),
            ("Esc cancel", hit::key(KeyCode::Esc)),
        ],
    ));
    if let Some(e) = error {
        lines.push(Line::raw(""));
        lines.push(Line::styled(
            format!("error: {e}"),
            Style::default().fg(Color::Red),
        ));
    }
    let p = Paragraph::new(lines)
        .block(Block::default().borders(Borders::ALL).title("unlock vault"))
        .wrap(Wrap { trim: false });
    f.render_widget(p, rect);
}

fn render_reveal(
    f: &mut Frame,
    path: &str,
    id: Option<&str>,
    buf: &str,
    error: Option<&str>,
    hits: &mut HitMap,
    area: Rect,
) {
    let rect = centered_rect(70, 35, area);
    f.render_widget(Clear, rect);
    let masked: String = "*".repeat(buf.chars().count());
    // Name the exact target: a single inline region (M2c) vs. the whole file (M2b).
    let target = match id {
        Some(id) => format!("region <{id}> of {path}"),
        None => path.to_string(),
    };
    let mut lines: Vec<Line> = vec![
        Line::raw(format!("reveal {target}")),
        Line::raw(""),
        Line::raw(format!("master password: {masked}")),
        Line::raw(""),
    ];
    let y = rect.y + 1 + lines.len() as u16;
    lines.push(chip_line(
        hits,
        rect.x + 2,
        y,
        &[
            ("Enter reveal", hit::key(KeyCode::Enter)),
            ("Esc cancel", hit::key(KeyCode::Esc)),
        ],
    ));
    lines.push(Line::raw(""));
    lines.push(Line::styled(
        "plaintext is written to a 0600 temp file — never shown here",
        Style::default().fg(Color::DarkGray),
    ));
    if let Some(e) = error {
        lines.push(Line::raw(""));
        lines.push(Line::styled(
            format!("error: {e}"),
            Style::default().fg(Color::Red),
        ));
    }
    let p = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title("reveal secret"),
        )
        .wrap(Wrap { trim: false });
    f.render_widget(p, rect);
}

/// M2c: the inline-region picker. Lists the file's `<vault id=…>` region ids;
/// `Enter` on the highlighted one advances to the masked-password prompt.
fn render_reveal_region(
    f: &mut Frame,
    path: &str,
    ids: &[String],
    selected: usize,
    hits: &mut HitMap,
    area: Rect,
) {
    let rect = centered_rect(70, 45, area);
    f.render_widget(Clear, rect);
    let mut lines: Vec<Line> = Vec::new();
    lines.push(Line::raw(format!("inline vault regions in {path}")));
    lines.push(Line::raw(""));
    let inner = pane_inner(rect);
    for (i, id) in ids.iter().enumerate() {
        let marker = if i == selected { "› " } else { "  " };
        let style = if i == selected {
            sel_style()
        } else {
            Style::default()
        };
        // One tappable zone per region row: tap selects, tapping the selected
        // row again advances to the masked-password prompt.
        hits.push(
            Rect::new(inner.x, inner.y + 2 + i as u16, inner.width, 1),
            Hit::RegionRow(i),
        );
        lines.push(Line::styled(format!("{marker}<{id}>"), style));
    }
    lines.push(Line::raw(""));
    let y = rect.y + 1 + lines.len() as u16;
    lines.push(chip_line(
        hits,
        rect.x + 2,
        y,
        &[
            ("Enter reveal region", hit::key(KeyCode::Enter)),
            ("Esc cancel", hit::key(KeyCode::Esc)),
        ],
    ));
    let p = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title("reveal — pick a region"),
        )
        .wrap(Wrap { trim: false });
    f.render_widget(p, rect);
}

fn render_pair_begin(
    f: &mut Frame,
    fingerprint: &str,
    endpoint: &str,
    focus: PairField,
    error: Option<&str>,
    hits: &mut HitMap,
    area: Rect,
) {
    let rect = centered_rect(75, 45, area);
    f.render_widget(Clear, rect);

    let focused = Style::default()
        .add_modifier(Modifier::BOLD)
        .fg(Color::Cyan);
    let unfocused = Style::default().fg(Color::Gray);
    let mark = |on: bool| if on { "> " } else { "  " };
    let fp_on = focus == PairField::Fingerprint;
    let ep_on = focus == PairField::Endpoint;

    // Tap the *other* field row to move focus (the same toggle as Tab), so a
    // touch user never needs a keyboard to switch between the two inputs.
    let inner = pane_inner(rect);
    if !fp_on {
        hits.push(
            Rect::new(inner.x, inner.y, inner.width, 1),
            Hit::Key(hit::key(KeyCode::Tab)),
        );
    }
    if !ep_on {
        hits.push(
            Rect::new(inner.x, inner.y + 1, inner.width, 1),
            Hit::Key(hit::key(KeyCode::Tab)),
        );
    }

    let mut lines: Vec<Line> = vec![
        Line::from(vec![
            Span::styled(
                format!("{}fingerprint: ", mark(fp_on)),
                if fp_on { focused } else { unfocused },
            ),
            Span::raw(fingerprint.to_string()),
        ]),
        Line::from(vec![
            Span::styled(
                format!("{}endpoint:    ", mark(ep_on)),
                if ep_on { focused } else { unfocused },
            ),
            Span::raw(endpoint.to_string()),
        ]),
        Line::styled(
            "  (endpoint optional — host:port; leave blank to use mDNS discovery)",
            Style::default().fg(Color::DarkGray),
        ),
        Line::raw(""),
    ];
    if let Some(e) = error {
        lines.push(Line::styled(
            format!("error: {e}"),
            Style::default().fg(Color::Red),
        ));
    }
    let y = rect.y + 1 + lines.len() as u16;
    lines.push(chip_line(
        hits,
        rect.x + 2,
        y,
        &[
            ("Enter pair", hit::key(KeyCode::Enter)),
            ("Tab field", hit::key(KeyCode::Tab)),
            ("Esc cancel", hit::key(KeyCode::Esc)),
        ],
    ));

    let p = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title("pair a device"),
        )
        .wrap(Wrap { trim: false });
    f.render_widget(p, rect);
}

fn render_pair_confirm(
    f: &mut Frame,
    sas: &str,
    fingerprint: &str,
    name: &str,
    error: Option<&str>,
    hits: &mut HitMap,
    area: Rect,
) {
    let rect = centered_rect(70, 45, area);
    f.render_widget(Clear, rect);
    let mut lines: Vec<Line> = vec![
        Line::raw(format!("peer:        {name}")),
        Line::raw(format!("fingerprint: {fingerprint}")),
        Line::raw(""),
        Line::styled(
            format!("SAS  {sas}"),
            Style::default()
                .add_modifier(Modifier::BOLD)
                .fg(Color::Green),
        ),
        Line::raw(""),
        Line::raw("Compare this code with the other device."),
    ];
    if let Some(e) = error {
        lines.push(Line::raw(""));
        lines.push(Line::styled(
            format!("error: {e}"),
            Style::default().fg(Color::Red),
        ));
    }
    lines.push(Line::raw(""));
    let y = rect.y + 1 + lines.len() as u16;
    lines.push(yes_no_chips(hits, rect.x + 2, y, "y confirm", "n abort"));

    let p = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title("confirm pairing"),
        )
        .wrap(Wrap { trim: false });
    f.render_widget(p, rect);
}

fn render_unpair(
    f: &mut Frame,
    fingerprint: &str,
    name: &str,
    error: Option<&str>,
    hits: &mut HitMap,
    area: Rect,
) {
    let rect = centered_rect(65, 35, area);
    f.render_widget(Clear, rect);
    let mut lines: Vec<Line> = vec![
        Line::raw(format!("Remove {name} from the trust ring?")),
        Line::raw(format!("  {fingerprint}")),
    ];
    if let Some(e) = error {
        lines.push(Line::raw(""));
        lines.push(Line::styled(
            format!("error: {e}"),
            Style::default().fg(Color::Red),
        ));
    }
    lines.push(Line::raw(""));
    let y = rect.y + 1 + lines.len() as u16;
    lines.push(yes_no_chips(hits, rect.x + 2, y, "y unpair", "n cancel"));

    let p = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title("unpair device"),
        )
        .wrap(Wrap { trim: false });
    f.render_widget(p, rect);
}

fn render_replica_grant(
    f: &mut Frame,
    fingerprint: &str,
    error: Option<&str>,
    hits: &mut HitMap,
    area: Rect,
) {
    let rect = centered_rect(75, 40, area);
    f.render_widget(Clear, rect);
    let mut lines: Vec<Line> = vec![
        Line::from(vec![
            Span::styled(
                "fingerprint: ",
                Style::default()
                    .add_modifier(Modifier::BOLD)
                    .fg(Color::Cyan),
            ),
            Span::raw(fingerprint.to_string()),
        ]),
        Line::styled(
            "  (a paired device's id — full or a unique prefix)",
            Style::default().fg(Color::DarkGray),
        ),
        Line::raw(""),
        Line::raw("Grant this device permission to back up my chain (ciphertext only)."),
        Line::raw(""),
    ];
    if let Some(e) = error {
        lines.push(Line::styled(
            format!("error: {e}"),
            Style::default().fg(Color::Red),
        ));
    }
    let y = rect.y + 1 + lines.len() as u16;
    lines.push(chip_line(
        hits,
        rect.x + 2,
        y,
        &[
            ("Enter grant", hit::key(KeyCode::Enter)),
            ("Esc cancel", hit::key(KeyCode::Esc)),
        ],
    ));

    let p = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title("grant backup host"),
        )
        .wrap(Wrap { trim: false });
    f.render_widget(p, rect);
}

fn render_replica_revoke(
    f: &mut Frame,
    fingerprint: &str,
    name: Option<&str>,
    error: Option<&str>,
    hits: &mut HitMap,
    area: Rect,
) {
    let rect = centered_rect(70, 40, area);
    f.render_widget(Clear, rect);
    let who = name.unwrap_or("this host");
    let mut lines: Vec<Line> = vec![
        Line::raw(format!("Stop backing up my chain to {who}?")),
        Line::raw(format!("  {fingerprint}")),
        Line::raw(""),
        Line::styled(
            "It keeps any ciphertext already pushed; only future pushes stop.",
            Style::default().fg(Color::DarkGray),
        ),
    ];
    if let Some(e) = error {
        lines.push(Line::raw(""));
        lines.push(Line::styled(
            format!("error: {e}"),
            Style::default().fg(Color::Red),
        ));
    }
    lines.push(Line::raw(""));
    let y = rect.y + 1 + lines.len() as u16;
    lines.push(yes_no_chips(hits, rect.x + 2, y, "y revoke", "n cancel"));

    let p = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title("revoke backup host"),
        )
        .wrap(Wrap { trim: false });
    f.render_widget(p, rect);
}

fn render_form(f: &mut Frame, form: &ActionForm, hits: &mut HitMap, area: Rect) {
    let rect = centered_rect(80, 70, area);
    f.render_widget(Clear, rect);

    let mut lines: Vec<Line> = Vec::new();
    for (i, field) in form.fields.iter().enumerate() {
        let focused = i == form.focus;
        let marker = if focused { "> " } else { "  " };
        let label_style = if focused {
            Style::default()
                .add_modifier(Modifier::BOLD)
                .fg(Color::Cyan)
        } else {
            Style::default().fg(Color::Gray)
        };
        // The field's first row is a tap target: tapping focuses that field
        // (the same state Tab / ↑↓ move, so touch and keys agree).
        let field_y = rect.y + 1 + lines.len() as u16;
        hits.push(
            Rect::new(rect.x + 1, field_y, rect.width.saturating_sub(2), 1),
            Hit::FormField(i),
        );
        match &field.value {
            FieldValue::Line(s) => {
                lines.push(Line::from(vec![
                    Span::styled(format!("{marker}{}: ", field.label), label_style),
                    Span::raw(s.clone()),
                ]));
            }
            FieldValue::Body(t) => {
                lines.push(Line::styled(
                    format!("{marker}{}:", field.label),
                    label_style,
                ));
                for bl in t.lines() {
                    lines.push(Line::from(format!("    {bl}")));
                }
            }
        }
    }
    lines.push(Line::raw(""));
    if let Some(e) = &form.error {
        lines.push(Line::styled(
            format!("error: {e}"),
            Style::default().fg(Color::Red),
        ));
    }
    let y = rect.y + 1 + lines.len() as u16;
    lines.push(chip_line(
        hits,
        rect.x + 2,
        y,
        &[
            (
                "Ctrl-S submit",
                KeyEvent::new(KeyCode::Char('s'), KeyModifiers::CONTROL),
            ),
            ("Esc cancel", hit::key(KeyCode::Esc)),
        ],
    ));
    lines.push(Line::styled(
        "Tab/↑↓ field · Enter newline in a body field",
        Style::default().fg(Color::DarkGray),
    ));

    let p = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(form.kind.title()),
        )
        .wrap(Wrap { trim: false });
    f.render_widget(p, rect);
}

fn render_help(f: &mut Frame, hits: &mut HitMap, area: Rect) {
    let rect = centered_rect(82, 90, area);
    f.render_widget(Clear, rect);
    // A tap anywhere on the help card dismisses it, exactly like any key.
    hits.push(rect, Hit::Dismiss);
    let body = "\
soft-fig TUI — keys

  1-7          Browse / History / Vault / Peers / Backup / Deploy / Shares
  8 9          growlight (when enabled) · coordination (turns · states · conflicts)
  j k ↑ ↓      move selection (wraps top↔bottom; a growlight node shows its md)
  Enter l →    open file / expand dir / show commit / reveal (vault)
               / confirm pending pairing (peers)
               / expand milestone → slices (growlight)
  h ←          collapse dir / milestone (growlight)
  scroll preview / growlight node (right pane):
    ^e ^y      line down / up        wheel  line-wise
    ^d ^u      half-page down / up
    ^f ^b      full-page down / up   PgDn/PgUp same
    g G        top / bottom
  x            reveal selected sealed file; on a file with inline
               <vault id=…> regions, pick one region to reveal
  c            copy last reveal's value to clipboard
  p            pair a device (peers view)
  D            unpair / revoke selected (peers / backup view)
  g            grant a backup host (backup view)
  a F          apply / force-apply deploy plan (deploy view)
  r            refresh view
  u            unlock (when locked)
  :            command palette
  m            open the floating action menu (same as the ☰ button)
  ?            this help
  q            quit
  v            growlight: switch to the v2 two-lane queue (when queue.toml exists)
  K J          growlight v2: move the selected entry or slice up / down
  s            growlight v2: status picker for the selected entry or slice
  t a d        growlight v2: toggle lane · edit `after` links · drop an entry

command palette runs actions: log_decision, log_incident,
archive, add_project, refresh_snapshot, propose, seal, unseal,
pair / unpair / peers, backup / grant / revoke, deploy / apply

vault: reveal writes plaintext to a 0600 temp file and never
shows it in this TUI; c pipes that file straight to wl-copy

peers: pairing rides the Noise XX handshake; compare the SAS
short code on both devices before confirming (defeats a MITM)

backup (M5b): grant a paired host to store this device's chain
as verified ciphertext it cannot decrypt; revoke stops future
pushes; chains I host for others show as read-only mirrors

touch: tap a tab / row / action to act · tapping a file/folder row opens
it immediately (other lists select first) · the ☰ button floats anywhere
(hold & move to reposition; tap to open a checklist of this view's
actions; tap outside closes it) · two-finger scroll or drag scrolls panes ·
the preview's [ bionic ] chip (or b) renders the selected file as the
bionic reading view — the editor's raw/bionic switch is tappable too, and
new files open in the view you last chose

selecting text (editor, raw or bionic): double-tap a word (or right-click)
to select it, then drag to extend · a magnifier card follows above
your finger showing the caret · the selection is copied to the
clipboard automatically when it completes (Ctrl-C re-copies it) ·
the first Esc clears it, the next closes the editor

any key or tap closes this help";
    let p = Paragraph::new(body)
        .block(Block::default().borders(Borders::ALL).title("help"))
        .wrap(Wrap { trim: false });
    f.render_widget(p, rect);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(from: &str, to: &str, kind: &str, body: &str) -> BusRow {
        BusRow {
            from: from.into(),
            to: to.into(),
            kind: kind.into(),
            body: body.into(),
            is_alert: kind == "alert",
            number: None,
        }
    }

    #[test]
    fn a_fleet_agent_cell_shows_metered_spend_and_no_reserve_column() {
        use softfig_protocol_growlightd::{AgentSpendSummary, AgentSummary};

        // The fleet panel's half of slice 006: a metered member carries its model
        // and dollar figure, so it no longer sits against an empty Anthropic
        // reserve looking broken.
        let metered = AgentSummary::new("b", "running", true).on_opencode(
            Some("deepseek/deepseek-flash".into()),
            AgentSpendSummary {
                micro_usd: 140_000,
                steps: 3,
            },
        );
        assert_eq!(
            fleet_agent_cell(&metered),
            "b:running · opencode · deepseek/deepseek-flash · $0.14",
        );

        // A subscription member ends at its backend. Its cost is the shared 5h/7d
        // reserve on the `budgets` line below — fleet-level, not per-member — so
        // this line has no reserve column at all, which is what stops a metered
        // member from being rendered into a blank one.
        assert_eq!(
            fleet_agent_cell(&AgentSummary::new("a", "idle", false)),
            "a:idle · claude"
        );

        // Terser than `growlight status` on purpose: no step count, no "this
        // session". One line, small screen.
        let fresh =
            AgentSummary::new("c", "exited", false).on_opencode(None, AgentSpendSummary::default());
        assert_eq!(fleet_agent_cell(&fresh), "c:exited · opencode · $0.00");
    }

    #[test]
    fn a_fleet_agent_cell_shows_the_claude_login_profile_slot_when_pinned() {
        use softfig_protocol_growlightd::AgentSummary;

        // claude-login-switcher slice 003 finish-check 5: the active profile
        // slot shows between the backend and the spend column (opencode has
        // no profile, so the slot is left off there too).
        let pinned = AgentSummary::new("a", "running", true).with_profile(Some("slot1".into()));
        assert_eq!(
            fleet_agent_cell(&pinned),
            "a:running · claude · profile:slot1",
        );

        // A claude member with no pool reads unchanged — the shared top-level
        // credential (today's semantics).
        let unpinned = AgentSummary::new("a", "running", true).with_profile(None);
        assert_eq!(fleet_agent_cell(&unpinned), "a:running · claude");
    }

    #[test]
    fn bus_lines_renders_the_row_format_and_flattens_body_newlines() {
        let lines = bus_lines(&[row("a", "@all", "info", "line one\nline two")]);
        assert_eq!(lines.len(), 1);
        let text: String = lines[0].spans.iter().map(|s| s.content.as_ref()).collect();
        // `from → to  [kind]  body`, body newlines collapsed to keep one row.
        assert_eq!(text, "a → @all  [info]  line one line two");
    }

    #[test]
    fn bus_lines_renders_alert_rows_loud_and_plain_rows_plain() {
        let lines = bus_lines(&[
            row("b", "@all", "alert", "wifi down"),
            row("a", "b", "info", "ok"),
        ]);
        // The alert row is bold red; the info row keeps the default style.
        assert_eq!(
            lines[0].style,
            Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
            "alert row must be styled loud",
        );
        assert_eq!(
            lines[1].style,
            Style::default(),
            "non-alert row stays plain"
        );
    }

    #[test]
    fn bus_lines_empty_shows_a_calm_placeholder_not_an_error() {
        let lines = bus_lines(&[]);
        assert_eq!(lines.len(), 1);
        let text: String = lines[0].spans.iter().map(|s| s.content.as_ref()).collect();
        assert!(text.contains("no coordination-bus messages"));
        // Dim, not an alarming colour — an empty bus is normal, not a failure.
        assert_eq!(lines[0].style, Style::default().fg(Color::DarkGray));
    }
}
