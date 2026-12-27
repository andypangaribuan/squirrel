/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

use super::config::{ActiveRecord, Running, TunnelItem, TunnelStatus, current_timestamp, format_duration, load_items};
use super::manager;
use crossterm::{
    event::{self, Event, KeyCode, KeyEventKind},
    execute,
    terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode},
};
use ratatui::{
    Terminal,
    backend::CrosstermBackend,
    layout::{Alignment, Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, BorderType, Borders, Clear, Paragraph, Row, Table, TableState},
};
use std::{
    collections::BTreeMap,
    io::{self, Stdout},
    time::Duration,
};

#[derive(PartialEq, Eq)]
enum ModalAction {
    Execute,
    Cancel,
}

/// What the question in the middle of the screen is about.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Job {
    /// Start one that is inactive, stop any other one.
    Toggle {
        item_id: String,
        name: String,
        status: TunnelStatus,
    },
    /// With the number of tunnels that run.
    StopAll(usize),
    RestartAll(usize),
}

impl Job {
    /// Its name, and what it says while it runs: stopping a container takes a moment.
    fn words(&self) -> (String, String) {
        match self {
            Job::Toggle { name, status: TunnelStatus::Inactive, .. } => ("Start Tunnel".into(), format!("Starting tunnel '{}'...", name)),
            Job::Toggle { name, .. } => ("Stop Tunnel".into(), format!("Stopping tunnel '{}'...", name)),
            Job::StopAll(n) => (format!("Stop {}", tunnels(*n)), format!("Stopping {}...", tunnels(*n))),
            Job::RestartAll(n) => (format!("Restart {}", tunnels(*n)), format!("Restarting {}...", tunnels(*n))),
        }
    }

    fn color(&self) -> Color {
        match self {
            Job::Toggle { status: TunnelStatus::Inactive, .. } => Color::Green,
            Job::RestartAll(_) => Color::Yellow,
            _ => Color::Red,
        }
    }
}

fn tunnels(n: usize) -> String {
    format!("{} tunnel{}", n, if n == 1 { "" } else { "s" })
}

struct ModalState {
    job: Job,
    selected: ModalAction,
}

pub struct App {
    items: Vec<TunnelItem>,
    active_records: BTreeMap<String, ActiveRecord>,
    /// What really runs, refreshed once per tick so drawing a frame never spawns processes.
    running: Running,
    table_state: TableState,
    modal: Option<ModalState>,
    status_message: Option<(String, Color)>,
    error_message: Option<String>,
    search_query: String,
    search_active: bool,
    pub is_min: bool,
}

impl App {
    /// Without any tunnel, and without a look at this user's files.
    fn empty(is_min: bool) -> Self {
        Self {
            items: Vec::new(),
            active_records: BTreeMap::new(),
            running: Running::default(),
            table_state: TableState::default(),
            modal: None,
            status_message: None,
            error_message: None,
            search_query: String::new(),
            search_active: false,
            is_min,
        }
    }

    pub fn new(is_min: bool) -> Self {
        let mut app = Self::empty(is_min);
        app.reload_items();
        app.refresh_active();
        if !app.items.is_empty() {
            app.table_state.select(Some(0));
        }
        app
    }

    pub fn filtered_indices(&self) -> Vec<usize> {
        if self.search_query.trim().is_empty() {
            (0..self.items.len()).collect()
        } else {
            self.items.iter().enumerate().filter(|(_, it)| it.matches_query(self.search_query.trim())).map(|(idx, _)| idx).collect()
        }
    }

    pub fn clamp_selection(&mut self) {
        let count = self.filtered_indices().len();
        if count == 0 {
            self.table_state.select(None);
        } else if let Some(selected) = self.table_state.selected() {
            if selected >= count {
                self.table_state.select(Some(count - 1));
            }
        } else {
            self.table_state.select(Some(0));
        }
    }

    pub fn reload_items(&mut self) {
        match load_items() {
            Ok(items) => {
                self.items = items;
                self.error_message = None;
                self.clamp_selection();
            }
            Err(e) => {
                self.error_message = Some(e);
            }
        }
    }

    pub fn refresh_active(&mut self) {
        (self.active_records, self.running) = manager::sync_active_records();
    }

    pub fn next_item(&mut self) {
        let count = self.filtered_indices().len();
        if count == 0 {
            self.table_state.select(None);
            return;
        }
        let i = match self.table_state.selected() {
            Some(i) => {
                if i + 1 >= count {
                    0
                } else {
                    i + 1
                }
            }
            None => 0,
        };
        self.table_state.select(Some(i));
    }

    pub fn previous_item(&mut self) {
        let count = self.filtered_indices().len();
        if count == 0 {
            self.table_state.select(None);
            return;
        }
        let i = match self.table_state.selected() {
            Some(i) => {
                if i == 0 {
                    count - 1
                } else {
                    i - 1
                }
            }
            None => 0,
        };
        self.table_state.select(Some(i));
    }

    pub fn open_modal(&mut self) {
        let indices = self.filtered_indices();
        if let Some(selected) = self.table_state.selected()
            && let Some(&item_idx) = indices.get(selected)
            && let Some(item) = self.items.get(item_idx)
        {
            let (status, _) = manager::status_of(item, &self.items, &self.active_records, &self.running);
            let job = Job::Toggle { item_id: item.item_id().to_string(), name: item.name.clone(), status };
            self.modal = Some(ModalState { job, selected: ModalAction::Execute });
        }
    }

    /// Ask before every running tunnel is stopped or restarted; Enter alone does nothing here.
    fn ask_about_all(&mut self, job: fn(usize) -> Job) {
        match self.active_records.len() {
            0 => self.status_message = Some(("No tunnel is running".to_string(), Color::DarkGray)),
            n => self.modal = Some(ModalState { job: job(n), selected: ModalAction::Cancel }),
        }
    }

    pub fn close_modal(&mut self) {
        self.modal = None;
    }

    /// Close the question; returns what to do when the answer was yes.
    fn answered(&mut self) -> Option<Job> {
        self.modal.take().filter(|m| m.selected == ModalAction::Execute).map(|m| m.job)
    }

    fn perform(&mut self, job: Job) {
        let done = match &job {
            Job::Toggle { item_id, name, status: TunnelStatus::Inactive } => match self.items.iter().find(|i| i.item_id() == item_id) {
                Some(item) => manager::start_tunnel(item).map(|_| (format!("Starting tunnel '{}'...", name), Color::Green)),
                None => Err(format!("'{}' is not in items.json any more", name)),
            },
            Job::Toggle { item_id, name, .. } => {
                manager::stop_tunnel(item_id).map(|_| (format!("Stopped tunnel '{}'", name), Color::Yellow))
            }
            Job::StopAll(_) => manager::stop_all_tunnels().map(|n| (format!("Stopped {}", tunnels(n)), Color::Yellow)),
            Job::RestartAll(_) => manager::restart_all_tunnels().map(|(n, left)| {
                let rest = if left.is_empty() { String::new() } else { format!("; not in items.json, left alone: {}", left.join(", ")) };
                (format!("Restarted {}{}", tunnels(n), rest), Color::Green)
            }),
        };
        self.status_message = Some(done.unwrap_or_else(|e| (format!("{} failed: {}", job.words().0, e), Color::Red)));
        self.refresh_active();
    }
}

struct TerminalCleanupGuard;

impl Drop for TerminalCleanupGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let mut stdout = io::stdout();
        let _ = execute!(stdout, LeaveAlternateScreen);
    }
}

pub fn run(is_min: bool) -> Result<(), String> {
    enable_raw_mode().map_err(|e| format!("Failed to enable raw mode: {}", e))?;
    let _guard = TerminalCleanupGuard;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen).map_err(|e| format!("Failed to enter alternate screen: {}", e))?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend).map_err(|e| format!("Failed to initialize terminal: {}", e))?;

    let res = run_app(&mut terminal, is_min);
    let _ = terminal.show_cursor();
    res
}

fn run_app(terminal: &mut Terminal<CrosstermBackend<Stdout>>, is_min: bool) -> Result<(), String> {
    let mut app = App::new(is_min);
    let mut last_tick = std::time::Instant::now();
    let tick_rate = Duration::from_millis(500);

    loop {
        terminal.draw(|f| ui(f, &mut app)).map_err(|e| format!("Failed to draw UI: {}", e))?;

        let timeout = tick_rate.saturating_sub(last_tick.elapsed());
        if event::poll(timeout).map_err(|e| format!("Event poll error: {}", e))?
            && let Event::Key(key) = event::read().map_err(|e| format!("Event read error: {}", e))?
            && key.kind == KeyEventKind::Press
        {
            if app.modal.is_some() {
                // Modal navigation
                match key.code {
                    KeyCode::Esc | KeyCode::Char('n') => {
                        app.close_modal();
                    }
                    KeyCode::Left | KeyCode::Right | KeyCode::Tab => {
                        if let Some(ref mut m) = app.modal {
                            m.selected = if m.selected == ModalAction::Execute { ModalAction::Cancel } else { ModalAction::Execute };
                        }
                    }
                    KeyCode::Enter | KeyCode::Char('y') => {
                        if key.code == KeyCode::Char('y')
                            && let Some(ref mut m) = app.modal
                        {
                            m.selected = ModalAction::Execute;
                        }
                        if let Some(job) = app.answered() {
                            app.status_message = Some((job.words().1, job.color()));
                            terminal.draw(|f| ui(f, &mut app)).map_err(|e| format!("Failed to draw UI: {}", e))?;
                            app.perform(job);
                        }
                    }
                    _ => {}
                }
            } else if app.search_active {
                // Active search input mode
                match key.code {
                    KeyCode::Esc => {
                        app.search_active = false;
                        app.search_query.clear();
                        app.clamp_selection();
                    }
                    KeyCode::Enter => {
                        // Confirm search and transfer focus to the table
                        app.search_active = false;
                    }
                    KeyCode::Down => {
                        // Move focus to table and select next item
                        app.search_active = false;
                        app.next_item();
                    }
                    KeyCode::Up => {
                        // Move focus to table and select prev item
                        app.search_active = false;
                        app.previous_item();
                    }
                    KeyCode::Backspace => {
                        app.search_query.pop();
                        app.clamp_selection();
                    }
                    KeyCode::Char('c') if key.modifiers.contains(event::KeyModifiers::CONTROL) => {
                        return Ok(());
                    }
                    KeyCode::Char('u') if key.modifiers.contains(event::KeyModifiers::CONTROL) => {
                        app.search_query.clear();
                        app.clamp_selection();
                    }
                    KeyCode::Char(c) => {
                        app.search_query.push(c);
                        app.clamp_selection();
                    }
                    _ => {}
                }
            } else {
                // Main view navigation
                match key.code {
                    KeyCode::Char('q') => {
                        return Ok(());
                    }
                    KeyCode::Esc => {
                        if !app.search_query.is_empty() {
                            app.search_query.clear();
                            app.clamp_selection();
                        } else {
                            return Ok(());
                        }
                    }
                    KeyCode::Char('c') if key.modifiers.contains(event::KeyModifiers::CONTROL) => {
                        return Ok(());
                    }
                    KeyCode::Char('f') | KeyCode::Char('/') => {
                        app.search_active = true;
                    }
                    KeyCode::Up | KeyCode::Char('k') => {
                        app.previous_item();
                    }
                    KeyCode::Down | KeyCode::Char('j') => {
                        app.next_item();
                    }
                    KeyCode::Home | KeyCode::Char('g') => {
                        let count = app.filtered_indices().len();
                        if count > 0 {
                            app.table_state.select(Some(0));
                        }
                    }
                    KeyCode::End | KeyCode::Char('G') => {
                        let count = app.filtered_indices().len();
                        if count > 0 {
                            app.table_state.select(Some(count - 1));
                        }
                    }
                    KeyCode::Char('o') => app.ask_about_all(Job::StopAll),
                    KeyCode::Char('p') => app.ask_about_all(Job::RestartAll),
                    KeyCode::Char('r') => {
                        app.reload_items();
                        app.refresh_active();
                        app.status_message = Some(("Reloaded items and active status".to_string(), Color::Cyan));
                    }
                    KeyCode::Enter => {
                        app.open_modal();
                    }
                    _ => {}
                }
            }
        }

        if last_tick.elapsed() >= tick_rate {
            app.refresh_active();
            last_tick = std::time::Instant::now();
        }
    }
}

fn ui(f: &mut ratatui::Frame, app: &mut App) {
    let size = f.area();
    let show_search_bar = app.search_active || !app.search_query.is_empty();

    let chunks = if show_search_bar {
        Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(3), // Search bar
                Constraint::Min(6),    // Table list
                Constraint::Length(6), // Detail footer
                Constraint::Length(3), // Bottom shortcuts bar
            ])
            .split(size)
    } else {
        Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Min(6),    // Table list
                Constraint::Length(6), // Detail footer
                Constraint::Length(3), // Bottom shortcuts bar
            ])
            .split(size)
    };

    let (search_chunk_opt, table_chunk, footer_chunk, bottom_chunk) =
        if show_search_bar { (Some(chunks[0]), chunks[1], chunks[2], chunks[3]) } else { (None, chunks[0], chunks[1], chunks[2]) };

    let filtered_indices = app.filtered_indices();
    let filtered_count = filtered_indices.len();
    let total_count = app.items.len();

    // 1. Search Bar (when active or filter present)
    if let Some(search_chunk) = search_chunk_opt {
        let (border_color, title_text) = if app.search_active {
            (Color::Yellow, " Search [Type to filter | Enter: Focus Table | Esc: Clear] ")
        } else {
            (Color::Cyan, " Search [f: Edit filter | Esc: Clear filter] ")
        };

        let search_block = Block::default()
            .title(title_text)
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(border_color));

        let cursor = if app.search_active { "█" } else { "" };

        let search_line = Line::from(vec![
            Span::styled(" Filter: ", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
            Span::styled(&app.search_query, Style::default().fg(Color::White).add_modifier(Modifier::BOLD)),
            Span::styled(cursor, Style::default().fg(Color::Yellow)),
            Span::raw("  "),
            Span::styled(format!("({} of {} tunnels)", filtered_count, total_count), Style::default().fg(Color::DarkGray)),
        ]);

        let search_para = Paragraph::new(vec![search_line]).block(search_block);
        f.render_widget(search_para, search_chunk);
    }

    // 3. Main List / Table
    let table_title = if !app.search_query.is_empty() {
        format!(" Tunnels [Filter: \"{}\" - {} matches] ", app.search_query, filtered_count)
    } else {
        " Tunnels ".to_string()
    };

    let table_block = Block::default()
        .title(table_title)
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(Color::Cyan));

    if let Some(ref err) = app.error_message {
        let err_para = Paragraph::new(vec![
            Line::from(Span::styled("Error reading items.json:", Style::default().fg(Color::Red).add_modifier(Modifier::BOLD))),
            Line::from(Span::styled(err, Style::default().fg(Color::Red))),
            Line::from(Span::styled("Please fix items.json and press [r] to reload.", Style::default().fg(Color::DarkGray))),
        ])
        .block(table_block);
        f.render_widget(err_para, table_chunk);
    } else if app.items.is_empty() {
        let empty_para = Paragraph::new(vec![
            Line::from(Span::styled("No tunnels found in ~/.squirrel/tunnel/items.json", Style::default().fg(Color::DarkGray))),
            Line::from(Span::styled("Add a tunnel configuration and press [r] to reload.", Style::default().fg(Color::DarkGray))),
        ])
        .block(table_block)
        .alignment(Alignment::Center);
        f.render_widget(empty_para, table_chunk);
    } else if filtered_count == 0 {
        let empty_para = Paragraph::new(vec![
            Line::from(Span::styled(
                format!("No tunnels match \"{}\"", app.search_query),
                Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD),
            )),
            Line::from(Span::styled("Press [Esc] to clear search filter.", Style::default().fg(Color::DarkGray))),
        ])
        .block(table_block)
        .alignment(Alignment::Center);
        f.render_widget(empty_para, table_chunk);
    } else {
        let selected_style = Style::default().bg(Color::Rgb(35, 45, 65)).add_modifier(Modifier::BOLD);

        let header_row = if app.is_min {
            Row::new(vec![
                Span::styled(" ", Style::default()),
                Span::styled("Name", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
                Span::styled("Forwarding", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
                Span::styled("Duration", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
            ])
            .height(1)
            .bottom_margin(1)
        } else {
            Row::new(vec![
                Span::styled(" ", Style::default()),
                Span::styled("Name", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
                Span::styled("Type", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
                Span::styled("Forwarding", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
                Span::styled("Target", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
                Span::styled("Duration", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
                Span::styled("Description", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
            ])
            .height(1)
            .bottom_margin(1)
        };

        let max_name_len = filtered_indices.iter().map(|&i| app.items[i].name.len()).max().unwrap_or(4).max(4);
        let max_type_len = filtered_indices.iter().map(|&i| app.items[i].tunnel_type.len()).max().unwrap_or(4).max(4);
        let max_local_len = filtered_indices.iter().map(|&i| app.items[i].local_address().len()).max().unwrap_or(0);
        let max_forward_len = if app.is_min {
            max_local_len.max(10)
        } else {
            filtered_indices
                .iter()
                .map(|&i| {
                    let item = &app.items[i];
                    format!("{:<max_local_len$} -> {}", item.local_address(), item.remote_address()).len()
                })
                .max()
                .unwrap_or(10)
                .max(10)
        };
        let max_target_len = filtered_indices.iter().map(|&i| app.items[i].target().len()).max().unwrap_or(6).max(6);

        let now = current_timestamp();
        let max_duration_len = filtered_indices
            .iter()
            .map(|&i| {
                let item = &app.items[i];
                let (status, maybe_record) = manager::status_of(item, &app.items, &app.active_records, &app.running);
                if status == TunnelStatus::Connected {
                    format_duration(maybe_record.as_ref().and_then(|r| r.connected_at), now).len()
                } else {
                    1
                }
            })
            .max()
            .unwrap_or(10)
            .max(10);

        let rows: Vec<Row> = filtered_indices
            .iter()
            .map(|&i| {
                let item = &app.items[i];
                let (status, maybe_record) = manager::status_of(item, &app.items, &app.active_records, &app.running);

                // Bullet color based on status:
                // inactive = gray, connecting = yellow, disconnected = red, connected = green
                let (bullet_char, bullet_color) = match status {
                    TunnelStatus::Inactive => ("●", Color::Rgb(128, 128, 128)),
                    TunnelStatus::Connecting => ("●", Color::Yellow),
                    TunnelStatus::Connected => ("●", Color::Green),
                    TunnelStatus::Disconnected => ("●", Color::Red),
                };

                let duration_str = if status == TunnelStatus::Connected {
                    format_duration(maybe_record.as_ref().and_then(|r| r.connected_at), now)
                } else {
                    "-".to_string()
                };
                let duration_style =
                    if duration_str == "-" { Style::default().fg(Color::DarkGray) } else { Style::default().fg(Color::White) };

                if app.is_min {
                    let forward_str = item.local_address();
                    Row::new(vec![
                        Span::styled(bullet_char, Style::default().fg(bullet_color)),
                        Span::styled(item.name.clone(), Style::default()),
                        Span::styled(forward_str, Style::default().fg(Color::White)),
                        Span::styled(duration_str, duration_style),
                    ])
                } else {
                    let type_span = if item.is_cloud_sql_proxy() {
                        Span::styled(item.tunnel_type.clone(), Style::default().fg(Color::Magenta))
                    } else if item.is_gcloud() {
                        Span::styled(item.tunnel_type.clone(), Style::default().fg(Color::LightGreen))
                    } else {
                        Span::styled(item.tunnel_type.clone(), Style::default().fg(Color::Cyan))
                    };

                    let forward_str = format!("{:<max_local_len$} -> {}", item.local_address(), item.remote_address());

                    Row::new(vec![
                        Span::styled(bullet_char, Style::default().fg(bullet_color)),
                        Span::styled(item.name.clone(), Style::default()),
                        type_span,
                        Span::styled(forward_str, Style::default().fg(Color::White)),
                        Span::styled(item.target().to_string(), Style::default().fg(Color::DarkGray)),
                        Span::styled(duration_str, duration_style),
                        Span::styled(item.description.clone(), Style::default().fg(Color::Gray)),
                    ])
                }
            })
            .collect();

        let avail_w = table_chunk.width.saturating_sub(2);
        let forward_w = max_forward_len as u16 + 1;
        let duration_w = max_duration_len as u16 + 1;

        let table = if app.is_min {
            let min_base_w = 2 + (max_name_len as u16 + 1) + forward_w + duration_w + 4;
            let min_fwd_constraint = if avail_w >= min_base_w { Constraint::Length(forward_w) } else { Constraint::Min(forward_w) };
            Table::new(
                rows,
                [
                    Constraint::Length(2),                       // Bullet
                    Constraint::Length(max_name_len as u16 + 1), // Name
                    min_fwd_constraint,                          // Forwarding
                    Constraint::Length(duration_w),              // Duration
                    Constraint::Fill(1),                         // Extra space filler
                ],
            )
        } else {
            let base_w =
                2 + (max_name_len as u16 + 1) + (max_type_len as u16 + 1) + forward_w + (max_target_len as u16 + 1) + duration_w + 7;
            let fwd_constraint = if avail_w >= base_w { Constraint::Length(forward_w) } else { Constraint::Min(forward_w) };
            Table::new(
                rows,
                [
                    Constraint::Length(2),                         // Bullet
                    Constraint::Length(max_name_len as u16 + 1),   // Name
                    Constraint::Length(max_type_len as u16 + 1),   // Type
                    fwd_constraint,                                // Forwarding
                    Constraint::Length(max_target_len as u16 + 1), // Target
                    Constraint::Length(duration_w),                // Duration
                    Constraint::Fill(1),                           // Description
                ],
            )
        }
        .header(header_row)
        .block(table_block)
        .row_highlight_style(selected_style)
        .highlight_symbol(" ");

        f.render_stateful_widget(table, table_chunk, &mut app.table_state);
    }

    // 4. Detail Footer
    let selected_index = app.table_state.selected();
    let selected_item = selected_index.and_then(|sel| filtered_indices.get(sel)).and_then(|&idx| app.items.get(idx));

    let detail_lines = if let Some(item) = selected_item {
        let (status, record) = manager::status_of(item, &app.items, &app.active_records, &app.running);

        let (status_text, status_color) = match status {
            TunnelStatus::Inactive => ("Inactive", Color::Rgb(128, 128, 128)),
            TunnelStatus::Connecting => ("Connecting...", Color::Yellow),
            TunnelStatus::Connected => ("Connected", Color::Green),
            TunnelStatus::Disconnected => ("Disconnected (auto-retrying)", Color::Red),
        };

        let mut lines = Vec::new();

        let mut line1 = vec![
            Span::styled("Selected: ", Style::default().fg(Color::DarkGray)),
            Span::styled(&item.name, Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
            Span::styled(format!(" [{}]", item.item_id()), Style::default().fg(Color::DarkGray)),
            Span::raw(" | "),
            Span::styled("Status: ", Style::default().fg(Color::DarkGray)),
            Span::styled("● ", Style::default().fg(status_color)),
            Span::styled(status_text, Style::default().fg(status_color).add_modifier(Modifier::BOLD)),
        ];

        let connected_at = record.as_ref().and_then(|r| r.connected_at);

        if let Some(rec) = record {
            line1.push(Span::raw(" | "));
            line1.push(Span::styled(format!("Worker PID: {}", rec.worker_pid), Style::default().fg(Color::DarkGray)));
            if let Some(t_pid) = rec.tunnel_pid {
                line1.push(Span::styled(format!(" (Tunnel PID: {})", t_pid), Style::default().fg(Color::DarkGray)));
            }
            if rec.retry_count > 0 {
                line1.push(Span::styled(format!(" [retries: {}]", rec.retry_count), Style::default().fg(Color::Yellow)));
            }
            if rec.item.as_deref().is_some_and(|started_with| !started_with.runs_like(item)) {
                line1.push(Span::styled(" [items.json changed: restart it]", Style::default().fg(Color::Yellow)));
            }
            if let Some(err) = rec.last_error {
                lines.push(Line::from(line1));
                lines.push(Line::from(vec![
                    Span::styled("Error: ", Style::default().fg(Color::Red)),
                    Span::styled(err, Style::default().fg(Color::Red)),
                ]));
            } else {
                lines.push(Line::from(line1));
            }
        } else {
            lines.push(Line::from(line1));
        }

        let binding_str = format!("{} -> {}", item.local_address(), item.remote_address());

        let mut line2 = vec![
            Span::styled("Binding: ", Style::default().fg(Color::DarkGray)),
            Span::styled(binding_str, Style::default().fg(Color::White)),
            Span::raw(" | "),
            Span::styled("Target: ", Style::default().fg(Color::DarkGray)),
            Span::styled(item.target(), Style::default().fg(Color::White)),
        ];
        if status == TunnelStatus::Connected {
            let dur = format_duration(connected_at, current_timestamp());
            line2.push(Span::raw(" | "));
            line2.push(Span::styled("Duration: ", Style::default().fg(Color::DarkGray)));
            line2.push(Span::styled(dur, Style::default().fg(Color::Green)));
        }
        lines.push(Line::from(line2));

        if let Some((ref msg, color)) = app.status_message {
            lines.push(Line::from(Span::styled(msg, Style::default().fg(color))));
        }

        lines
    } else {
        vec![Line::from("No item selected")]
    };

    let footer_block = Block::default()
        .title(" Details ")
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(Color::Blue));
    let footer_para = Paragraph::new(detail_lines).block(footer_block);
    f.render_widget(footer_para, footer_chunk);

    // 4. Bottom Shortcuts Bar
    let bottom_spans: Vec<Span> = if app.search_active {
        vec![
            Span::raw(" "),
            Span::styled("[type]", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
            Span::styled(" filter query  ", Style::default().fg(Color::DarkGray)),
            Span::styled("[enter/↓]", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
            Span::styled(" focus table  ", Style::default().fg(Color::DarkGray)),
            Span::styled("[esc]", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
            Span::styled(" clear & exit search", Style::default().fg(Color::DarkGray)),
        ]
    } else if !app.search_query.is_empty() {
        vec![
            Span::raw(" "),
            Span::styled("[f]", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
            Span::styled(" search  ", Style::default().fg(Color::DarkGray)),
            Span::styled("[esc]", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
            Span::styled(" clear filter  ", Style::default().fg(Color::DarkGray)),
            Span::styled("[r]", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
            Span::styled(" reload  ", Style::default().fg(Color::DarkGray)),
            Span::styled("[p]", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
            Span::styled(" restart all  ", Style::default().fg(Color::DarkGray)),
            Span::styled("[o]", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
            Span::styled(" stop all  ", Style::default().fg(Color::DarkGray)),
            Span::styled("[q]", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
            Span::styled(" quit", Style::default().fg(Color::DarkGray)),
        ]
    } else {
        vec![
            Span::raw(" "),
            Span::styled("[f]", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
            Span::styled(" search  ", Style::default().fg(Color::DarkGray)),
            Span::styled("[r]", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
            Span::styled(" reload  ", Style::default().fg(Color::DarkGray)),
            Span::styled("[p]", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
            Span::styled(" restart all  ", Style::default().fg(Color::DarkGray)),
            Span::styled("[o]", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
            Span::styled(" stop all  ", Style::default().fg(Color::DarkGray)),
            Span::styled("[q/esc]", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
            Span::styled(" quit", Style::default().fg(Color::DarkGray)),
        ]
    };
    let bottom_block =
        Block::default().borders(Borders::ALL).border_type(BorderType::Rounded).border_style(Style::default().fg(Color::Blue));
    let bottom_para = Paragraph::new(vec![Line::from(bottom_spans)]).block(bottom_block).alignment(Alignment::Left);
    f.render_widget(bottom_para, bottom_chunk);

    // 5. Action Modal
    if let Some(ref modal) = app.modal {
        let modal_area = centered_rect(60, 9, size);
        f.render_widget(Clear, modal_area);

        let action_label = modal.job.words().0;
        let action_color = modal.job.color();
        let (title, about) = match &modal.job {
            Job::Toggle { name, status, .. } => {
                let status_badge = match status {
                    TunnelStatus::Inactive => Span::styled("Inactive", Style::default().fg(Color::Rgb(128, 128, 128))),
                    TunnelStatus::Connecting => Span::styled("Connecting", Style::default().fg(Color::Yellow)),
                    TunnelStatus::Connected => Span::styled("Connected", Style::default().fg(Color::Green)),
                    TunnelStatus::Disconnected => Span::styled("Disconnected", Style::default().fg(Color::Red)),
                };
                (format!(" Action: {} ", name), Line::from(vec![Span::raw("Current Status: "), status_badge]))
            }
            Job::StopAll(_) => (" Stop all tunnels ".to_string(), Line::from("Every running tunnel, also one the filter hides")),
            Job::RestartAll(_) => (" Restart all tunnels ".to_string(), Line::from("Connections through them are cut")),
        };

        let modal_block = Block::default()
            .title(title)
            .borders(Borders::ALL)
            .border_type(BorderType::Double)
            .border_style(Style::default().fg(action_color));

        let btn_action_style = if modal.selected == ModalAction::Execute {
            Style::default().bg(action_color).fg(Color::Black).add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(action_color)
        };

        let btn_cancel_style = if modal.selected == ModalAction::Cancel {
            Style::default().bg(Color::White).fg(Color::Black).add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(Color::Gray)
        };

        let modal_content = vec![
            about,
            Line::from(""),
            Line::from(vec![
                Span::raw("    "),
                Span::styled(format!(" [ {} ] ", action_label), btn_action_style),
                Span::raw("      "),
                Span::styled(" [ Cancel ] ", btn_cancel_style),
            ]),
            Line::from(""),
            Line::from(Span::styled("[Enter] Confirm  [←/→] Select  [y] Yes  [n/Esc] No", Style::default().fg(Color::DarkGray))),
        ];

        let modal_para = Paragraph::new(modal_content).block(modal_block).alignment(Alignment::Center);

        f.render_widget(modal_para, modal_area);
    }
}

fn centered_rect(width: u16, height: u16, r: Rect) -> Rect {
    let popup_layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(r.height.saturating_sub(height) / 2), Constraint::Length(height), Constraint::Min(0)])
        .split(r);

    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Length(r.width.saturating_sub(width) / 2), Constraint::Length(width), Constraint::Min(0)])
        .split(popup_layout[1])[1]
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    #[test]
    fn test_ui_renders_correctly() {
        let backend = TestBackend::new(120, 30);
        let mut terminal = Terminal::new(backend).unwrap();
        let mut app = App::empty(false);

        terminal.draw(|f| ui(f, &mut app)).unwrap();
        let buffer = terminal.backend().buffer();
        let rendered = format!("{:?}", buffer);

        assert!(rendered.contains("Tunnels"));
        assert!(rendered.contains("Details"));
        assert!(rendered.contains("[f]"));
        assert!(rendered.contains("search"));
        assert!(rendered.contains("[r]"));
        assert!(rendered.contains("reload"));
        assert!(rendered.contains("[p]"));
        assert!(rendered.contains("restart all"));
        assert!(rendered.contains("[o]"));
        assert!(rendered.contains("stop all"));
        assert!(rendered.contains("[q/esc]"));
        assert!(rendered.contains("quit"));
        if !app.items.is_empty() {
            assert!(rendered.contains("Duration"));
        }
    }

    #[test]
    fn test_modal_rendering() {
        let backend = TestBackend::new(120, 30);
        let mut terminal = Terminal::new(backend).unwrap();
        let mut app = App::empty(false);

        app.open_modal();
        assert!(app.modal.is_none(), "no tunnel, no question");
        app.items = vec![TunnelItem { name: "db".to_string(), tunnel_type: "ssh".to_string(), local_port: 5432, ..Default::default() }];
        app.clamp_selection();
        app.open_modal();
        assert!(app.modal.is_some());

        terminal.draw(|f| ui(f, &mut app)).unwrap();
        let buffer = terminal.backend().buffer();
        let rendered = format!("{:?}", buffer);

        assert!(rendered.contains("Action:"));
        assert!(rendered.contains("Cancel"));
    }

    fn screen(app: &mut App, width: u16) -> String {
        let mut terminal = Terminal::new(TestBackend::new(width, 30)).unwrap();
        terminal.draw(|f| ui(f, app)).unwrap();
        let buffer = terminal.backend().buffer();
        let line = |y| (0..buffer.area.width).map(|x| buffer[(x, y)].symbol()).collect::<String>();
        (0..buffer.area.height).map(line).collect::<Vec<_>>().join("\n")
    }

    #[test]
    fn test_stop_all_and_restart_all_ask_first() {
        let mut app = App::empty(false);
        app.active_records.clear();
        app.ask_about_all(Job::StopAll);
        assert!(app.modal.is_none(), "nothing runs: there is nothing to ask");
        assert_eq!(app.status_message.as_ref().map(|(m, _)| m.as_str()), Some("No tunnel is running"));

        for id in ["a", "b"] {
            app.active_records.insert(id.to_string(), ActiveRecord { id: id.to_string(), ..Default::default() });
        }
        for (job, title, button) in [
            (Job::StopAll as fn(usize) -> Job, "Stop all tunnels", "[ Stop 2 tunnels ]"),
            (Job::RestartAll, "Restart all tunnels", "[ Restart 2 tunnels ]"),
        ] {
            app.ask_about_all(job);
            for width in [120, 60] {
                let text = screen(&mut app, width);
                assert!(text.contains(title) && text.contains(button) && text.contains("[ Cancel ]"), "{}", text);
                assert!(text.contains("[n/Esc] No"), "{}", text);
            }
            // Enter right after the key: nothing happens
            assert_eq!(app.answered(), None);
            assert!(app.modal.is_none());
            app.ask_about_all(job);
            app.modal.as_mut().unwrap().selected = ModalAction::Execute;
            assert_eq!(app.answered(), Some(job(2)));
        }
    }

    #[test]
    fn test_search_mode_and_filtering() {
        let backend = TestBackend::new(120, 30);
        let mut terminal = Terminal::new(backend).unwrap();
        let mut app = App::empty(false);

        // Enable search mode
        app.items = vec![TunnelItem { name: "db".to_string(), tunnel_type: "ssh".to_string(), local_port: 5432, ..Default::default() }];
        app.clamp_selection();
        assert_eq!(app.table_state.selected(), Some(0));
        app.search_active = true;
        app.search_query.push_str("nonexistent_item_xyz");
        app.clamp_selection();

        assert_eq!(app.filtered_indices().len(), 0);
        assert_eq!(app.table_state.selected(), None);

        terminal.draw(|f| ui(f, &mut app)).unwrap();
        let buffer = terminal.backend().buffer();
        let rendered = format!("{:?}", buffer);

        assert!(rendered.contains("Search"));
        assert!(rendered.contains("nonexistent_item_xyz"));

        // Clear search
        app.search_query.clear();
        app.search_active = false;
        app.clamp_selection();

        assert_eq!(app.filtered_indices().len(), app.items.len());
    }

    #[test]
    fn test_forwarding_column_on_small_width() {
        for width in [112, 95, 80] {
            let backend = TestBackend::new(width, 30);
            let mut terminal = Terminal::new(backend).unwrap();
            let mut app = App::empty(false);

            app.items = vec![crate::cli::tunnel::config::TunnelItem {
                id: Some("1".to_string()),
                tunnel_type: "docker-gcloud-tunnel".to_string(),
                name: "db2 prod clog ch".to_string(),
                description: "database v2 production".to_string(),
                host: None,
                local_bind: "127.0.0.1".to_string(),
                local_port: 11011,
                remote_bind: "10.128.0.45".to_string(),
                remote_port: 5432,
                project: Some("prj".to_string()),
                zone: Some("zone".to_string()),
                instance: Some("gcp-prod-v2".to_string()),
                user: None,
                ssh_key: None,
                service_account_key: None,
                image: None,
                ..Default::default()
            }];

            terminal.draw(|f| ui(f, &mut app)).unwrap();
            let buffer = terminal.backend().buffer();
            let mut row_str = String::new();
            for y in 0..buffer.area.height {
                let mut line = String::new();
                for x in 0..buffer.area.width {
                    line.push_str(buffer[(x, y)].symbol());
                }
                if line.contains("127.0.0.1:11011") {
                    row_str = line;
                    break;
                }
            }
            assert!(
                row_str.contains("127.0.0.1:11011 -> 10.128.0.45:5432"),
                "Forwarding was truncated at width {}! Row was: {}",
                width,
                row_str
            );
        }
    }

    #[test]
    fn test_minimal_ui_mode() {
        for width in [60, 50, 45] {
            let backend = TestBackend::new(width, 25);
            let mut terminal = Terminal::new(backend).unwrap();
            let mut app = App::empty(true);

            app.items = vec![crate::cli::tunnel::config::TunnelItem {
                id: Some("1".to_string()),
                tunnel_type: "docker-gcloud-tunnel".to_string(),
                name: "db2 prod main".to_string(),
                description: "database v2 production".to_string(),
                host: None,
                local_bind: "127.0.0.1".to_string(),
                local_port: 3210,
                remote_bind: "10.181.96.2".to_string(),
                remote_port: 5432,
                project: Some("prj".to_string()),
                zone: Some("zone".to_string()),
                instance: Some("ark".to_string()),
                user: None,
                ssh_key: None,
                service_account_key: None,
                image: None,
                ..Default::default()
            }];

            terminal.draw(|f| ui(f, &mut app)).unwrap();
            let buffer = terminal.backend().buffer();

            let mut header_str = String::new();
            let mut row_str = String::new();
            for y in 0..buffer.area.height {
                let mut line = String::new();
                for x in 0..buffer.area.width {
                    line.push_str(buffer[(x, y)].symbol());
                }
                if line.contains("Name") && line.contains("Forwarding") {
                    header_str = line.clone();
                }
                if y <= 15 && line.contains("127.0.0.1:3210") {
                    row_str = line;
                }
            }

            // Verify header has only minimal columns (Name, Forwarding, Duration)
            assert!(header_str.contains("Name"));
            assert!(header_str.contains("Forwarding"));
            assert!(header_str.contains("Duration"));
            assert!(!header_str.contains("Type"), "Header should not contain Type in minimal mode");
            assert!(!header_str.contains("Target"), "Header should not contain Target in minimal mode");
            assert!(!header_str.contains("Description"), "Header should not contain Description in minimal mode");

            // Verify row shows local forwarding only (127.0.0.1:3210) without remote
            assert!(row_str.contains("127.0.0.1:3210"), "Minimal row should contain local forwarding at width {}", width);
            assert!(!row_str.contains("->"), "Minimal table row should NOT contain '->'");
            assert!(!row_str.contains("10.181.96.2"), "Minimal table row should NOT contain remote bind in table row");
        }
    }

    #[test]
    fn test_forwarding_column_on_large_width() {
        for width in [150, 180, 220] {
            let backend = TestBackend::new(width, 30);
            let mut terminal = Terminal::new(backend).unwrap();
            let mut app = App::empty(false);

            app.items = vec![crate::cli::tunnel::config::TunnelItem {
                id: Some("1".to_string()),
                tunnel_type: "docker-gcloud-tunnel".to_string(),
                name: "db2 prod clog ch".to_string(),
                description: "database v2 production".to_string(),
                host: None,
                local_bind: "127.0.0.1".to_string(),
                local_port: 11011,
                remote_bind: "10.128.0.45".to_string(),
                remote_port: 5432,
                project: Some("prj".to_string()),
                zone: Some("zone".to_string()),
                instance: Some("gcp-prod-v2".to_string()),
                user: None,
                ssh_key: None,
                service_account_key: None,
                image: None,
                ..Default::default()
            }];

            terminal.draw(|f| ui(f, &mut app)).unwrap();
            let buffer = terminal.backend().buffer();
            let mut row_str = String::new();
            for y in 0..buffer.area.height {
                let mut line = String::new();
                for x in 0..buffer.area.width {
                    line.push_str(buffer[(x, y)].symbol());
                }
                if line.contains("127.0.0.1:11011") {
                    row_str = line;
                    break;
                }
            }

            let fwd_pos = row_str.find("10.128.0.45:5432").expect("remote bind not found");
            let target_pos = row_str.find("gcp-prod-v2").expect("target not found");
            let fwd_end = fwd_pos + "10.128.0.45:5432".len();
            let gap = target_pos - fwd_end;
            assert!(gap <= 4, "Gap between Forwarding and Target is too large ({} spaces) at width {}! Row: {}", gap, width, row_str);
        }
    }

    #[test]
    fn test_duration_to_description_two_spaces() {
        let backend = TestBackend::new(160, 30);
        let mut terminal = Terminal::new(backend).unwrap();
        let mut app = App::empty(false);

        let item = crate::cli::tunnel::config::TunnelItem {
            id: Some("1".to_string()),
            tunnel_type: "docker-gcloud-tunnel".to_string(),
            name: "db2 prod main".to_string(),
            description: "database v2 production".to_string(),
            host: None,
            local_bind: "127.0.0.1".to_string(),
            local_port: 3210,
            remote_bind: "10.181.96.2".to_string(),
            remote_port: 5432,
            project: Some("prj".to_string()),
            zone: Some("zone".to_string()),
            instance: Some("ark".to_string()),
            user: None,
            ssh_key: None,
            service_account_key: None,
            image: None,
            ..Default::default()
        };
        let now = current_timestamp();
        app.active_records.insert(
            "1".to_string(),
            ActiveRecord {
                id: "1".to_string(),
                name: "db2 prod main".to_string(),
                worker_pid: std::process::id(),
                tunnel_pid: Some(std::process::id()),
                status: TunnelStatus::Connected,
                updated_at: now,
                connected_at: Some(now - 1200), // 20 minutes
                last_error: None,
                retry_count: 0,
                is_docker: false,
                ..Default::default()
            },
        );
        app.running = Running::with(&app.active_records.values().collect::<Vec<_>>());
        app.items = vec![item];

        terminal.draw(|f| ui(f, &mut app)).unwrap();
        let buffer = terminal.backend().buffer();
        let mut row_str = String::new();
        for y in 0..buffer.area.height {
            let mut line = String::new();
            for x in 0..buffer.area.width {
                line.push_str(buffer[(x, y)].symbol());
            }
            if line.contains("20 minutes") {
                row_str = line;
                break;
            }
        }

        assert!(
            row_str.contains("20 minutes  database v2 production"),
            "Expected 2 spaces between duration and description! Row was:\n{}",
            row_str
        );
    }
}
