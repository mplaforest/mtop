use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Cell, Clear, Paragraph, Row, Sparkline, Table, Wrap};

use crate::app::{App, Mode, ScanState, SortKey, View, MENU, SHELL_PANEL_ROWS};
use crate::detail::ProcDetail;
use crate::cpu::CpuSnapshot;
use crate::disk::MountUsage;
use crate::gpu::GpuInfo;
use crate::mem::MemInfo;
use crate::net::NetSampler;
use crate::procs::ProcInfo;
use crate::security::{self, Finding, Report, Severity};
use crate::sockets::{Direction, Socket};
use crate::weblog::ServerClients;

const BAR_FILL: char = '█';
const BAR_EMPTY: char = '░';
const KIB: f64 = 1024.0;

pub fn draw(frame: &mut Frame, app: &mut App) {
    let full = frame.area();
    app.screen = (full.width, full.height);
    let [header, area] = Layout::vertical([Constraint::Length(1), Constraint::Fill(1)]).areas(full);
    draw_header(frame, header);
    let [body, status] = Layout::vertical([Constraint::Fill(1), Constraint::Length(1)]).areas(area);

    // The remote shell, when open, takes a fixed strip at the bottom of the screen.
    let (main, shell_area) = if app.shell.is_some() {
        let [main, shell] =
            Layout::vertical([Constraint::Fill(1), Constraint::Length(SHELL_PANEL_ROWS)]).areas(body);
        (main, Some(shell))
    } else {
        (body, None)
    };

    match app.view {
        View::Dashboard => draw_dashboard(frame, main, app),
        View::Processes => draw_processes(frame, main, app),
        View::Network => draw_sockets_view(frame, main, app),
        View::Security => draw_security_view(frame, main, app),
        View::Detail => draw_detail(frame, main, app),
    }
    if let Some(shell_area) = shell_area {
        draw_shell(frame, shell_area, app);
    }
    if let Mode::Menu(selected) = app.mode {
        draw_menu(frame, area, app, selected);
    }
    draw_status(frame, status, app);
}

/// Top row: the program name on the left, the local date and time on the right.
fn draw_header(frame: &mut Frame, area: Rect) {
    let clock = local_time("%a %Y-%m-%d  %H:%M:%S");
    let left = " mtop";
    let gap = (area.width as usize).saturating_sub(left.len() + clock.len() + 1);
    let line = Line::from(vec![
        Span::styled(left, Style::default().add_modifier(Modifier::BOLD)),
        Span::raw(" ".repeat(gap)),
        Span::styled(clock, Style::default().fg(Color::Cyan)),
        Span::raw(" "),
    ]);
    frame.render_widget(Paragraph::new(line), area);
}

/// Current local time formatted with strftime. Uses the system time zone.
fn local_time(format: &str) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as libc::time_t)
        .unwrap_or(0);
    let Ok(fmt) = std::ffi::CString::new(format) else {
        return String::new();
    };
    // SAFETY: localtime_r fills `tm` for a valid time_t; strftime writes at most `buf.len()`
    // bytes into `buf` and returns the count written. `fmt` is a valid NUL-terminated string.
    unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        if libc::localtime_r(&now, &mut tm).is_null() {
            return String::new();
        }
        let mut buf = [0u8; 64];
        let n = libc::strftime(buf.as_mut_ptr() as *mut libc::c_char, buf.len(), fmt.as_ptr(), &tm);
        String::from_utf8_lossy(&buf[..n]).into_owned()
    }
}

/// The M menu: a centred box listing the main actions. Entries that need a connection are
/// greyed out when there isn't one.
fn draw_menu(frame: &mut Frame, area: Rect, app: &App, selected: usize) {
    let width = 42u16.min(area.width);
    // Entries, a blank line, the sort key help (heading, four keys, hint), a blank and the footer.
    let height = (MENU.len() as u16 + 11).min(area.height);
    let popup = Rect {
        x: area.x + area.width.saturating_sub(width) / 2,
        y: area.y + area.height.saturating_sub(height) / 2,
        width,
        height,
    };
    frame.render_widget(Clear, popup);
    let block = Block::bordered().title(" Menu ");
    let inner = block.inner(popup);
    frame.render_widget(block, popup);

    let mut lines: Vec<Line> = MENU
        .iter()
        .enumerate()
        .map(|(i, entry)| {
            let mut style = Style::default();
            if !app.menu_entry_enabled(entry) {
                style = style.fg(Color::DarkGray);
            }
            if i == selected {
                style = style.add_modifier(Modifier::REVERSED);
            }
            Line::styled(format!(" {}  {}", entry.key, entry.label), style)
        })
        .collect();
    lines.push(Line::from(""));
    lines.push(Line::styled(" Sort the process list", Style::default().add_modifier(Modifier::BOLD)));
    for (key, text) in [
        ("c", "by CPU use"),
        ("m", "by memory use"),
        ("i", "by PID"),
        ("n", "by name"),
    ] {
        lines.push(Line::from(format!(" {key}  {text}")));
    }
    lines.push(Line::styled(
        " Same key again reverses the order",
        Style::default().fg(Color::DarkGray),
    ));
    lines.push(Line::from(""));
    lines.push(Line::styled(
        " ↑↓ choose  Enter run  Esc close",
        Style::default().fg(Color::DarkGray),
    ));
    frame.render_widget(Paragraph::new(lines), inner);
}

/// The remote terminal: the emulated screen, with a cursor when it has focus.
fn draw_shell(frame: &mut Frame, area: Rect, app: &App) {
    let Some(shell) = &app.shell else { return };
    let host = app.host_label().unwrap_or("remote");
    let (border, hint) = if shell.focused {
        (Color::Green, "Ctrl+] leave terminal")
    } else {
        (Color::DarkGray, "T focus terminal")
    };
    let block = Block::bordered()
        .title(format!(" Terminal — {host} ({hint}) "))
        .border_style(Style::default().fg(border));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let screen = shell.parser.screen();
    let (cursor_row, cursor_col) = screen.cursor_position();
    let buf = frame.buffer_mut();
    for row in 0..inner.height {
        for col in 0..inner.width {
            let Some(cell) = screen.cell(row, col) else { continue };
            let mut style = vt_style(cell);
            if shell.focused && row == cursor_row && col == cursor_col {
                style = style.add_modifier(Modifier::REVERSED);
            }
            let contents = cell.contents();
            let symbol: &str = if contents.is_empty() { " " } else { &contents };
            if let Some(out) = buf.cell_mut((inner.x + col, inner.y + row)) {
                out.set_symbol(symbol);
                out.set_style(style);
            }
        }
    }
}

fn vt_style(cell: &vt100::Cell) -> Style {
    let style = Style::default()
        .fg(vt_color(cell.fgcolor()))
        .bg(vt_color(cell.bgcolor()));
    let mut modifiers = Modifier::empty();
    if cell.bold() {
        modifiers |= Modifier::BOLD;
    }
    if cell.italic() {
        modifiers |= Modifier::ITALIC;
    }
    if cell.underline() {
        modifiers |= Modifier::UNDERLINED;
    }
    if cell.inverse() {
        modifiers |= Modifier::REVERSED;
    }
    style.add_modifier(modifiers)
}

fn vt_color(color: vt100::Color) -> Color {
    match color {
        vt100::Color::Default => Color::Reset,
        vt100::Color::Idx(i) => Color::Indexed(i),
        vt100::Color::Rgb(r, g, b) => Color::Rgb(r, g, b),
    }
}

fn draw_dashboard(frame: &mut Frame, body: Rect, app: &mut App) {
    // The top row (CPU and GPU) needs room for every core, but never takes more than half the
    // screen, so the process list always keeps space.
    let cpu_rows = cpu_content_rows(&app.cpu);
    let top_height = (cpu_rows as u16 + 6).clamp(10, (body.height / 2).max(10));

    let [top, middle, bottom] = Layout::vertical([
        Constraint::Length(top_height),
        Constraint::Length(10),
        Constraint::Fill(1),
    ])
    .areas(body);

    let [cpu_area, gpu_area] =
        Layout::horizontal([Constraint::Percentage(60), Constraint::Percentage(40)]).areas(top);
    draw_cpu(frame, cpu_area, &app.cpu, app.host_label());
    draw_gpu(frame, gpu_area, &app.gpus);

    let [mem_area, net_area, disk_area] = Layout::horizontal([
        Constraint::Percentage(28),
        Constraint::Percentage(30),
        Constraint::Percentage(42),
    ])
    .areas(middle);
    draw_memory(frame, mem_area, &app.mem);
    draw_network(frame, net_area, &app.net);
    draw_disks(frame, disk_area, &app.mounts);

    draw_processes(frame, bottom, app);
}

/// Rows the web-server panel takes: border, header, and up to five clients.
const WEB_PANEL_ROWS: u16 = 8;

/// One column per web server: its busiest client addresses, with live connections first.
fn draw_web_panel(frame: &mut Frame, area: Rect, servers: &[ServerClients]) {
    let columns = Layout::horizontal(vec![Constraint::Fill(1); servers.len()]).split(area);
    for (server, column) in servers.iter().zip(columns.iter()) {
        draw_server_clients(frame, *column, server);
    }
}

fn draw_server_clients(frame: &mut Frame, area: Rect, server: &ServerClients) {
    let title = if server.log_paths.is_empty() {
        format!(" {} — no readable access log ", server.server)
    } else {
        format!(
            " {} — {} requests in log · {} live connection{} ",
            server.server,
            server.requests,
            server.connections,
            if server.connections == 1 { "" } else { "s" },
        )
    };
    let block = Block::bordered().title(title);
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if server.clients.is_empty() {
        let note = if server.log_paths.is_empty() {
            "run as root to read this server's access log"
        } else {
            "no requests in the log window"
        };
        frame.render_widget(Paragraph::new(note), inner);
        return;
    }

    let header = Row::new(["CONNS", "CLIENT", "REQS", "%"])
        .style(Style::default().add_modifier(Modifier::BOLD));
    let total = server.requests.max(1) as f64;
    let rows: Vec<Row> = server
        .clients
        .iter()
        .map(|c| {
            Row::new([
                c.connections.to_string(),
                c.ip.clone(),
                c.requests.to_string(),
                format!("{:.1}", c.requests as f64 * 100.0 / total),
            ])
        })
        .collect();
    let widths = [
        Constraint::Length(6),
        Constraint::Min(16),
        Constraint::Length(8),
        Constraint::Length(6),
    ];
    frame.render_widget(Table::new(rows, widths).header(header), inner);
}

// ---------------------------------------------------------------------------- CPU

fn cpu_columns(cores: usize) -> usize {
    if cores > 8 { 2 } else { 1 }
}

fn cpu_content_rows(cpu: &CpuSnapshot) -> usize {
    // Model, load average, busy, freq/temp, blank, then one row per core line.
    5 + cpu.cores.len().div_ceil(cpu_columns(cpu.cores.len())).max(1)
}

fn draw_cpu(frame: &mut Frame, area: Rect, cpu: &CpuSnapshot, host: Option<&str>) {
    let title = match host {
        Some(h) => format!(" CPU — {h} "),
        None => " CPU ".to_string(),
    };
    let block = Block::bordered().title(title);
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let cols = cpu_columns(cpu.cores.len());
    let col_width = (inner.width as usize) / cols;
    let bar_width = col_width.saturating_sub(4 + 1 + 1 + 5).max(4);
    let bar_full = (inner.width as usize).saturating_sub(7 + 6).max(4);

    let mut lines: Vec<Line> = Vec::new();
    lines.push(Line::from(Span::styled(
        cpu.model.clone(),
        Style::default().add_modifier(Modifier::BOLD),
    )));
    let load = match cpu.load_avg {
        Some([one, five, fifteen]) => format!("Load avg {one:.2}  {five:.2}  {fifteen:.2}  (1 / 5 / 15 min)"),
        None => "Load avg n/a".to_string(),
    };
    lines.push(Line::from(load));
    lines.push(labeled_bar("Busy ", cpu.overall, bar_full));

    let freq = cpu.avg_mhz.map(|m| format!("{m} MHz")).unwrap_or_else(|| "n/a".into());
    let temp = cpu.temp_c.map(|t| format!("{t:.0}°C")).unwrap_or_else(|| "n/a".into());
    lines.push(Line::from(format!("Freq {freq}    Temp {temp}")));
    lines.push(Line::from(""));

    let rows_per_col = cpu.cores.len().div_ceil(cols).max(1);
    for row in 0..rows_per_col {
        let mut spans: Vec<Span> = Vec::new();
        for col in 0..cols {
            let idx = col * rows_per_col + row;
            let Some(&pct) = cpu.cores.get(idx) else { continue };
            spans.extend(core_cell(idx, pct, bar_width, col_width));
        }
        lines.push(Line::from(spans));
    }

    frame.render_widget(Paragraph::new(lines), inner);
}

fn core_cell(idx: usize, pct: f64, bar_width: usize, col_width: usize) -> Vec<Span<'static>> {
    let mut spans = vec![Span::raw(format!("C{idx:<2} "))];
    spans.extend(bar_spans(pct, bar_width));
    spans.push(Span::raw(format!(" {:>3.0}%", pct)));
    let used = 4 + bar_width + 5;
    if col_width > used {
        spans.push(Span::raw(" ".repeat(col_width - used)));
    }
    spans
}

// ---------------------------------------------------------------------------- GPU

fn draw_gpu(frame: &mut Frame, area: Rect, gpus: &[GpuInfo]) {
    let block = Block::bordered().title(" GPU ");
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if gpus.is_empty() {
        frame.render_widget(Paragraph::new("No GPU information found"), inner);
        return;
    }

    let bar_width = (inner.width as usize).saturating_sub(12).max(4);
    let mut lines: Vec<Line> = Vec::new();
    for gpu in gpus {
        lines.push(Line::from(vec![
            Span::styled(gpu.name.clone(), Style::default().add_modifier(Modifier::BOLD)),
            Span::styled(format!("  [{}]", gpu.driver), Style::default().fg(Color::DarkGray)),
        ]));

        match gpu.util {
            Some(u) => lines.push(labeled_bar("Util ", u, bar_width)),
            None => lines.push(Line::from("Util  n/a")),
        }

        match (gpu.vram_used_mib, gpu.vram_total_mib) {
            (Some(used), Some(total)) if total > 0 => {
                let pct = used as f64 / total as f64 * 100.0;
                lines.push(labeled_bar("VRAM ", pct, bar_width));
                lines.push(Line::from(format!("       {used} / {total} MiB")));
            }
            _ => lines.push(Line::from("VRAM  n/a")),
        }

        let temp = opt(gpu.temp_c.map(|t| format!("{t:.0}°C")));
        let power = opt(gpu.power_w.map(|p| format!("{p:.1} W")));
        let clock = opt(gpu.freq_mhz.map(|f| format!("{f} MHz")));
        lines.push(Line::from(format!("Temp {temp}   Power {power}   Clock {clock}")));
        lines.push(Line::from(""));
    }

    frame.render_widget(Paragraph::new(lines), inner);
}

// ---------------------------------------------------------------------------- Memory

fn draw_memory(frame: &mut Frame, area: Rect, mem: &MemInfo) {
    let block = Block::bordered().title(" Memory ");
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let bar_width = (inner.width as usize).saturating_sub(12).max(4);
    let ram_pct = pct_of(mem.used_kib(), mem.total_kib);
    let swap_pct = pct_of(mem.swap_used_kib(), mem.swap_total_kib);

    let lines = vec![
        labeled_bar("RAM  ", ram_pct, bar_width),
        Line::from(format!(
            "     {} / {} used",
            fmt_kib(mem.used_kib()),
            fmt_kib(mem.total_kib)
        )),
        Line::from(format!("     {} available", fmt_kib(mem.available_kib))),
        Line::from(format!(
            "     cache {}  buffers {}",
            fmt_kib(mem.cached_kib),
            fmt_kib(mem.buffers_kib)
        )),
        Line::from(""),
        if mem.swap_total_kib > 0 {
            labeled_bar("Swap ", swap_pct, bar_width)
        } else {
            Line::from("Swap  none configured")
        },
        Line::from(format!(
            "     {} / {} used",
            fmt_kib(mem.swap_used_kib()),
            fmt_kib(mem.swap_total_kib)
        )),
    ];
    frame.render_widget(Paragraph::new(lines), inner);
}

// ---------------------------------------------------------------------------- Network

fn draw_network(frame: &mut Frame, area: Rect, net: &NetSampler) {
    let block = Block::bordered().title(" Network ");
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let rx_now = net.rx_history.back().copied().unwrap_or(0);
    let tx_now = net.tx_history.back().copied().unwrap_or(0);

    let [rx_label, rx_spark, tx_label, tx_spark, ifaces] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(2),
        Constraint::Length(1),
        Constraint::Length(2),
        Constraint::Fill(1),
    ])
    .areas(inner);

    frame.render_widget(
        Paragraph::new(format!("↓ {}", fmt_rate(rx_now as f64))).style(Style::default().fg(Color::Green)),
        rx_label,
    );
    frame.render_widget(
        Sparkline::default().data(tail(&net.rx_history, rx_spark.width as usize)).style(Style::default().fg(Color::Green)),
        rx_spark,
    );
    frame.render_widget(
        Paragraph::new(format!("↑ {}", fmt_rate(tx_now as f64))).style(Style::default().fg(Color::Magenta)),
        tx_label,
    );
    frame.render_widget(
        Sparkline::default().data(tail(&net.tx_history, tx_spark.width as usize)).style(Style::default().fg(Color::Magenta)),
        tx_spark,
    );

    let lines: Vec<Line> = net
        .ifaces
        .iter()
        .map(|i| {
            Line::from(format!(
                "{:<8} ↓{:>10} ↑{:>10}",
                i.name,
                fmt_rate(i.rx_bytes_per_sec),
                fmt_rate(i.tx_bytes_per_sec)
            ))
        })
        .collect();
    frame.render_widget(Paragraph::new(lines), ifaces);
}

/// The last `width` values of a history, oldest first, as a slice the sparkline can draw.
fn tail(history: &std::collections::VecDeque<u64>, width: usize) -> Vec<u64> {
    let skip = history.len().saturating_sub(width);
    history.iter().skip(skip).copied().collect()
}

// ---------------------------------------------------------------------------- Disks

fn draw_disks(frame: &mut Frame, area: Rect, mounts: &[MountUsage]) {
    let block = Block::bordered().title(" Disks ");
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if mounts.is_empty() {
        frame.render_widget(Paragraph::new("No mounted disks found"), inner);
        return;
    }

    let bar_width = (inner.width as usize).saturating_sub(14).max(4);
    let mut lines: Vec<Line> = Vec::new();
    for m in mounts {
        let pct = pct_of(m.used_bytes / 1024, m.total_bytes / 1024);
        lines.push(Line::from(vec![Span::styled(
            format!("{} ", m.mount),
            Style::default().add_modifier(Modifier::BOLD),
        ), Span::styled(
            format!("({})", m.fs_type),
            Style::default().fg(Color::DarkGray),
        )]));
        lines.push(labeled_bar("", pct, bar_width));
        lines.push(Line::from(format!(
            "  {} / {}   R {}  W {}",
            fmt_bytes(m.used_bytes as f64),
            fmt_bytes(m.total_bytes as f64),
            fmt_rate(m.read_bytes_per_sec),
            fmt_rate(m.write_bytes_per_sec),
        )));
    }
    frame.render_widget(Paragraph::new(lines), inner);
}

// ---------------------------------------------------------------------------- Processes

/// Full-screen network view: live rate per interface on top, then every socket with its
/// owner and, for TCP, the bytes sent and received since the connection opened.
fn draw_sockets_view(frame: &mut Frame, area: Rect, app: &mut App) {
    let rows_needed = app.net.ifaces.len().max(1) as u16 + 2;
    // The web-server panel sits between the traffic and the socket list, when nginx or Apache
    // runs here.
    let web_height = if app.web.is_empty() { 0 } else { WEB_PANEL_ROWS };
    let [traffic, web, table_area] = Layout::vertical([
        Constraint::Length(rows_needed.min(12)),
        Constraint::Length(web_height),
        Constraint::Fill(1),
    ])
    .areas(area);
    if !app.web.is_empty() {
        draw_web_panel(frame, web, &app.web);
    }

    let block = Block::bordered().title(" Traffic (live) ");
    let inner = block.inner(traffic);
    frame.render_widget(block, traffic);
    let lines: Vec<Line> = if app.net.ifaces.is_empty() {
        vec![Line::from("no network interfaces found")]
    } else {
        app.net
            .ifaces
            .iter()
            .map(|i| {
                Line::from(vec![
                    Span::raw(format!("{:<12} ", i.name)),
                    Span::styled(format!("↓ {:<14}", fmt_rate(i.rx_bytes_per_sec)), Style::default().fg(Color::Green)),
                    Span::styled(format!("↑ {}", fmt_rate(i.tx_bytes_per_sec)), Style::default().fg(Color::Magenta)),
                ])
            })
            .collect()
    };
    frame.render_widget(Paragraph::new(lines), inner);

    let listening = app.sockets.iter().filter(|s| s.is_listening()).count();
    let incoming = app.sockets.iter().filter(|s| s.direction == Direction::Incoming).count();
    let outgoing = app.sockets.iter().filter(|s| s.direction == Direction::Outgoing).count();
    let title = format!(
        " Sockets  listening {listening} · incoming {incoming} · outgoing {outgoing}  (sent/received: since connection opened) "
    );

    let header = Row::new(["PROTO", "STATE", "DIR", "LOCAL", "REMOTE", "PROCESS", "SENT", "RECEIVED"])
        .style(Style::default().add_modifier(Modifier::BOLD));
    let rows: Vec<Row> = app.sockets.iter().map(socket_row).collect();
    let widths = [
        Constraint::Length(5),
        Constraint::Length(9),
        Constraint::Length(4),
        Constraint::Min(20),
        Constraint::Min(20),
        Constraint::Min(16),
        Constraint::Length(10),
        Constraint::Length(10),
    ];
    // Keep the highlight on a row that still exists after the list shrinks.
    if let Some(i) = app.socket_table.selected()
        && i >= app.sockets.len()
    {
        app.socket_table.select(app.sockets.len().checked_sub(1));
    }
    let table = Table::new(rows, widths)
        .header(header)
        .block(Block::bordered().title(title))
        .row_highlight_style(Style::default().add_modifier(Modifier::REVERSED));
    frame.render_stateful_widget(table, table_area, &mut app.socket_table);
}

fn socket_row(s: &Socket) -> Row<'static> {
    let dir = match s.direction {
        Direction::Incoming => "IN",
        Direction::Outgoing => "OUT",
        Direction::None => "",
    };
    let bytes = |v: Option<u64>| v.map(|b| fmt_bytes(b as f64)).unwrap_or_else(|| "-".into());
    Row::new([
        s.proto.clone(),
        s.state.clone(),
        dir.to_string(),
        s.local.clone(),
        s.peer.clone(),
        s.process.clone(),
        bytes(s.bytes_sent),
        bytes(s.bytes_received),
    ])
}

fn draw_processes(frame: &mut Frame, area: Rect, app: &mut App) {
    let arrow = if app.sort_desc { "▼" } else { "▲" };
    // The red P marks the shortcut key: pressing P opens the full process view.
    let title = Line::from(vec![
        Span::raw(" "),
        Span::styled("P", Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)),
        Span::raw(format!(
            "rocesses  ({})  sort: {} {}  ",
            app.procs.len(),
            app.sort_key.label(),
            arrow
        )),
    ]);
    // The column being sorted by is shown in purple: its header cell and every value in it.
    let sorted = sort_column(app.sort_key);
    let header_cells = ["PID", "NAME", "S", "THR", "CPU%", "MEM%", "RSS"]
        .into_iter()
        .enumerate()
        .map(|(i, text)| {
            if i == sorted {
                Cell::from(text).style(
                    Style::default()
                        .fg(Color::White)
                        .bg(SORT_PURPLE)
                        .add_modifier(Modifier::BOLD),
                )
            } else {
                Cell::from(text)
            }
        });
    let header = Row::new(header_cells).style(Style::default().add_modifier(Modifier::BOLD));

    let rows: Vec<Row> = app.procs.iter().map(|p| proc_row(p, sorted)).collect();
    let widths = [
        Constraint::Length(8),
        Constraint::Min(16),
        Constraint::Length(3),
        Constraint::Length(5),
        Constraint::Length(7),
        Constraint::Length(7),
        Constraint::Length(10),
    ];
    let table = Table::new(rows, widths)
        .header(header)
        .block(Block::bordered().title(title))
        .row_highlight_style(Style::default().add_modifier(Modifier::REVERSED));

    app.table_state.select(app.selected_index());
    frame.render_stateful_widget(table, area, &mut app.table_state);
}

// ---------------------------------------------------------------------------- Process detail

fn draw_detail(frame: &mut Frame, area: Rect, app: &App) {
    let Some(d) = &app.detail else {
        frame.render_widget(Paragraph::new("No process selected"), area);
        return;
    };

    let title = format!(" Process {} — {} ", d.pid, d.name);
    let block = Block::bordered().title(title);
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let info_height = 13;
    let [info, logs] =
        Layout::vertical([Constraint::Length(info_height), Constraint::Fill(1)]).areas(inner);

    frame.render_widget(
        Paragraph::new(detail_lines(d, app)).wrap(Wrap { trim: false }),
        info,
    );

    let log_block = Block::bordered().title(" Journal (recent entries for this PID) ");
    let log_inner = log_block.inner(logs);
    frame.render_widget(log_block, logs);
    frame.render_widget(journal_paragraph(app, log_inner.height as usize), log_inner);
}

fn detail_lines(d: &ProcDetail, app: &App) -> Vec<Line<'static>> {
    let label = |k: &str| Span::styled(format!("{k:<13}"), Style::default().fg(Color::DarkGray));
    let cpu = app
        .procs
        .iter()
        .find(|p| p.pid == d.pid)
        .map(|p| format!("{:.1}%", p.cpu_pct))
        .unwrap_or_else(|| "n/a".into());
    let files = d
        .open_files
        .map(|n| n.to_string())
        .unwrap_or_else(|| "not accessible".into());

    vec![
        Line::from(vec![label("PID"), Span::raw(format!("{}    ", d.pid)), label("PPID"), Span::raw(d.ppid.to_string())]),
        Line::from(vec![label("User"), Span::raw(d.user.clone())]),
        Line::from(vec![label("State"), Span::raw(d.state.clone())]),
        Line::from(vec![label("Threads"), Span::raw(format!("{}    ", d.threads)), label("Open files"), Span::raw(files)]),
        Line::from(vec![label("Started"), Span::raw(d.started.clone())]),
        Line::from(vec![label("CPU"), Span::raw(format!("{cpu}    ")), label("Memory"), Span::raw(format!("RSS {}   VSZ {}", fmt_kib(d.rss_kib), fmt_kib(d.vsz_kib)))]),
        Line::from(vec![label("Executable"), Span::raw(d.exe.clone())]),
        Line::from(vec![label("Working dir"), Span::raw(d.cwd.clone())]),
        Line::from(vec![label("Command"), Span::raw(d.cmdline.clone())]),
    ]
}

/// The most recent journal lines that fit in `height` rows.
fn journal_paragraph(app: &App, height: usize) -> Paragraph<'static> {
    match &app.detail_logs {
        Err(msg) => Paragraph::new(Line::from(Span::styled(
            format!("Could not read journal: {msg}"),
            Style::default().fg(Color::Yellow),
        )))
        .wrap(Wrap { trim: false }),
        Ok(lines) if lines.is_empty() => Paragraph::new(
            "No journal entries for this process. Only processes that log through systemd/journald appear here.",
        ),
        Ok(lines) => {
            let skip = lines.len().saturating_sub(height);
            let text: Vec<Line> = lines.iter().skip(skip).map(|l| Line::from(l.clone())).collect();
            Paragraph::new(text)
        }
    }
}

/// Purple used for the column the process list is sorted by.
const SORT_PURPLE: Color = Color::Rgb(150, 80, 220);

/// Index of the process-table column that a sort key orders by.
fn sort_column(key: SortKey) -> usize {
    match key {
        SortKey::Pid => 0,
        SortKey::Name => 1,
        SortKey::Cpu => 4,
        SortKey::Mem => 5,
    }
}

fn proc_row(p: &ProcInfo, sorted: usize) -> Row<'static> {
    let cpu_style = Style::default().fg(pct_color(p.cpu_pct));
    let cells = vec![
        Cell::from(p.pid.to_string()),
        Cell::from(p.name.clone()),
        Cell::from(p.state.to_string()),
        Cell::from(p.threads.to_string()),
        Cell::from(format!("{:.1}", p.cpu_pct)).style(cpu_style),
        Cell::from(format!("{:.1}", p.mem_pct)),
        Cell::from(fmt_kib(p.rss_kib)),
    ];
    // Colour the sorted column purple; the CPU column keeps its load colour otherwise.
    let cells: Vec<Cell> = cells
        .into_iter()
        .enumerate()
        .map(|(i, cell)| if i == sorted { cell.style(Style::default().fg(SORT_PURPLE)) } else { cell })
        .collect();
    Row::new(cells)
}

// ---------------------------------------------------------------------------- Status bar

fn draw_status(frame: &mut Frame, area: Rect, app: &App) {
    let style = Style::default().fg(Color::Black).bg(Color::Gray);
    let text = match &app.mode {
        Mode::SetInterval(buf) => {
            format!(" Refresh interval in seconds: {buf}_   (Enter = set, Esc = cancel)")
        }
        Mode::KillSignal { pid, name, buf } => format!(
            " Kill {name} (PID {pid}): type 9 = KILL (force) or 15 = TERM (polite): {buf}_   (Enter = send, Esc = cancel)"
        ),
        Mode::Renice { pid, name, buf } => format!(
            " Renice {name} (PID {pid}), -20 = highest priority to 19 = lowest: {buf}_   (Enter = apply, Esc = cancel)"
        ),
        Mode::Normal if app.shell.as_ref().is_some_and(|s| s.focused) => {
            " Keys go to the remote shell   Ctrl+] leave terminal".to_string()
        }
        Mode::ConfirmQuit => " Quit mtop?   y = yes   n = no".to_string(),
        Mode::Menu(_) => " M menu: ↑↓ choose  Enter run  Esc close".to_string(),
        Mode::SshInput(buf) => {
            format!(" SSH to (user@host[:port]): {buf}_   (Enter = connect, Esc = cancel)")
        }
        Mode::SshPassword { target, buf, note } => {
            // Only asterisks are shown, one per character typed.
            let stars = "*".repeat(buf.chars().count());
            let note = note.as_deref().map(|n| format!("{n}  ")).unwrap_or_default();
            format!(
                " {note}Password for {}: {stars}_   (Enter = connect, Esc = cancel)",
                target.label()
            )
        }
        Mode::Normal => {
            let secs = app.interval.as_secs();
            let help = match app.view {
                View::Dashboard => format!(
                    " q quit  M menu  P processes  N network  C security  S ssh  t refresh ({secs}s)  c/m/i/n sort  ↑↓ select"
                ),
                View::Security => format!(
                    " b back  R rescan  t refresh ({secs}s)  q quit"
                ),
                View::Network => format!(
                    " b back  N back  ↑↓ PgUp PgDn Home End scroll  t refresh ({secs}s)  q quit"
                ),
                View::Processes => format!(
                    " b back  M menu  Enter details  k kill  r renice  S ssh  t refresh ({secs}s)  c/m/i/n sort  ↑↓ PgUp PgDn Home End select  q quit"
                ),
                View::Detail => format!(
                    " b back  k kill  r renice  j reload journal  t refresh ({secs}s)  q quit"
                ),
            };
            let help = if app.remote.is_some() { format!("{help}  D disconnect") } else { help };
            match (&app.connection_error, &app.message) {
                (Some(err), _) => format!("{help}   CONNECTION: {err}"),
                (None, Some(msg)) => format!("{help}   {msg}"),
                (None, None) => help,
            }
        }
    };
    let padded = format!("{text:<width$}", width = area.width as usize);
    frame.render_widget(Paragraph::new(padded).style(style), area);
}

// ---------------------------------------------------------------------------- Helpers

fn opt(value: Option<String>) -> String {
    value.unwrap_or_else(|| "n/a".into())
}

fn pct_of(part: u64, whole: u64) -> f64 {
    if whole == 0 { 0.0 } else { part as f64 / whole as f64 * 100.0 }
}

fn labeled_bar(label: &str, pct: f64, width: usize) -> Line<'static> {
    let mut spans = vec![Span::raw(label.to_string())];
    spans.extend(bar_spans(pct, width));
    spans.push(Span::raw(format!(" {:>3.0}%", pct)));
    Line::from(spans)
}

/// A filled bar coloured green, yellow or red by how loaded it is.
fn bar_spans(pct: f64, width: usize) -> Vec<Span<'static>> {
    let pct = pct.clamp(0.0, 100.0);
    let filled = ((pct / 100.0) * width as f64).round() as usize;
    vec![
        Span::styled(
            BAR_FILL.to_string().repeat(filled),
            Style::default().fg(pct_color(pct)),
        ),
        Span::styled(
            BAR_EMPTY.to_string().repeat(width.saturating_sub(filled)),
            Style::default().fg(Color::DarkGray),
        ),
    ]
}

fn pct_color(pct: f64) -> Color {
    if pct >= 85.0 {
        Color::Red
    } else if pct >= 60.0 {
        Color::Yellow
    } else {
        Color::Green
    }
}

/// Formats a KiB quantity as KiB, MiB, GiB or TiB.
fn fmt_kib(kib: u64) -> String {
    fmt_bytes(kib as f64 * KIB)
}

fn fmt_bytes(bytes: f64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{value:.0} {}", UNITS[unit])
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

fn fmt_rate(bytes_per_sec: f64) -> String {
    format!("{}/s", fmt_bytes(bytes_per_sec))
}

// ---------------------------------------------------------------------------- Security

/// The security view: findings on top, then ports, certificates, logins and patches.
fn draw_security_view(frame: &mut Frame, area: Rect, app: &App) {
    let Some(report) = &app.security else {
        let message = match &app.scan {
            ScanState::Failed(e) => format!("Security scan failed: {e}\nPress R to try again."),
            _ => "Scanning … nmap runs all of its scan types and vulnerability checks; this takes several minutes.".to_string(),
        };
        let block = Block::bordered().title(" Security scan ");
        frame.render_widget(Paragraph::new(message).block(block), area);
        return;
    };

    let mut findings: Vec<Finding> = report.findings.clone();
    findings.extend(security::cve_findings(&report.software, &app.nvd_cache));
    findings.sort_by_key(|f| f.severity);

    let [top, grid] = Layout::vertical([Constraint::Length(9), Constraint::Fill(1)]).areas(area);
    draw_findings(frame, top, &findings, &app.scan);

    let [left, right] = Layout::horizontal([Constraint::Percentage(55), Constraint::Percentage(45)]).areas(grid);
    let [ports, logins] = Layout::vertical([Constraint::Percentage(60), Constraint::Percentage(40)]).areas(left);
    let [certs, patches, cves] = Layout::vertical([
        Constraint::Percentage(30),
        Constraint::Percentage(25),
        Constraint::Percentage(45),
    ])
    .areas(right);
    draw_ports_panel(frame, ports, report);
    draw_logins_panel(frame, logins, report);
    draw_certs_panel(frame, certs, report);
    draw_patches_panel(frame, patches, report);
    draw_cve_panel(frame, cves, app, report);
}

fn severity_style(s: Severity) -> Style {
    match s {
        Severity::Critical => Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        Severity::High => Style::default().fg(Color::LightRed),
        Severity::Medium => Style::default().fg(Color::Yellow),
        Severity::Low => Style::default().fg(Color::Blue),
        Severity::Info => Style::default().fg(Color::DarkGray),
    }
}

fn draw_findings(frame: &mut Frame, area: Rect, findings: &[Finding], scan: &ScanState) {
    let count = |s: Severity| findings.iter().filter(|f| f.severity == s).count();
    let mut title = format!(
        " Findings — {} critical · {} high · {} medium · {} low ",
        count(Severity::Critical),
        count(Severity::High),
        count(Severity::Medium),
        count(Severity::Low),
    );
    if *scan == ScanState::Running {
        title.push_str("· rescanning … ");
    }
    let block = Block::bordered().title(title);
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let max = inner.height as usize;
    let mut lines: Vec<Line> = findings
        .iter()
        .take(max)
        .map(|f| {
            Line::from(vec![
                Span::styled(format!("{:<9}", f.severity.label()), severity_style(f.severity)),
                Span::raw(format!("{:<17}", f.area)),
                Span::raw(f.text.clone()),
            ])
        })
        .collect();
    if findings.is_empty() {
        lines.push(Line::from("no problems found by this scan"));
    } else if findings.len() > max {
        lines.pop();
        lines.push(Line::from(format!("… and {} more", findings.len() - max + 1)));
    }
    frame.render_widget(Paragraph::new(lines), inner);
}

fn draw_ports_panel(frame: &mut Frame, area: Rect, report: &Report) {
    let exposed = report.ports.iter().filter(|p| p.exposed).count();
    let nmap = &report.nmap;
    let scanner = if nmap.installed {
        format!(" · nmap: {} scans, {} open", nmap.scans_run, nmap.open_ports)
    } else {
        " · nmap not installed".to_string()
    };
    let block = Block::bordered().title(format!(
        " Open ports — {} listening, {} exposed{} ",
        report.ports.len(),
        exposed,
        scanner
    ));
    let header = Row::new(["PROTO", "ADDRESS", "PROCESS", "BANNER", "RISK"])
        .style(Style::default().add_modifier(Modifier::BOLD));
    let rows: Vec<Row> = report
        .ports
        .iter()
        .map(|p| {
            Row::new([
                p.proto.clone(),
                p.address.clone(),
                p.process.clone(),
                p.banner.clone(),
                p.risk.unwrap_or("").to_string(),
            ])
            .style(if p.risk.is_some() { severity_style(Severity::High) } else { Style::default() })
        })
        .collect();
    let widths = [
        Constraint::Length(5),
        Constraint::Length(22),
        Constraint::Length(16),
        Constraint::Min(12),
        Constraint::Length(30),
    ];
    frame.render_widget(Table::new(rows, widths).header(header).block(block), area);
}

fn draw_certs_panel(frame: &mut Frame, area: Rect, report: &Report) {
    let block = Block::bordered().title(" Certificates ");
    if report.certs.is_empty() {
        frame.render_widget(Paragraph::new("no TLS services found on the usual ports").block(block), area);
        return;
    }
    let header = Row::new(["PORT", "SUBJECT", "EXPIRES", "PROTO", "NOTE"])
        .style(Style::default().add_modifier(Modifier::BOLD));
    let rows: Vec<Row> = report
        .certs
        .iter()
        .map(|c| {
            let (expires, style) = match c.days_left {
                Some(d) if d < 0 => (format!("expired {}d", -d), severity_style(Severity::Critical)),
                Some(d) if d <= 30 => (format!("{d} days"), severity_style(Severity::High)),
                Some(d) => (format!("{d} days"), Style::default()),
                None => ("unknown".into(), Style::default()),
            };
            let note = if c.self_signed { "self-signed".to_string() } else { format!("by {}", c.issuer) };
            Row::new([c.port.clone(), c.subject.clone(), expires, c.protocol.clone(), note])
                .style(style)
        })
        .collect();
    let widths = [
        Constraint::Length(6),
        Constraint::Min(16),
        Constraint::Length(12),
        Constraint::Length(9),
        Constraint::Length(12),
    ];
    frame.render_widget(Table::new(rows, widths).header(header).block(block), area);
}

fn draw_logins_panel(frame: &mut Frame, area: Rect, report: &Report) {
    let block = Block::bordered().title(" Logins (last 24 hours) ");
    let logins = &report.logins;
    let mut lines: Vec<Line> = Vec::new();
    if let Some(last) = logins.recent.first() {
        lines.push(Line::from(format!("Last: {last}")));
    }
    lines.push(Line::from(Span::styled(
        format!("Successful: {}", logins.accepted.len()),
        Style::default().add_modifier(Modifier::BOLD),
    )));
    for (user, ip) in logins.accepted.iter().rev().take(4) {
        lines.push(Line::from(format!("  {user:<12} from {ip}")));
    }
    lines.push(Line::from(Span::styled(
        "Failed, by source address:",
        Style::default().add_modifier(Modifier::BOLD),
    )));
    if logins.failed_by_ip.is_empty() {
        lines.push(Line::from("  none"));
    }
    for (ip, n) in logins.failed_by_ip.iter().take(4) {
        lines.push(Line::from(format!("  {ip:<18} {n}")));
    }
    frame.render_widget(Paragraph::new(lines).block(block), area);
}

fn draw_patches_panel(frame: &mut Frame, area: Rect, report: &Report) {
    let p = &report.patches;
    let block = Block::bordered().title(format!(
        " Security updates — {} critical · {} important ",
        p.critical, p.important
    ));
    let mut lines: Vec<Line> = Vec::new();
    if p.items.is_empty() {
        lines.push(Line::from("no security updates in the package manager's cache"));
        lines.push(Line::from(Span::styled(
            "(the cache is not refreshed by the scan; run dnf makecache to update it)",
            severity_style(Severity::Info),
        )));
    }
    for (id, severity, pkg) in p.items.iter().take(6) {
        let style = match severity.as_str() {
            "Critical" => severity_style(Severity::Critical),
            "Important" => severity_style(Severity::High),
            _ => Style::default(),
        };
        lines.push(Line::from(Span::styled(format!("{id:<16} {severity:<10} {pkg}"), style)));
    }
    frame.render_widget(Paragraph::new(lines).block(block), area);
}

/// The severity a CVSS base score falls in.
fn severity_for_score(score: f64) -> Severity {
    if score >= 9.0 {
        Severity::Critical
    } else if score >= 7.0 {
        Severity::High
    } else if score >= 4.0 {
        Severity::Medium
    } else {
        Severity::Low
    }
}

/// The NVD panel: for each product found by the scan, its CVE count and the worst few.
fn draw_cve_panel(frame: &mut Frame, area: Rect, app: &App, report: &Report) {
    let block = Block::bordered().title(if app.nvd_busy() {
        " Known vulnerabilities (NVD) — looking up … "
    } else {
        " Known vulnerabilities (NVD) "
    });
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if report.software.is_empty() {
        let note = if report.nmap.installed {
            "no service versions were identified, so nothing was looked up"
        } else {
            "needs nmap (service versions come from nmap -sV)"
        };
        frame.render_widget(Paragraph::new(note), inner);
        return;
    }

    let width = inner.width as usize;
    let mut lines: Vec<Line> = Vec::new();
    for sw in &report.software {
        let head = format!("{} (port {})", sw.query, sw.port);
        if let Some(lookup) = app.nvd_cache.get(&sw.query) {
            lines.push(Line::from(Span::styled(
                format!("{head}: {} CVEs", lookup.total),
                Style::default().add_modifier(Modifier::BOLD),
            )));
            for c in lookup.cves.iter().take(2) {
                let score = c.score.map(|s| format!("{s:.1}")).unwrap_or_else(|| "-".into());
                let style = c.score.map(|s| severity_style(severity_for_score(s))).unwrap_or_default();
                let room = width.saturating_sub(31);
                let summary: String = c.summary.chars().take(room).collect();
                lines.push(Line::from(Span::styled(
                    format!("  {:<16} {:>4} {:<8} {summary}", c.id, score, c.severity),
                    style,
                )));
            }
        } else if let Some(e) = app.nvd_errors.get(&sw.query) {
            lines.push(Line::from(format!("{head}: lookup failed ({e})")));
        } else {
            lines.push(Line::from(format!("{head}: waiting for NVD")));
        }
    }
    lines.push(Line::from(Span::styled(
        "Keyword matches: not every CVE affects this exact version.",
        severity_style(Severity::Info),
    )));
    frame.render_widget(Paragraph::new(lines), inner);
}
