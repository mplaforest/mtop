mod app;
mod cpu;
mod detail;
mod disk;
mod gpu;
mod mem;
mod net;
mod procs;
mod snapshot;
mod ssh;
mod ui;

use std::io;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use crossterm::event::{self, Event, KeyEventKind};

use app::{Action, App};
use ssh::{RemoteLink, Target};

const USAGE: &str = "usage: mtop [user@host[:port]]\n\
  With no argument, shows this machine. With a target, connects over SSH and shows that host.";

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let remote = match args.next() {
        None => None,
        Some(arg) if arg == "-h" || arg == "--help" => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Some(arg) => {
            let target = match Target::parse(&arg) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("mtop: {e}\n{USAGE}");
                    return ExitCode::FAILURE;
                }
            };
            eprintln!("Connecting to {} ...", target.label());
            match ssh::connect(target) {
                Ok(link) => Some(link),
                Err(e) => {
                    eprintln!("mtop: {e}");
                    return ExitCode::FAILURE;
                }
            }
        }
    };

    // ratatui::init enables raw mode and the alternate screen, and installs a panic hook
    // that restores the terminal first. ratatui::restore undoes both on normal exit.
    let mut terminal = ratatui::init();
    let result = run(&mut terminal, remote);
    ratatui::restore();
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("mtop: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(terminal: &mut ratatui::DefaultTerminal, remote: Option<RemoteLink>) -> io::Result<()> {
    let mut app = App::new(remote);
    // Fetch once right away so the first frame is not empty, then on every interval.
    app.tick();
    let mut next_refresh = Instant::now() + app.interval;

    loop {
        app.pump();
        terminal.draw(|frame| ui::draw(frame, &mut app))?;

        // Wait for input until the next refresh is due. The cap keeps the window responsive
        // to resizes, to replies from a remote host and to a changed interval.
        let wait = next_refresh
            .saturating_duration_since(Instant::now())
            .min(Duration::from_millis(100));

        if event::poll(wait)?
            && let Event::Key(key) = event::read()?
            && key.kind == KeyEventKind::Press
            && let Action::Quit = app.on_key(key)
        {
            return Ok(());
        }

        if Instant::now() >= next_refresh {
            app.tick();
            next_refresh = Instant::now() + app.interval;
        }
    }
}
