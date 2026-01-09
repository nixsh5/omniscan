use std::{
    io::stdout,
    path::PathBuf,
    time::{Duration, Instant},
};

use anyhow::Result;
use bollard::container::{InspectContainerOptions, ListContainersOptions};
use bollard::Docker;
use crossterm::{
    event::{self, Event, KeyCode, KeyEventKind},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use figlet_rs::FIGfont;
use ratatui::{
    backend::CrosstermBackend,
    layout::{Constraint, Direction, Layout},
    style::{Color, Style},
    widgets::{Block, Borders, Paragraph},
    Terminal,
};
use sysinfo::System;
use walkdir::WalkDir;

#[derive(Clone)]
struct ScanResult {
    path: PathBuf,
    line: String,
    secret_type: &'static str,
}

fn calculate_entropy(s: &str) -> f64 {
    let mut counts = [0u32; 256];
    for byte in s.as_bytes() { counts[*byte as usize] += 1; }
    let len = s.len() as f64;
    if len == 0.0 { return 0.0; }
    let mut entropy = 0.0;
    for &count in &counts {
        if count > 0 {
            let p = count as f64 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

fn is_likely_secret_kv(line: &str) -> bool {
    let trimmed = line.trim();
    if !trimmed.contains('=') { return false; }
    let lower = trimmed.to_lowercase();
    let suspicious = lower.contains("key") || lower.contains("token") || lower.contains("secret") || lower.contains("pass");
    suspicious && calculate_entropy(trimmed) > 5.0 && trimmed.len() > 16
}

fn scan_directory(path: &PathBuf) -> Vec<ScanResult> {
    let mut results = Vec::new();
    let patterns = vec![
        ("AWS", r"AKIA[0-9A-Z]{16}"),
        ("GitHub", r"ghp_[0-9a-zA-Z]{36}"),
        ("Stripe", r"sk_live_[0-9a-zA-Z]{24}"),
        ("Password", r"(password|passwd|pwd)=[^ \t\n\r]+"),
    ];

    for entry in WalkDir::new(path).max_depth(5).into_iter().filter_map(|e| e.ok()) {
        if entry.file_type().is_file() {
            if let Ok(content) = std::fs::read_to_string(&entry.path()) {
                for (secret_type, pattern) in &patterns {
                    if let Ok(re) = regex::Regex::new(pattern) {
                        for cap in re.captures_iter(&content) {
                            results.push(ScanResult {
                                path: entry.path().to_path_buf(),
                                line: cap.get(0).unwrap().as_str().to_string(),
                                secret_type,
                            });
                        }
                    }
                }
                for (i, line) in content.lines().enumerate() {
                    if is_likely_secret_kv(line) {
                        results.push(ScanResult {
                            path: entry.path().to_path_buf(),
                            line: format!("L{}: {}", i + 1, line.trim()),
                            secret_type: "AUTO",
                        });
                    }
                }
            }
        }
    }
    results
}

fn scan_processes(sys: &System) -> Vec<ScanResult> {
    let mut results = Vec::new();
    let keys = ["token", "key", "secret", "password", "passwd"];
    for (_pid, proc_) in sys.processes() {
        let cmd: Vec<String> = proc_.cmd().iter().filter_map(|os| os.to_str()).map(|s| s.to_string()).collect();
        if cmd.is_empty() { continue; }
        let joined = cmd.join(" ");
        for k in keys {
            let needle = format!("{}=", k);
            if let Some(pos) = joined.to_lowercase().find(&needle.to_lowercase()) {
                let start = pos.saturating_sub(15);
                let end = (pos + 120).min(joined.len());
                let snippet = joined[start..end].to_string();
                let entropy = calculate_entropy(&snippet);
                results.push(ScanResult {
                    path: PathBuf::from(format!("PID:{} {}", proc_.pid(), proc_.name().to_string_lossy())),
                    line: snippet,
                    secret_type: if entropy > 4.0 { "PROC_AUTO" } else { "PROC" },
                });
            }
        }
    }
    results
}

#[tokio::main(flavor = "current_thread")]
async fn scan_docker() -> Vec<ScanResult> {
    let mut results = Vec::new();
    let docker = match Docker::connect_with_local_defaults() {
        Ok(d) => d,
        Err(_) => return results,
    };

    let list_options = Some(ListContainersOptions::<String> {
        all: true,
        ..Default::default()
    });

    if let Ok(containers) = docker.list_containers(list_options).await {
        for container in containers {
            let id = container.id.unwrap_or_else(|| "unknown".to_string());
            let name = container.names.unwrap_or_default().join("");
            if let Ok(inspect) = docker.inspect_container(&id, None::<InspectContainerOptions>).await {
                if let Some(config) = inspect.config {
                    if let Some(env_vars) = config.env {
                        for env in env_vars {
                            if is_likely_secret_kv(&env) {
                                results.push(ScanResult {
                                    path: PathBuf::from(format!("DOCKER: {}", name)),
                                    line: env,
                                    secret_type: "DOCKER_ENV",
                                });
                            }
                        }
                    }
                }
            }
        }
    }
    results
}

fn main() -> Result<()> {
    enable_raw_mode()?;
    execute!(stdout(), EnterAlternateScreen)?;
    let mut terminal = Terminal::new(CrosstermBackend::new(stdout()))?;
    let res = run_app(&mut terminal);
    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;
    res
}

fn run_app(terminal: &mut Terminal<CrosstermBackend<std::io::Stdout>>) -> Result<()> {
    let mut sys = System::new();
    let mut scan_path = PathBuf::from(".");
    let mut docker_results = Vec::new();
    let standard_font = FIGfont::standard().unwrap();
    let figure = standard_font.convert("Omni Scan").unwrap();
    let figlet_text = figure.to_string();

    let mut last_tick = Instant::now();
    let tick_rate = Duration::from_millis(500);

    loop {
        if last_tick.elapsed() >= tick_rate {
            sys.refresh_all();
            last_tick = Instant::now();
        }

        terminal.draw(|frame| {
            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .margin(1)
                .constraints([
                    Constraint::Length(8),
                    Constraint::Min(8),
                    Constraint::Length(3),
                    Constraint::Length(3),
                ])
                .split(frame.area());

            frame.render_widget(
                Paragraph::new(figlet_text.as_str())
                    .block(Block::default().borders(Borders::ALL))
                    .style(Style::default().fg(Color::Red)),
                chunks[0],
            );

            let mut results = scan_directory(&scan_path);
            results.extend(scan_processes(&sys));
            results.extend(docker_results.clone()); 

            let mut result_text = format!(
                "Scanning {} -> {} findings (files + docker):\n\n",
                scan_path.display(),
                results.len()
            );

            for result in results.iter().take(8) {
                result_text.push_str(&format!(
                    "[{}] {} -> {}\n",
                    result.secret_type,
                    result.line,
                    result.path.display()
                ));
            }
            if results.is_empty() { result_text.push_str("No secrets detected"); }

            frame.render_widget(
                Paragraph::new(result_text).block(Block::default().borders(Borders::ALL).title("Secrets Found")),
                chunks[1],
            );

            let info = format!("Processes: {} | Docker Findings: {}", sys.processes().len(), docker_results.len());
            frame.render_widget(
                Paragraph::new(info).block(Block::default().borders(Borders::ALL).title("Quick stats")),
                chunks[2],
            );

            frame.render_widget(
                Paragraph::new("q=quit | s=scan dir | d=scan docker")
                    .block(Block::default().borders(Borders::ALL).title("Controls")),
                chunks[3],
            );
        })?;

        if event::poll(Duration::from_millis(50))? {
            if let Event::Key(key) = event::read()? {
                if key.kind == KeyEventKind::Press {
                    match key.code {
                        KeyCode::Char('q') => break,
                        KeyCode::Char('s') => {
                            scan_path = std::env::current_dir().unwrap_or_default();
                        }
                        KeyCode::Char('d') => {
                            docker_results = scan_docker();
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    Ok(())
}
