// Copyright (C) Huawei Technologies Co., Ltd. 2026. All rights reserved.
// SPDX-License-Identifier: MIT

//! Read-only exploration of result inventories without mounting an image.

use std::io::{self, IsTerminal, Read};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use ratatui::crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem, ListState, Paragraph, Wrap};
use serde::Deserialize;

const MAX_INVENTORY: usize = 4 * 1024 * 1024;
const READ_TIMEOUT: Duration = Duration::from_secs(10);

/// A class-specific source supplies display entries without applying them.
pub trait ResultSource {
    fn load(&self) -> io::Result<Vec<Change>>;
}

/// A display-only entry. Its subject is never treated as an operation target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    pub class: String,
    pub kind: String,
    pub subject: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Inventory {
    schema_version: u32,
    changes: Vec<FileChange>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileChange {
    path: String,
    change: String,
}

/// Read a version-one change inventory using e2fsprogs, without mounting it.
/// Images are still untrusted input to the external filesystem parser.
pub struct ExtImage<'a> {
    pub image: &'a Path,
    pub debugfs: &'a Path,
}

impl ResultSource for ExtImage<'_> {
    fn load(&self) -> io::Result<Vec<Change>> {
        if !self.debugfs.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "debugfs path must be absolute",
            ));
        }
        let image = self.image.canonicalize().map_err(|error| {
            io::Error::new(error.kind(), format!("cannot access result image: {error}"))
        })?;
        if !image.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "result image is not a regular file",
            ));
        }
        let mut command = Command::new(self.debugfs);
        command.args(["-R", "cat /changes.json"]).arg(image);
        let bytes = read_bounded(&mut command, READ_TIMEOUT)?;
        let inventory: Inventory = serde_json::from_slice(&bytes).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "result image has no valid supported changes.json inventory",
            )
        })?;
        if inventory.schema_version != 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported result inventory version",
            ));
        }
        inventory
            .changes
            .into_iter()
            .map(|change| {
                if !matches!(
                    change.change.as_str(),
                    "added" | "removed" | "modified" | "type-changed"
                ) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "result inventory contains an unsupported change type",
                    ));
                }
                Ok(Change {
                    class: "filesystem".into(),
                    kind: change.change,
                    subject: change.path,
                })
            })
            .collect()
    }
}

struct ChildGuard(Option<Child>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            // Best effort only: descendants can leave the group, and tasks stuck
            // in uninterruptible kernel sleep may outlive the timeout.
            unsafe { libc::kill(-(child.id() as i32), libc::SIGKILL) };
            std::thread::spawn(move || {
                let _ = child.wait();
            });
        }
    }
}

fn read_bounded(command: &mut Command, timeout: Duration) -> io::Result<Vec<u8>> {
    let deadline = std::time::Instant::now() + timeout;
    let mut child = ChildGuard(Some(
        command
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!("cannot start debugfs; install e2fsprogs: {error}"),
                )
            })?,
    ));
    let stdout = child
        .0
        .as_mut()
        .unwrap()
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("cannot capture debugfs output"))?;
    let (sender, receiver) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let result = stdout
            .take(MAX_INVENTORY as u64 + 1)
            .read_to_end(&mut bytes)
            .map(|_| bytes);
        let _ = sender.send(result);
    });
    let bytes = receiver
        .recv_timeout(timeout)
        .map_err(|error| match error {
            mpsc::RecvTimeoutError::Timeout => io::Error::new(
                io::ErrorKind::TimedOut,
                "debugfs timed out reading the result image",
            ),
            mpsc::RecvTimeoutError::Disconnected => {
                io::Error::other("debugfs output reader failed")
            }
        })??;
    if bytes.len() > MAX_INVENTORY {
        return Err(io::Error::other("result inventory exceeds the 4 MiB limit"));
    }
    // EOF can precede process exit, so poll with the same bounded deadline.
    loop {
        if let Some(status) = child.0.as_mut().unwrap().try_wait()? {
            child.0 = None;
            if !status.success() {
                return Err(io::Error::other(format!(
                    "debugfs could not read the result image ({status})"
                )));
            }
            return Ok(bytes);
        }
        if std::time::Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "debugfs did not exit after reading the result image",
            ));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn find_debugfs() -> io::Result<PathBuf> {
    let mut candidates: Vec<_> =
        std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
            .filter(|path| path.is_absolute())
            .map(|path| path.join("debugfs"))
            .collect();
    candidates.extend([
        PathBuf::from("/usr/sbin/debugfs"),
        PathBuf::from("/sbin/debugfs"),
    ]);
    candidates
        .into_iter()
        .find(|candidate| candidate.is_file())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "debugfs not found; install e2fsprogs and ensure debugfs is on PATH",
            )
        })
}

/// Open the interactive viewer. No result entry is applied or modified.
pub fn open(image: &Path) -> io::Result<()> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err(io::Error::other(
            "result viewer requires an interactive terminal",
        ));
    }
    let debugfs = find_debugfs()?;
    let changes = ExtImage {
        image,
        debugfs: &debugfs,
    }
    .load()?;
    let mut app = Explorer::new(changes);
    let mut terminal = ratatui::try_init()?;
    let result = app.run(&mut terminal);
    ratatui::restore();
    result
}

struct Explorer {
    changes: Vec<Change>,
    filtered: Vec<usize>,
    state: ListState,
    search: String,
    searching: bool,
}

impl Explorer {
    fn new(changes: Vec<Change>) -> Self {
        let mut app = Self {
            changes,
            filtered: Vec::new(),
            state: ListState::default(),
            search: String::new(),
            searching: false,
        };
        app.filter();
        app
    }

    fn filter(&mut self) {
        let needle = self.search.to_lowercase();
        self.filtered = self
            .changes
            .iter()
            .enumerate()
            .filter(|(_, change)| {
                format!("{} {} {}", change.class, change.kind, change.subject)
                    .to_lowercase()
                    .contains(&needle)
            })
            .map(|(index, _)| index)
            .collect();
        self.state.select((!self.filtered.is_empty()).then_some(0));
    }

    fn draw(&mut self, frame: &mut ratatui::Frame<'_>) {
        let [header, body, footer] = Layout::vertical([
            Constraint::Length(1),
            Constraint::Min(1),
            Constraint::Length(1),
        ])
        .areas(frame.area());
        let direction = if body.width < 70 {
            Direction::Vertical
        } else {
            Direction::Horizontal
        };
        let [list, detail] = Layout::default()
            .direction(direction)
            .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
            .areas(body);
        frame.render_widget(
            Paragraph::new(format!(
                " backwrap  /  result changes     {} entries",
                self.filtered.len()
            ))
            .style(Style::default().fg(Color::White).bg(Color::DarkGray)),
            header,
        );
        let items: Vec<_> = self
            .filtered
            .iter()
            .map(|index| {
                let change = &self.changes[*index];
                let color = match change.kind.as_str() {
                    "added" => Color::Green,
                    "removed" => Color::Red,
                    _ => Color::Yellow,
                };
                ListItem::new(Line::from(vec![
                    Span::styled(
                        format!("{:12}", sanitize(&change.kind)),
                        Style::default().fg(color),
                    ),
                    Span::raw(sanitize(&change.subject)),
                ]))
            })
            .collect();
        let title = if self.searching || !self.search.is_empty() {
            format!(" Changes / {} ", sanitize(&self.search))
        } else {
            " Changes ".to_owned()
        };
        let list_widget = List::new(items)
            .block(Block::default().borders(Borders::ALL).title(title))
            .highlight_style(
                Style::default()
                    .bg(Color::DarkGray)
                    .fg(Color::White)
                    .add_modifier(Modifier::BOLD),
            )
            .highlight_symbol("> ");
        frame.render_stateful_widget(list_widget, list, &mut self.state);
        let detail_text = self.state.selected().and_then(|index| self.filtered.get(index)).map(|index| {
            let change = &self.changes[*index];
            format!("Class: {}\nChange: {}\nSubject: {}\n\nRead-only inventory. Applying changes is not implemented.", sanitize(&change.class), sanitize(&change.kind), sanitize(&change.subject))
        }).unwrap_or_else(|| "No matching changes".to_owned());
        frame.render_widget(
            Paragraph::new(detail_text)
                .block(Block::default().borders(Borders::ALL).title(" Details "))
                .wrap(Wrap { trim: false }),
            detail,
        );
        let hint = if self.searching {
            " Type to filter  |  Enter finish  |  Esc clear "
        } else {
            " Up/Down navigate  |  / search  |  q quit "
        };
        frame.render_widget(
            Paragraph::new(hint).style(Style::default().fg(Color::White).bg(Color::DarkGray)),
            footer,
        );
    }

    fn key(&mut self, key: KeyEvent) -> bool {
        if key.kind != KeyEventKind::Press {
            return false;
        }
        if self.searching {
            match key.code {
                KeyCode::Esc => {
                    self.search.clear();
                    self.searching = false;
                    self.filter();
                }
                KeyCode::Enter => self.searching = false,
                KeyCode::Backspace => {
                    self.search.pop();
                    self.filter();
                }
                KeyCode::Char(character) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                    self.search.push(character);
                    self.filter();
                }
                _ => {}
            }
            return false;
        }
        match key.code {
            KeyCode::Char('q') | KeyCode::Esc => return true,
            KeyCode::Char('/') => self.searching = true,
            KeyCode::Down | KeyCode::Char('j') => {
                if let Some(index) = self.state.selected() {
                    self.state
                        .select(Some((index + 1).min(self.filtered.len() - 1)));
                }
            }
            KeyCode::Up | KeyCode::Char('k') => {
                if let Some(index) = self.state.selected() {
                    self.state.select(Some(index.saturating_sub(1)));
                }
            }
            _ => {}
        }
        false
    }

    fn run(&mut self, terminal: &mut ratatui::DefaultTerminal) -> io::Result<()> {
        loop {
            terminal.draw(|frame| self.draw(frame))?;
            if let Event::Key(key) = event::read()? {
                if self.key(key) {
                    return Ok(());
                }
            }
        }
    }
}

fn sanitize(text: &str) -> String {
    let mut output = String::new();
    for character in text.chars() {
        if character.is_control()
            || matches!(character, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        {
            output.extend(character.escape_default());
        } else {
            output.push(character);
        }
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Change {
        Change {
            class: "filesystem".into(),
            kind: "modified".into(),
            subject: "Dir/File".into(),
        }
    }

    #[test]
    fn filters_case_insensitively_and_handles_empty_results() {
        let mut app = Explorer::new(vec![sample()]);
        app.search = "dir/f".into();
        app.filter();
        assert_eq!(app.filtered, [0]);
        app.search = "missing".into();
        app.filter();
        assert!(app.state.selected().is_none());
    }

    #[test]
    fn escapes_terminal_controls_but_preserves_unicode() {
        assert_eq!(sanitize("é\u{1b}[2J\n"), "é\\u{1b}[2J\\n");
    }

    #[test]
    fn navigates_and_searches() {
        let mut app = Explorer::new(vec![
            sample(),
            Change {
                subject: "other".into(),
                ..sample()
            },
        ]);
        assert!(!app.key(KeyCode::Down.into()));
        assert_eq!(app.state.selected(), Some(1));
        app.key(KeyCode::Char('/').into());
        app.key(KeyCode::Char('D').into());
        assert_eq!(app.filtered, [0, 1]); // Both have kind modified.
        app.key(KeyCode::Char('i').into());
        assert_eq!(app.filtered, [0, 1]);
        app.key(KeyCode::Char('r').into());
        assert_eq!(app.filtered, [0]);
        app.key(KeyCode::Esc.into());
        assert_eq!(app.filtered.len(), 2);
        assert!(app.key(KeyCode::Char('q').into()));
    }

    #[test]
    fn renders_wide_and_narrow_terminals() {
        for (width, height) in [(120, 30), (45, 12)] {
            let backend = ratatui::backend::TestBackend::new(width, height);
            let mut terminal = ratatui::Terminal::new(backend).unwrap();
            let mut app = Explorer::new(vec![sample()]);
            terminal.draw(|frame| app.draw(frame)).unwrap();
            let rendered = format!("{:?}", terminal.backend().buffer());
            assert!(rendered.contains("Changes"));
            assert!(rendered.contains("Details"));
        }
    }

    #[test]
    fn reader_rejects_excess_output_and_timeout() {
        let mut excessive = Command::new("/usr/bin/head");
        excessive.args(["-c", "4194305", "/dev/zero"]);
        assert!(
            read_bounded(&mut excessive, Duration::from_secs(3))
                .unwrap_err()
                .to_string()
                .contains("4 MiB")
        );

        let mut slow = Command::new("/usr/bin/sleep");
        slow.arg("5");
        assert_eq!(
            read_bounded(&mut slow, Duration::from_millis(50))
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );

        // The shell exits while a descendant retains the inherited stdout pipe.
        let directory = tempfile::tempdir().unwrap();
        let pidfile = directory.path().join("child.pid");
        let mut descendant = Command::new("/bin/sh");
        descendant.args(["-c", "sleep 30 & echo $! > \"$1\"; exit 0", "sh"]);
        descendant.arg(&pidfile);
        let started = std::time::Instant::now();
        assert_eq!(
            read_bounded(&mut descendant, Duration::from_millis(100))
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
        assert!(started.elapsed() < Duration::from_secs(2));
        let pid: u32 = std::fs::read_to_string(pidfile)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        loop {
            let stat = std::fs::read_to_string(format!("/proc/{pid}/stat"));
            if stat.as_ref().map_or(true, |s| {
                s.rsplit_once(") ")
                    .is_some_and(|(_, rest)| rest.starts_with('Z'))
            }) {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "descendant was not terminated"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn reads_and_validates_actual_ext_image() {
        use std::fs;
        let directory = tempfile::tempdir().unwrap();
        let contents = directory.path().join("contents");
        fs::create_dir(&contents).unwrap();
        fs::write(
            contents.join("changes.json"),
            br#"{"schema_version":1,"changes":[{"path":"dir/file","change":"modified"}]}"#,
        )
        .unwrap();
        let image = directory.path().join("-result.ext4");
        fs::File::create(&image)
            .unwrap()
            .set_len(16 * 1024 * 1024)
            .unwrap();
        let formatter = Path::new("/usr/sbin/mke2fs");
        let debugfs = Path::new("/usr/sbin/debugfs");
        if !formatter.exists() || !debugfs.exists() {
            return;
        }
        assert!(
            Command::new(formatter)
                .args(["-q", "-F", "-t", "ext4", "-d"])
                .arg(&contents)
                .arg(&image)
                .status()
                .unwrap()
                .success()
        );
        assert_eq!(
            ExtImage {
                image: &image,
                debugfs
            }
            .load()
            .unwrap(),
            vec![Change {
                class: "filesystem".into(),
                kind: "modified".into(),
                subject: "dir/file".into()
            }]
        );
        fs::write(&image, b"not an ext image").unwrap();
        assert_eq!(
            ExtImage {
                image: &image,
                debugfs
            }
            .load()
            .unwrap_err()
            .kind(),
            io::ErrorKind::InvalidData
        );
    }
}
