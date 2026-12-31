mod clipboard;
mod editor;
mod files;
mod views;
use crossterm::event::{DisableBracketedPaste, EnableBracketedPaste};
use views::View;
mod form;
mod history;
mod live;
mod mouse;
use super::{Cli, Result, engine, error, io_error, read_limited, registry};
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::event::{
    DisableMouseCapture, EnableMouseCapture, MouseButton, MouseEvent, MouseEventKind,
};
use mouse::Areas;
use ratatui::layout::Rect;
use ratatui::{
    Frame,
    layout::{Constraint::*, Layout},
    style::{Color, Style, Stylize},
    widgets::{Block, List, ListState, Paragraph, Wrap},
};
use serde_json::{Value, json};
use std::time::{Duration, Instant};
use std::{
    fs,
    io::{self, IsTerminal, Write},
    path::PathBuf,
};

#[cfg(test)]
mod tests;

#[derive(PartialEq, Clone, Copy)]
enum Focus {
    Search,
    Recipe,
    Input,
}

struct App {
    cursor: editor::Cursor,
    clipboard: clipboard::Clipboard,
    input_view: View,
    output_view: View,
    input_scroll: u16,
    output_scroll: u16,
    dialog: Option<files::Dialog>,
    saved: Vec<Value>,
    form: Option<form::Form>,
    history: history::History,
    help: bool,
    live: bool,
    revision: u64,
    deadline: Option<Instant>,
    focus: Focus,
    query: String,
    category: Option<&'static str>,
    selected: usize,
    recipe: Vec<Value>,
    step: usize,
    editing: Option<String>,
    input: Vec<u8>,
    output: Option<(Vec<u8>, bool)>,
    status: String,
    save: Option<PathBuf>,
    export: Option<PathBuf>,
    max_input: usize,
    max_output: usize,
    max_steps: usize,
}
impl Default for App {
    fn default() -> Self {
        Self {
            form: None,
            cursor: Default::default(),
            clipboard: Default::default(),
            input_view: View::Auto,
            output_view: View::Auto,
            input_scroll: 0,
            output_scroll: 0,
            dialog: None,
            saved: Vec::new(),
            history: Default::default(),
            help: false,
            live: true,
            revision: 0,
            deadline: None,
            focus: Focus::Search,
            query: String::new(),
            category: None,
            selected: 0,
            recipe: vec![],
            step: 0,
            editing: None,
            input: vec![],
            output: None,
            status: "Choose an operation, then Tab to enter input.".into(),
            save: None,
            export: None,
            max_input: engine::DEFAULT_BYTES,
            max_output: engine::DEFAULT_BYTES,
            max_steps: engine::DEFAULT_STEPS,
        }
    }
}

fn compile(steps: &[Value], max: usize) -> Result<engine::Plan> {
    let raw = Value::Array(steps.to_vec());
    engine::Plan::compile(&engine::recipe(&raw)?, max)
}
fn create(path: &Option<PathBuf>, bytes: &[u8], flag: &str) -> String {
    let Some(path) = path else {
        return format!("Start chef tui with {flag} PATH");
    };
    match fs::File::create_new(path).and_then(|mut f| f.write_all(bytes)) {
        Ok(()) => format!("Saved {}", path.display()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            "File already exists; nothing overwritten".into()
        }
        Err(e) => e.to_string(),
    }
}
fn problem(e: Value) -> String {
    let step = e["step"]
        .as_u64()
        .map(|n| format!("Step {}  ", n + 1))
        .unwrap_or_default();
    format!(
        "{step}{}  {}",
        e["code"].as_str().unwrap_or_default(),
        e["message"].as_str().unwrap_or_default()
    )
}

impl App {
    fn matches(&self) -> Vec<&'static str> {
        let mut names = registry::search(&self.query, self.category).unwrap_or_default();
        let exact = registry::normalize(&self.query);
        if let Some(pos) = names.iter().position(|name| *name == exact) {
            names[..=pos].rotate_right(1)
        }
        names
    }
    fn apply_step(&mut self, row: Value) {
        if self.recipe[self.step] != row {
            self.remember();
            self.recipe[self.step] = row;
            self.invalidate();
        } else {
            self.status = "No changes".into()
        }
    }
    fn edit(&mut self, key: KeyCode, clear: bool) {
        let Some(raw) = self.editing.as_mut() else {
            return;
        };
        match key {
            KeyCode::Esc => {
                self.editing = None;
                self.status = "Edit cancelled".into()
            }
            KeyCode::Enter => {
                let args = match serde_json::from_str::<Value>(raw) {
                    Ok(v) if v.is_array() => v,
                    _ => {
                        self.status = "Expected a JSON array".into();
                        return;
                    }
                };
                let mut step = self.recipe[self.step].clone();
                step["args"] = args;
                if let Err(e) = compile(std::slice::from_ref(&step), 1) {
                    self.status = e["message"].to_string();
                    return;
                }
                self.editing = None;
                self.apply_step(step)
            }
            _ => edit_string(raw, key, clear),
        }
    }
    fn key(&mut self, event: KeyEvent) -> bool {
        use KeyCode::*;
        let key = event.code;
        let ctrl = event.modifiers.contains(KeyModifiers::CONTROL);
        let clear = ctrl && key == Char('u');
        if ctrl && key == Char('q') {
            return self.quit();
        }
        if key == F(1) {
            self.help = !self.help;
            return false;
        }
        if self.help {
            if key == Esc {
                self.help = false
            }
            return false;
        }
        if self.dialog.is_some() {
            return self.dialog_key(event);
        }
        if self.form.is_some() {
            if ctrl && key == Char('v') {
                match self.clipboard.read() {
                    Ok(s) => self.paste(&s),
                    Err(e) => self.status = e,
                }
            } else if !ctrl || clear {
                self.form_key(key, clear);
            }
            return false;
        }
        if self.editing.is_some() {
            self.edit(key, clear);
            return false;
        }
        match key {
            Esc if self.focus == Focus::Input && !self.cursor.selected().is_empty() => {
                self.cursor.collapse()
            }
            Esc => return self.quit(),
            F(3) => self.open_dialog(false),
            F(9) => self.open_dialog(true),
            F(7) => {
                self.input_view.next();
                self.input_scroll = 0
            }
            F(8) => {
                self.output_view.next();
                self.output_scroll = 0
            }
            PageUp => self.output_scroll = self.output_scroll.saturating_sub(5),
            PageDown => self.output_scroll = self.output_scroll.saturating_add(5),
            Char('n') if ctrl => self.new_recipe(),
            Char('b') if ctrl => self.copy_output(),
            Tab => {
                self.focus = match self.focus {
                    Focus::Search => Focus::Recipe,
                    Focus::Recipe => Focus::Input,
                    Focus::Input => Focus::Search,
                }
            }
            F(2) => {
                let cats = registry::categories().unwrap_or_default();
                let index = cats
                    .iter()
                    .position(|(c, _)| Some(*c) == self.category)
                    .map_or(0, |n| n + 1);
                self.category = cats.get(index).map(|x| x.0);
                self.selected = 0;
                self.focus = Focus::Search;
            }
            F(5) => self.bake(),
            F(6) => self.toggle_live(),
            F(4) if self.focus == Focus::Recipe => self.raw_editor(),
            Char('z') if ctrl => self.travel(false),
            Char('y') if ctrl => self.travel(true),
            Char('s') if ctrl => self.save_recipe(),
            Char('o') if ctrl => {
                self.status = match &self.output {
                    Some((out, _)) => create(&self.export, out, "-o"),
                    None => "Run a recipe first".into(),
                }
            }
            _ if self.focus == Focus::Input => self.input_key(event),
            _ if ctrl && !clear => {}
            _ => match self.focus {
                Focus::Search => {
                    let ops = self.matches();
                    match key {
                        Up => self.selected = self.selected.saturating_sub(1),
                        Down => {
                            self.selected = (self.selected + 1).min(ops.len().saturating_sub(1))
                        }
                        Enter => {
                            if let Some(name) = ops.get(self.selected) {
                                if self.recipe.len() >= self.max_steps {
                                    self.status = "Step limit reached".into()
                                } else {
                                    self.remember();
                                    self.step = self.recipe.len();
                                    self.recipe.push(json!({"op":name,"args":[]}));
                                    self.invalidate()
                                }
                            }
                        }
                        _ => {
                            edit_string(&mut self.query, key, clear);
                            self.selected = 0
                        }
                    }
                }
                Focus::Recipe if !self.recipe.is_empty() => match key {
                    Up => self.step = self.step.saturating_sub(1),
                    Down => self.step = (self.step + 1).min(self.recipe.len() - 1),
                    Char(' ') => {
                        self.remember();
                        let item = &mut self.recipe[self.step];
                        if item["disabled"] == true {
                            item.as_object_mut().unwrap().remove("disabled");
                        } else {
                            item["disabled"] = json!(true)
                        }
                        self.invalidate()
                    }
                    Char('k') if self.step > 0 => {
                        self.remember();
                        self.recipe.swap(self.step, self.step - 1);
                        self.step -= 1;
                        self.invalidate()
                    }
                    Char('j') if self.step + 1 < self.recipe.len() => {
                        self.remember();
                        self.recipe.swap(self.step, self.step + 1);
                        self.step += 1;
                        self.invalidate()
                    }
                    Delete => {
                        self.remember();
                        self.recipe.remove(self.step);
                        self.step = self.step.min(self.recipe.len().saturating_sub(1));
                        self.invalidate()
                    }
                    Enter => {
                        self.form = form::Form::new(&self.recipe[self.step]);
                        if self.form.is_none() {
                            self.status = "No parameters for this operation".into()
                        }
                    }
                    _ => {}
                },
                _ => {}
            },
        }
        false
    }
}
fn edit_string(s: &mut String, key: KeyCode, clear: bool) {
    if clear {
        s.clear();
        return;
    }
    match key {
        KeyCode::Backspace => {
            s.pop();
        }
        KeyCode::Char(c) if !c.is_control() => s.push(c),
        _ => {}
    }
}

pub fn start(cli: &Cli, path: &Option<PathBuf>, save: Option<PathBuf>) -> Result<()> {
    if cli.json || cli.trace {
        return Err(error("USAGE", "Use bake or pipe for JSON or trace output"));
    }
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err(error("USAGE", "chef tui requires an interactive terminal"));
    }
    let mut app = App {
        save,
        export: cli.output.clone(),
        max_input: cli.max_input,
        max_output: cli.max_output,
        max_steps: cli.max_steps,
        ..Default::default()
    };
    if let Some(p) = path {
        app.recipe = files::read(p, cli.max_steps)?;
        app.saved = app.recipe.clone();
        if app.save.is_none() {
            app.save = Some(p.clone())
        }
    }
    if let Some(p) = &cli.input {
        app.input = read_limited(fs::File::open(p).map_err(io_error)?, app.max_input, "input")?
    }
    if !app.recipe.is_empty() {
        app.invalidate()
    }
    let mut terminal = ratatui::try_init().map_err(io_error)?;
    struct Restore;
    impl Drop for Restore {
        fn drop(&mut self) {
            let _ = crossterm::execute!(io::stdout(), DisableBracketedPaste, DisableMouseCapture);
            ratatui::restore()
        }
    }
    let _guard = Restore;
    crossterm::execute!(io::stdout(), EnableMouseCapture, EnableBracketedPaste)
        .map_err(io_error)?;
    let result = live::event_loop(&mut app, &mut terminal);
    result.map_err(io_error)
}

impl App {
    fn draw(&self, f: &mut Frame) {
        let area = f.area();
        if area.width < 78 || area.height < 20 {
            f.render_widget(
                Paragraph::new("Resize to 78 x 20 or larger. Esc exits."),
                area,
            );
            return;
        }
        let accent = Color::Rgb(92, 221, 192);
        let Areas {
            header,
            status,
            help,
            search,
            list,
            detail,
            steps,
            args,
            input,
            output,
        } = Areas::new(area);
        f.render_widget(
            Paragraph::new(format!(
                " CHEF  {:10}{:20}{:10}{:15}{} steps",
                "F1 Help",
                format!("F2 {}", self.category.unwrap_or("all")),
                "F5 Run",
                if self.live {
                    "F6 Live ON"
                } else {
                    "F6 Live OFF"
                },
                self.recipe.len()
            ))
            .black()
            .bg(accent)
            .bold(),
            header,
        );
        let panel = |title: String, active: bool| {
            Block::bordered()
                .title(format!(" {title} "))
                .border_style(Style::default().fg(if active { accent } else { Color::DarkGray }))
        };
        let searching = self.focus == Focus::Search;
        let editing = self.focus == Focus::Recipe;

        let highlight = Style::default()
            .bg(Color::Rgb(29, 68, 81))
            .fg(Color::White)
            .bold();
        let ops = self.matches();
        let cursor = |active| if active { "▏" } else { "" };
        f.render_widget(
            Paragraph::new(format!("{}{}", self.query, cursor(searching)))
                .block(panel("Search".into(), searching)),
            search,
        );
        let items = List::new(ops.iter().copied())
            .highlight_style(highlight)
            .highlight_symbol("› ")
            .block(panel(format!("Operations · {}", ops.len()), searching));
        f.render_stateful_widget(
            items,
            list,
            &mut ListState::default().with_selected(Some(self.selected)),
        );
        let desc = ops
            .get(self.selected)
            .and_then(|name| registry::lookup(name).ok())
            .map_or_else(
                || "No matches".to_owned(),
                |op| format!("{}\n{}", super::routes::hint(op), op.metadata.description),
            );
        f.render_widget(
            Paragraph::new(desc)
                .wrap(Wrap { trim: true })
                .block(panel("About".into(), false)),
            detail,
        );
        let rows = self.recipe.iter().enumerate().map(|(i, r)| {
            format!(
                "{} {}{}",
                i + 1,
                if r["disabled"] == true { "OFF " } else { "" },
                r["op"].as_str().unwrap_or_default()
            )
        });
        f.render_stateful_widget(
            List::new(rows)
                .highlight_style(highlight)
                .highlight_symbol("› ")
                .block(panel(
                    format!(
                        "Recipe{} {}",
                        if self.dirty() { " *" } else { "" },
                        self.save
                            .as_ref()
                            .and_then(|p| p.file_name())
                            .and_then(|n| n.to_str())
                            .unwrap_or_default()
                    ),
                    editing,
                )),
            steps,
            &mut ListState::default().with_selected(Some(self.step)),
        );
        let parameters = self.recipe.get(self.step).map_or_else(
            || "Enter adds a step".to_string(),
            |row| {
                let values = self.editing.clone().unwrap_or_else(|| {
                    row.get("args")
                        .map_or_else(|| "[]".into(), Value::to_string)
                });
                let schema = registry::lookup(row["op"].as_str().unwrap_or_default())
                    .map(|e| (e.schema)())
                    .unwrap_or_default();
                let fields = schema["properties"]
                    .as_object()
                    .map(|m| m.keys().cloned().collect::<Vec<_>>().join(", "))
                    .unwrap_or_default();
                format!("{values}{}\n{fields}", cursor(self.editing.is_some()))
            },
        );
        f.render_widget(
            Paragraph::new(parameters)
                .wrap(Wrap { trim: false })
                .block(panel("Arguments".into(), self.editing.is_some())),
            args,
        );
        self.draw_data(f, input, output);
        f.render_widget(
            Paragraph::new(self.status.as_str()).fg(Color::Yellow),
            status,
        );
        let shortcuts = match self.focus {
            Focus::Search => {
                " Tab next   ↑↓ select   Enter add   Ctrl+U clear   F3 open   F9 save as"
            }
            Focus::Recipe => {
                " Space on/off   Enter args   j/k move   Del remove   F3 open   Ctrl+S save"
            }
            Focus::Input => {
                " Shift+arrows select   Ctrl+C/X/V   F7 input   F8 output   Ctrl+B copy out"
            }
        };
        f.render_widget(Paragraph::new(shortcuts).fg(accent), help);
        self.draw_dialog(f);
        self.overlays(f);
    }
}
