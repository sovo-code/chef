use super::*;
use ratatui::widgets::Clear;

enum Action {
    Open,
    Save,
    Overwrite,
    Load(Vec<Value>),
    New,
    Quit,
}
pub(super) struct Dialog {
    action: Action,
    path: String,
    error: String,
    entries: Vec<PathBuf>,
    selected: Option<usize>,
}
impl Dialog {
    fn new(action: Action, path: String) -> Self {
        let mut d = Self {
            action,
            path,
            error: String::new(),
            entries: vec![],
            selected: None,
        };
        if d.editable() {
            d.refresh()
        }
        d
    }
    fn editable(&self) -> bool {
        matches!(self.action, Action::Open | Action::Save)
    }
    fn refresh(&mut self) {
        self.selected = None;
        self.entries.clear();
        let p = std::path::Path::new(&self.path);
        let dir = if self.path.ends_with(['/', '\\']) {
            p
        } else {
            p.parent().unwrap_or(p)
        };
        let dir = if dir.as_os_str().is_empty() {
            std::path::Path::new(".")
        } else {
            dir
        };
        self.entries.push(dir.join(".."));
        if let Ok(items) = fs::read_dir(dir) {
            let mut paths: Vec<_> = items
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.is_dir()
                        || p.extension()
                            .is_some_and(|x| x.eq_ignore_ascii_case("json"))
                })
                .collect();
            paths.sort();
            self.entries.extend(paths);
        }
    }
    pub fn paste(&mut self, text: &str) {
        if self.editable() {
            self.path.push_str(text.trim_end_matches(['\r', '\n']));
            self.refresh()
        }
    }
    fn draw(&self, f: &mut Frame) {
        let title = match self.action {
            Action::Open => "Open recipe",
            Action::Save => "Save recipe as",
            Action::Overwrite => "Overwrite existing file?",
            Action::Load(_) => "Discard recipe edits and open?",
            Action::New => "Discard recipe edits and start new?",
            Action::Quit => "Discard recipe edits and quit?",
        };
        let area = form::center(f.area(), 74, if self.editable() { 16 } else { 8 });
        f.render_widget(Clear, area);
        let b = Block::bordered()
            .title(format!(" {title} "))
            .border_style(Style::default().fg(Color::Cyan));
        let [path, list, error, actions] =
            Layout::vertical([Length(2), Min(0), Length(2), Length(2)]).areas(b.inner(area));
        f.render_widget(b, area);
        let path_text = self
            .selected
            .and_then(|i| self.entries.get(i))
            .map_or_else(|| self.path.clone(), |p| p.display().to_string());
        f.render_widget(Paragraph::new(path_text).wrap(Wrap { trim: false }), path);
        if self.editable() {
            let items = self.entries.iter().map(|p| {
                let name = p
                    .file_name()
                    .map_or("..".to_string(), |s| s.to_string_lossy().into_owned());
                if p.is_dir() {
                    format!("  {name}/")
                } else {
                    format!("  {name}")
                }
            });
            f.render_stateful_widget(
                List::new(items).highlight_style(Style::default().black().bg(Color::Cyan)),
                list,
                &mut ListState::default().with_selected(self.selected),
            );
        }
        f.render_widget(
            Paragraph::new(self.error.as_str())
                .fg(Color::Yellow)
                .wrap(Wrap { trim: false }),
            error,
        );
        let help = if self.editable() {
            "Type path or ↑↓ browse   Enter choose   Ctrl+U clear   Ctrl+V paste\nEsc cancel"
        } else {
            "Y confirm    N / Esc cancel"
        };
        f.render_widget(Paragraph::new(help).fg(Color::Cyan), actions)
    }
}

pub(super) fn read(path: &std::path::Path, max: usize) -> Result<Vec<Value>> {
    let raw = read_limited(
        fs::File::open(path).map_err(io_error)?,
        1024 * 1024,
        "recipe",
    )?;
    let value: Value = serde_json::from_slice(&raw).map_err(|e| error("INVALID_RECIPE", e))?;
    engine::Plan::compile(&engine::recipe(&value)?, max)?;
    match value {
        Value::Array(steps) => Ok(steps),
        _ => Err(error("INVALID_RECIPE", "Expected array")),
    }
}

impl App {
    pub(super) fn dirty(&self) -> bool {
        self.recipe != self.saved
    }
    pub(super) fn draw_dialog(&self, f: &mut Frame) {
        if let Some(d) = &self.dialog {
            d.draw(f)
        }
    }
    fn load_recipe(&mut self, steps: Vec<Value>, path: Option<PathBuf>) {
        self.recipe = steps;
        self.saved = self.recipe.clone();
        self.save = path;
        self.step = 0;
        self.focus = Focus::Recipe;
        self.history.clear_recipe();
        self.invalidate()
    }
    pub(super) fn new_recipe(&mut self) {
        if self.dirty() {
            self.dialog = Some(Dialog::new(Action::New, String::new()))
        } else {
            self.load_recipe(Vec::new(), None)
        }
    }
    pub(super) fn quit(&mut self) -> bool {
        if !self.dirty() {
            return true;
        }
        self.dialog = Some(Dialog::new(Action::Quit, String::new()));
        false
    }
    pub(super) fn open_dialog(&mut self, save: bool) {
        let path = self
            .save
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        self.dialog = Some(Dialog::new(
            if save { Action::Save } else { Action::Open },
            path,
        ))
    }
    pub(super) fn save_recipe(&mut self) {
        if let Some(path) = self.save.clone() {
            if let Err(e) = self.write_recipe(path, false) {
                self.status = problem(e)
            }
        } else {
            self.open_dialog(true)
        }
    }
    fn write_recipe(&mut self, path: PathBuf, replace: bool) -> Result<()> {
        compile(&self.recipe, self.max_steps)?;
        let bytes =
            serde_json::to_vec_pretty(&self.recipe).map_err(|e| error("INVALID_RECIPE", e))?;
        if bytes.len() > 1024 * 1024 {
            return Err(engine::limit("recipe", 1024 * 1024));
        }
        if path.exists() && !replace {
            self.dialog = Some(Dialog::new(Action::Overwrite, path.display().to_string()));
            return Ok(());
        }
        let mut tmp =
            tempfile::NamedTempFile::new_in(path.parent().unwrap_or(std::path::Path::new(".")))
                .map_err(io_error)?;
        tmp.write_all(&bytes).map_err(io_error)?;
        tmp.as_file().sync_all().map_err(io_error)?;
        if replace {
            tmp.persist(&path)
        } else {
            tmp.persist_noclobber(&path)
        }
        .map_err(|e| io_error(e.error))?;
        self.status = format!("Saved {}", path.display());
        self.save = Some(path);
        self.saved = self.recipe.clone();
        Ok(())
    }
    pub(super) fn dialog_key(&mut self, event: KeyEvent) -> bool {
        use KeyCode::*;
        let mut d = self.dialog.take().unwrap();
        let ctrl = event.modifiers.contains(KeyModifiers::CONTROL);
        if event.code == Esc {
            return false;
        }
        if !d.editable() {
            match event.code {
                Char('y' | 'Y') => match d.action {
                    Action::Quit => return true,
                    Action::New => self.load_recipe(vec![], None),
                    Action::Load(steps) => self.load_recipe(steps, Some(d.path.into())),
                    Action::Overwrite => {
                        if let Err(e) = self.write_recipe(d.path.into(), true) {
                            self.status = problem(e)
                        }
                    }
                    _ => {}
                },
                Char('n' | 'N') => {}
                _ => self.dialog = Some(d),
            }
            return false;
        }
        d.error.clear();
        match event.code {
            Up => d.selected = d.selected.and_then(|i| i.checked_sub(1)),
            Down => {
                d.selected = Some(
                    d.selected
                        .map_or(0, |i| i + 1)
                        .min(d.entries.len().saturating_sub(1)),
                )
            }
            Char('v') if ctrl => match self.clipboard.read() {
                Ok(s) => d.paste(&s),
                Err(e) => d.error = e,
            },
            Enter => {
                let path = d
                    .selected
                    .and_then(|i| d.entries.get(i).cloned())
                    .unwrap_or_else(|| PathBuf::from(&d.path));
                if path.is_dir() {
                    let base = std::path::absolute(&path).unwrap_or(path);
                    let base = if base.ends_with("..") {
                        base.parent().and_then(|p| p.parent()).unwrap_or(&base)
                    } else {
                        &base
                    };
                    d.path = base.join("").display().to_string();
                    d.refresh();
                } else if path.as_os_str().is_empty() {
                    d.error = "Enter a path".into()
                } else if matches!(d.action, Action::Open) {
                    match read(&path, self.max_steps) {
                        Err(e) => d.error = problem(e),
                        Ok(steps) => {
                            if self.dirty() {
                                self.dialog = Some(Dialog::new(
                                    Action::Load(steps),
                                    path.display().to_string(),
                                ))
                            } else {
                                self.load_recipe(steps, Some(path))
                            }
                            return false;
                        }
                    }
                } else {
                    match self.write_recipe(path, false) {
                        Ok(()) => return false,
                        Err(e) => d.error = problem(e),
                    }
                }
            }
            key => {
                if ctrl && key != Char('u') {
                    self.dialog = Some(d);
                    return false;
                }
                let parent = PathBuf::from(&d.path).parent().map(|p| p.to_owned());
                edit_string(&mut d.path, key, ctrl);
                d.selected = None;
                if parent.as_deref() != std::path::Path::new(&d.path).parent()
                    || d.path.ends_with(['/', '\\'])
                    || ctrl
                {
                    d.refresh()
                }
            }
        }
        self.dialog = Some(d);
        false
    }
}
