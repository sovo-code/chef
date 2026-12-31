use super::*;
use ratatui::widgets::Clear;

struct Field {
    name: String,
    schema: Value,
    value: String,
}
impl Field {
    fn free_text(&self) -> bool {
        let string_alternative = self.schema["anyOf"].as_array().is_some_and(|choices| {
            choices.iter().any(|v| v["type"] == "string") && self.value.starts_with('"')
        });
        (self.schema["type"] == "string" || string_alternative)
            && !self.locked()
            && self.schema.get("enum").is_none()
    }
    fn edit(&mut self, f: impl FnOnce(&mut String)) {
        if self.free_text() {
            let mut s = serde_json::from_str::<String>(&self.value).unwrap_or_default();
            f(&mut s);
            self.value = Value::String(s).to_string();
        }
    }
    fn locked(&self) -> bool {
        self.schema.get("const").is_some()
            || self.schema["enum"].as_array().is_some_and(|a| a.len() == 1)
    }
    fn cycle(&mut self, forward: bool) {
        if self.locked() || self.free_text() {
            return;
        }
        if let Some(options) = self.schema["enum"].as_array() {
            if options.is_empty() {
                return;
            }
            let current = serde_json::from_str::<Value>(&self.value).ok();
            let i = options
                .iter()
                .position(|v| Some(v) == current.as_ref())
                .unwrap_or_default();
            let n = options.len();
            self.value = options[(i + if forward { 1 } else { n - 1 }) % n].to_string();
        } else if self.schema["type"] == "boolean" {
            self.value = (self.value != "true").to_string()
        } else if let Ok(n) = self.value.parse::<u64>() {
            self.value = if forward {
                n.saturating_add(1)
            } else {
                n.saturating_sub(1)
            }
            .to_string()
        }
    }
    fn label(&self) -> String {
        if self.free_text() {
            return format!("{}   {}", self.name, self.value);
        }
        if self.locked() {
            return format!("{}   {}  [fixed]", self.name, self.value);
        }
        if self.schema["type"] == "boolean" {
            return format!(
                "{}   [{}]",
                self.name,
                if self.value == "true" { "x" } else { " " }
            );
        }
        format!("{}   ‹ {} ›", self.name, self.value.trim_matches('"'))
    }
}
pub(super) struct Form {
    fields: Vec<Field>,
    index: usize,
    error: String,
}
impl Form {
    pub(super) fn paste(&mut self, s: &str) {
        self.fields[self.index].edit(|v| v.push_str(s));
        self.error.clear();
    }
    pub(super) fn new(row: &Value) -> Option<Self> {
        let schema = (registry::lookup(row["op"].as_str()?).ok()?.schema)();
        let fields: Vec<_> = schema["properties"]
            .as_object()?
            .iter()
            .enumerate()
            .map(|(i, (key, spec))| {
                let value = row["args"].get(i).unwrap_or(&spec["default"]).to_string();
                Field {
                    name: key.clone(),
                    schema: spec.clone(),
                    value,
                }
            })
            .collect();
        (!fields.is_empty()).then_some(Self {
            fields,
            index: 0,
            error: String::new(),
        })
    }
    fn area(&self, area: Rect) -> Rect {
        center(area, 68, self.fields.len() as u16 + 10)
    }
    fn draw(&self, f: &mut Frame) {
        let area = self.area(f.area());
        f.render_widget(Clear, area);
        let box_widget = Block::bordered()
            .title(" Parameters · Schema ")
            .border_style(Style::default().fg(Color::Cyan));
        let inner = box_widget.inner(area);
        f.render_widget(box_widget, area);
        let [fields, detail, message, actions] = Layout::vertical([
            Length(self.fields.len() as u16),
            Length(4),
            Length(2),
            Length(2),
        ])
        .areas(inner);
        let rows = self
            .fields
            .iter()
            .map(|field| format!(" {}", field.label()));
        f.render_stateful_widget(
            List::new(rows)
                .highlight_style(Style::default().black().bg(Color::Cyan).bold())
                .highlight_symbol("› "),
            fields,
            &mut ListState::default().with_selected(Some(self.index)),
        );
        let schema = &self.fields[self.index].schema;
        let hint = schema["description"].as_str().unwrap_or("");
        let choices = if let Some(options) = schema.get("enum") {
            format!("Choices  {options}")
        } else {
            format!("Default  {}", schema["default"])
        };
        f.render_widget(
            Paragraph::new(format!("\n {choices}\n {hint}")).wrap(Wrap { trim: true }),
            detail,
        );
        f.render_widget(
            Paragraph::new(self.error.as_str())
                .fg(Color::Yellow)
                .wrap(Wrap { trim: true }),
            message,
        );
        f.render_widget(Paragraph::new(" ↑↓ field   ←→ change   Ctrl+V paste   Ctrl+U clear\n Enter apply      Esc cancel      F4 JSON").fg(Color::Cyan),actions);
    }
}
pub(super) fn center(area: Rect, width: u16, height: u16) -> Rect {
    let w = width.min(area.width);
    let h = height.min(area.height);
    Rect::new(
        area.x + (area.width - w) / 2,
        area.y + (area.height - h) / 2,
        w,
        h,
    )
}
impl App {
    pub(super) fn overlays(&self, f: &mut Frame) {
        if let Some(form) = &self.form {
            form.draw(f)
        }
        if self.help {
            let area = center(f.area(), 74, 19);
            f.render_widget(Clear, area);
            let text = "  Tab          Next panel               F2      Next category
  F3 / F9      Open / save as           Ctrl+S  Save recipe
  Ctrl+N       New recipe               Ctrl+O  Export bytes (-o)
  Recipe       ↑↓ select   j/k move   Space on/off   Delete remove
  Enter        Add step / open form / insert newline
  Form         ↑↓ field   ←→ change   Space toggle   F4 raw JSON
  Ctrl+Z       Undo                     Ctrl+Y  Redo
  F5           Run now                  F6      Toggle live preview
  F7 / F8      Input / output view      PgUp/Dn Scroll output
  Input        Arrows, Home, End   Shift selects   Ctrl+A select all
  Ctrl+C/X/V   Copy / cut / paste       Ctrl+B  Copy output view
  Ctrl+U       Clear text               Ctrl+Q  Quit
  Mouse        Drag to select text, click a view title to switch
               Click operation to add, right-click step to remove
               Click Arguments to edit, wheel to change values
  Files        ↑↓ browse, Enter choose, Y confirm, Esc cancel
  F1 / Esc     Close help";
            f.render_widget(
                Paragraph::new(text)
                    .block(
                        Block::bordered()
                            .title(" Shortcuts · F1 ")
                            .border_style(Style::default().fg(Color::Cyan)),
                    )
                    .style(Style::default().fg(Color::White).bg(Color::Rgb(18, 33, 46))),
                area,
            )
        }
    }
    pub(super) fn raw_editor(&mut self) {
        if let Some(row) = self.recipe.get(self.step) {
            self.form = None;
            self.editing = Some(
                row.get("args")
                    .map_or_else(|| "[]".into(), Value::to_string),
            );
            self.status = "JSON array  /  Ctrl+U clear  /  Enter apply  /  Esc cancel".into()
        }
    }
    pub(super) fn form_key(&mut self, key: KeyCode, clear: bool) {
        use KeyCode::*;
        let Some(form) = self.form.as_mut() else {
            return;
        };
        let i = form.index;
        form.error.clear();
        if form.fields[i].free_text() && matches!(key, Char(_) | Backspace) {
            form.fields[i].edit(|s| {
                if clear {
                    s.clear()
                } else if let Char(c) = key {
                    s.push(c)
                } else {
                    s.pop();
                }
            });
            return;
        }
        match key {
            Esc => self.form = None,
            F(4) => self.raw_editor(),
            Up => form.index = i.saturating_sub(1),
            Tab | Down => form.index = (i + 1) % form.fields.len(),
            Left | Right | Char(' ') => form.fields[i].cycle(key != Left),
            // Accept an array pasted into the old positional editor.
            Char('[') => {
                self.raw_editor();
                self.editing = Some("[".into())
            }
            Enter => {
                let values: std::result::Result<Vec<Value>, _> = form
                    .fields
                    .iter()
                    .map(|field| serde_json::from_str(&field.value))
                    .collect();
                let Ok(values) = values else {
                    form.error = "Invalid value. Check each field.".into();
                    return;
                };
                let mut row = self.recipe[self.step].clone();
                row["args"] = Value::Array(values);
                if let Err(e) = compile(std::slice::from_ref(&row), 1) {
                    form.error = format!(
                        "Invalid value: {}",
                        e["message"].as_str().unwrap_or_default()
                    );
                    return;
                }
                self.form = None;
                self.apply_step(row);
            }
            _ => {
                let field = &mut form.fields[i];
                if field.locked()
                    || field.schema.get("enum").is_some()
                    || !matches!(field.schema["type"].as_str(), Some("integer" | "number"))
                {
                    return;
                }
                if clear {
                    field.value.clear()
                } else if key == Backspace {
                    field.value.pop();
                } else if let Char(c) = key
                    && (c.is_ascii_digit()
                        || c == '-'
                            && field.value.is_empty()
                            && field.schema["minimum"].as_f64().is_none_or(|n| n < 0.)
                        || c == '.'
                            && field.schema["type"] == "number"
                            && !field.value.contains('.'))
                {
                    if field.value == "0" {
                        field.value.clear()
                    }
                    field.value.push(c)
                }
            }
        }
    }
    pub(super) fn form_mouse(&mut self, m: MouseEvent, area: Rect) {
        let Some(form) = self.form.as_mut() else {
            return;
        };
        let rect = form.area(area);
        if !rect.contains((m.column, m.row).into()) {
            return;
        }
        let row = m.row - rect.y;
        if (1..=form.fields.len() as u16).contains(&row) {
            form.index = row as usize - 1;
            let field = &mut form.fields[form.index];
            if m.kind == MouseEventKind::ScrollDown {
                field.cycle(false)
            } else if m.kind == MouseEventKind::ScrollUp
                || (m.kind == MouseEventKind::Down(MouseButton::Left)
                    && field.schema["type"] != "integer")
            {
                field.cycle(true)
            }
        } else if row == rect.height - 2 && m.kind == MouseEventKind::Down(MouseButton::Left) {
            self.form_key(
                match m.column - rect.x {
                    0..=16 => KeyCode::Enter,
                    17..=32 => KeyCode::Esc,
                    _ => KeyCode::F(4),
                },
                false,
            );
        }
    }
}
