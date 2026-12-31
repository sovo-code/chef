use super::*;
use ratatui::text::{Line, Span};
use std::ops::Range;
use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

pub(super) const EDIT_LIMIT: usize = 64 * 1024;
#[derive(Clone, Copy, Default)]
pub(super) struct Cursor {
    pub pos: usize,
    anchor: Option<usize>,
    goal: Option<usize>,
}
fn width(g: &str) -> usize {
    if g == "\t" { 4 } else { g.width().max(1) }
}
fn column(s: &str) -> usize {
    s.graphemes(true).map(width).sum()
}
fn at_column(s: &str, goal: usize) -> usize {
    let mut col = 0;
    for (i, g) in s.grapheme_indices(true) {
        col += width(g);
        if col > goal {
            return i;
        }
    }
    s.len()
}
fn lines(s: &str) -> Vec<Range<usize>> {
    let mut ranges = Vec::new();
    let mut start = 0;
    for (i, _) in s.match_indices('\n') {
        let end = if s[..i].ends_with('\r') { i - 1 } else { i };
        ranges.push(start..end);
        start = i + 1;
    }
    ranges.push(start..s.len());
    ranges
}
fn prev(s: &str, pos: usize) -> usize {
    s[..pos]
        .grapheme_indices(true)
        .next_back()
        .map_or(0, |g| g.0)
}
fn next(s: &str, pos: usize) -> usize {
    pos + s[pos..].graphemes(true).next().map_or(0, str::len)
}
impl Cursor {
    pub fn collapse(&mut self) {
        self.anchor = None
    }
    pub fn selected(self) -> Range<usize> {
        let a = self.anchor.unwrap_or(self.pos);
        a.min(self.pos)..a.max(self.pos)
    }
    fn go(&mut self, pos: usize, shift: bool) {
        if shift {
            self.anchor.get_or_insert(self.pos);
        } else {
            self.anchor = None
        }
        self.pos = pos;
        self.goal = None;
    }
    fn move_key(&mut self, s: &str, key: KeyCode, shift: bool, ctrl: bool) {
        use KeyCode::*;
        let selected = self.selected();
        let lines = lines(s);
        let row = lines.partition_point(|l| l.end < self.pos);
        let line = &lines[row];
        let target = match key {
            Left if !shift && !selected.is_empty() => selected.start,
            Right if !shift && !selected.is_empty() => selected.end,
            Left => prev(s, self.pos),
            Right => next(s, self.pos),
            Home => {
                if ctrl {
                    0
                } else {
                    line.start
                }
            }
            End => {
                if ctrl {
                    s.len()
                } else {
                    line.end
                }
            }
            Up | Down => {
                let goal = self
                    .goal
                    .unwrap_or_else(|| column(&s[line.start..self.pos]));
                let dst = if key == Up {
                    row.saturating_sub(1)
                } else {
                    (row + 1).min(lines.len() - 1)
                };
                let range = lines[dst].clone();
                self.go(range.start + at_column(&s[range], goal), shift);
                self.goal = Some(goal);
                return;
            }
            _ => return,
        };
        self.go(target, shift)
    }
    fn viewport(self, s: &str, lines: &[Range<usize>], area: Rect) -> (usize, usize) {
        let row = lines.partition_point(|l| l.end < self.pos);
        let x = column(&s[lines[row].start..self.pos]);
        (
            (row + 1).saturating_sub(area.height as usize),
            (x + 2).saturating_sub(area.width as usize),
        )
    }
}

impl App {
    pub(super) fn editable(&self) -> Option<&str> {
        if !matches!(self.input_view, View::Auto | View::Text)
            || self.input.len() > EDIT_LIMIT
            || (matches!(self.input_view, View::Auto) && self.input.contains(&0))
        {
            return None;
        }
        std::str::from_utf8(&self.input).ok()
    }
    pub(super) fn insert(&mut self, text: &str) {
        self.replace_range(self.cursor.selected(), text)
    }
    fn replace_range(&mut self, r: Range<usize>, text: &str) {
        let n = (self.input.len() - r.len()).saturating_add(text.len());
        if n > self.max_input || n > EDIT_LIMIT {
            self.status = "Input limit reached".into();
            return;
        }
        let Some(s) = self.editable() else {
            self.status = "Read-only preview. Use Text for UTF-8 input.".into();
            return;
        };
        let mut new = s.to_owned();
        new.replace_range(r.clone(), text);
        let intended = r.start + text.len();
        // An edit can join a pair of graphemes or form a CRLF.
        let pos = new
            .grapheme_indices(true)
            .find(|(i, _)| *i >= intended)
            .map_or(new.len(), |g| g.0);
        self.replace_input(new.into_bytes());
        self.cursor.go(pos, false);
    }
    pub(super) fn input_key(&mut self, event: KeyEvent) {
        use KeyCode::*;
        let ctrl = event.modifiers.contains(KeyModifiers::CONTROL);
        let shift = event.modifiers.contains(KeyModifiers::SHIFT);
        let key = event.code;
        if ctrl && key == Char('u') {
            self.replace_input(vec![]);
            self.cursor = Cursor::default();
            self.input_view = View::Auto;
            return;
        }
        if self.editable().is_none() {
            self.status = "Read-only preview. F7 changes view. Ctrl+U clears.".into();
            return;
        }
        let s = std::str::from_utf8(&self.input).unwrap();
        match key {
            Char('a') if ctrl => {
                self.cursor.go(0, false);
                self.cursor.go(s.len(), true)
            }
            Char('c' | 'x') if ctrl => {
                let range = self.cursor.selected();
                if range.is_empty() {
                    self.status = "Select text first".into();
                    return;
                }
                let text = s[range].to_owned();
                if self.copy(text) && key == Char('x') {
                    self.insert("")
                }
            }
            Char('v') if ctrl => match self.clipboard.read() {
                Ok(text) => self.insert(&text),
                Err(e) => self.status = e,
            },
            Home | End | Left | Right | Up | Down => self.cursor.move_key(s, key, shift, ctrl),
            Backspace | Delete => {
                let pos = self.cursor.pos;
                let mut r = self.cursor.selected();
                if r.is_empty() {
                    if key == Backspace {
                        r.start = prev(s, pos)
                    } else {
                        r.end = next(s, pos)
                    }
                }
                self.replace_range(r, "")
            }
            Enter if !ctrl => self.insert("\n"),
            Char(c) if !ctrl && !c.is_control() => self.insert(&c.to_string()),
            _ => {}
        }
    }
    pub(super) fn place(&mut self, m: MouseEvent, area: Rect) {
        let Some(s) = self.editable() else { return };
        let ranges = lines(s);
        let (top, left) = self.cursor.viewport(s, &ranges, area);
        let row = top + m.row.saturating_sub(area.y) as usize;
        let col = left + m.column.saturating_sub(area.x) as usize;
        let pos = ranges
            .get(row)
            .map_or(s.len(), |r| r.start + at_column(&s[r.clone()], col));
        self.cursor.go(
            pos,
            m.modifiers.contains(KeyModifiers::SHIFT) || matches!(m.kind, MouseEventKind::Drag(_)),
        )
    }
    pub(super) fn draw_editor(&self, f: &mut Frame, area: Rect, s: &str) {
        let ranges = lines(s);
        let (top, left) = self.cursor.viewport(s, &ranges, area);
        let selected = self.cursor.selected();
        let focused = self.focus == Focus::Input;
        let mut rows = Vec::new();
        for r in ranges.into_iter().skip(top).take(area.height as usize) {
            let mut spans = Vec::new();
            let mut col = 0;
            for (i, g) in s[r.clone()]
                .grapheme_indices(true)
                .chain(std::iter::once((r.len(), " ")))
            {
                let pos = r.start + i;
                if col >= left + area.width as usize {
                    break;
                }
                let w = width(g);
                let text = if g == "\t" {
                    "    "
                } else if g.chars().any(char::is_control) {
                    "·"
                } else {
                    g
                };
                if col >= left {
                    let style = if focused && pos == self.cursor.pos {
                        Style::default().black().bg(Color::Yellow)
                    } else if selected.contains(&pos) {
                        Style::default().white().bg(Color::Blue)
                    } else {
                        Style::default()
                    };
                    spans.push(Span::styled(text, style));
                } else if col + w > left {
                    spans.push(Span::raw(" ".repeat(col + w - left)))
                }
                col += w;
            }
            rows.push(Line::from(spans))
        }
        f.render_widget(Paragraph::new(rows), area)
    }
}
