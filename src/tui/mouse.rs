use super::*;
pub(super) struct Areas {
    pub header: Rect,
    pub status: Rect,
    pub help: Rect,
    pub search: Rect,
    pub list: Rect,
    pub detail: Rect,
    pub steps: Rect,
    pub args: Rect,
    pub input: Rect,
    pub output: Rect,
}
impl Areas {
    pub fn new(area: Rect) -> Self {
        let [header, main, status, help] =
            Layout::vertical([Length(1), Min(1), Length(1), Length(1)]).areas(area);
        let [left, middle, right] =
            Layout::horizontal([Percentage(30), Percentage(32), Percentage(38)]).areas(main);
        let [search, list, detail] = Layout::vertical([Length(3), Min(3), Length(6)]).areas(left);
        let [steps, args] = Layout::vertical([Min(4), Length(7)]).areas(middle);
        let [input, output] = Layout::vertical([Percentage(50), Percentage(50)]).areas(right);
        Self {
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
        }
    }
}
fn visible_index(rect: Rect, m: MouseEvent, selection: usize, len: usize) -> Option<usize> {
    let inner = Block::bordered().inner(rect);
    if !inner.contains((m.column, m.row).into()) {
        return None;
    }
    let offset = (selection + 1).saturating_sub(inner.height as usize);
    let index = offset + (m.row - inner.y) as usize;
    (index < len).then_some(index)
}
impl App {
    pub(super) fn mouse(&mut self, m: MouseEvent, area: Rect) {
        use KeyCode::*;
        use MouseEventKind::{ScrollDown, ScrollUp};
        if area.width < 78 || area.height < 20 {
            return;
        }
        let p = (m.column, m.row).into();
        let left = m.kind == MouseEventKind::Down(MouseButton::Left);
        let right = m.kind == MouseEventKind::Down(MouseButton::Right);
        let areas = Areas::new(area);
        if self.help {
            if left && areas.header.contains(p) {
                self.help = false
            }
            return;
        }
        if self.dialog.is_some() {
            return;
        }
        if self.form.is_some() {
            self.form_mouse(m, area);
            return;
        }
        if self.editing.is_some() {
            return;
        }
        if areas.input.contains(p) || areas.output.contains(p) {
            let input = areas.input.contains(p);
            let area = if input { areas.input } else { areas.output };
            if left && m.row == area.y {
                self.key(KeyEvent::new(
                    F(if input { 7 } else { 8 }),
                    KeyModifiers::NONE,
                ));
            } else if input && (left || m.kind == MouseEventKind::Drag(MouseButton::Left)) {
                self.focus = Focus::Input;
                self.place(m, Block::bordered().inner(area))
            } else {
                let scroll = if input {
                    &mut self.input_scroll
                } else {
                    &mut self.output_scroll
                };
                match m.kind {
                    ScrollUp => *scroll = scroll.saturating_sub(3),
                    ScrollDown => *scroll = scroll.saturating_add(3),
                    _ => {}
                }
            }
            return;
        }
        let key = if left && areas.header.contains(p) {
            match m.column - area.x {
                7..=16 => F(1),
                17..=36 => F(2),
                37..=46 => F(5),
                47..=61 => F(6),
                _ => return,
            }
        } else if areas.list.contains(p) {
            self.focus = Focus::Search;
            match m.kind {
                ScrollUp => Up,
                ScrollDown => Down,
                _ if left => {
                    let Some(i) = visible_index(areas.list, m, self.selected, self.matches().len())
                    else {
                        return;
                    };
                    self.selected = i;
                    Enter
                }
                _ => return,
            }
        } else if areas.steps.contains(p) {
            self.focus = Focus::Recipe;
            match m.kind {
                ScrollUp => Up,
                ScrollDown => Down,
                _ if left || right => {
                    let Some(i) = visible_index(areas.steps, m, self.step, self.recipe.len())
                    else {
                        return;
                    };
                    self.step = i;
                    if left {
                        return;
                    }
                    Delete
                }
                _ => return,
            }
        } else if left && areas.args.contains(p) {
            self.focus = Focus::Recipe;
            Enter
        } else {
            if left && areas.search.contains(p) {
                self.focus = Focus::Search
            }
            if left && areas.input.contains(p) {
                self.focus = Focus::Input
            }
            return;
        };
        self.key(KeyEvent::new(key, KeyModifiers::NONE));
    }
}
