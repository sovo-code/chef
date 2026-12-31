use super::*;
use std::collections::VecDeque;

enum Change {
    Recipe(Vec<Value>, usize),
    Input(Vec<u8>, editor::Cursor),
}
impl Change {
    fn swap(&mut self, a: &mut App) {
        match self {
            Self::Recipe(steps, i) => {
                std::mem::swap(steps, &mut a.recipe);
                std::mem::swap(i, &mut a.step);
            }
            Self::Input(bytes, cursor) => {
                std::mem::swap(bytes, &mut a.input);
                std::mem::swap(cursor, &mut a.cursor);
            }
        }
    }
}
#[derive(Default)]
pub(super) struct History {
    undo: VecDeque<Change>,
    redo: Vec<Change>,
}
impl History {
    pub fn clear_recipe(&mut self) {
        self.undo.retain(|c| matches!(c, Change::Input(..)));
        self.redo.clear();
    }
    fn push(&mut self, change: Change) {
        if self.undo.len() == 64 {
            self.undo.pop_front();
        }
        self.undo.push_back(change);
        self.redo.clear()
    }
}
impl App {
    pub(super) fn remember(&mut self) {
        self.history
            .push(Change::Recipe(self.recipe.clone(), self.step));
    }
    pub(super) fn replace_input(&mut self, new: Vec<u8>) {
        if self.input != new {
            self.history.push(Change::Input(
                std::mem::replace(&mut self.input, new),
                self.cursor,
            ));
            self.invalidate()
        }
    }
    pub(super) fn travel(&mut self, redo: bool) {
        let change = if redo {
            self.history.redo.pop()
        } else {
            self.history.undo.pop_back()
        };
        if let Some(mut change) = change {
            change.swap(self);
            if redo {
                self.history.undo.push_back(change)
            } else {
                self.history.redo.push(change)
            }
            self.invalidate()
        } else {
            self.status = if redo {
                "Nothing to redo"
            } else {
                "Nothing to undo"
            }
            .into()
        }
    }
}
