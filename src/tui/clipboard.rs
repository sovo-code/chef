use super::*;

#[derive(Default)]
pub(super) struct Clipboard {
    #[cfg(not(test))]
    system: Option<arboard::Clipboard>,
    #[cfg(test)]
    memory: String,
}
impl Clipboard {
    #[cfg(not(test))]
    fn get(&mut self) -> std::result::Result<&mut arboard::Clipboard, String> {
        if self.system.is_none() {
            self.system = Some(arboard::Clipboard::new().map_err(|e| e.to_string())?)
        }
        self.system
            .as_mut()
            .ok_or_else(|| "Clipboard unavailable".to_string())
    }
    pub fn read(&mut self) -> std::result::Result<String, String> {
        #[cfg(not(test))]
        {
            self.get()?.get_text().map_err(|e| e.to_string())
        }
        #[cfg(test)]
        {
            Ok(self.memory.clone())
        }
    }
    fn write(&mut self, text: String) -> std::result::Result<(), String> {
        #[cfg(not(test))]
        {
            self.get()?.set_text(text).map_err(|e| e.to_string())
        }
        #[cfg(test)]
        {
            self.memory = text;
            Ok(())
        }
    }
}
impl App {
    pub(super) fn copy(&mut self, text: String) -> bool {
        if text.contains('\0') {
            self.status = "NUL in text. Copy in Hex view.".into();
            return false;
        }
        match self.clipboard.write(text) {
            Ok(()) => {
                self.status = "Copied".into();
                true
            }
            Err(e) => {
                self.status = e;
                false
            }
        }
    }
    pub(super) fn paste(&mut self, text: &str) {
        if self.help {
            return;
        }
        if let Some(form) = &mut self.form {
            return form.paste(text);
        }
        if let Some(dialog) = &mut self.dialog {
            dialog.paste(text)
        } else if let Some(args) = &mut self.editing {
            args.push_str(text)
        } else if self.focus == Focus::Input {
            self.insert(text)
        } else if self.focus == Focus::Search {
            self.query.extend(text.chars().filter(|c| !c.is_control()));
            self.selected = 0
        }
    }
}
