use super::*;

pub(super) struct Job {
    revision: u64,
    steps: Vec<Value>,
    data: Vec<u8>,
    max_steps: usize,
    max_output: usize,
}
pub(super) struct Completion {
    revision: u64,
    result: Result<(Vec<u8>, bool)>,
}
impl Job {
    pub(super) fn run(self) -> Completion {
        let result = compile(&self.steps, self.max_steps)
            .and_then(|p| p.execute(self.data, self.max_output));
        Completion {
            revision: self.revision,
            result,
        }
    }
}
impl App {
    pub(super) fn invalidate(&mut self) {
        self.output_scroll = 0;
        self.input_scroll = 0;
        self.revision += 1;
        self.output = None;
        self.deadline = None;
        if self.recipe.is_empty() {
            self.status = "Add an operation to begin".into()
        } else if self.recipe.iter().any(|step| {
            step["disabled"] != true
                && step["op"].as_str().is_some_and(|name| {
                    matches!(
                        crate::registry::normalize(name).as_str(),
                        "http_request"
                            | "dns_over_https"
                            | "sleep"
                            | "yara_rules"
                            | "argon2_compare"
                            | "bcrypt_compare"
                    )
                })
        }) {
            self.status = "Manual execution only  /  F5 to run".into();
        } else if self.live {
            self.deadline = Some(Instant::now() + Duration::from_millis(180));
            self.status = "Preview pending".into();
        } else {
            self.status = "F5 to run".into()
        }
    }
    pub(super) fn due_job(&mut self, now: Instant) -> Option<Job> {
        if now < self.deadline? {
            return None;
        }
        self.deadline = None;
        Some(self.job())
    }
    fn job(&self) -> Job {
        Job {
            revision: self.revision,
            steps: self.recipe.clone(),
            data: self.input.clone(),
            max_steps: self.max_steps,
            max_output: self.max_output,
        }
    }
    pub(super) fn finish(&mut self, done: Completion) {
        if done.revision != self.revision {
            return;
        }
        match done.result {
            Ok((out, text)) => {
                self.status = format!(
                    "Done  /  {} steps  /  {} bytes",
                    self.recipe
                        .iter()
                        .filter(|row| row["disabled"] != true)
                        .count(),
                    out.len()
                );
                self.output = Some((out, text));
            }
            Err(e) => {
                self.output = None;
                self.status = problem(e)
            }
        }
    }
    pub(super) fn bake(&mut self) {
        self.revision += 1;
        self.deadline = None;
        self.finish(self.job().run())
    }
    pub(super) fn toggle_live(&mut self) {
        self.live = !self.live;
        if self.live {
            self.invalidate()
        } else {
            self.revision += 1;
            self.deadline = None;
            self.status = "Live preview off  /  F5 to run".into()
        }
    }
}

// At most one background computation. Edits replace a deadline, never queue copies of the input.
pub(super) fn event_loop(app: &mut App, terminal: &mut ratatui::DefaultTerminal) -> io::Result<()> {
    use std::thread::{self, JoinHandle};
    let mut active: Option<JoinHandle<Completion>> = None;
    let mut redraw = true;
    loop {
        if active.as_ref().is_some_and(JoinHandle::is_finished) {
            let done = active
                .take()
                .unwrap()
                .join()
                .map_err(|_| io::Error::other("Preview failed"))?;
            app.finish(done);
            redraw = true;
        }
        if active.is_none()
            && let Some(job) = app.due_job(Instant::now())
        {
            active = Some(
                thread::Builder::new()
                    .name("chef-preview".into())
                    .spawn(move || job.run())?,
            );
            app.status = "Running…".into();
            redraw = true;
        }
        if redraw {
            terminal.draw(|f| app.draw(f))?;
            redraw = false
        }
        let wait = if active.is_some() {
            Duration::from_millis(25)
        } else if let Some(deadline) = app.deadline {
            deadline.saturating_duration_since(Instant::now())
        } else {
            Duration::from_secs(60)
        };
        if !event::poll(wait)? {
            continue;
        }
        match event::read()? {
            Event::Key(key) if key.kind != KeyEventKind::Release => {
                if app.key(key) {
                    break;
                }
            }
            Event::Mouse(m) if !matches!(m.kind, MouseEventKind::Moved | MouseEventKind::Up(_)) => {
                let size = terminal.size()?;
                app.mouse(m, Rect::new(0, 0, size.width, size.height));
            }
            Event::Paste(text) => app.paste(&text),
            Event::Resize(..) => {}
            _ => continue,
        }
        redraw = true;
    }
    Ok(())
}
