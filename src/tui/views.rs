use super::*;
use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;
#[derive(Clone, Copy, Default)]
pub(super) enum View {
    #[default]
    Auto,
    Hex,
    Text,
    Json,
}
impl View {
    pub fn next(&mut self) {
        *self = match *self {
            Self::Auto => Self::Hex,
            Self::Hex => Self::Text,
            Self::Text => Self::Json,
            Self::Json => Self::Auto,
        }
    }
    fn resolve(self, as_text: bool) -> Self {
        match self {
            Self::Auto if as_text => Self::Text,
            Self::Auto => Self::Hex,
            _ => self,
        }
    }
    fn label(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Text => "text",
            Self::Hex => "hex",
            Self::Json => "json",
        }
    }
    fn render(self, data: &[u8]) -> std::result::Result<String, String> {
        match self {
            Self::Hex => Ok(data
                .chunks(8)
                .map(|row| {
                    row.iter()
                        .map(|b| format!("{b:02x}"))
                        .collect::<Vec<_>>()
                        .join(" ")
                })
                .collect::<Vec<_>>()
                .join("\n")),
            Self::Json => {
                let p = compile(&[json!({"op":"json_format"})], 1).map_err(problem)?;
                let (bytes, _) = p.execute(data.to_vec(), 1024 * 1024).map_err(problem)?;
                String::from_utf8(bytes).map_err(|e| e.to_string())
            }
            _ => std::str::from_utf8(data)
                .map(str::to_owned)
                .map_err(|_| "Invalid UTF-8. Use Hex.".into()),
        }
    }
}
const PREVIEW: usize = 65536;
fn display(view: View, data: &[u8]) -> String {
    if matches!(view, View::Json) && data.len() > PREVIEW {
        return "JSON preview limited to 64 KiB. Export to inspect.".into();
    }
    let mut end = PREVIEW.min(data.len());
    if end < data.len() && matches!(view, View::Text) {
        while end > PREVIEW - 3 && data[end] & 0xc0 == 0x80 {
            end -= 1
        }
    }
    let s = view.render(&data[..end]).unwrap_or_else(|e| e);
    let mut text: String = s
        .chars()
        .map(|c| if c.is_control() && c != '\n' { '·' } else { c })
        .collect();
    if end < data.len() {
        text.push_str("\n… (preview)")
    }
    text
}
fn panel(label: String, active: bool) -> Block<'static> {
    Block::bordered()
        .title(format!(" {label} "))
        .border_style(Style::default().fg(if active {
            Color::Rgb(92, 221, 192)
        } else {
            Color::DarkGray
        }))
}
fn page(text: &str, area: Rect, scroll: u16) -> String {
    let mut lines = Vec::new();
    for line in text.split('\n') {
        let (mut start, mut width) = (0, 0);
        for (i, g) in line.grapheme_indices(true) {
            let w = g.width();
            if width + w > area.width as usize {
                lines.push(&line[start..i]);
                start = i;
                width = 0;
            }
            width += w;
        }
        lines.push(&line[start..]);
        if lines.len() >= scroll as usize + area.height as usize {
            break;
        }
    }
    let first = (scroll as usize).min(lines.len().saturating_sub(area.height as usize));
    lines[first..]
        .iter()
        .take(area.height as usize)
        .copied()
        .collect::<Vec<_>>()
        .join("\n")
}
impl App {
    pub(super) fn draw_data(&self, f: &mut Frame, input: Rect, output: Rect) {
        let sample = &self.input[..self.input.len().min(PREVIEW)];
        let text = std::str::from_utf8(sample).is_ok() && !sample.contains(&0);
        let view = self.input_view.resolve(text);
        let block = panel(
            format!("Input · {} · {} B", view.label(), self.input.len()),
            self.focus == Focus::Input,
        );
        let inner = block.inner(input);
        f.render_widget(block, input);
        if matches!(view, View::Text)
            && let Some(s) = self.editable()
        {
            self.draw_editor(f, inner, s)
        } else {
            f.render_widget(
                Paragraph::new(page(&display(view, &self.input), inner, self.input_scroll)),
                inner,
            )
        }
        let (label, value) = if let Some((bytes, is_text)) = &self.output {
            let view = self.output_view.resolve(*is_text);
            (
                format!("Output · {} · {} B", view.label(), bytes.len()),
                display(view, bytes),
            )
        } else {
            (
                "Output".into(),
                if self.deadline.is_some() {
                    "Waiting…".into()
                } else {
                    "—".into()
                },
            )
        };
        f.render_widget(
            Paragraph::new(page(
                &value,
                Block::bordered().inner(output),
                self.output_scroll,
            ))
            .block(panel(label, false)),
            output,
        )
    }
    pub(super) fn copy_output(&mut self) {
        let Some((data, text)) = &self.output else {
            self.status = "No output".into();
            return;
        };
        if data.len() > PREVIEW {
            self.status = "Export results above 64 KiB with Ctrl+O".into();
            return;
        }
        match self.output_view.resolve(*text).render(data) {
            Ok(s) => {
                self.copy(s);
            }
            Err(e) => self.status = e,
        }
    }
}
