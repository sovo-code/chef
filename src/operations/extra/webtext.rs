use super::*;
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct ExtractFilePaths {
    windows: bool,
    unix: bool,
    display_total: bool,
    sort: bool,
    unique: bool,
}
impl Default for ExtractFilePaths {
    fn default() -> Self {
        Self {
            windows: true,
            unix: true,
            display_total: false,
            sort: false,
            unique: false,
        }
    }
}
inventory::submit! {Registration::new::<ExtractFilePaths>("extract_file_paths",2430,Text,Text).with_metadata(info!("extract","Extract absolute Windows and Unix paths from text.",["路径"],"path /tmp/note.txt","text"))}
impl Operation for ExtractFilePaths {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        extract_file_paths(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct CssSelector {
    selector: String,
    delimiter: String,
}
impl Default for CssSelector {
    fn default() -> Self {
        Self {
            selector: "body > *".into(),
            delimiter: "\\n".into(),
        }
    }
}
inventory::submit! {Registration::new::<CssSelector>("css_selector",2440,Text,Text).with_metadata(info!("extract","Select matching HTML fragments with CSS.",["网页"],"<p>Hello</p>","text"))}
impl Operation for CssSelector {
    fn validate(&self) -> Result<()> {
        selector(&self.selector).map(drop)
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        css_selector(data, max, self)
    }
}
#[derive(Default, Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct RenderMarkdown {
    links_new_tab: bool,
}

inventory::submit! {Registration::new::<RenderMarkdown>("render_markdown",2450,Text,Text).with_metadata(info!("format","Render Markdown as HTML source text.",["排版"],"**Hi**","text"))}
impl Operation for RenderMarkdown {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        render_markdown(data, max, self)
    }
}

fn extract_file_paths(d: Vec<u8>, m: usize, a: &ExtractFilePaths) -> Result<Vec<u8>> {
    static PATH: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r#"(?:^|[\s"'=(])([A-Za-z]:[\\/][^\s"<>|?*]+|/[^/\s"'<>][^\s"'<>]*)"#)
            .unwrap()
    });
    let mut seen = std::collections::HashSet::new();
    let mut values = Vec::new();
    let mut size = 0;
    for cap in PATH.captures_iter(utf8(&d)?) {
        let value = cap
            .get(1)
            .unwrap()
            .as_str()
            .trim_end_matches([',', ';', ')']);
        if !(if value.starts_with('/') {
            a.unix
        } else {
            a.windows
        }) || a.unique && !seen.insert(value)
        {
            continue;
        }
        size += value.len();
        check(m, size)?;
        values.push(value);
    }
    if a.sort {
        values.sort_unstable()
    }
    let total = format!("Total: {}", values.len());
    if a.display_total {
        values.insert(0, &total)
    }
    join(values, "\n", m)
}
fn selector(s: &str) -> Result<scraper::Selector> {
    scraper::Selector::parse(s).map_err(|e| arg(e.to_string()))
}
fn css_selector(d: Vec<u8>, m: usize, a: &CssSelector) -> Result<Vec<u8>> {
    check(4194304, d.len())?;
    let doc = scraper::Html::parse_document(utf8(&d)?);
    let sel = selector(&a.selector)?;
    join(
        doc.select(&sel).map(|n| n.html()),
        &a.delimiter.replace("\\n", "\n").replace("\\t", "\t"),
        m,
    )
}
fn render_markdown(d: Vec<u8>, m: usize, a: &RenderMarkdown) -> Result<Vec<u8>> {
    use pulldown_cmark::{Event, Parser, html};
    let mut out = Buffer::new(m);
    let events = Parser::new(utf8(&d)?).map(|e| match e {
        Event::Html(s) | Event::InlineHtml(s) => Event::Text(s),
        _ => e,
    });
    html::write_html_io(&mut out, events).map_err(|_| limit("output", m))?;
    if a.links_new_tab {
        return output(
            utf8(&out.bytes)?.replace(
                "<a href=\"",
                "<a target=\"_blank\" rel=\"noopener noreferrer\" href=\"",
            ),
            m,
        );
    }
    Ok(out.bytes)
}
