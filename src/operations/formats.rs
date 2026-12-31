use super::*;
use std::io::{self, Write};
simple_op!(
    JsonFormat,
    "json_format",
    info!(
        "format",
        "Indent JSON with two spaces per level.",
        ["pretty", "格式化"],
        "{\"items\":[1,2]}",
        "text"
    ),
    230,
    Text,
    Text,
    |data, max| { layout(data, max, true) }
);
simple_op!(
    JsonMinify,
    "json_minify",
    info!(
        "format",
        "Remove unnecessary whitespace outside JSON strings.",
        ["compact", "精简"],
        "{ \"ok\": true }",
        "text"
    ),
    240,
    Text,
    Text,
    |data, max| { layout(data, max, false) }
);
simple_op!(
    CsvToJson,
    "csv_to_json",
    info!(
        "format",
        "Convert CSV rows to a JSON array of string arrays.",
        ["table", "表格"],
        "a,b\n1,2",
        "text"
    ),
    250,
    Text,
    Text,
    csv_to_json
);
simple_op!(
    JsonToCsv,
    "json_to_csv",
    info!(
        "format",
        "Write a rectangular JSON string table as CSV.",
        ["table", "表格"],
        "[[\"a\",\"b\"],[\"1\",\"2\"]]",
        "text"
    ),
    260,
    Text,
    Text,
    json_to_csv
);

fn invalid(e: impl ToString) -> serde_json::Value {
    error("INVALID_INPUT", e)
}
struct Output {
    bytes: Vec<u8>,
    max: usize,
    exceeded: bool,
}
impl Write for Output {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.len() > self.max - self.bytes.len() {
            self.exceeded = true;
            return Err(io::Error::other("Output limit exceeded"));
        }
        self.bytes.extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
impl Output {
    fn new(max: usize) -> Self {
        Self {
            bytes: Vec::new(),
            max,
            exceeded: false,
        }
    }
    fn finish(self, result: Result<()>) -> Result<Vec<u8>> {
        if self.exceeded {
            return Err(limit("output", self.max));
        }
        result.map(|_| self.bytes)
    }
    fn append(&mut self, data: &[u8]) -> Result<()> {
        self.write_all(data).map_err(|_| limit("output", self.max))
    }
    fn indent(&mut self, depth: usize) -> Result<()> {
        self.append(b"\n")?;
        for _ in 0..depth {
            self.append(b"  ")?
        }
        Ok(())
    }
}

// Validate first, then edit whitespace only. Keep duplicate keys, escapes and numeric tokens.
pub(super) fn layout(data: Vec<u8>, max: usize, pretty: bool) -> Result<Vec<u8>> {
    let text = std::str::from_utf8(&data).map_err(invalid)?;
    serde_json::from_str::<serde::de::IgnoredAny>(text).map_err(invalid)?;
    let mut out = Output::new(max);
    let (mut quoted, mut escape, mut depth) = (false, false, 0usize);
    let mut prev = 0;
    for c in data {
        if quoted {
            if !escape && c == b'"' {
                quoted = false
            }
            escape = !escape && c == b'\\';
        } else {
            if c.is_ascii_whitespace() {
                continue;
            }
            let closing = matches!(c, b'}' | b']');
            if closing {
                depth -= 1
            }
            let opening = matches!(prev, b'{' | b'[');
            if pretty {
                if (closing && !opening) || (!closing && opening) || prev == b',' {
                    out.indent(depth)?
                }
                if prev == b':' {
                    out.append(b" ")?
                }
            }
            if matches!(c, b'{' | b'[') {
                depth += 1
            }
            quoted = c == b'"';
        }
        out.append(&[c])?;
        prev = c;
    }
    Ok(out.bytes)
}

// The csv reader tolerates broken quotes. Enforce field boundaries before parsing.
fn check_quotes(data: &[u8], delimiter: u8) -> Result<()> {
    let mut start = true;
    let mut quoted = false;
    let mut closed = false;
    for &c in data {
        if quoted {
            if c == b'"' {
                quoted = false;
                closed = true
            }
        } else if c == delimiter || matches!(c, b'\n' | b'\r') {
            start = true;
            closed = false;
        } else if c == b'"' && (start || closed) {
            quoted = true;
            start = false;
            closed = false;
        } else if closed || c == b'"' {
            return Err(invalid("Invalid CSV quote"));
        } else {
            start = false
        }
    }
    if quoted {
        return Err(invalid("Unterminated CSV quote"));
    }
    Ok(())
}
fn csv_to_json(data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
    read_table(data, max, b',')
}
pub(super) fn read_table(data: Vec<u8>, max: usize, delimiter: u8) -> Result<Vec<u8>> {
    let bytes = data.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&data);
    check_quotes(bytes, delimiter)?;
    let mut reader = csv::ReaderBuilder::new()
        .delimiter(delimiter)
        .has_headers(false)
        // The reader removes one file BOM itself.
        .from_reader(&data[..]);
    let mut out = Output::new(max);
    out.append(b"[")?;
    for (index, row) in reader.records().enumerate() {
        let row = row.map_err(invalid)?;
        if index > 0 {
            out.append(b",")?
        }
        if let Err(e) = serde_json::to_writer(&mut out, &row.iter().collect::<Vec<_>>()) {
            return out.finish(Err(invalid(e)));
        }
    }
    out.append(b"]")?;
    Ok(out.bytes)
}
fn json_to_csv(data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
    write_table(data, max, b',', csv::Terminator::CRLF)
}
pub(super) fn write_table(
    data: Vec<u8>,
    max: usize,
    delimiter: u8,
    term: csv::Terminator,
) -> Result<Vec<u8>> {
    let rows: Vec<Vec<String>> = serde_json::from_slice(&data).map_err(invalid)?;
    // Quote a leading U+FEFF so readers do not consume field data as a file BOM.
    let style = if rows
        .first()
        .and_then(|row| row.first())
        .is_some_and(|s| s.starts_with('\u{feff}'))
    {
        csv::QuoteStyle::Always
    } else {
        csv::QuoteStyle::Necessary
    };
    let mut out = Output::new(max);
    let result = (|| {
        let mut writer = csv::WriterBuilder::new()
            .quote_style(style)
            .delimiter(delimiter)
            .terminator(term)
            .from_writer(&mut out);
        for row in rows {
            if row.is_empty() {
                return Err(invalid("Expected a non-empty CSV row"));
            }
            writer.write_record(row).map_err(invalid)?;
        }
        writer.flush().map_err(invalid)
    })();
    out.finish(result)
}
