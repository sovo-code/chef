use super::*;
#[derive(Default, Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct LevenshteinDistance {
    other: String,
}

inventory::submit! {Registration::new::<LevenshteinDistance>("levenshtein_distance",1160,Text,Text).with_metadata(info!("analysis","Compute edit distance between two strings.",["分析"],"kitten\nsitting","text"))}
impl Operation for LevenshteinDistance {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        levenshtein_distance(data, max, self)
    }
}
#[derive(Default, Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct HammingDistance {
    other: String,
}

inventory::submit! {Registration::new::<HammingDistance>("hamming_distance",1170,Text,Text).with_metadata(info!("analysis","Count differing bits between equal length inputs.",["分析"],"A\nB","text"))}
impl Operation for HammingDistance {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        hamming_distance(data, max, self)
    }
}
simple_op!(
    ChiSquare,
    "chi_square",
    info!(
        "analysis",
        "Measure deviation from a uniform byte distribution.",
        ["分析"],
        "aa",
        "text"
    ),
    1180,
    Bytes,
    Text,
    chi_square
);
simple_op!(
    AnalyseUuid,
    "analyse_uuid",
    info!(
        "analysis",
        "Report UUID version and variant.",
        ["分析"],
        "550e8400-e29b-41d4-a716-446655440000",
        "text"
    ),
    1190,
    Text,
    Text,
    analyse_uuid
);
simple_op!(
    ScanForEmbeddedFiles,
    "scan_for_embedded_files",
    info!(
        "analysis",
        "Locate known file signatures by byte offset.",
        ["分析"],
        "abc%PDF-1.4",
        "text"
    ),
    1200,
    Bytes,
    Text,
    scan_for_embedded_files
);
simple_op!(
    LineStatistics,
    "line_statistics",
    info!(
        "analysis",
        "Count lines, words, Unicode scalars and longest line.",
        ["分析"],
        "a\nbb",
        "text"
    ),
    1210,
    Text,
    Text,
    line_statistics
);

fn pair<'a>(d: &'a [u8], other: &'a str) -> Result<(&'a str, &'a str)> {
    let s = utf8(d)?;
    if !other.is_empty() {
        return Ok((s, other));
    }
    let (a, b) = s
        .split_once('\n')
        .ok_or_else(|| bad("Provide two lines or other"))?;
    Ok((a.trim_end_matches('\r'), b.trim_end_matches(['\r', '\n'])))
}
fn hamming_distance(d: Vec<u8>, m: usize, a: &HammingDistance) -> Result<Vec<u8>> {
    let (left, right) = pair(&d, &a.other)?;
    if left.len() != right.len() {
        return Err(bad("Expected equal byte lengths"));
    }
    output(
        left.bytes()
            .zip(right.bytes())
            .map(|(x, y)| (x ^ y).count_ones() as usize)
            .sum::<usize>()
            .to_string(),
        m,
    )
}
fn levenshtein_distance(d: Vec<u8>, m: usize, a: &LevenshteinDistance) -> Result<Vec<u8>> {
    let (mut l, mut r) = pair(&d, &a.other)?;
    if r.len() > l.len() {
        std::mem::swap(&mut l, &mut r)
    }
    if r.is_empty() {
        return output(l.chars().count().to_string(), m);
    }
    if l.len().saturating_mul(r.len()) > 16_000_000 {
        return Err(limit("distance matrix", 16_000_000));
    }
    let mut row: Vec<_> = (0..=r.chars().count()).collect();
    for (i, x) in l.chars().enumerate() {
        let mut diag = i;
        row[0] = i + 1;
        for (j, y) in r.chars().enumerate() {
            let v = (row[j].min(row[j + 1]) + 1).min(diag + usize::from(x != y));
            diag = row[j + 1];
            row[j + 1] = v
        }
    }
    output(row.last().unwrap().to_string(), m)
}
fn chi_square(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    let mean = d.len() as f64 / 256.;
    let score = if d.is_empty() {
        0.
    } else {
        analysis::counts(&d)
            .iter()
            .map(|&n| (n as f64 - mean).powi(2) / mean)
            .sum::<f64>()
    };
    output(format!("{score:.6}"), m)
}
fn analyse_uuid(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    let s = utf8(&d)?.trim();
    if s.len() != 36
        || s.bytes().enumerate().any(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b != b'-'
            } else {
                !b.is_ascii_hexdigit()
            }
        })
    {
        return Err(bad("Expected canonical UUID"));
    }
    let b = hex::decode(s.replace('-', "")).map_err(bad)?;
    let variant = match b[8] >> 5 {
        0..=3 => "NCS",
        4 | 5 => "RFC 4122",
        6 => "Microsoft",
        _ => "Reserved",
    };
    encode_json(&serde_json::json!({"version":b[6]>>4,"variant":variant}), m)
}
fn scan_for_embedded_files(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    let mut out = Buffer::new(m);
    out.push(b"[")?;
    for i in 0..d.len() {
        if let Some(name) = analysis::signature(&d[i..]) {
            if out.bytes.len() > 1 {
                out.push(b",")?
            }
            out.json(&serde_json::json!({"offset":i,"mime":name}))?
        }
    }
    out.push(b"]")?;
    Ok(out.bytes)
}
fn line_statistics(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    let s = utf8(&d)?;
    encode_json(
        &serde_json::json!({"lines":s.lines().count(),"words":s.split_whitespace().count(),"characters":s.chars().count(),"longest":s.lines().map(|l|l.chars().count()).max().unwrap_or(0)}),
        m,
    )
}
