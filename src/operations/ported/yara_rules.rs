// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the YARA Rules operation.
 * -----------------------------------------------------------------------------
 */

use super::{Failure, Param};
use serde_json::Value;
use std::{
    io::Read,
    process::{Command, Stdio},
    time::{Duration, Instant},
};
struct YARARules;

fn scan_error(e: impl std::fmt::Display) -> Failure {
    Failure::ProcessingError(format!("YARA-X: {e}"))
}
fn bounded(stream: impl Read) -> std::io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    stream.take(8388609).read_to_end(&mut buf)?;
    Ok(buf)
}
fn scan(rules: &str, input: &[u8], flags: &[bool]) -> Result<(Value, String), Failure> {
    let temp = tempfile::tempdir().map_err(scan_error)?;
    std::fs::write(temp.path().join("input.bin"), input).map_err(scan_error)?;
    std::fs::write(temp.path().join("local.yar"), rules).map_err(scan_error)?;
    let exe = std::env::current_exe().map_err(scan_error)?;
    let local = exe.with_file_name("runtime").join("yr.exe");
    // Use an explicit executable, the packaged sibling or the project runtime for Cargo builds.
    let path = if let Some(path) = std::env::var_os("CHEF_YR") {
        let path = std::path::PathBuf::from(path);
        if !path.is_absolute() {
            return Err(scan_error("CHEF_YR must be an absolute path"));
        }
        path
    } else {
        let bundled = if local.is_file() {
            local
        } else {
            let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
            if !exe.starts_with(root.join("target")) {
                return Err(scan_error("missing runtime/yr.exe or CHEF_YR"));
            }
            root.join("runtime/yr.exe")
        };
        use sha2::{Digest, Sha256};
        let digest = Sha256::digest(std::fs::read(&bundled).map_err(scan_error)?);
        if hex::encode(digest) != "0bcbc58048bef61b7a6a37602d68fdf2d23780bc1cf35abc25aaa3e4678979ec"
        {
            return Err(scan_error("unexpected bundled yr.exe checksum"));
        }
        bundled
    };
    let mut cmd = Command::new(path);
    cmd.current_dir(temp.path()).args([
        "scan",
        "--threads=1",
        "--timeout=5",
        "--output-format=json",
    ]);
    if flags[0] || flags[1] || flags[3] {
        cmd.arg("--print-strings=1048576");
    }
    if flags[2] {
        cmd.arg("--print-meta");
    }
    if !flags[4] {
        cmd.arg("--disable-warnings");
    }
    if !flags[5] {
        cmd.arg("--disable-console-logs");
    }
    let mut child = cmd
        .args(["local.yar", "input.bin"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(scan_error)?;
    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();
    let out = std::thread::spawn(move || bounded(stdout));
    let err = std::thread::spawn(move || bounded(stderr));
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) if start.elapsed() < Duration::from_secs(10) => {
                std::thread::sleep(Duration::from_millis(10))
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(scan_error("timeout"));
            }
        }
    };
    let out = out
        .join()
        .map_err(|_| scan_error("output"))?
        .map_err(scan_error)?;
    let err = err
        .join()
        .map_err(|_| scan_error("diagnostics"))?
        .map_err(scan_error)?;
    if out.len() > 8388608 || err.len() > 8388608 {
        return Err(scan_error("scan output too large"));
    }
    let msg = String::from_utf8_lossy(&err).into_owned();
    if !status.success() {
        return Err(scan_error(msg));
    }
    Ok((serde_json::from_slice(&out).map_err(scan_error)?, msg))
}
// yr escapes binary matches using Rust byte escapes. Offsets refer to the original input.
fn match_len(s: &str) -> usize {
    let mut bytes = s.bytes();
    let mut n = 0;
    while let Some(b) = bytes.next() {
        if b == b'\\' && bytes.next() == Some(b'x') {
            bytes.next();
            bytes.next();
        }
        n += 1;
    }
    n
}
impl YARARules {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let rules = args[0].as_str().unwrap_or_default();
        if rules.trim().is_empty()
            || regex::Regex::new(r"(?i)\binclude\b")
                .unwrap()
                .is_match(rules)
        {
            return Err(Failure::InvalidInput(
                "Provide inline YARA rules without includes".into(),
            ));
        }
        let flags: Vec<_> = args[1..]
            .iter()
            .map(|x| x.as_bool().unwrap_or_default())
            .collect();
        let (report, mut output) = scan(rules, &input, &flags)?;
        for rule in report["matches"]
            .as_array()
            .ok_or_else(|| scan_error("invalid report"))?
        {
            let id = rule["rule"]
                .as_str()
                .ok_or_else(|| scan_error("missing rule"))?;
            let meta = rule["meta"]
                .as_object()
                .filter(|m| !m.is_empty())
                .map(|m| {
                    format!(
                        " [{}]",
                        m.iter()
                            .map(|(k, v)| format!("{k}: {v}"))
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                })
                .unwrap_or_default();
            let matches = rule["strings"]
                .as_array()
                .map(Vec::as_slice)
                .unwrap_or_default();
            let count = matches.len();
            let suffix = if flags[3] && count != 0 {
                format!(" ({count} time{})", if count > 1 { "s" } else { "" })
            } else {
                String::new()
            };
            if count == 0 || !(flags[0] || flags[1]) {
                output.push_str(&format!("Input matches rule \"{id}\"{meta}{suffix}.\n"));
                continue;
            }
            output.push_str(&format!("Rule \"{id}\"{meta} matches{suffix}:\n"));
            for hit in matches {
                let pos = hit["offset"].as_u64().ok_or_else(|| scan_error("offset"))? as usize;
                let len = match_len(hit["match"].as_str().ok_or_else(|| scan_error("match"))?);
                let bytes = input
                    .get(pos..pos.saturating_add(len))
                    .ok_or_else(|| scan_error("range"))?;
                let name = hit["identifier"].as_str().unwrap_or_default();
                let length = if flags[1] {
                    format!("length {len}, ")
                } else {
                    String::new()
                };
                let data = if flags[0] {
                    format!(", data: \"{bytes:?}\"")
                } else {
                    String::new()
                };
                output.push_str(&format!("Pos {pos}, {length}identifier {name}{data}\n"));
                if output.len() > 16777216 {
                    return Err(scan_error("report too large"));
                }
            }
        }
        Ok(output.into_bytes())
    }
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    rules: String,
    show_strings: bool,
    show_string_lengths: bool,
    show_metadata: bool,
    show_counts: bool,
    show_rule_warnings: bool,
    show_console_module_messages: bool,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            rules: "".into(),
            show_strings: false,
            show_string_lengths: false,
            show_metadata: false,
            show_counts: true,
            show_rule_warnings: true,
            show_console_module_messages: true,
        }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("yara_rules", self, data, max, |input, args| {
            YARARules.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("yara_rules",4840,super::Bytes,super::Text).with_metadata(info!("analysis","Scan local bytes with inline YARA-X rules.",["互操作"],"Hello","text")).with_sample_args("{\"rules\":\"rule Demo { strings: $a=\\\"Hello\\\" condition: $a }\"}")}
