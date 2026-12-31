use super::*;
use regex::{Regex, RegexBuilder};
use std::{
    collections::HashMap,
    sync::{Arc, LazyLock},
};

#[derive(Clone, Copy)]
pub enum Control<'a> {
    Fork(&'a str, &'a str, bool),
    Subsection(&'a str, bool, bool, bool),
    Merge(bool),
    Register(&'a str, bool, bool, bool),
    Label(&'a str),
    Jump(&'a str, usize),
    ConditionalJump(&'a str, bool, &'a str, usize),
    Return,
    Comment,
}
use Control::*;

type Registers = Vec<Arc<str>>;
struct Runtime<'a> {
    max: usize,
    trace: Option<&'a mut Vec<TraceEntry>>,
    remaining: usize,
    executed: usize,
}
pub(super) fn run(
    ops: &[ActiveStep],
    data: Vec<u8>,
    max: usize,
    trace: Option<&mut Vec<TraceEntry>>,
) -> Result<(Vec<u8>, bool, usize)> {
    let mut runtime = Runtime {
        max,
        trace,
        remaining: 100_000,
        executed: 0,
    };
    let (bytes, text) = runtime.block(ops, data, false, vec![], 0)?;
    Ok((bytes, text, runtime.executed))
}
fn end_of_branch(steps: &[ActiveStep]) -> usize {
    let mut nested = 0;
    for (i, step) in steps.iter().enumerate() {
        match step.op.control() {
            Some(Fork(..) | Subsection(..)) => nested += 1,
            Some(Merge(all)) => {
                if all || nested == 0 {
                    return i;
                }
                nested -= 1
            }
            _ => (),
        }
    }
    steps.len()
}
fn delimiter(s: &str) -> String {
    s.replace("\\n", "\n")
        .replace("\\r", "\r")
        .replace("\\t", "\t")
}
fn append(out: &mut Vec<u8>, data: &[u8], max: usize) -> Result<()> {
    if data.len() > max.saturating_sub(out.len()) {
        return Err(limit("output", max));
    }
    out.extend_from_slice(data);
    Ok(())
}
fn expand(step: &ActiveStep, regs: &Registers, max: usize) -> Result<Option<Box<dyn Operation>>> {
    let Some(values) = &step.template else {
        return Ok(None);
    };
    if regs.is_empty() {
        return Ok(None);
    }
    static REF: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(\\)?\$R([0-9]+)").unwrap());
    let mut args = values.clone();
    for v in &mut args {
        if let Some(s) = v.as_str() {
            let mut out = vec![];
            let mut prev = 0;
            for c in REF.captures_iter(s) {
                let token = c.get(0).unwrap();
                append(&mut out, &s.as_bytes()[prev..token.start()], max)?;
                let replacement = if c.get(1).is_some() {
                    &token.as_str()[1..]
                } else {
                    c[2].parse::<usize>()
                        .ok()
                        .and_then(|i| regs.get(i))
                        .map_or(token.as_str(), |x| x.as_ref())
                };
                append(&mut out, replacement.as_bytes(), max)?;
                prev = token.end()
            }
            append(&mut out, &s.as_bytes()[prev..], max)?;
            *v = Value::String(String::from_utf8(out).expect("UTF-8 fragments"))
        }
    }
    (step.entry.compile)(Arguments::Positional(&args)).map(Some)
}
impl Runtime<'_> {
    fn tick(&mut self) -> Result<()> {
        self.remaining = self
            .remaining
            .checked_sub(1)
            .ok_or_else(|| limit("execution", 100_000))?;
        Ok(())
    }
    fn block(
        &mut self,
        ops: &[ActiveStep],
        mut data: Vec<u8>,
        mut text: bool,
        mut regs: Registers,
        depth: usize,
    ) -> Result<(Vec<u8>, bool)> {
        if depth > 16 {
            return Err(limit("nesting", 16));
        }
        let mut jumps = HashMap::new();
        let mut pc = 0;
        while pc < ops.len() {
            let step = &ops[pc];
            let entry = step.entry;
            self.tick().map_err(|e| at(e, step.index, entry.name))?;
            self.executed += 1;
            let mut next = pc + 1;
            let start = self.trace.as_ref().map(|_| Instant::now());
            let input_bytes = data.len();
            let result = (|| -> Result<Vec<u8>> {
                let dynamic = expand(step, &regs, self.max)?;
                let op = dynamic.as_deref().unwrap_or(step.op.as_ref());
                let Some(control) = op.control() else {
                    text = entry.output == Kind::String;
                    return op.apply(data, self.max);
                };
                match control {
                    Return => next = ops.len(),
                    Label(_) | Comment | Merge(_) => (),
                    Jump(label, max) | ConditionalJump(_, _, label, max) => {
                        let hit = match control {
                            ConditionalJump(p, invert, ..) => {
                                !p.is_empty()
                                    && (Regex::new(p)
                                        .map_err(invalid_regex)?
                                        .is_match(as_text(&data)?)
                                        != invert)
                            }
                            _ => true,
                        };
                        if hit
                            && !label.is_empty()
                            && let Some(i) = ops
                                .iter()
                                .position(|s| matches!(s.op.control(),Some(Label(n)) if n==label))
                        {
                            let count = jumps.entry(pc).or_insert(0);
                            if i > pc || *count < max {
                                next = i + 1;
                                *count += 1
                            }
                        }
                    }
                    Register(p, case, multi, dot) => {
                        let re = RegexBuilder::new(p)
                            .case_insensitive(case)
                            .multi_line(multi)
                            .dot_matches_new_line(dot)
                            .size_limit(2 << 20)
                            .build()
                            .map_err(invalid_regex)?;
                        if let Some(caps) = re.captures(as_text(&data)?) {
                            let mut total: usize = regs.iter().map(|v| v.len()).sum();
                            for cap in caps.iter().skip(1) {
                                let s = cap.map_or("", |v| v.as_str());
                                total = total.saturating_add(s.len());
                                if total > self.max {
                                    return Err(limit("output", self.max));
                                }
                                if regs.len() >= 1024 {
                                    return Err(limit("registers", 1024));
                                }
                                regs.push(Arc::from(s));
                            }
                        }
                    }
                    Fork(_, _, ignore) | Subsection(_, _, _, ignore) => {
                        let body = &ops[next..];
                        let end = end_of_branch(body);
                        next += end;
                        let body = &body[..end];
                        let mut out = vec![];
                        let max = self.max;
                        let mut branch = |part: &[u8], out: &mut Vec<u8>| -> Result<()> {
                            self.tick()?;
                            match self.block(body, part.to_vec(), text, regs.clone(), depth + 1) {
                                Ok((v, _)) => append(out, &v, max),
                                Err(e) if ignore && e["code"] == "INVALID_INPUT" => {
                                    append(out, part, max)
                                }
                                Err(e) => Err(e),
                            }
                        };
                        match control {
                            Fork(sep, join, _) => {
                                let sep = delimiter(sep);
                                let join = delimiter(join);
                                if sep.is_empty() {
                                    for (i, b) in data.chunks(1).enumerate() {
                                        if i > 0 {
                                            append(&mut out, join.as_bytes(), max)?
                                        }
                                        branch(b, &mut out)?
                                    }
                                } else {
                                    let mut pos = 0;
                                    for i in regex::bytes::Regex::new(&regex::escape(&sep))
                                        .map_err(invalid_regex)?
                                        .find_iter(&data)
                                    {
                                        branch(&data[pos..i.start()], &mut out)?;
                                        append(&mut out, join.as_bytes(), max)?;
                                        pos = i.end();
                                    }
                                    branch(&data[pos..], &mut out)?
                                }
                            }
                            Subsection(p, sensitive, global, _) => {
                                let mut pos = 0;
                                if !p.is_empty() {
                                    let re = RegexBuilder::new(p)
                                        .case_insensitive(!sensitive)
                                        .size_limit(2 << 20)
                                        .build()
                                        .map_err(invalid_regex)?;
                                    for caps in re.captures_iter(as_text(&data)?) {
                                        let Some(hit) = caps.get(usize::from(caps.len() > 1))
                                        else {
                                            continue;
                                        };
                                        append(&mut out, &data[pos..hit.start()], max)?;
                                        branch(&data[hit.range()], &mut out)?;
                                        pos = hit.end();
                                        if !global {
                                            break;
                                        }
                                    }
                                }
                                append(&mut out, &data[pos..], max)?
                            }
                            _ => unreachable!(),
                        }
                        text = std::str::from_utf8(&out).is_ok() && !body.is_empty();
                        return Ok(out);
                    }
                }
                if data.len() > self.max {
                    return Err(limit("output", self.max));
                }
                Ok(data)
            })();
            if let (Some(log), Some(start)) = (self.trace.as_deref_mut(), start) {
                log.push(TraceEntry {
                    elapsed_ns: start.elapsed().as_nanos().try_into().unwrap_or(u64::MAX),
                    step: step.index,
                    operation: entry.name,
                    input_bytes,
                    input_type: entry.input,
                    output_type: if text { Kind::String } else { Kind::Bytes },
                    output_bytes: result.as_ref().ok().map(Vec::len),
                    ok: result.is_ok(),
                    error_code: result
                        .as_ref()
                        .err()
                        .and_then(|e| e["code"].as_str())
                        .map(str::to_owned),
                });
            }
            data = result.map_err(|e| {
                if e.get("step").is_some() {
                    e
                } else {
                    at(e, step.index, entry.name)
                }
            })?;
            pc = next;
        }
        if data.len() > self.max {
            return Err(limit("output", self.max));
        }
        Ok((data, text))
    }
}
fn invalid_regex(e: regex::Error) -> Value {
    error("INVALID_ARGUMENT", e)
}
fn as_text(data: &[u8]) -> Result<&str> {
    std::str::from_utf8(data).map_err(|e| error("INVALID_INPUT", e))
}
