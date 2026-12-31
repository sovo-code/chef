use super::*;
use crate::engine::Control;
fn compile_pattern(p: &str) -> Result<regex::Regex> {
    regex::RegexBuilder::new(p)
        .size_limit(2 << 20)
        .build()
        .map_err(arg)
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Fork {
    split_delimiter: String,
    merge_delimiter: String,
    ignore_errors: bool,
}
impl Default for Fork {
    fn default() -> Self {
        Self {
            split_delimiter: "\\n".into(),
            merge_delimiter: "\\n".into(),
            ignore_errors: false,
        }
    }
}
inventory::submit! {Registration::new::<Fork>("fork",810,Bytes,Bytes).with_metadata(info!("flow","Run a subrecipe on each delimited segment.",["流程"],"abc","text"))}
impl Operation for Fork {
    fn control(&self) -> Option<Control<'_>> {
        Some(Control::Fork(
            &self.split_delimiter,
            &self.merge_delimiter,
            self.ignore_errors,
        ))
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        output(data, max)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Subsection {
    section: String,
    case_sensitive: bool,
    global: bool,
    ignore_errors: bool,
}
impl Default for Subsection {
    fn default() -> Self {
        Self {
            section: String::new(),
            case_sensitive: true,
            global: true,
            ignore_errors: false,
        }
    }
}
inventory::submit! {Registration::new::<Subsection>("subsection",820,Bytes,Bytes).with_metadata(info!("flow","Transform regex matches or the first capture group.",["流程"],"abc","text"))}
impl Operation for Subsection {
    fn validate(&self) -> Result<()> {
        compile_pattern(&self.section).map(drop)
    }
    fn control(&self) -> Option<Control<'_>> {
        Some(Control::Subsection(
            &self.section,
            self.case_sensitive,
            self.global,
            self.ignore_errors,
        ))
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        output(data, max)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Merge {
    merge_all: bool,
}
impl Default for Merge {
    fn default() -> Self {
        Self { merge_all: true }
    }
}
inventory::submit! {Registration::new::<Merge>("merge",830,Bytes,Bytes).with_metadata(info!("flow","End one or all nested branches.",["流程"],"abc","text"))}
impl Operation for Merge {
    fn control(&self) -> Option<Control<'_>> {
        Some(Control::Merge(self.merge_all))
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        output(data, max)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Register {
    extractor: String,
    ignore_case: bool,
    multiline: bool,
    dot_all: bool,
}
impl Default for Register {
    fn default() -> Self {
        Self {
            extractor: r"([\s\S]*)".into(),
            ignore_case: true,
            multiline: false,
            dot_all: false,
        }
    }
}
inventory::submit! {Registration::new::<Register>("register",840,Bytes,Bytes).with_metadata(info!("flow","Capture strings for $R0 and subsequent arguments.",["流程"],"abc","text"))}
impl Operation for Register {
    fn validate(&self) -> Result<()> {
        compile_pattern(&self.extractor).map(drop)
    }
    fn control(&self) -> Option<Control<'_>> {
        Some(Control::Register(
            &self.extractor,
            self.ignore_case,
            self.multiline,
            self.dot_all,
        ))
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        output(data, max)
    }
}
#[derive(Default, Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Label {
    name: String,
}

inventory::submit! {Registration::new::<Label>("label",850,Bytes,Bytes).with_metadata(info!("flow","Mark a jump target.",["流程"],"abc","text"))}
impl Operation for Label {
    fn control(&self) -> Option<Control<'_>> {
        Some(Control::Label(&self.name))
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        output(data, max)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Jump {
    label: String,
    max_jumps: usize,
}
impl Default for Jump {
    fn default() -> Self {
        Self {
            label: String::new(),
            max_jumps: 10,
        }
    }
}
inventory::submit! {Registration::new::<Jump>("jump",860,Bytes,Bytes).with_metadata(info!("flow","Resume after a label, with a backward jump budget.",["流程"],"abc","text"))}
impl Operation for Jump {
    fn control(&self) -> Option<Control<'_>> {
        Some(Control::Jump(&self.label, self.max_jumps))
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        output(data, max)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct ConditionalJump {
    pattern: String,
    invert: bool,
    label: String,
    max_jumps: usize,
}
impl Default for ConditionalJump {
    fn default() -> Self {
        Self {
            pattern: String::new(),
            invert: false,
            label: String::new(),
            max_jumps: 10,
        }
    }
}
inventory::submit! {Registration::new::<ConditionalJump>("conditional_jump",870,Bytes,Bytes).with_metadata(info!("flow","Jump if a regular expression matches.",["流程"],"abc","text"))}
impl Operation for ConditionalJump {
    fn validate(&self) -> Result<()> {
        compile_pattern(&self.pattern).map(drop)
    }
    fn control(&self) -> Option<Control<'_>> {
        Some(Control::ConditionalJump(
            &self.pattern,
            self.invert,
            &self.label,
            self.max_jumps,
        ))
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        output(data, max)
    }
}
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct Return {}
inventory::submit! {Registration::new::<Return>("return",880,Bytes,Bytes).with_metadata(info!("flow","Stop the current recipe or branch.",["流程"],"abc","text"))}
impl Operation for Return {
    fn control(&self) -> Option<Control<'_>> {
        Some(Control::Return)
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        output(data, max)
    }
}
#[derive(Default, Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Comment {
    text: String,
}

inventory::submit! {Registration::new::<Comment>("comment",890,Bytes,Bytes).with_metadata(info!("flow","Annotate a recipe without changing its input.",["流程"],"abc","text"))}
impl Operation for Comment {
    fn control(&self) -> Option<Control<'_>> {
        Some(Control::Comment)
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        output(data, max)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Magic {
    #[schemars(range(max = 10))]
    depth: usize,
}
impl Default for Magic {
    fn default() -> Self {
        Self { depth: 3 }
    }
}
inventory::submit! {Registration::new::<Magic>("magic",900,Text,Text).with_metadata(info!("flow","Try a bounded chain of text decoding steps.",["自动解码"],"4869","text"))}
impl Operation for Magic {
    fn validate(&self) -> Result<()> {
        if self.depth <= 10 {
            Ok(())
        } else {
            Err(arg("Depth exceeds 10"))
        }
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        magic(data, max, self)
    }
}

fn magic(mut d: Vec<u8>, m: usize, a: &Magic) -> Result<Vec<u8>> {
    for _ in 0..a.depth {
        let s = utf8(&d)?.trim();
        let next = if s.len() >= 4
            && s.len().is_multiple_of(2)
            && s.bytes().all(|b| b.is_ascii_hexdigit())
        {
            hex::decode(s).ok()
        } else if s.len() >= 4
            && s.len().is_multiple_of(4)
            && s.bytes()
                .any(|b| !b.is_ascii_alphabetic() || b.is_ascii_uppercase())
        {
            STANDARD.decode(s).ok()
        } else {
            None
        };
        let Some(v) = next else { break };
        if !std::str::from_utf8(&v)
            .is_ok_and(|s| s.chars().all(|c| !c.is_control() || c.is_whitespace()))
        {
            break;
        }
        d = v;
    }
    output(d, m)
}
