use crate::engine::{Result, error};
use schemars::{JsonSchema, generate::SchemaSettings};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::{collections::HashMap, sync::LazyLock};

pub trait Operation: Send + Sync {
    fn control(&self) -> Option<crate::engine::Control<'_>> {
        None
    }
    fn validate(&self) -> Result<()> {
        Ok(())
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>>;
}

#[derive(Clone, Copy, serde::Serialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Bytes,
    String,
}

#[derive(Clone, Copy)]
pub enum Arguments<'a> {
    Named(&'a str),
    Positional(&'a [Value]),
}

#[derive(Clone, Copy, serde::Serialize)]
pub struct Example {
    pub variable_output: bool,
    #[serde(serialize_with = "serialize_example_args")]
    pub args: &'static str,
    pub input: &'static str,
    pub encoding: &'static str,
}
#[derive(Clone, Copy)]
pub struct Metadata {
    pub category: &'static str,
    pub description: &'static str,
    pub tags: &'static [&'static str],
    pub example: Example,
}
pub struct Registration {
    pub metadata: Metadata,
    pub name: &'static str,
    order: u16,
    pub input: Kind,
    pub output: Kind,
    pub compile: fn(Arguments<'_>) -> Result<Box<dyn Operation>>,
    pub schema: fn() -> Value,
}
inventory::collect!(Registration);

fn compile<T: Operation + DeserializeOwned + 'static>(
    args: Arguments<'_>,
) -> Result<Box<dyn Operation>> {
    let op: T = match args {
        Arguments::Named(raw) => {
            if !raw.trim_start().starts_with('{') {
                return Err(error("INVALID_ARGUMENT", "--args expects a JSON object"));
            }
            serde_json::from_str(raw)
        }
        // Serde derives sequence decoding in struct declaration order.
        Arguments::Positional(values) => serde_json::from_value(Value::Array(values.to_vec())),
    }
    .map_err(|e| error("INVALID_ARGUMENT", e))?;
    op.validate()?;
    Ok(Box::new(op))
}

fn schema<T: JsonSchema>() -> Value {
    let settings = SchemaSettings::draft2020_12().with(|s| s.inline_subschemas = true);
    let mut value = json!(settings.into_generator().into_root_schema_for::<T>());
    if value["type"] == "object" && value.get("properties").is_none() {
        value["properties"] = json!({});
    }
    value
}

fn serialize_example_args<S: serde::Serializer>(
    raw: &&str,
    s: S,
) -> std::result::Result<S::Ok, S::Error> {
    use serde::Serialize;
    serde_json::from_str::<Value>(raw)
        .map_err(serde::ser::Error::custom)?
        .serialize(s)
}
impl Registration {
    pub const fn variable_output(mut self) -> Self {
        self.metadata.example.variable_output = true;
        self
    }
    pub const fn with_sample_args(mut self, args: &'static str) -> Self {
        self.metadata.example.args = args;
        self
    }
    pub const fn with_metadata(mut self, metadata: Metadata) -> Self {
        self.metadata = metadata;
        self
    }
    pub const fn new<T: Operation + DeserializeOwned + JsonSchema + 'static>(
        name: &'static str,
        order: u16,
        input: Kind,
        output: Kind,
    ) -> Self {
        Self {
            metadata: Metadata {
                category: "other",
                description: "",
                tags: &[],
                example: Example {
                    variable_output: false,
                    args: "{}",
                    input: "",
                    encoding: "text",
                },
            },
            name,
            order,
            input,
            output,
            compile: compile::<T>,
            schema: schema::<T>,
        }
    }
}

pub struct Registry {
    by_name: HashMap<&'static str, &'static Registration>,
    names: Vec<&'static str>,
}
impl Registry {
    pub fn build(entries: impl IntoIterator<Item = &'static Registration>) -> Result<Self> {
        let mut by_name = HashMap::new();
        for entry in entries {
            if entry.name.is_empty() || normalize(entry.name) != entry.name {
                return Err(error("INVALID_OPERATION", entry.name));
            }
            if by_name.insert(entry.name, entry).is_some() {
                return Err(error("DUPLICATE_OPERATION", entry.name));
            }
        }
        let mut names: Vec<_> = by_name.keys().copied().collect();
        names.sort_by_key(|&name| (by_name[name].order, name));
        Ok(Self { by_name, names })
    }
}
static REGISTRY: LazyLock<Result<Registry>> =
    LazyLock::new(|| Registry::build(inventory::iter::<Registration>));
pub(crate) const ALIASES: &[(&str, &str)] = &[
    ("has-160", "has_160"),
    (
        "pseudo-random_integer_generator",
        "pseudo_random_integer_generator",
    ),
    (
        "pseudo-random_number_generator",
        "pseudo_random_number_generator",
    ),
    ("parse_asn.1_hex_string", "parse_asn1_hex_string"),
    ("parse_x.509_certificate", "parse_x509_certificate"),
    ("parse_x.509_crl", "parse_x509_crl"),
    ("text-integer_conversion", "text_integer_conversion"),
    ("caret/m-decode", "caret_m_decode"),
    ("convert_co-ordinate_format", "convert_coordinate_format"),
    ("p-list_viewer", "p_list_viewer"),
    ("image_brightness_/_contrast", "image_brightness_contrast"),
    (
        "image_hue/saturation/lightness",
        "image_hue_saturation_lightness",
    ),
    ("adler-32_checksum", "adler32_checksum"),
    ("fletcher-8_checksum", "fletcher8_checksum"),
    ("fletcher-16_checksum", "fletcher16_checksum"),
    ("fletcher-32_checksum", "fletcher32_checksum"),
    ("fletcher-64_checksum", "fletcher64_checksum"),
    ("tcp/ip_checksum", "tcp_ip_checksum"),
    ("to_upper_case", "uppercase"),
    ("to_lower_case", "lowercase"),
    ("find_/_replace", "find_replace"),
    ("json_beautify", "json_format"),
];
pub fn normalize(name: &str) -> String {
    let key = name
        .split_whitespace()
        .collect::<Vec<_>>()
        .join("_")
        .to_ascii_lowercase();
    if let Some((_, target)) = ALIASES.iter().find(|(alias, _)| *alias == key) {
        target.to_string()
    } else {
        key
    }
}
pub fn names() -> Result<&'static [&'static str]> {
    Ok(&REGISTRY.as_ref().map_err(Clone::clone)?.names)
}
pub fn lookup(name: &str) -> Result<&'static Registration> {
    let name = normalize(name);
    if name.is_empty() {
        return Err(error("INVALID_ARGUMENT", "Empty operation"));
    }
    REGISTRY
        .as_ref()
        .map_err(Clone::clone)?
        .by_name
        .get(name.as_str())
        .copied()
        .ok_or_else(|| error("UNKNOWN_OPERATION", format!("Unknown operation {name}")))
}

pub fn categories() -> Result<Vec<(&'static str, usize)>> {
    let mut counts: Vec<(&str, usize)> = vec![];
    for &name in names()? {
        let cat = lookup(name)?.metadata.category;
        if let Some(pair) = counts.iter_mut().find(|pair| pair.0 == cat) {
            pair.1 += 1
        } else {
            counts.push((cat, 1))
        }
    }
    Ok(counts)
}

pub fn search(query: &str, category: Option<&str>) -> Result<Vec<&'static str>> {
    let query = normalize(query);
    let cat = category.map(normalize);
    let mut found = false;
    let mut matches = vec![];
    for &name in names()? {
        let meta = lookup(name)?.metadata;
        if cat.as_ref().is_some_and(|c| c != meta.category) {
            continue;
        }
        found = true;
        if name.contains(&query)
            || meta.tags.iter().any(|tag| tag.contains(&query))
            || normalize(meta.description).contains(&query)
            || meta.category == query
        {
            matches.push(name)
        }
    }
    if !found {
        return Err(error(
            "UNKNOWN_CATEGORY",
            format!(
                "Unknown category '{}'. Run chef categories.",
                category.unwrap_or_default()
            ),
        ));
    }
    Ok(matches)
}
