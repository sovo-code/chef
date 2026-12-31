// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the SQL Beautify operation.
 * -----------------------------------------------------------------------------
 */

use std::collections::HashMap;

use regex::{Captures, Regex};
use sqlformat::{FormatOptions, Indent, QueryParams, format};

use super::{Failure, Param};

/// SQL Beautify operation
struct SQLBeautify;

impl SQLBeautify {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let input_str = String::from_utf8_lossy(&input);
        if input_str.trim().is_empty() {
            return Ok(Vec::new());
        }

        let indent_arg = args.first().and_then(|v| v.as_str()).unwrap_or("\\t");
        let indent_str = match indent_arg {
            "\\t" => "\t",
            "\\n" => "\n",
            "\\r" => "\r",
            _ => indent_arg,
        };

        // Extract and replace bind variables like :Bind1 with __BIND_0__
        let bind_regex = Regex::new(r":\w+").unwrap();
        let mut bind_map = HashMap::new();
        let mut bind_counter = 0;

        let placeholder_input = bind_regex
            .replace_all(&input_str, |caps: &Captures| {
                let placeholder = format!("__BIND_{}__", bind_counter);
                bind_map.insert(placeholder.clone(), caps[0].to_string());
                bind_counter += 1;
                placeholder
            })
            .to_string();

        let options = FormatOptions {
            indent: if indent_str == "\t" {
                Indent::Tabs
            } else {
                Indent::Spaces(indent_str.len() as u8)
            },
            uppercase: None,
            lines_between_queries: 1,
            ..Default::default()
        };

        let mut formatted = format(&placeholder_input, &QueryParams::None, &options);

        // Replace placeholders back with original bind variables
        let placeholder_regex = Regex::new(r"__BIND_\d+__").unwrap();
        formatted = placeholder_regex
            .replace_all(&formatted, |caps: &Captures| {
                bind_map
                    .get(&caps[0])
                    .cloned()
                    .unwrap_or_else(|| caps[0].to_string())
            })
            .to_string();

        Ok(formatted.into_bytes())
    }
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    indent_string: String,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            indent_string: "\\t".into(),
        }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("sql_beautify", self, data, max, |input, args| {
            SQLBeautify.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("sql_beautify",3360,super::Text,super::Text).with_metadata(info!("code","Indents and prettifies Structured Query Language (SQL) code.",["代码"],"SELECT a FROM t WHERE b=1","text"))}
