// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Template operation.
 * -----------------------------------------------------------------------------
 */

use serde_json::Value;

use super::{Failure, Param};

/// Template operation
struct Template;

impl Template {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let template_str = args.first().and_then(|v| v.as_str()).unwrap_or("");

        let json_input: Value = serde_json::from_slice(&input)
            .map_err(|e| Failure::InvalidInput(format!("Invalid JSON input: {}", e)))?;

        // Note: CyberChef uses Handlebars. Since it's not available as a dependency,
        // we implement a basic {{variable}} substitution.
        let result = render_template(template_str, &json_input);

        Ok(result.into_bytes())
    }
}

fn render_template(template: &str, data: &Value) -> String {
    let mut result = String::new();
    let mut current = template;

    while let Some(start_index) = current.find("{{") {
        result.push_str(&current[..start_index]);
        let remaining = &current[start_index + 2..];

        if let Some(end_index) = remaining.find("}}") {
            let key = remaining[..end_index].trim();

            // Basic support for nested keys via dot notation
            let mut val = data;
            for part in key.split('.') {
                val = &val[part];
            }

            match val {
                Value::String(s) => result.push_str(s),
                Value::Number(n) => result.push_str(&n.to_string()),
                Value::Bool(b) => result.push_str(&b.to_string()),
                Value::Null => {}
                _ => result.push_str(&val.to_string()),
            }

            current = &remaining[end_index + 2..];
        } else {
            result.push_str("{{");
            current = remaining;
        }
    }
    result.push_str(current);
    result
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    template_definition_handlebars: String,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            template_definition_handlebars: "{{name}}".into(),
        }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("template", self, data, max, |input, args| {
            Template.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("template",3470,super::Text,super::Text).with_metadata(info!("format","Fill dotted {{field}} placeholders from a JSON object.",["格式"],"{\"name\":\"Chef\"}","text"))}
