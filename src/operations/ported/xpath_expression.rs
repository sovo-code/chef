// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the XPath expression operation.
 * -----------------------------------------------------------------------------
 */

use super::{Failure, Param};

/// XPath expression operation
///
/// Extract information from an XML document with an XPath query.
struct XPathExpression;

impl XPathExpression {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let input = std::str::from_utf8(&input)
            .map_err(|error| Failure::InvalidInput(error.to_string()))?;
        let expression = args.first().and_then(Param::as_str).unwrap_or("");
        if expression.trim().is_empty() {
            return Err(Failure::InvalidArgument {
                name: "XPath".to_string(),
                reason: "must not be empty".to_string(),
            });
        }
        let delimiter = args
            .get(1)
            .and_then(Param::as_str)
            .unwrap_or("\\n")
            .replace("\\n", "\n")
            .replace("\\r", "\r")
            .replace("\\t", "\t");
        let package = sxd_document::parser::parse(input)
            .map_err(|error| Failure::InvalidInput(error.to_string()))?;
        let factory = sxd_xpath::Factory::new();
        let xpath = factory
            .build(expression)
            .map_err(|error| Failure::InvalidArgument {
                name: "XPath".to_string(),
                reason: error.to_string(),
            })?
            .ok_or_else(|| Failure::InvalidArgument {
                name: "XPath".to_string(),
                reason: "empty expression".to_string(),
            })?;
        let context = sxd_xpath::Context::new();
        let value = xpath
            .evaluate(&context, package.as_document().root())
            .map_err(|error| Failure::ProcessingError(error.to_string()))?;
        let output = match value {
            sxd_xpath::Value::Nodeset(nodes) => nodes
                .document_order()
                .iter()
                .map(|node| node.string_value())
                .collect::<Vec<_>>()
                .join(&delimiter),
            value => value.string(),
        };
        Ok(output.into_bytes())
    }
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    xpath: String,
    result_delimiter: String,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            xpath: "string(/*)".into(),
            result_delimiter: "\\n".into(),
        }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("xpath_expression", self, data, max, |input, args| {
            XPathExpression.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("xpath_expression",3460,super::Text,super::Text).with_metadata(info!("format","Extract information from an XML document with an XPath query",["格式"],"<a>Hi</a>","text"))}
