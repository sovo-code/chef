// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the File Tree operation.
 * -----------------------------------------------------------------------------
 */

use itertools::Itertools;

use super::{Failure, Param};

/// File Tree operation
struct FileTree;

impl FileTree {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let input_str = String::from_utf8_lossy(&input);
        let file_delim = args.first().and_then(|v| v.as_str()).unwrap_or("/");
        let entry_delim_name = args.get(1).and_then(|v| v.as_str()).unwrap_or("Line feed");

        let entry_delim = match entry_delim_name {
            "Line feed" | "\\n" | "\n" => "\n",
            "CRLF" | "\\r\\n" | "\r\n" => "\r\n",
            "Space" | " " => " ",
            "Comma" | "," => ",",
            "Semi-colon" | ";" => ";",
            "Colon" | ":" => ":",
            "Nothing (separate chars)" | "" => "",
            _ => "\n",
        };

        let arrow = "|---";
        let pipe = "|   ";

        let mut completed_list = std::collections::HashSet::new();
        let mut print_list = Vec::new();

        let file_paths: Vec<&str> = if entry_delim.is_empty() {
            input_str
                .split("")
                .filter(|s| !s.is_empty())
                .unique()
                .sorted()
                .collect()
        } else {
            input_str.split(entry_delim).unique().sorted().collect()
        };

        for path_str in file_paths {
            if path_str.is_empty() {
                continue;
            }
            let mut components: Vec<&str> = path_str.split(file_delim).collect();
            if components.first() == Some(&"") {
                components.remove(0);
            }

            for j in 0..components.len() {
                let key = components[0..=j].join("/");
                if !completed_list.contains(&key) {
                    let print_line = if j == 0 {
                        components[j].to_string()
                    } else {
                        format!("{}{}{}", pipe.repeat(j - 1), arrow, components[j])
                    };
                    completed_list.insert(key);
                    print_list.push(print_line);
                }
            }
        }

        Ok(print_list.join("\n").into_bytes())
    }
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    file_path_delimiter: String,
    delimiter: String,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            file_path_delimiter: "/".into(),
            delimiter: "Line feed".into(),
        }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("file_tree", self, data, max, |input, args| {
            FileTree.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("file_tree",3080,super::Text,super::Text).with_metadata(info!("text","Creates a file tree from a list of file paths (similar to the tree command in Linux)",["文本"],"src/lib.rs\nsrc/main.rs","text"))}
