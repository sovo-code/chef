// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: JSON Query mit jaq (Jsonata-Ersatz)
 * -----------------------------------------------------------------------------
 */

use super::{Failure, Param};

/// Jsonata Query operation
struct Jsonata;

impl Jsonata {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        use jaq_core::load::{Arena, File, Loader};
        use jaq_core::{Compiler, Ctx, Vars, data, unwrap_valr};
        use jaq_json::{Val, read};

        let query = args.first().and_then(|a| a.as_str()).unwrap_or(".");
        let query = query.trim();
        // Only paths, array projections and a small set of non-recursive reductions.
        let allowed=regex::Regex::new(r"^(?:\.|(?:\.[A-Za-z_][A-Za-z_0-9]*|\[[0-9]{0,8}\])+|\.\[[0-9]{0,8}\])(?:\s*\|\s*(?:length|keys|type))?$").expect("static path grammar");
        if query.len() > 256 || !allowed.is_match(query) || query.matches('[').count() > 16 {
            return Err(Failure::InvalidInput(
                "Expected jaq path, e.g. .users[].name".into(),
            ));
        }
        let _: serde_json::Value =
            serde_json::from_slice(&input).map_err(|e| Failure::InvalidInput(e.to_string()))?;
        let input =
            read::parse_single(&input).map_err(|error| Failure::InvalidInput(error.to_string()))?;

        let definitions = jaq_core::defs()
            .chain(jaq_std::defs())
            .chain(jaq_json::defs());
        let functions = jaq_core::funs()
            .chain(jaq_std::funs())
            .chain(jaq_json::funs());
        let loader = Loader::new(definitions);
        let arena = Arena::default();
        let modules = loader
            .load(
                &arena,
                File {
                    code: query,
                    path: (),
                },
            )
            .map_err(|errors| Failure::InvalidArgument {
                name: "Query".into(),
                reason: format!("{errors:?}"),
            })?;
        let filter = Compiler::default()
            .with_funs(functions)
            .compile(modules)
            .map_err(|errors| Failure::InvalidArgument {
                name: "Query".into(),
                reason: format!("{errors:?}"),
            })?;
        let context = Ctx::<data::JustLut<Val>>::new(&filter.lut, Vars::new([]));
        let results: Result<Vec<_>, _> = filter
            .id
            .run((context, input))
            .take(10001)
            .map(unwrap_valr)
            .collect();
        let results = results.map_err(|error| Failure::ProcessingError(error.to_string()))?;

        if results.len() > 10000 {
            return Err(Failure::InvalidInput("Too many results".into()));
        }
        let output = match results.as_slice() {
            [] => "null".to_string(),
            [value] => value.to_string(),
            values => format!(
                "[{}]",
                values
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(",")
            ),
        };
        Ok(output.into_bytes())
    }
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    query: String,
}
impl Default for Params {
    fn default() -> Self {
        Self { query: ".".into() }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("jsonata_query", self, data, max, |input, args| {
            Jsonata.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("jsonata_query",4800,super::Bytes,super::Text).with_metadata(info!("analysis","Read JSON using bounded jaq paths, not full JSONata.",["互操作"],"{\"items\":[{\"name\":\"Ada\"},{\"name\":\"Linus\"}]}","text")).with_sample_args("{\"query\":\".items[].name\"}")}
