//! Map CLI selectors to registered operations. Recipe names remain stable.
use super::*;
use clap::{Arg, ArgAction, ArgMatches, Command};
type Parsed<T> = clap::error::Result<T>;
const SHORTCUTS: &[&str] = &[
    "sha256",
    "sha384",
    "sha512",
    "sha3_256",
    "to_hex",
    "from_hex",
    "to_base64",
    "from_base64",
    "gzip",
    "gunzip",
    "uppercase",
    "lowercase",
    "json_format",
    "json_minify",
];
const GROUPS: &[(&str, &str, &str)] = &[
    ("encode", "format", "Encode bytes or text"),
    ("decode", "format", "Decode encoded data"),
    ("hash", "algorithm", "Compute a digest"),
    ("generate", "type", "Generate local sample values"),
    (
        "crypto",
        "action",
        "Transform local bytes with explicit keys or parameters",
    ),
    ("compress", "format", "Compress bytes"),
    ("decompress", "format", "Decompress bytes"),
    (
        "convert",
        "action",
        "Convert structured data, units or binary values",
    ),
    ("text", "action", "Transform text"),
    (
        "code",
        "action",
        "Format source code or disassemble local hex",
    ),
    ("chart", "type", "Generate chart source"),
    ("image", "action", "Transform local raster images"),
    ("analyze", "type", "Analyze data"),
    ("extract", "type", "Extract matching values"),
    ("time", "action", "Convert timestamps"),
];
fn usage(msg: impl std::fmt::Display) -> clap::Error {
    clap::Error::raw(ErrorKind::InvalidValue, msg.to_string())
}
fn route(op: &registry::Registration) -> (&'static str, &'static str) {
    let n = op.name;
    match op.metadata.category {
        "hash" => ("hash", n),
        "generate" => ("generate", n.strip_prefix("generate_").unwrap_or(n)),
        "crypto" => ("crypto", n),
        "text" => ("text", n),
        "code" => ("code", n),
        "chart" => ("chart", n.strip_suffix("_chart").unwrap_or(n)),
        "image" => (
            "image",
            match n {
                "extract_rgba" => "rgba",
                "convert_image_format" => "format",
                _ => n
                    .strip_prefix("image_")
                    .or_else(|| n.strip_suffix("_image"))
                    .unwrap_or(n),
            },
        ),
        "encoding" if n == "encode_netbios_name" => ("encode", "netbios_name"),
        "encoding" if n == "decode_netbios_name" => ("decode", "netbios_name"),
        "analysis" | "network" => ("analyze", n),
        "units" => ("convert", n.strip_prefix("convert_").unwrap_or(n)),
        "datetime" => ("time", n),
        "extract" => (
            "extract",
            match n {
                "extract_email_addresses" => "email",
                "extract_ip_addresses" => "ip",
                "extract_mac_addresses" => "mac",
                "extract_urls" => "url",
                _ => n.strip_prefix("extract_").unwrap_or(n),
            },
        ),
        "encoding" | "numbers" => {
            if n == "encode_text" {
                return ("encode", "text");
            }
            if n == "decode_text" {
                return ("decode", "text");
            }
            if let Some(key) = n.strip_prefix("to_").or_else(|| n.strip_suffix("_encode")) {
                ("encode", key)
            } else if let Some(key) = n
                .strip_prefix("from_")
                .or_else(|| n.strip_suffix("_decode"))
            {
                ("decode", key)
            } else if let Some(key) = n.strip_prefix("unescape_") {
                ("decode", key)
            } else if let Some(key) = n.strip_prefix("escape_") {
                ("encode", key)
            } else {
                ("convert", n)
            }
        }
        "compression" => match n {
            "zip" | "tar" => ("compress", n),
            "unzip" => ("decompress", "zip"),
            "untar" => ("decompress", "tar"),
            "gzip" => ("compress", "gzip"),
            "gunzip" => ("decompress", "gzip"),
            "zlib_deflate" => ("compress", "zlib"),
            "zlib_inflate" => ("decompress", "zlib"),
            "raw_deflate" => ("compress", "raw"),
            "raw_inflate" => ("decompress", "raw"),
            _ if n.ends_with("_compress") => ("compress", n.trim_end_matches("_compress")),
            _ if n.ends_with("_decompress") => ("decompress", n.trim_end_matches("_decompress")),
            _ => ("run", n),
        },
        "flow" => ("run", n),
        _ => ("convert", n),
    }
}
fn pair(n: &str) -> Option<(&str, &str)> {
    match n {
        "pem_to_jwk" => Some(("pem", "jwk")),
        "jwk_to_pem" => Some(("jwk", "pem")),
        "to_messagepack" => Some(("json", "messagepack")),
        "from_messagepack" => Some(("messagepack", "json")),
        "cbor_encode" => Some(("json", "cbor")),
        "cbor_decode" => Some(("cbor", "json")),
        _ => n
            .split_once("_to_")
            .filter(|(a, b)| *a == "json" || *b == "json"),
    }
}
pub(super) fn hint(op: &registry::Registration) -> String {
    if let Some((a, b)) = pair(op.name) {
        return format!("chef convert --from {a} --to {b}");
    }
    let (group, key) = route(op);
    let flag = GROUPS.iter().find(|g| g.0 == group).map_or("op", |g| g.1);
    format!("chef {group} --{flag} {key}")
}
fn choice(key: &'static str, values: Vec<&'static str>) -> Arg {
    Arg::new(key)
        .long(key)
        .ignore_case(true)
        .value_parser(clap::builder::PossibleValuesParser::new(values))
}
fn groups(root: Command, entries: &[&registry::Registration]) -> Command {
    let mut root = root;
    for &(group, flag, about) in GROUPS {
        let choices = entries
            .iter()
            .map(|e| route(e))
            .filter_map(|(g, k)| (group == g).then_some(k))
            .collect();
        let mut cmd = Direct::augment_args(Command::new(group).about(about));
        let mut selector = choice(flag, choices);
        if group == "convert" {
            let mut formats: Vec<_> = entries
                .iter()
                .filter_map(|o| pair(o.name))
                .flat_map(|(a, b)| [a, b])
                .collect();
            formats.sort_unstable();
            formats.dedup();
            cmd = cmd
                .arg(choice("from", formats.clone()).requires("to"))
                .arg(choice("to", formats).requires("from"));
            selector = selector
                .required_unless_present("from")
                .conflicts_with_all(["from", "to"]);
        } else {
            selector = selector.required(true)
        }
        if group == "hash" {
            cmd = cmd.arg(
                Arg::new("uppercase")
                    .long("uppercase")
                    .action(ArgAction::SetTrue)
                    .conflicts_with("args"),
            )
        }
        root = root.subcommand(cmd.arg(selector));
    }
    root
}
fn selected(
    group: &str,
    flag: &str,
    m: &ArgMatches,
    entries: &[&registry::Registration],
) -> Parsed<Cmd> {
    let direct = Direct::from_arg_matches(m)?;
    if let Some(key) = m.get_one::<String>(flag) {
        let entry = entries
            .iter()
            .find(|e| {
                let (g, k) = route(e);
                g == group && k.eq_ignore_ascii_case(key)
            })
            .ok_or_else(|| usage("Unknown operation selector"))?;
        let args = if group == "hash" && m.get_flag("uppercase") {
            Some(r#"{"uppercase":true}"#.into())
        } else {
            direct.args
        };
        return Ok(Cmd::Run {
            op: None,
            name: Some(entry.name.into()),
            text: direct.text,
            args,
        });
    }
    let from = m.get_one::<String>("from").unwrap().to_ascii_lowercase();
    let to = m.get_one::<String>("to").unwrap().to_ascii_lowercase();
    if from == to {
        return Err(usage("Choose different formats"));
    }
    let find = |a: &str, b: &str| {
        entries
            .iter()
            .find(|e| pair(e.name) == Some((a, b)))
            .map(|e| e.name)
            .ok_or_else(|| usage(format!("Unsupported conversion {a} to {b}")))
    };
    let pipeline = if let Ok(name) = find(&from, &to) {
        name.to_owned()
    } else {
        format!("{}|{}", find(&from, "json")?, find("json", &to)?)
    };
    Ok(Cmd::Pipe {
        pipeline,
        text: direct.text,
        args: direct.args,
    })
}
const DISCOVERY: &[&str] = &[
    "list",
    "search",
    "describe",
    "schema",
    "example",
    "categories",
];
pub(super) fn parse_cli() -> Parsed<(Cli, Cmd)> {
    let entries = registry::names()
        .map_err(usage)?
        .iter()
        .map(|n| registry::lookup(n).map_err(usage))
        .collect::<Parsed<Vec<_>>>()?;
    let base = Cmd::augment_subcommands(Cli::command()).subcommand_required(true);
    let mut ops = Command::new("ops")
        .about("Discover operations, examples and parameter schemas")
        .subcommand_required(true);
    let mut recipes = Command::new("recipe")
        .about("Run or check a recipe")
        .subcommand_required(true)
        .subcommand(Command::new("schema").about("Show the recipe schema"));
    for sub in base.get_subcommands() {
        let n = sub.get_name();
        if DISCOVERY.contains(&n) {
            ops = ops.subcommand(sub.clone())
        }
        if matches!(n, "validate" | "audit" | "bake") {
            recipes = recipes.subcommand(if n == "bake" {
                sub.clone().name("run")
            } else {
                sub.clone()
            });
        }
    }
    let mut root = groups(
        base.mut_subcommands(|s| {
            if DISCOVERY.contains(&s.get_name())
                || matches!(
                    s.get_name(),
                    "validate" | "audit" | "bake" | "hex" | "base64"
                )
            {
                s.hide(true)
            } else {
                s
            }
        }),
        &entries,
    )
    .subcommand(ops)
    .subcommand(recipes);
    for &name in SHORTCUTS {
        let entry = registry::lookup(name).map_err(usage)?;
        root = root.subcommand(Direct::augment_args(
            Command::new(name)
                .about(entry.metadata.description)
                .hide(true),
        ));
    }
    let matches = root.try_get_matches()?;
    let cli = Cli::from_arg_matches(&matches)?;
    let (name, args) = matches.subcommand().unwrap();
    let command = match name {
        "ops" => Cmd::from_arg_matches(args)?,
        "recipe" => match args.subcommand() {
            Some(("schema", _)) => Cmd::Schema {
                name: "recipe".into(),
            },
            Some(("run", sub)) => Cmd::Bake {
                recipe: sub.get_one::<PathBuf>("recipe").unwrap().clone(),
            },
            _ => Cmd::from_arg_matches(args)?,
        },
        n if SHORTCUTS.contains(&n) => {
            let d = Direct::from_arg_matches(args)?;
            Cmd::Run {
                op: None,
                name: Some(n.to_owned()),
                text: d.text,
                args: d.args,
            }
        }
        n => {
            if let Some((_, flag, _)) = GROUPS.iter().find(|g| g.0 == n) {
                selected(n, flag, args, &entries)?
            } else {
                Cmd::from_arg_matches(&matches)?
            }
        }
    };
    Ok((cli, command))
}
