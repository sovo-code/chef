use base64::{Engine, engine::general_purpose::STANDARD};
use chef::{engine, registry};
use clap::{Args, CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum, error::ErrorKind};
use engine::{Result, Step, error};
use registry::Arguments;
use serde_json::{Value, json};
use std::{
    fs,
    io::{self, Read, Write},
    path::PathBuf,
    process::ExitCode,
};

#[derive(Parser)]
#[command(
    version,
    about = "Transform bytes from TEXT, -i FILE or stdin",
    after_help = "Use chef ops list to discover operations. Shortcuts include sha256, to_hex, from_base64 and gzip.\nchef sha256 abc --json\nchef pipe \"from_base64 | to_hex\" -i data.txt"
)]
struct Cli {
    /// Report per-step timing and sizes to stderr or in the JSON response
    #[arg(long, global = true)]
    trace: bool,
    /// Maximum input bytes
    #[arg(long,global=true,default_value_t=engine::DEFAULT_BYTES)]
    max_input: usize,
    /// Maximum bytes produced by any single step
    #[arg(long,global=true,default_value_t=engine::DEFAULT_BYTES)]
    max_output: usize,
    #[arg(long,global=true,default_value_t=engine::DEFAULT_STEPS)]
    max_steps: usize,
    #[arg(long, global = true)]
    json: bool,
    #[arg(short, long, global = true)]
    input: Option<PathBuf>,
    #[arg(short, long, global = true)]
    output: Option<PathBuf>,
}
#[derive(Args)]
struct Direct {
    #[arg(allow_negative_numbers = true)]
    text: Option<String>,
    /// Named parameters as a JSON object
    #[arg(long)]
    args: Option<String>,
}
mod routes;
use routes::parse_cli;
#[derive(Clone, Copy, ValueEnum)]
enum Action {
    Encode,
    Decode,
}
#[derive(Subcommand)]
enum Cmd {
    /// Open the interactive recipe editor. Ctrl+S saves and Ctrl+O exports to a new file.
    Tui {
        #[arg(short, long)]
        recipe: Option<PathBuf>,
        #[arg(long)]
        save_recipe: Option<PathBuf>,
    },
    Base64 {
        action: Action,
        text: Option<String>,
    },
    Hex {
        action: Action,
        text: Option<String>,
    },
    /// Run a registered operation with --op NAME or positional NAME
    Run {
        #[arg(long)]
        op: Option<String>,
        #[arg(required_unless_present = "op", allow_negative_numbers = true)]
        name: Option<String>,
        #[arg(allow_negative_numbers = true)]
        text: Option<String>,
        /// Named parameters as a JSON object
        #[arg(long)]
        args: Option<String>,
    },
    /// Print the JSON Schema for "recipe" or an operation's named parameters
    Schema {
        name: String,
    },
    /// Chain operation names separated by |
    Pipe {
        pipeline: String,
        #[arg(allow_negative_numbers = true)]
        text: Option<String>,
        /// Named arguments for the final operation
        #[arg(long)]
        args: Option<String>,
    },
    /// Execute a JSON recipe
    Bake {
        recipe: PathBuf,
    },
    /// Check a recipe without reading input or running operations
    Validate {
        recipe: PathBuf,
    },
    /// Report all incompatible recipe steps without executing them
    Audit {
        recipe: PathBuf,
    },
    /// List available categories with counts
    Categories,
    /// List registered operations
    List {
        #[arg(long)]
        category: Option<String>,
    },
    /// Run a built-in sample and show its input and output
    Example {
        name: String,
    },
    /// Search names, descriptions, categories and tags
    Search {
        query: String,
        #[arg(long)]
        category: Option<String>,
    },
    Describe {
        name: String,
    },
}
fn io_error(e: io::Error) -> Value {
    error("IO", e)
}
fn emit(data: &[u8]) -> Result<()> {
    io::stdout().lock().write_all(data).map_err(io_error)
}
fn read_limited(reader: impl Read, max: usize, resource: &str) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    reader
        .take((max as u64).saturating_add(1))
        .read_to_end(&mut data)
        .map_err(io_error)?;
    if data.len() > max {
        return Err(engine::limit(resource, max));
    }
    Ok(data)
}
fn run(cli: Cli, command: Cmd, mut trace: Option<&mut Vec<engine::TraceEntry>>) -> Result<()> {
    let single = |name| {
        vec![Step {
            disabled: false,
            name,
            args: Arguments::Positional(&[]),
        }]
    };
    let recipe;
    let (steps, text) = match &command {
        Cmd::Tui {
            recipe,
            save_recipe,
        } => return tui::start(&cli, recipe, save_recipe.clone()),
        Cmd::Categories => {
            let cats = registry::categories()?;
            if cli.json {
                let items: Vec<_> = cats
                    .iter()
                    .map(|(n, c)| json!({"name":n,"count":c}))
                    .collect();
                return emit(json!({"ok":true,"categories":items}).to_string().as_bytes());
            }
            for (name, count) in cats {
                emit(format!("{name:16}{count}\n").as_bytes())?
            }
            return Ok(());
        }
        Cmd::Example { name } => {
            if cli.input.is_some() || cli.output.is_some() {
                return Err(error("USAGE", "Examples use built-in data and stdout"));
            }
            let entry = registry::lookup(name)?;
            let example = entry.metadata.example;
            let data = if example.encoding == "hex" {
                hex::decode(example.input).map_err(|e| error("INVALID_INPUT", e))?
            } else {
                example.input.as_bytes().to_vec()
            };
            if data.len() > cli.max_input {
                return Err(engine::limit("input", cli.max_input));
            }
            let plan = engine::Plan::compile(
                &[Step {
                    disabled: false,
                    name: entry.name,
                    args: Arguments::Named(example.args),
                }],
                cli.max_steps,
            )?;
            let (out, text) = plan.execute_traced(data, cli.max_output, trace.as_deref_mut())?;
            let output = render_output(&out, text)?;
            if cli.json {
                let mut v = json!({"ok":true,"name":entry.name,"example":example,"output":output});
                if let Some(log) = trace {
                    v["trace"] = json!(log)
                }
                return emit(v.to_string().as_bytes());
            }
            let command = if example.args != "{}" {
                format!("chef ops example {} --json", entry.name)
            } else if example.encoding == "hex" {
                format!(
                    "echo {} | chef pipe 'from_hex | {}' --json",
                    example.input, entry.name
                )
            } else {
                format!("chef run {} '{}' --json", entry.name, example.input)
            };
            return emit(
                format!(
                    "{}\n{}\nInput ({})  {}\nOutput ({})  {}\n",
                    entry.metadata.description,
                    command,
                    example.encoding,
                    example.input,
                    if text { "text" } else { "base64" },
                    output["data"].as_str().unwrap_or_default()
                )
                .as_bytes(),
            );
        }
        Cmd::List { category } | Cmd::Search { category, .. } => {
            let query = if let Cmd::Search { query, .. } = &command {
                query.as_str()
            } else {
                ""
            };
            let ops = registry::search(query, category.as_deref())?;
            return if cli.json {
                emit(json!({"ok":true,"operations":ops}).to_string().as_bytes())
            } else {
                for name in ops {
                    let meta = registry::lookup(name)?.metadata;
                    emit(
                        format!("{name:18} {:13} {}\n", meta.category, meta.description).as_bytes(),
                    )?;
                }
                Ok(())
            };
        }
        Cmd::Schema { name } => {
            let (name, schema) = if registry::normalize(name) == "recipe" {
                ("recipe", engine::recipe_schema(cli.max_steps)?)
            } else {
                let entry = registry::lookup(name)?;
                (entry.name, (entry.schema)())
            };
            return if cli.json {
                emit(
                    json!({"ok":true,"name":name,"schema":schema})
                        .to_string()
                        .as_bytes(),
                )
            } else {
                emit(format!("{schema:#}\n").as_bytes())
            };
        }
        Cmd::Describe { name } => {
            let mut desc = engine::describe(name)?;
            desc["cli"] = json!(routes::hint(registry::lookup(name)?));
            return if cli.json {
                emit(desc.to_string().as_bytes())
            } else {
                let name = desc["name"].as_str().unwrap_or_default();
                let field = |key: &str| desc[key].as_str().unwrap_or_default();
                let mut help = format!(
                    "{name}  {} -> {}  /  {}\n{}\n",
                    field("input"),
                    field("output"),
                    field("category"),
                    field("description")
                );
                if let Some(args) = desc["args"].as_object() {
                    for (i, (key, schema)) in args.iter().enumerate() {
                        let kind = schema["type"].as_str().unwrap_or_default();
                        let default = schema
                            .get("default")
                            .map_or("required".into(), |v| format!("default {v}"));
                        help.push_str(&format!("  {}. {key}  {kind}  {default}", i + 1));
                        if let Some(options) = schema.get("enum").or_else(|| schema.get("const")) {
                            help.push_str(&format!("  allowed {options}"))
                        }
                        help.push('\n')
                    }
                }
                help.push_str(&format!("{}\n", field("cli")));
                help.push_str(&format!("Try  chef example {name}\n"));
                emit(help.as_bytes())
            };
        }
        Cmd::Base64 { action, text } => (
            single(match action {
                Action::Encode => "to_base64",
                Action::Decode => "from_base64",
            }),
            text.as_ref(),
        ),
        Cmd::Hex { action, text } => (
            single(match action {
                Action::Encode => "to_hex",
                Action::Decode => "from_hex",
            }),
            text.as_ref(),
        ),
        Cmd::Run {
            op,
            name,
            text,
            args,
        } => {
            let (name, text) = match (op, name, text) {
                (Some(op), data, None) => (op, data.as_ref()),
                (None, Some(name), text) => (name, text.as_ref()),
                _ => {
                    return Err(error(
                        "USAGE",
                        "Expected one operation and at most one input",
                    ));
                }
            };
            (
                vec![Step {
                    disabled: false,
                    name,
                    args: Arguments::Named(args.as_deref().unwrap_or("{}")),
                }],
                text,
            )
        }
        Cmd::Pipe {
            pipeline,
            text,
            args,
        } => {
            let mut steps: Vec<_> = pipeline
                .split('|')
                .map(|name| Step {
                    disabled: false,
                    name,
                    args: Arguments::Positional(&[]),
                })
                .collect();
            if let Some(raw) = args {
                steps.last_mut().unwrap().args = Arguments::Named(raw)
            }
            (steps, text.as_ref())
        }
        Cmd::Bake { recipe: path }
        | Cmd::Validate { recipe: path }
        | Cmd::Audit { recipe: path } => {
            let raw = read_limited(
                fs::File::open(path).map_err(io_error)?,
                1024 * 1024,
                "recipe",
            )?;
            recipe = serde_json::from_slice(&raw).map_err(|e| error("INVALID_RECIPE", e))?;
            if matches!(command, Cmd::Audit { .. }) {
                let report = engine::audit(&recipe, cli.max_steps)?;
                if cli.json {
                    return emit(json!(report).to_string().as_bytes());
                }
                let mut summary = format!(
                    "{} steps, {} incompatible\n",
                    report.steps,
                    report.issues.len()
                );
                for issue in report.issues {
                    summary.push_str(&format!(
                        "[{}] {}  {}\n",
                        issue["step"], issue["operation"], issue["message"]
                    ));
                }
                return emit(summary.as_bytes());
            }
            (engine::recipe(&recipe)?, None)
        }
    };
    let plan = engine::Plan::compile(&steps, cli.max_steps)?;
    if matches!(command, Cmd::Validate { .. }) {
        let n = steps.len();
        return if cli.json {
            emit(json!({"ok":true,"steps":n}).to_string().as_bytes())
        } else {
            emit(format!("Valid recipe ({n} steps)\n").as_bytes())
        };
    }
    let data = match (text, cli.input) {
        (Some(_), Some(_)) => return Err(error("USAGE", "Choose TEXT or --input")),
        (Some(t), None) => read_limited(t.as_bytes(), cli.max_input, "input")?,
        (_, Some(path)) => read_limited(
            fs::File::open(path).map_err(io_error)?,
            cli.max_input,
            "input",
        )?,
        _ => read_limited(io::stdin().lock(), cli.max_input, "input")?,
    };
    let input_bytes = data.len();
    let (out, is_text, executed) =
        plan.execute_counted(data, cli.max_output, trace.as_deref_mut())?;
    let output = if let Some(path) = cli.output {
        fs::write(&path, &out).map_err(io_error)?;
        json!({"type":"file","path":path})
    } else if !cli.json {
        return emit(&out);
    } else {
        render_output(&out, is_text)?
    };
    if cli.json {
        let mut response = json!({"ok":true,"output":output,"meta":{"steps":executed,"input_bytes":input_bytes,"output_bytes":out.len()}});
        if let Some(entries) = trace {
            response["trace"] = json!(entries);
        }
        emit(response.to_string().as_bytes())?;
    }
    Ok(())
}
fn render_output(out: &[u8], text: bool) -> Result<Value> {
    if text {
        let data = std::str::from_utf8(out).map_err(|e| error("INVALID_INPUT", e))?;
        Ok(json!({"type":"string","data":data}))
    } else {
        Ok(json!({"type":"bytes","encoding":"base64","data":STANDARD.encode(out)}))
    }
}
fn main() -> ExitCode {
    let machine = std::env::args_os()
        .take_while(|a| a != "--")
        .any(|a| a == "--json");
    let mut trace = None;
    let result = match parse_cli() {
        Ok((cli, command)) => {
            trace = cli.trace.then(Vec::new);
            run(cli, command, trace.as_mut())
        }
        Err(e) if matches!(e.kind(), ErrorKind::DisplayHelp | ErrorKind::DisplayVersion) => {
            e.exit()
        }
        Err(e) => Err(error("USAGE", e)),
    };
    if !machine && let Some(entries) = &trace {
        for t in entries {
            let outcome = t
                .output_bytes
                .map(|n| format!("{n} B"))
                .unwrap_or_else(|| t.error_code.clone().unwrap_or_default());
            eprintln!(
                "[{}] {}  {} B -> {}  {} ns",
                t.step, t.operation, t.input_bytes, outcome, t.elapsed_ns
            );
        }
    }
    if let Err(e) = result {
        if machine {
            let mut response = json!({"ok":false,"error":e});
            if let Some(entries) = trace {
                response["trace"] = json!(entries)
            }
            let _ = emit(response.to_string().as_bytes());
        } else {
            eprintln!("{}", e["message"].as_str().unwrap_or("Execution failed"));
        }
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
mod tui;
