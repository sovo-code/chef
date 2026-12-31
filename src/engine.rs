use crate::registry::{self, Arguments, Kind, Operation, Registration};
use serde_json::{Value, json};
mod execution;
mod schema;
pub use execution::Control;
pub use schema::recipe_schema;
use std::time::Instant;

pub type Result<T> = std::result::Result<T, Value>;
pub const DEFAULT_BYTES: usize = 64 * 1024 * 1024;
pub const DEFAULT_STEPS: usize = 128;

pub fn error(code: &str, message: impl ToString) -> Value {
    json!({"code":code,"message":message.to_string()})
}
fn invalid(msg: &str) -> Value {
    error("INVALID_ARGUMENT", msg)
}
pub fn limit(resource: &str, max: usize) -> Value {
    json!({"code":"LIMIT_EXCEEDED","message":format!("{resource} exceeds limit {max}"),"resource":resource,"limit":max})
}
fn at(mut e: Value, index: usize, name: &str) -> Value {
    e["step"] = json!(index);
    e["operation"] = json!(name);
    e
}
pub struct Step<'a> {
    pub disabled: bool,
    pub name: &'a str,
    pub args: Arguments<'a>,
}

pub fn recipe(value: &Value) -> Result<Vec<Step<'_>>> {
    let items = value
        .as_array()
        .ok_or_else(|| invalid("Expected an array of operations"))?;
    items.iter().enumerate().map(|(i,item)|{
        let bad=||json!({"code":"INVALID_ARGUMENT","message":"Expected op, optional args array and optional disabled boolean","step":i});
        let obj=item.as_object().ok_or_else(bad)?;
        if obj.keys().any(|k|!matches!(k.as_str(),"op"|"args"|"disabled")){return Err(bad())}
        let disabled=match obj.get("disabled"){None=>false,Some(v)=>v.as_bool().ok_or_else(bad)?};
        let name=item.get("op").and_then(Value::as_str).ok_or_else(bad)?;
        let args=match item.get("args"){
            None=>&[][..],
            Some(Value::Array(a))=>a.as_slice(),
            _=>return Err(bad())
        };
        Ok(Step{name,args:Arguments::Positional(args),disabled})
    }).collect()
}
#[derive(serde::Serialize)]
pub struct Audit {
    pub ok: bool,
    pub compatible: bool,
    pub steps: usize,
    pub issues: Vec<Value>,
}
pub fn audit(value: &Value, max: usize) -> Result<Audit> {
    let rows = value
        .as_array()
        .ok_or_else(|| invalid("Expected an array of operations"))?;
    if rows.is_empty() {
        return Err(invalid("Recipe is empty"));
    }
    if rows.len() > max {
        return Err(limit("steps", max));
    }
    let mut issues = Vec::new();
    for (index, row) in rows.iter().enumerate() {
        let single = Value::Array(vec![row.clone()]);
        if let Err(e) = recipe(&single).and_then(|steps| Plan::compile(&steps, 1)) {
            issues.push(at(e, index, row["op"].as_str().unwrap_or("<missing>")));
        }
    }
    Ok(Audit {
        ok: true,
        compatible: issues.is_empty(),
        steps: rows.len(),
        issues,
    })
}
pub fn describe(name: &str) -> Result<Value> {
    let entry = registry::lookup(name)?;
    let schema = (entry.schema)();
    let arg_order: Vec<_> = schema["properties"]
        .as_object()
        .into_iter()
        .flat_map(|props| props.keys())
        .collect();
    Ok(
        json!({"ok":true,"name":entry.name,"args":schema["properties"],"input":entry.input,"output":entry.output,
        "category":entry.metadata.category,"description":entry.metadata.description,
        "tags":entry.metadata.tags,"example":entry.metadata.example,"arg_order":arg_order}),
    )
}

#[derive(serde::Serialize)]
pub struct TraceEntry {
    pub step: usize,
    pub operation: &'static str,
    pub input_type: Kind,
    pub output_type: Kind,
    pub input_bytes: usize,
    pub output_bytes: Option<usize>,
    pub elapsed_ns: u64,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
}

struct ActiveStep {
    template: Option<Vec<Value>>,
    index: usize,
    entry: &'static Registration,
    op: Box<dyn Operation>,
}
pub struct Plan(Vec<ActiveStep>);
impl Plan {
    pub fn active_count(&self) -> usize {
        self.0.len()
    }
    pub fn compile(steps: &[Step<'_>], max: usize) -> Result<Self> {
        if steps.is_empty() {
            return Err(invalid("Recipe is empty"));
        }
        if steps.len() > max {
            return Err(limit("steps", max));
        }
        let mut ops = Vec::with_capacity(steps.len());
        for (i, step) in steps.iter().enumerate() {
            let context = |e| at(e, i, &registry::normalize(step.name));
            let entry = registry::lookup(step.name).map_err(context)?;
            let op = (entry.compile)(step.args).map_err(context)?;
            if !step.disabled {
                let template = match step.args {
                    Arguments::Positional(values)
                        if values
                            .iter()
                            .any(|v| v.as_str().is_some_and(|s| s.contains("$R"))) =>
                    {
                        Some(values.to_vec())
                    }
                    _ => None,
                };
                ops.push(ActiveStep {
                    template,
                    index: i,
                    entry,
                    op,
                });
            }
        }
        Ok(Self(ops))
    }
    pub fn execute(&self, data: Vec<u8>, max_output: usize) -> Result<(Vec<u8>, bool)> {
        self.execute_traced(data, max_output, None)
    }
    pub fn execute_traced(
        &self,
        data: Vec<u8>,
        max_output: usize,
        trace: Option<&mut Vec<TraceEntry>>,
    ) -> Result<(Vec<u8>, bool)> {
        self.execute_counted(data, max_output, trace)
            .map(|(data, text, _)| (data, text))
    }
    pub fn execute_counted(
        &self,
        data: Vec<u8>,
        max_output: usize,
        trace: Option<&mut Vec<TraceEntry>>,
    ) -> Result<(Vec<u8>, bool, usize)> {
        execution::run(&self.0, data, max_output, trace)
    }
}

#[cfg(test)]
fn execute(steps: &[Step<'_>], data: Vec<u8>) -> Result<(Vec<u8>, bool)> {
    Plan::compile(steps, DEFAULT_STEPS)?.execute(data, DEFAULT_BYTES)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn preflight_precedes_decoding() {
        let raw = json!([{"op":"From Hex"},{"op":"To Hex","args":[false]}]);
        let err = execute(&recipe(&raw).unwrap(), b"xy".to_vec()).unwrap_err();
        assert_eq!(err["step"], 1);
        assert_eq!(err["code"], "INVALID_ARGUMENT");
    }
    #[test]
    fn every_byte_round_trips_at_padding_boundaries() {
        let data: Vec<u8> = (0..=255).collect();
        for n in 0..=256 {
            for (enc, dec) in [("To Base64", "From Base64"), ("To Hex", "From Hex")] {
                let raw = json!([{"op":enc},{"op":dec}]);
                let (out, text) = execute(&recipe(&raw).unwrap(), data[..n].to_vec()).unwrap();
                assert_eq!(out, data[..n]);
                assert!(!text);
            }
        }
    }
    #[test]
    fn normalize_operation_spaces() {
        let raw = json!([{"op":"  To   HEX ","args":["None"]}]);
        assert_eq!(
            execute(&recipe(&raw).unwrap(), vec![0, 255]).unwrap(),
            (b"00ff".to_vec(), true)
        );
    }
}

#[cfg(test)]
mod registry_tests {
    use super::*;
    use crate::registry::{Kind, Operation, Registration, Registry};
    #[derive(serde::Deserialize, schemars::JsonSchema)]
    #[serde(deny_unknown_fields)]
    struct Repeat {
        count: u8,
    }
    impl Operation for Repeat {
        fn apply(&self, data: Vec<u8>, _: usize) -> Result<Vec<u8>> {
            Ok(data.repeat(self.count.into()))
        }
    }
    inventory::submit! {Registration::new::<Repeat>("test_repeat",100,Kind::Bytes,Kind::Bytes)}
    #[test]
    fn installed_operation_requires_no_dispatch_changes() {
        assert!(registry::names().unwrap().contains(&"test_repeat"));
        let desc = describe("Test Repeat").unwrap();
        assert_eq!(desc["args"]["count"]["type"], "integer");
        let raw = json!([{"op":"Test Repeat","args":[3]}]);
        assert_eq!(
            execute(&recipe(&raw).unwrap(), b"a".to_vec()).unwrap().0,
            b"aaa"
        );
        let raw = json!([{"op":"Test Repeat"}]);
        assert_eq!(
            execute(&recipe(&raw).unwrap(), vec![]).unwrap_err()["code"],
            "INVALID_ARGUMENT"
        );
    }
    #[test]
    fn duplicate_registration_rejected() {
        static ONE: Registration =
            Registration::new::<Repeat>("repeat", 1, Kind::Bytes, Kind::Bytes);
        assert_eq!(
            Registry::build([&ONE, &ONE]).err().unwrap()["code"],
            "DUPLICATE_OPERATION"
        );
    }
}

#[cfg(test)]
mod properties {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn schema_includes_required_arguments_from_test_registration() {
        let schema = recipe_schema(8).unwrap();
        let step = schema["items"]["oneOf"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["title"] == "test_repeat")
            .unwrap();
        assert_eq!(step["required"], json!(["op", "args"]));
        assert_eq!(step["properties"]["args"]["minItems"], 1);
    }

    proptest! {
        #[test]
        fn binary_roundtrip_with_trace(data in prop::collection::vec(any::<u8>(),0..1024),width in 0..65usize,delimiter in prop::sample::select(vec!["Space","None","Colon"])){
            let raw=json!([{"op":"to_hex","args":[delimiter,width]},{"op":"from_hex"},{"op":"to_base64"},{"op":"from_base64"}]);
            let plan=Plan::compile(&recipe(&raw).unwrap(),4).unwrap();
            let mut trace=Vec::new();
            let (out,text)=plan.execute_traced(data.clone(),DEFAULT_BYTES,Some(&mut trace)).unwrap();
            prop_assert_eq!(&out,&data);
            prop_assert!(!text);
            prop_assert_eq!(trace.len(),4);
            for pair in trace.windows(2){
                prop_assert_eq!(pair[0].output_bytes,Some(pair[1].input_bytes));
            }
            prop_assert_eq!(plan.execute(data,DEFAULT_BYTES).unwrap().0,out);
        }
        #[test]
        fn unicode_roundtrip(text in any::<String>()){
            let raw=json!([{"op":"utf8_encode"},{"op":"utf8_decode"}]);
            let (out,is_text)=execute(&recipe(&raw).unwrap(),text.as_bytes().to_vec()).unwrap();
            prop_assert!(is_text);
            prop_assert_eq!(out,text.as_bytes());
        }
        #[test]
        fn output_limit_exact(data in prop::collection::vec(any::<u8>(),1..512),encode in prop::bool::ANY){
            let op=if encode{"to_base64"}else{"to_hex"};
            let len=if encode{data.len().div_ceil(3)*4}else{3*data.len()-1};
            let raw=json!([{"op":op}]);
            let plan=Plan::compile(&recipe(&raw).unwrap(),1).unwrap();
            prop_assert_eq!(plan.execute(data.clone(),len).unwrap().0.len(),len);
            let err=plan.execute(data,len-1).unwrap_err();
            prop_assert_eq!(&err["code"],"LIMIT_EXCEEDED");
        }
    }
}
