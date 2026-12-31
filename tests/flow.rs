use chef::engine::{Plan, Result, TraceEntry, recipe};
use serde_json::{Value, json};
fn bake(rows: Value, input: &str, max: usize) -> Result<(String, Vec<TraceEntry>)> {
    let mut log = vec![];
    let (out, _) = Plan::compile(&recipe(&rows)?, 128)?.execute_traced(
        input.as_bytes().to_vec(),
        max,
        Some(&mut log),
    )?;
    Ok((String::from_utf8(out).unwrap(), log))
}
#[test]
fn loops_conditional_and_return() {
    let (out,t)=bake(json!([{"op":"Label","args":["start"]},{"op":"drop_bytes"},{"op":"Conditional Jump","args":["^a",false,"start",5]},{"op":"Return"},{"op":"reverse"}]),"aaabc",100).unwrap();
    assert_eq!(out, "bc");
    assert_eq!(t.iter().filter(|x| x.step == 1).count(), 3);
    assert_eq!(t.last().unwrap().step, 3);
    assert_eq!(
        bake(
            json!([{"op":"label","args":["l"]},{"op":"drop_bytes"},{"op":"jump","args":["l",1]}]),
            "abcd",
            10
        )
        .unwrap()
        .0,
        "cd"
    );
    assert_eq!(
        bake(
            json!([{"op":"jump","args":["l"]},{"op":"reverse"},{"op":"label","args":["l"]}]),
            "abc",
            10
        )
        .unwrap()
        .0,
        "abc"
    );
}
#[test]
fn nested_branches_and_registers() {
    assert_eq!(bake(json!([{"op":"Fork","args":[";","!"]},{"op":"Fork","args":[",","/"]},{"op":"reverse"},{"op":"Merge","args":[false]},{"op":"reverse"},{"op":"Merge"}]),"ab,cd;ef,gh",50).unwrap().0,"cd/ab!gh/ef");
    assert_eq!(bake(json!([{"op":"Subsection","args":["x([a-z]+)"]},{"op":"uppercase"},{"op":"Merge"},{"op":"comment"}]),"xab 1xcd",30).unwrap().0,"xAB 1xCD");
    assert_eq!(bake(json!([{"op":"fork","args":[",",";"]},{"op":"Register","args":["^(.)"]},{"op":"find_replace","args":["!","$R0"]}]),"a!,b!",12).unwrap().0,"aa;bb");
    assert_eq!(
        bake(
            json!([{"op":"fork"},{"op":"uppercase","disabled":true},{"op":"reverse"}]),
            "ab\ncd",
            30
        )
        .unwrap()
        .0,
        "ba\ndc"
    );
}
#[test]
fn branch_errors_and_limits() {
    let e = bake(json!([{"op":"fork"},{"op":"from_hex"}]), "61\nzz", 10)
        .err()
        .unwrap();
    assert_eq!(e["step"], 1);
    assert_eq!(
        bake(
            json!([{"op":"fork","args":["\\n",",",true]},{"op":"from_hex"}]),
            "61\nzz",
            10
        )
        .unwrap()
        .0,
        "a,zz"
    );
    assert_eq!(
        bake(
            json!([{"op":"fork","args":[",","-----",true]},{"op":"reverse"}]),
            "a,b",
            4
        )
        .err()
        .unwrap()["code"],
        "LIMIT_EXCEEDED"
    );
}
