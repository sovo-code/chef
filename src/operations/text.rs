use super::*;
simple_op!(
    Uppercase,
    "uppercase",
    info!(
        "text",
        "Convert Unicode letters to uppercase.",
        ["case", "大写"],
        "Hello",
        "text"
    ),
    110,
    Text,
    Text,
    |data, max| { transform(data, max, str::to_uppercase) }
);
simple_op!(
    Lowercase,
    "lowercase",
    info!(
        "text",
        "Convert Unicode letters to lowercase.",
        ["case", "小写"],
        "Hello",
        "text"
    ),
    120,
    Text,
    Text,
    |data, max| { transform(data, max, str::to_lowercase) }
);
simple_op!(
    Reverse,
    "reverse",
    info!(
        "text",
        "Reverse the order of Unicode scalar values.",
        ["unicode", "反转"],
        "Hello",
        "text"
    ),
    130,
    Text,
    Text,
    |data, max| transform(data, max, |s| s.chars().rev().collect())
);
simple_op!(
    Trim,
    "trim",
    info!(
        "text",
        "Remove leading and trailing Unicode whitespace.",
        ["strip", "空白"],
        "  Hello  ",
        "text"
    ),
    140,
    Text,
    Text,
    |data, max| transform(data, max, |s| s.trim().to_owned())
);

fn transform(data: Vec<u8>, max: usize, convert: impl FnOnce(&str) -> String) -> Result<Vec<u8>> {
    let text = std::str::from_utf8(&data).map_err(|e| error("INVALID_INPUT", e))?;
    let output = convert(text);
    check(max, output.len())?;
    Ok(output.into_bytes())
}
