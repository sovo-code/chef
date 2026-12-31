use super::*;
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Sum {
    delimiter: Delimiter,
}
impl Default for Sum {
    fn default() -> Self {
        Self {
            delimiter: Delimiter::Auto,
        }
    }
}
inventory::submit! {Registration::new::<Sum>("sum",1240,Text,Text).with_metadata(info!("analysis","Sum separated numbers.",["统计"],"1 2 3","text"))}
impl Operation for Sum {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        sum(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Subtract {
    delimiter: Delimiter,
}
impl Default for Subtract {
    fn default() -> Self {
        Self {
            delimiter: Delimiter::Auto,
        }
    }
}
inventory::submit! {Registration::new::<Subtract>("subtract",1250,Text,Text).with_metadata(info!("analysis","Subtract subsequent numbers from the first.",["统计"],"8 2 1","text"))}
impl Operation for Subtract {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        subtract(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Multiply {
    delimiter: Delimiter,
}
impl Default for Multiply {
    fn default() -> Self {
        Self {
            delimiter: Delimiter::Auto,
        }
    }
}
inventory::submit! {Registration::new::<Multiply>("multiply",1260,Text,Text).with_metadata(info!("analysis","Multiply separated numbers.",["统计"],"2 3 4","text"))}
impl Operation for Multiply {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        multiply(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Divide {
    delimiter: Delimiter,
}
impl Default for Divide {
    fn default() -> Self {
        Self {
            delimiter: Delimiter::Auto,
        }
    }
}
inventory::submit! {Registration::new::<Divide>("divide",1270,Text,Text).with_metadata(info!("analysis","Divide by successive numeric values.",["统计"],"12 2 3","text"))}
impl Operation for Divide {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        divide(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Mean {
    delimiter: Delimiter,
}
impl Default for Mean {
    fn default() -> Self {
        Self {
            delimiter: Delimiter::Auto,
        }
    }
}
inventory::submit! {Registration::new::<Mean>("mean",1280,Text,Text).with_metadata(info!("analysis","Compute the arithmetic mean.",["统计"],"1 2 3","text"))}
impl Operation for Mean {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        mean(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Median {
    delimiter: Delimiter,
}
impl Default for Median {
    fn default() -> Self {
        Self {
            delimiter: Delimiter::Auto,
        }
    }
}
inventory::submit! {Registration::new::<Median>("median",1290,Text,Text).with_metadata(info!("analysis","Compute the middle numeric value.",["统计"],"1 9 2 4","text"))}
impl Operation for Median {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        median(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct StandardDeviation {
    delimiter: Delimiter,
}
impl Default for StandardDeviation {
    fn default() -> Self {
        Self {
            delimiter: Delimiter::Auto,
        }
    }
}
inventory::submit! {Registration::new::<StandardDeviation>("standard_deviation",1300,Text,Text).with_metadata(info!("analysis","Compute population standard deviation.",["统计"],"2 4 4 4 5 5 7 9","text"))}
impl Operation for StandardDeviation {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        standard_deviation(data, max, self)
    }
}

#[derive(Clone, Copy, Serialize, Deserialize, JsonSchema)]
enum Delimiter {
    Auto,
    Space,
    Comma,
    Semicolon,
    Line,
    Tab,
    Colon,
    Pipe,
}
enum Measure {
    Sum,
    Subtract,
    Multiply,
    Divide,
    Mean,
    Median,
    StandardDeviation,
}
fn number(s: &str) -> Result<f64> {
    let x = if let Some(hex) = s.trim().strip_prefix("0x") {
        u64::from_str_radix(hex, 16).map_err(bad)? as f64
    } else {
        s.trim().parse::<f64>().map_err(bad)?
    };
    if x.is_finite() {
        Ok(x)
    } else {
        Err(bad("Nonfinite number"))
    }
}
fn numeric(v: f64, m: usize) -> Result<Vec<u8>> {
    if !v.is_finite() {
        return Err(bad("Nonfinite result"));
    }
    output(
        if v == 0.0 {
            "0".to_owned()
        } else {
            v.to_string()
        },
        m,
    )
}
fn calculate(d: &[u8], m: usize, del: Delimiter, op: Measure) -> Result<Vec<u8>> {
    let mut values = Vec::new();
    for item in utf8(d)?
        .split(|c: char| match del {
            Delimiter::Auto => c.is_whitespace() || matches!(c, ',' | ';' | '|'),
            Delimiter::Space => c == ' ',
            Delimiter::Comma => c == ',',
            Delimiter::Semicolon => c == ';',
            Delimiter::Line => c == '\n',
            Delimiter::Tab => c == '\t',
            Delimiter::Colon => c == ':',
            Delimiter::Pipe => c == '|',
        })
        .filter(|s| !s.trim().is_empty())
    {
        if values.len() >= 1_000_000 {
            return Err(limit("numbers", 1_000_000));
        }
        values.push(number(item)?);
    }
    let first = *values
        .first()
        .ok_or_else(|| bad("Expected numeric input"))?;
    let n = values.len();
    let value = match op {
        Measure::Sum => values.iter().sum(),
        Measure::Subtract => values[1..].iter().fold(first, |acc, x| acc - x),
        Measure::Multiply => values.iter().product(),
        Measure::Divide => values[1..].iter().fold(first, |acc, x| acc / x),
        Measure::Mean => values.iter().sum::<f64>() / n as f64,
        Measure::Median => {
            values.sort_unstable_by(f64::total_cmp);
            let mid = n / 2;
            if n.is_multiple_of(2) {
                values[mid - 1] / 2. + values[mid] / 2.
            } else {
                values[mid]
            }
        }
        Measure::StandardDeviation => {
            let (mut mean, mut var) = (0., 0.);
            for (i, x) in values.iter().enumerate() {
                let delta = x - mean;
                mean += delta / (i + 1) as f64;
                var += delta * (x - mean)
            }
            (var / n as f64).sqrt()
        }
    };
    numeric(value, m)
}
fn sum(d: Vec<u8>, m: usize, a: &Sum) -> Result<Vec<u8>> {
    calculate(&d, m, a.delimiter, Measure::Sum)
}
fn subtract(d: Vec<u8>, m: usize, a: &Subtract) -> Result<Vec<u8>> {
    calculate(&d, m, a.delimiter, Measure::Subtract)
}
fn multiply(d: Vec<u8>, m: usize, a: &Multiply) -> Result<Vec<u8>> {
    calculate(&d, m, a.delimiter, Measure::Multiply)
}
fn divide(d: Vec<u8>, m: usize, a: &Divide) -> Result<Vec<u8>> {
    calculate(&d, m, a.delimiter, Measure::Divide)
}
fn mean(d: Vec<u8>, m: usize, a: &Mean) -> Result<Vec<u8>> {
    calculate(&d, m, a.delimiter, Measure::Mean)
}
fn median(d: Vec<u8>, m: usize, a: &Median) -> Result<Vec<u8>> {
    calculate(&d, m, a.delimiter, Measure::Median)
}
fn standard_deviation(d: Vec<u8>, m: usize, a: &StandardDeviation) -> Result<Vec<u8>> {
    calculate(&d, m, a.delimiter, Measure::StandardDeviation)
}
macro_rules! units{
 ($unit:ident,$args:ident,$handler:ident,$($variant:ident=>$name:literal=$factor:expr),+)=>{
 #[derive(Serialize,Deserialize,JsonSchema,Copy,Clone)]
 enum $unit{$(#[serde(rename=$name)]$variant),+}
 impl $unit{fn scale(self)->f64{match self{$(Self::$variant=>$factor),+}}}
 fn $handler(d:Vec<u8>,m:usize,a:&$args)->Result<Vec<u8>>{
 numeric(number(utf8(&d)?)?*(a.from.scale()/a.to.scale()),m)
 }
 }
}
units!(Distance,ConvertDistance,convert_distance,M=>"m"=1.0,Km=>"km"=1000.0,Cm=>"cm"=0.01,Mm=>"mm"=0.001,Mile=>"mi"=1609.344,Foot=>"ft"=0.3048,Inch=>"in"=0.0254,Yard=>"yd"=0.9144,Nautical=>"nmi"=1852.0);
units!(Area,ConvertArea,convert_area,SqM=>"m2"=1.0,SqKm=>"km2"=1000000.0,SqCm=>"cm2"=0.0001,Hectare=>"ha"=10000.0,Acre=>"acre"=4046.8564224,SqFoot=>"ft2"=0.09290304,SqMile=>"mi2"=2589988.110336);
units!(Mass,ConvertMass,convert_mass,Kg=>"kg"=1.0,G=>"g"=0.001,Mg=>"mg"=0.000001,T=>"t"=1000.0,Lb=>"lb"=0.45359237,Oz=>"oz"=0.028349523125);
units!(Speed,ConvertSpeed,convert_speed,Mps=>"m/s"=3.6,Kmh=>"km/h"=1.0,Mph=>"mph"=1.609344,Knot=>"kn"=1.852,Fps=>"ft/s"=1.09728);
units!(DataUnit,ConvertDataUnits,convert_data_units,Byte=>"B"=1.0,Bit=>"bit"=0.125,Kb=>"kB"=1000.0,Mb=>"MB"=1000000.0,Gb=>"GB"=1000000000.0,Tb=>"TB"=1000000000000.0,Kib=>"KiB"=1024.0,Mib=>"MiB"=1048576.0,Gib=>"GiB"=1073741824.0,Tib=>"TiB"=1099511627776.0);
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct ConvertDistance {
    from: Distance,
    to: Distance,
}
impl Default for ConvertDistance {
    fn default() -> Self {
        Self {
            from: Distance::M,
            to: Distance::M,
        }
    }
}
inventory::submit! {Registration::new::<ConvertDistance>("convert_distance",1350,Text,Text).with_metadata(info!("units","Convert distance between selected units.",["单位"],"1","text"))}
impl Operation for ConvertDistance {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        convert_distance(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct ConvertArea {
    from: Area,
    to: Area,
}
impl Default for ConvertArea {
    fn default() -> Self {
        Self {
            from: Area::SqM,
            to: Area::SqM,
        }
    }
}
inventory::submit! {Registration::new::<ConvertArea>("convert_area",1360,Text,Text).with_metadata(info!("units","Convert area between selected units.",["单位"],"1","text"))}
impl Operation for ConvertArea {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        convert_area(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct ConvertMass {
    from: Mass,
    to: Mass,
}
impl Default for ConvertMass {
    fn default() -> Self {
        Self {
            from: Mass::Kg,
            to: Mass::Kg,
        }
    }
}
inventory::submit! {Registration::new::<ConvertMass>("convert_mass",1370,Text,Text).with_metadata(info!("units","Convert mass between selected units.",["单位"],"1","text"))}
impl Operation for ConvertMass {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        convert_mass(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct ConvertSpeed {
    from: Speed,
    to: Speed,
}
impl Default for ConvertSpeed {
    fn default() -> Self {
        Self {
            from: Speed::Mps,
            to: Speed::Mps,
        }
    }
}
inventory::submit! {Registration::new::<ConvertSpeed>("convert_speed",1380,Text,Text).with_metadata(info!("units","Convert speed between selected units.",["单位"],"1","text"))}
impl Operation for ConvertSpeed {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        convert_speed(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct ConvertDataUnits {
    from: DataUnit,
    to: DataUnit,
}
impl Default for ConvertDataUnits {
    fn default() -> Self {
        Self {
            from: DataUnit::Byte,
            to: DataUnit::Byte,
        }
    }
}
inventory::submit! {Registration::new::<ConvertDataUnits>("convert_data_units",1390,Text,Text).with_metadata(info!("units","Convert data units between selected units.",["单位"],"1","text"))}
impl Operation for ConvertDataUnits {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        convert_data_units(data, max, self)
    }
}
