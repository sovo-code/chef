// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Lorenz operation.
 * -----------------------------------------------------------------------------
 */

use std::collections::HashMap;

use super::{Failure, Param};

/// Lorenz operation
struct Lorenz;

#[derive(Clone)]
struct WheelPattern {
    x: Vec<Vec<u8>>,
    s: Vec<Vec<u8>>,
    m: Vec<Vec<u8>>,
}

impl Lorenz {
    fn get_ita2_table() -> HashMap<char, [u8; 5]> {
        let mut table = HashMap::new();
        table.insert('A', [1, 1, 0, 0, 0]);
        table.insert('B', [1, 0, 0, 1, 1]);
        table.insert('C', [0, 1, 1, 1, 0]);
        table.insert('D', [1, 0, 0, 1, 0]);
        table.insert('E', [1, 0, 0, 0, 0]);
        table.insert('F', [1, 0, 1, 1, 0]);
        table.insert('G', [0, 1, 0, 1, 1]);
        table.insert('H', [0, 0, 1, 0, 1]);
        table.insert('I', [0, 1, 1, 0, 0]);
        table.insert('J', [1, 1, 0, 1, 0]);
        table.insert('K', [1, 1, 1, 1, 0]);
        table.insert('L', [0, 1, 0, 0, 1]);
        table.insert('M', [0, 0, 1, 1, 1]);
        table.insert('N', [0, 0, 1, 1, 0]);
        table.insert('O', [0, 0, 0, 1, 1]);
        table.insert('P', [0, 1, 1, 0, 1]);
        table.insert('Q', [1, 1, 1, 0, 1]);
        table.insert('R', [0, 1, 0, 1, 0]);
        table.insert('S', [1, 0, 1, 0, 0]);
        table.insert('T', [0, 0, 0, 0, 1]);
        table.insert('U', [1, 1, 1, 0, 0]);
        table.insert('V', [0, 1, 1, 1, 1]);
        table.insert('W', [1, 1, 0, 0, 1]);
        table.insert('X', [1, 0, 1, 1, 1]);
        table.insert('Y', [1, 0, 1, 0, 1]);
        table.insert('Z', [1, 0, 0, 1, 1]);
        table.insert('3', [0, 0, 0, 1, 0]);
        table.insert('4', [0, 1, 0, 0, 0]);
        table.insert('9', [0, 0, 1, 0, 0]);
        table.insert('/', [0, 0, 0, 0, 0]);
        table.insert(' ', [0, 0, 1, 0, 0]);
        table.insert('.', [0, 0, 1, 0, 0]);
        table.insert('8', [1, 1, 1, 1, 1]);
        table.insert('5', [1, 1, 0, 1, 1]);
        table.insert('-', [1, 1, 1, 1, 1]);
        table.insert('+', [1, 1, 0, 1, 1]);
        table
    }

    fn get_fig_shift_arr() -> HashMap<char, char> {
        let mut map = HashMap::new();
        map.insert('1', 'Q');
        map.insert('2', 'W');
        map.insert('3', 'E');
        map.insert('4', 'R');
        map.insert('5', 'T');
        map.insert('6', 'Y');
        map.insert('7', 'U');
        map.insert('8', 'I');
        map.insert('9', 'O');
        map.insert('0', 'P');
        map.insert(' ', '9');
        map.insert('-', 'A');
        map.insert('?', 'B');
        map.insert(':', 'C');
        map.insert('#', 'D');
        map.insert('%', 'F');
        map.insert('@', 'G');
        map.insert('#', 'H');
        map.insert('(', 'K');
        map.insert(')', 'L');
        map.insert('.', 'M');
        map.insert(',', 'N');
        map.insert('\'', 'S');
        map.insert('=', 'V');
        map.insert('/', 'X');
        map.insert('+', 'Z');
        map.insert('\n', '3');
        map.insert('\r', '4');
        map
    }

    fn get_init_patterns() -> HashMap<String, WheelPattern> {
        let mut patterns = HashMap::new();

        patterns.insert(
            "No Pattern".to_string(),
            WheelPattern {
                x: vec![
                    vec![0; 41],
                    vec![0; 31],
                    vec![0; 29],
                    vec![0; 26],
                    vec![0; 23],
                ],
                s: vec![
                    vec![0; 43],
                    vec![0; 47],
                    vec![0; 51],
                    vec![0; 53],
                    vec![0; 59],
                ],
                m: vec![vec![0; 61], vec![0; 37]],
            },
        );

        patterns.insert(
            "KH Pattern".to_string(),
            WheelPattern {
                x: vec![
                    vec![
                        0, 1, 0, 0, 0, 1, 1, 1, 0, 1, 0, 1, 1, 1, 1, 0, 1, 0, 0, 0, 1, 0, 1, 0, 0,
                        1, 1, 1, 0, 0, 0, 0, 1, 1, 0, 1, 1, 1, 1, 0, 0,
                    ],
                    vec![
                        1, 0, 0, 1, 1, 1, 0, 0, 0, 1, 0, 1, 1, 1, 1, 0, 0, 1, 1, 0, 0, 1, 0, 0, 1,
                        1, 0, 1, 1, 0, 0,
                    ],
                    vec![
                        0, 0, 1, 1, 0, 0, 1, 0, 1, 1, 1, 0, 0, 0, 1, 1, 0, 0, 0, 1, 1, 0, 0, 1, 1,
                        0, 1, 1, 0,
                    ],
                    vec![
                        1, 1, 0, 0, 1, 0, 0, 1, 1, 1, 1, 0, 0, 1, 1, 0, 1, 1, 1, 0, 0, 0, 0, 1, 0,
                        0,
                    ],
                    vec![
                        1, 1, 0, 0, 1, 1, 0, 0, 0, 0, 1, 1, 1, 1, 0, 1, 0, 0, 1, 0, 1, 0, 0,
                    ],
                ],
                s: vec![
                    vec![
                        0, 1, 0, 0, 0, 1, 1, 0, 1, 0, 1, 0, 0, 1, 1, 1, 0, 1, 0, 1, 0, 1, 1, 1, 1,
                        0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 0, 1, 0, 1, 1, 0, 1,
                    ],
                    vec![
                        0, 1, 1, 0, 1, 0, 1, 1, 1, 0, 0, 1, 0, 1, 0, 1, 0, 0, 1, 0, 1, 1, 0, 1, 0,
                        1, 1, 1, 0, 1, 0, 0, 0, 0, 1, 0, 1, 1, 0, 1, 0, 1, 0, 1, 0, 0, 1,
                    ],
                    vec![
                        0, 1, 0, 1, 0, 1, 0, 0, 1, 1, 1, 0, 0, 0, 0, 1, 0, 1, 0, 1, 1, 0, 1, 0, 1,
                        0, 1, 0, 0, 1, 1, 1, 0, 1, 0, 1, 0, 0, 1, 0, 1, 0, 1, 1, 0, 0, 1, 0, 1, 0,
                        1,
                    ],
                    vec![
                        0, 1, 1, 0, 0, 0, 1, 1, 1, 1, 1, 0, 1, 0, 1, 0, 1, 1, 0, 0, 0, 1, 0, 1, 1,
                        0, 1, 0, 1, 0, 0, 1, 0, 1, 0, 1, 1, 0, 1, 0, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1,
                        0, 1, 0,
                    ],
                    vec![
                        1, 1, 0, 0, 0, 1, 1, 0, 1, 0, 0, 1, 0, 1, 1, 0, 1, 0, 0, 0, 1, 0, 1, 0, 1,
                        0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 1, 0, 0, 1, 1, 1, 1, 0, 1, 0, 1, 0, 0,
                        0, 1, 1, 0, 1, 0, 0, 1, 0,
                    ],
                ],
                m: vec![
                    vec![
                        0, 1, 1, 1, 1, 0, 1, 1, 1, 1, 0, 1, 1, 1, 0, 1, 1, 1, 1, 0, 1, 1, 0, 0, 0,
                        0, 1, 1, 1, 0, 1, 1, 1, 1, 0, 1, 1, 1, 1, 0, 1, 1, 1, 1, 0, 1, 1, 1, 1, 0,
                        1, 1, 1, 0, 1, 1, 1, 1, 0, 0, 0,
                    ],
                    vec![
                        1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 0, 0, 1, 0, 1, 0, 1, 0, 0, 0, 1, 0, 1,
                        0, 1, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0,
                    ],
                ],
            },
        );

        // Simplified for brevity, normally would include ZMUG and BREAM
        patterns
    }

    fn read_lugs(lugstr: &str) -> Vec<u8> {
        lugstr
            .chars()
            .map(|c| if c == '.' { 0 } else { 1 })
            .collect()
    }

    fn convert_to_ita2(
        input: &str,
        intype: &str,
        mode: &str,
        fig_shift_arr: &HashMap<char, char>,
    ) -> Result<String, Failure> {
        let mut result = String::new();
        let mut fig_shifted = false;
        let valid_ita2 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ34589+-./";
        let fig_shifted_chars = "1234567890+-'()/:=?,.";

        for character in input.chars() {
            let letter = character.to_ascii_uppercase();
            if intype == "ITA2" || mode == "Receive" {
                if !valid_ita2.contains(letter) && letter != ' ' {
                    return Err(Failure::InvalidInput(format!(
                        "Invalid ITA2 character : {}",
                        character
                    )));
                }
                result.push(letter);
            } else {
                if !fig_shifted && fig_shifted_chars.contains(letter) {
                    fig_shifted = true;
                    result.push_str("55");
                    if let Some(&c) = fig_shift_arr.get(&letter) {
                        result.push(c);
                    }
                } else if fig_shifted {
                    if letter == '\n' {
                        result.push_str("34");
                    } else if letter == '\r' {
                        result.push('4');
                    } else if fig_shifted_chars.contains(letter) {
                        if let Some(&c) = fig_shift_arr.get(&letter) {
                            result.push(c);
                        }
                    } else {
                        fig_shifted = false;
                        result.push_str("88");
                        result.push(letter);
                    }
                } else {
                    if letter == '\n' {
                        result.push_str("34");
                    } else if letter == '\r' {
                        result.push('4');
                    } else {
                        result.push(letter);
                    }
                }
            }
        }
        Ok(result)
    }
}

impl Lorenz {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let input_str = String::from_utf8_lossy(&input);
        let model = args[0].as_str().unwrap_or("SZ40");
        let pattern_name = args[1].as_str().unwrap_or("KH Pattern");
        let kt = args[2].as_bool().unwrap_or(false);
        let mode = args[3].as_str().unwrap_or("Send");
        let intype = args[4].as_str().unwrap_or("Plaintext");
        let outtype = args[5].as_str().unwrap_or("Plaintext");
        let format = args[6].as_str().unwrap_or("5/8/9");

        let mut s = [
            args[7].as_usize().unwrap_or(1),
            args[8].as_usize().unwrap_or(1),
            args[9].as_usize().unwrap_or(1),
            args[10].as_usize().unwrap_or(1),
            args[11].as_usize().unwrap_or(1),
        ];
        let mut m37 = args[12].as_usize().unwrap_or(1);
        let mut m61 = args[13].as_usize().unwrap_or(1);
        let mut x = [
            args[14].as_usize().unwrap_or(1),
            args[15].as_usize().unwrap_or(1),
            args[16].as_usize().unwrap_or(1),
            args[17].as_usize().unwrap_or(1),
            args[18].as_usize().unwrap_or(1),
        ];

        let mut patterns = Self::get_init_patterns();
        let pattern = if pattern_name == "Custom" {
            WheelPattern {
                x: vec![
                    Self::read_lugs(args[26].as_str().unwrap_or("")),
                    Self::read_lugs(args[27].as_str().unwrap_or("")),
                    Self::read_lugs(args[28].as_str().unwrap_or("")),
                    Self::read_lugs(args[29].as_str().unwrap_or("")),
                    Self::read_lugs(args[30].as_str().unwrap_or("")),
                ],
                s: vec![
                    Self::read_lugs(args[19].as_str().unwrap_or("")),
                    Self::read_lugs(args[20].as_str().unwrap_or("")),
                    Self::read_lugs(args[21].as_str().unwrap_or("")),
                    Self::read_lugs(args[22].as_str().unwrap_or("")),
                    Self::read_lugs(args[23].as_str().unwrap_or("")),
                ],
                m: vec![
                    Self::read_lugs(args[25].as_str().unwrap_or("")),
                    Self::read_lugs(args[24].as_str().unwrap_or("")),
                ],
            }
        } else {
            patterns
                .remove(pattern_name)
                .ok_or_else(|| Failure::InvalidInput("Unknown wheel pattern".into()))?
        };

        let ita2_table = Self::get_ita2_table();
        let fig_shift_arr = Self::get_fig_shift_arr();
        let ita2_input = Self::convert_to_ita2(&input_str, intype, mode, &fig_shift_arr)?;

        let mut reverse_ita2 = HashMap::new();
        for (k, v) in &ita2_table {
            let s: String = v.iter().map(|&b| if b == 1 { '1' } else { '0' }).collect();
            reverse_ita2.insert(s, *k);
        }
        let mut reverse_fig = HashMap::new();
        for (k, v) in &fig_shift_arr {
            reverse_fig.insert(*v, *k);
        }

        let mut result = String::new();
        let mut p5 = [0u8; 3];

        for letter in ita2_input.chars() {
            let x2bptr = if x[1] == 31 { 1 } else { x[1] + 1 };
            let s1bptr = if s[0] == 43 { 1 } else { s[0] + 1 };

            let this_chi: Vec<u8> = vec![
                pattern.x[0][x[0] - 1],
                pattern.x[1][x[1] - 1],
                pattern.x[2][x[2] - 1],
                pattern.x[3][x[3] - 1],
                pattern.x[4][x[4] - 1],
            ];
            let this_psi: Vec<u8> = vec![
                pattern.s[0][s[0] - 1],
                pattern.s[1][s[1] - 1],
                pattern.s[2][s[2] - 1],
                pattern.s[3][s[3] - 1],
                pattern.s[4][s[4] - 1],
            ];

            let bits = ita2_table
                .get(&letter)
                .ok_or(Failure::ProcessingError("Invalid char".to_string()))?;
            let mut xor_sum = [0u8; 5];
            for i in 0..5 {
                xor_sum[i] = bits[i] ^ this_psi[i] ^ this_chi[i];
            }

            let result_bits: String = xor_sum
                .iter()
                .map(|&b| if b == 1 { '1' } else { '0' })
                .collect();

            // Wheel movement
            let x_limits = [41, 31, 29, 26, 23];
            for i in 0..5 {
                x[i] = if x[i] == 1 { x_limits[i] } else { x[i] - 1 };
            }

            let m61_lug = pattern.m[0][m61 - 1];
            let mut m37_lug = pattern.m[1][m37 - 1];
            m61 = if m61 == 1 { 61 } else { m61 - 1 };
            if m61_lug == 1 {
                m37 = if m37 == 1 { 37 } else { m37 - 1 };
                m37_lug = pattern.m[1][m37 - 1];
            }

            p5[2] = p5[1];
            p5[1] = p5[0];
            p5[0] = if mode == "Send" { bits[4] } else { xor_sum[4] };

            let mut lim = 0;
            let _ = lim;
            let totalmotor = if model == "SZ42a" {
                lim = pattern.x[1][x2bptr - 1];
                if kt {
                    lim = if lim == p5[2] { 0 } else { 1 };
                }
                if m37_lug == 0 && lim == 1 { 0 } else { 1 }
            } else if model == "SZ42b" {
                let x2b1lug = pattern.x[1][x2bptr - 1];
                let s1b1lug = pattern.s[0][s1bptr - 1];
                lim = if x2b1lug == s1b1lug { 0 } else { 1 };
                if kt {
                    lim = if lim == p5[2] { 0 } else { 1 };
                }
                if m37_lug == 0 && lim == 1 { 0 } else { 1 }
            } else {
                m37_lug
            };

            if totalmotor == 1 {
                let s_limits = [43, 47, 51, 53, 59];
                for i in 0..5 {
                    s[i] = if s[i] == 1 { s_limits[i] } else { s[i] - 1 };
                }
            }

            let mut rtnstr = *reverse_ita2.get(&result_bits).unwrap_or(&' ');
            if format == "5/8/9" {
                if rtnstr == '+' {
                    rtnstr = '5';
                } else if rtnstr == '-' {
                    rtnstr = '8';
                } else if rtnstr == '.' {
                    rtnstr = '9';
                }
            }
            result.push(rtnstr);
        }

        let mut final_res = String::new();
        let mut fig_shifted = false;
        for letter in result.chars() {
            if mode == "Receive" && outtype == "Plaintext" {
                if letter == '5' || letter == '+' {
                    fig_shifted = true;
                } else if letter == '8' || letter == '-' {
                    fig_shifted = false;
                } else if letter == '9' {
                    final_res.push(' ');
                } else if letter == '3' {
                    final_res.push('\n');
                } else if letter == '4' {
                } else if letter == '/' {
                    final_res.push('/');
                } else if fig_shifted {
                    final_res.push(*reverse_fig.get(&letter).unwrap_or(&letter));
                } else {
                    final_res.push(letter);
                }
            } else {
                final_res.push(letter);
            }
        }

        Ok(final_res.into_bytes())
    }
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum ModelChoice {
    #[serde(rename = "SZ40")]
    V0,
    #[serde(rename = "SZ42a")]
    V1,
    #[serde(rename = "SZ42b")]
    V2,
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum WheelPatternChoice {
    #[serde(rename = "KH Pattern")]
    V0,
    #[serde(rename = "No Pattern")]
    V1,
    #[serde(rename = "Custom")]
    V2,
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum ModeChoice {
    #[serde(rename = "Send")]
    V0,
    #[serde(rename = "Receive")]
    V1,
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum InputTypeChoice {
    #[serde(rename = "Plaintext")]
    V0,
    #[serde(rename = "ITA2")]
    V1,
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum OutputTypeChoice {
    #[serde(rename = "Plaintext")]
    V0,
    #[serde(rename = "ITA2")]
    V1,
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum Ita2FormatChoice {
    #[serde(rename = "5/8/9")]
    V0,
    #[serde(rename = "+/-/.")]
    V1,
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    model: ModelChoice,
    wheel_pattern: WheelPatternChoice,
    kt_schalter: bool,
    mode: ModeChoice,
    input_type: InputTypeChoice,
    output_type: OutputTypeChoice,
    ita2_format: Ita2FormatChoice,
    #[schemars(range(min = 1, max = 43))]
    psi1_start: i64,
    #[schemars(range(min = 1, max = 47))]
    psi2_start: i64,
    #[schemars(range(min = 1, max = 51))]
    psi3_start: i64,
    #[schemars(range(min = 1, max = 53))]
    psi4_start: i64,
    #[schemars(range(min = 1, max = 59))]
    psi5_start: i64,
    #[schemars(range(min = 1, max = 37))]
    mu37_start: i64,
    #[schemars(range(min = 1, max = 61))]
    mu61_start: i64,
    #[schemars(range(min = 1, max = 41))]
    chi1_start: i64,
    #[schemars(range(min = 1, max = 31))]
    chi2_start: i64,
    #[schemars(range(min = 1, max = 29))]
    chi3_start: i64,
    #[schemars(range(min = 1, max = 26))]
    chi4_start: i64,
    #[schemars(range(min = 1, max = 23))]
    chi5_start: i64,
    psi1_lugs: String,
    psi2_lugs: String,
    psi3_lugs: String,
    psi4_lugs: String,
    psi5_lugs: String,
    mu37_lugs: String,
    mu61_lugs: String,
    chi1_lugs: String,
    chi2_lugs: String,
    chi3_lugs: String,
    chi4_lugs: String,
    chi5_lugs: String,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            model: ModelChoice::V0,
            wheel_pattern: WheelPatternChoice::V0,
            kt_schalter: false,
            mode: ModeChoice::V0,
            input_type: InputTypeChoice::V0,
            output_type: OutputTypeChoice::V0,
            ita2_format: Ita2FormatChoice::V0,
            psi1_start: 1,
            psi2_start: 1,
            psi3_start: 1,
            psi4_start: 1,
            psi5_start: 1,
            mu37_start: 1,
            mu61_start: 1,
            chi1_start: 1,
            chi2_start: 1,
            chi3_start: 1,
            chi4_start: 1,
            chi5_start: 1,
            psi1_lugs: ".x...xx.x.x..xxx.x.x.xxxx.x.x.x.x.x..x.xx.x".into(),
            psi2_lugs: ".xx.x.xxx..x.x.x..x.xx.x.xxx.x....x.xx.x.x.x..x".into(),
            psi3_lugs: ".x.x.x..xxx....x.x.xx.x.x.x..xxx.x.x..x.x.xx..x.x.x".into(),
            psi4_lugs: ".xx...xxxxx.x.x.xx...x.xx.x.x..x.x.xx.x..x.x.x.x.x.x.".into(),
            psi5_lugs: "xx...xx.x..x.xx.x...x.x.x.x.x.x.x.x.xx..xxxx.x.x...xx.x..x.".into(),
            mu37_lugs: "x.x.x.x.x.x...x.x.x...x.x.x...x.x....".into(),
            mu61_lugs: ".xxxx.xxxx.xxx.xxxx.xx....xxx.xxxx.xxxx.xxxx.xxxx.xxx.xxxx...".into(),
            chi1_lugs: ".x...xxx.x.xxxx.x...x.x..xxx....xx.xxxx..".into(),
            chi2_lugs: "x..xxx...x.xxxx..xx..x..xx.xx..".into(),
            chi3_lugs: "..xx..x.xxx...xx...xx..xx.xx.".into(),
            chi4_lugs: "xx..x..xxxx..xx.xxx....x..".into(),
            chi5_lugs: "xx..xx....xxxx.x..x.x..".into(),
        }
    }
}
impl crate::registry::Operation for Params {
    fn validate(&self) -> crate::engine::Result<()> {
        if !(1..=43).contains(&self.psi1_start) {
            return Err(super::invalid("psi1_start outside 1..43"));
        }
        if !(1..=47).contains(&self.psi2_start) {
            return Err(super::invalid("psi2_start outside 1..47"));
        }
        if !(1..=51).contains(&self.psi3_start) {
            return Err(super::invalid("psi3_start outside 1..51"));
        }
        if !(1..=53).contains(&self.psi4_start) {
            return Err(super::invalid("psi4_start outside 1..53"));
        }
        if !(1..=59).contains(&self.psi5_start) {
            return Err(super::invalid("psi5_start outside 1..59"));
        }
        if !(1..=37).contains(&self.mu37_start) {
            return Err(super::invalid("mu37_start outside 1..37"));
        }
        if !(1..=61).contains(&self.mu61_start) {
            return Err(super::invalid("mu61_start outside 1..61"));
        }
        if !(1..=41).contains(&self.chi1_start) {
            return Err(super::invalid("chi1_start outside 1..41"));
        }
        if !(1..=31).contains(&self.chi2_start) {
            return Err(super::invalid("chi2_start outside 1..31"));
        }
        if !(1..=29).contains(&self.chi3_start) {
            return Err(super::invalid("chi3_start outside 1..29"));
        }
        if !(1..=26).contains(&self.chi4_start) {
            return Err(super::invalid("chi4_start outside 1..26"));
        }
        if !(1..=23).contains(&self.chi5_start) {
            return Err(super::invalid("chi5_start outside 1..23"));
        }
        if self.psi1_lugs.len() != 43 || !self.psi1_lugs.bytes().all(|b| matches!(b, 120 | 46 | 88))
        {
            return Err(super::invalid("Invalid psi1_lugs"));
        }
        if self.psi2_lugs.len() != 47 || !self.psi2_lugs.bytes().all(|b| matches!(b, 120 | 46 | 88))
        {
            return Err(super::invalid("Invalid psi2_lugs"));
        }
        if self.psi3_lugs.len() != 51 || !self.psi3_lugs.bytes().all(|b| matches!(b, 120 | 46 | 88))
        {
            return Err(super::invalid("Invalid psi3_lugs"));
        }
        if self.psi4_lugs.len() != 53 || !self.psi4_lugs.bytes().all(|b| matches!(b, 120 | 46 | 88))
        {
            return Err(super::invalid("Invalid psi4_lugs"));
        }
        if self.psi5_lugs.len() != 59 || !self.psi5_lugs.bytes().all(|b| matches!(b, 120 | 46 | 88))
        {
            return Err(super::invalid("Invalid psi5_lugs"));
        }
        if self.mu37_lugs.len() != 37 || !self.mu37_lugs.bytes().all(|b| matches!(b, 120 | 46 | 88))
        {
            return Err(super::invalid("Invalid mu37_lugs"));
        }
        if self.mu61_lugs.len() != 61 || !self.mu61_lugs.bytes().all(|b| matches!(b, 120 | 46 | 88))
        {
            return Err(super::invalid("Invalid mu61_lugs"));
        }
        if self.chi1_lugs.len() != 41 || !self.chi1_lugs.bytes().all(|b| matches!(b, 120 | 46 | 88))
        {
            return Err(super::invalid("Invalid chi1_lugs"));
        }
        if self.chi2_lugs.len() != 31 || !self.chi2_lugs.bytes().all(|b| matches!(b, 120 | 46 | 88))
        {
            return Err(super::invalid("Invalid chi2_lugs"));
        }
        if self.chi3_lugs.len() != 29 || !self.chi3_lugs.bytes().all(|b| matches!(b, 120 | 46 | 88))
        {
            return Err(super::invalid("Invalid chi3_lugs"));
        }
        if self.chi4_lugs.len() != 26 || !self.chi4_lugs.bytes().all(|b| matches!(b, 120 | 46 | 88))
        {
            return Err(super::invalid("Invalid chi4_lugs"));
        }
        if self.chi5_lugs.len() != 23 || !self.chi5_lugs.bytes().all(|b| matches!(b, 120 | 46 | 88))
        {
            return Err(super::invalid("Invalid chi5_lugs"));
        }
        Ok(())
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("lorenz", self, data, max, |input, args| {
            Lorenz.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("lorenz",4700,super::Bytes,super::Text).with_metadata(info!("crypto","Simulate a historical Lorenz machine with custom wheel settings.",["互操作"],"HELLO","text"))}
