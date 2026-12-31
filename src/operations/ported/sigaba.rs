// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the SIGABA operation.
 * -----------------------------------------------------------------------------
 */

use super::{Failure, Param};

struct SigabaOp;

impl SigabaOp {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let input_str = String::from_utf8_lossy(&input);

        let mut cipher_rotors = Vec::new();
        for i in 0..5 {
            let wiring = args[i * 3].as_str().unwrap_or("SRGWANHPJZFXVIDQCEUKBYOLMT");
            let rev = args[i * 3 + 1].as_bool().unwrap_or(false);
            let key = args[i * 3 + 2]
                .as_str()
                .unwrap_or("A")
                .chars()
                .next()
                .unwrap_or('A');
            cipher_rotors.push(CRRotor::new(wiring, key, rev));
        }

        let mut control_rotors = Vec::new();
        for i in 5..10 {
            let wiring = args[i * 3].as_str().unwrap_or("SRGWANHPJZFXVIDQCEUKBYOLMT");
            let rev = args[i * 3 + 1].as_bool().unwrap_or(false);
            let key = args[i * 3 + 2]
                .as_str()
                .unwrap_or("A")
                .chars()
                .next()
                .unwrap_or('A');
            control_rotors.push(CRRotor::new(wiring, key, rev));
        }

        let mut index_rotors = Vec::new();
        for i in 15..20 {
            let wiring = args[i * 2].as_str().unwrap_or("6201348957");
            let key = args[i * 2 + 1]
                .as_str()
                .unwrap_or("0")
                .chars()
                .next()
                .unwrap_or('0');
            index_rotors.push(IRotor::new(wiring, key));
        }

        let mode = args[40].as_str().unwrap_or("Encrypt");
        let mut machine = SigabaMachine::new(cipher_rotors, control_rotors, index_rotors);

        let result = if mode == "Encrypt" {
            machine.encrypt(&input_str)
        } else {
            machine.decrypt(&input_str)
        };

        Ok(result.into_bytes())
    }
}

// --- Supporting implementation ---

struct Rotor {
    state: usize,
    num_mapping: Vec<usize>,
    pos_mapping: Vec<usize>,
}

impl Rotor {
    fn new(wire_setting: Vec<usize>, key: usize, rev: bool) -> Self {
        let num_mapping = if !rev {
            wire_setting.clone()
        } else {
            let mut temp = vec![0; wire_setting.len()];
            for (i, &val) in wire_setting.iter().enumerate() {
                temp[val] = i;
            }
            temp
        };

        let length = num_mapping.len();
        let mut pos_mapping = Vec::with_capacity(length);
        if !rev {
            for i in 0..length {
                pos_mapping.push((key + i) % length);
            }
        } else {
            for i in 0..length {
                pos_mapping.push((key + length - i) % length);
            }
        }

        Self {
            state: key,
            num_mapping,
            pos_mapping,
        }
    }

    fn crypt_num(&self, input_pos: usize, direction: &str) -> usize {
        let inp_num = self.pos_mapping[input_pos];
        let out_num = if direction == "leftToRight" {
            self.num_mapping[inp_num]
        } else {
            self.num_mapping.iter().position(|&x| x == inp_num).unwrap()
        };
        self.pos_mapping.iter().position(|&x| x == out_num).unwrap()
    }

    fn step(&mut self) {
        if let Some(last) = self.pos_mapping.pop() {
            self.pos_mapping.insert(0, last);
            self.state = self.pos_mapping[0];
        }
    }
}

struct CRRotor {
    rotor: Rotor,
}

impl CRRotor {
    fn new(wire_setting: &str, key: char, rev: bool) -> Self {
        let wiring: Vec<usize> = wire_setting.chars().map(|c| (c as usize) - 65).collect();
        let key_num = (key as usize) - 65;
        Self {
            rotor: Rotor::new(wiring, key_num, rev),
        }
    }

    fn crypt(&self, input_pos: char, direction: &str) -> char {
        let pos = (input_pos as usize) - 65;
        let out_pos = self.rotor.crypt_num(pos, direction);
        ((out_pos as u8) + 65) as char
    }

    fn step(&mut self) {
        self.rotor.step();
    }
}

struct IRotor {
    rotor: Rotor,
}

impl IRotor {
    fn new(wire_setting: &str, key: char) -> Self {
        let wiring: Vec<usize> = wire_setting.chars().map(|c| (c as usize) - 48).collect();
        let key_num = (key as usize) - 48;
        Self {
            rotor: Rotor::new(wiring, key_num, false),
        }
    }

    fn crypt(&self, input_pos: usize) -> usize {
        self.rotor.crypt_num(input_pos, "leftToRight")
    }
}

struct CipherBank {
    rotors: Vec<CRRotor>,
}

impl CipherBank {
    fn new(rotors: Vec<CRRotor>) -> Self {
        Self { rotors }
    }

    fn encrypt(&self, mut input: char) -> char {
        for rotor in &self.rotors {
            input = rotor.crypt(input, "leftToRight");
        }
        input
    }

    fn decrypt(&self, mut input: char) -> char {
        for rotor in self.rotors.iter().rev() {
            input = rotor.crypt(input, "rightToLeft");
        }
        input
    }

    fn step(&mut self, index_inputs: &[usize]) {
        let logic = [vec![0, 9], vec![7, 8], vec![5, 6], vec![3, 4], vec![1, 2]];
        let mut move_mask = [false; 5];
        for (i, rule) in logic.iter().enumerate() {
            for &idx in index_inputs {
                if rule.contains(&idx) {
                    move_mask[i] = true;
                    break;
                }
            }
        }
        for (i, should_move) in move_mask.iter().enumerate() {
            if *should_move {
                self.rotors[i].step();
            }
        }
    }
}

struct ControlBank {
    rotors: Vec<CRRotor>,
}

impl ControlBank {
    fn new(mut rotors: Vec<CRRotor>) -> Self {
        rotors.reverse();
        Self { rotors }
    }

    fn crypt(&self, mut input: char) -> char {
        for rotor in &self.rotors {
            input = rotor.crypt(input, "rightToLeft");
        }
        input
    }

    fn get_outputs(&self) -> Vec<usize> {
        let outputs = [
            self.crypt('F'),
            self.crypt('G'),
            self.crypt('H'),
            self.crypt('I'),
        ];
        let logic = [
            (1, "B"),
            (2, "C"),
            (3, "DE"),
            (4, "FGH"),
            (5, "IJK"),
            (6, "LMNO"),
            (7, "PQRST"),
            (8, "UVWXYZ"),
            (9, "A"),
        ];
        let mut num_outputs = Vec::new();
        for (val, chars) in logic {
            for &out in &outputs {
                if chars.contains(out) {
                    num_outputs.push(val);
                    break;
                }
            }
        }
        num_outputs
    }

    fn step(&mut self) {
        // Rotors are reversed: [R-hand, 4th, middle, 2nd, L-hand]
        // JS code: MRotor = rotors[1], FRotor = rotors[2], SRotor = rotors[3]
        // In reversed list:
        // index 0: 5th (R-hand)
        // index 1: 4th (M-rotor in JS logic)
        // index 2: 3rd (F-rotor in JS logic)
        // index 3: 2nd (S-rotor in JS logic)
        // index 4: 1st (L-hand)

        // Let's re-verify the JS logic:
        // this.rotors = [...rotors].reverse();
        // const MRotor = this.rotors[1], FRotor = this.rotors[2], SRotor = this.rotors[3];
        // So rotors[1] is the 4th rotor, rotors[2] is 3rd, rotors[3] is 2nd.

        let fr_state = self.rotors[2].rotor.state;
        let mr_state = self.rotors[1].rotor.state;

        if fr_state == 14 {
            // 'O'
            if mr_state == 14 {
                self.rotors[3].step();
            }
            self.rotors[1].step();
        }
        self.rotors[2].step();
    }

    fn go_through_control(&mut self) -> Vec<usize> {
        let outputs = self.get_outputs();
        self.step();
        outputs
    }
}

struct IndexBank {
    rotors: Vec<IRotor>,
}

impl IndexBank {
    fn new(rotors: Vec<IRotor>) -> Self {
        Self { rotors }
    }

    fn crypt(&self, mut input: usize) -> usize {
        for rotor in &self.rotors {
            input = rotor.crypt(input);
        }
        input
    }

    fn go_through_index(&self, control_inputs: Vec<usize>) -> Vec<usize> {
        control_inputs
            .into_iter()
            .map(|inp| self.crypt(inp))
            .collect()
    }
}

struct SigabaMachine {
    cipher_bank: CipherBank,
    control_bank: ControlBank,
    index_bank: IndexBank,
}

impl SigabaMachine {
    fn new(
        cipher_rotors: Vec<CRRotor>,
        control_rotors: Vec<CRRotor>,
        index_rotors: Vec<IRotor>,
    ) -> Self {
        Self {
            cipher_bank: CipherBank::new(cipher_rotors),
            control_bank: ControlBank::new(control_rotors),
            index_bank: IndexBank::new(index_rotors),
        }
    }

    fn step(&mut self) {
        let control_out = self.control_bank.go_through_control();
        let index_out = self.index_bank.go_through_index(control_out);
        self.cipher_bank.step(&index_out);
    }

    fn encrypt_letter(&mut self, mut letter: char) -> char {
        letter = letter.to_ascii_uppercase();
        if letter == ' ' {
            letter = 'Z';
        } else if letter == 'Z' {
            letter = 'X';
        }
        if !letter.is_ascii_alphabetic() {
            return letter;
        }
        let encrypted = self.cipher_bank.encrypt(letter);
        self.step();
        encrypted
    }

    fn decrypt_letter(&mut self, mut letter: char) -> char {
        letter = letter.to_ascii_uppercase();
        if !letter.is_ascii_alphabetic() {
            return letter;
        }
        let mut decrypted = self.cipher_bank.decrypt(letter);
        if decrypted == 'Z' {
            decrypted = ' ';
        }
        self.step();
        decrypted
    }

    fn encrypt(&mut self, msg: &str) -> String {
        msg.chars().map(|c| self.encrypt_letter(c)).collect()
    }

    fn decrypt(&mut self, msg: &str) -> String {
        msg.chars().map(|c| self.decrypt_letter(c)).collect()
    }
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum SigabaModeChoice {
    #[serde(rename = "Encrypt")]
    V0,
    #[serde(rename = "Decrypt")]
    V1,
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    rotor_1st_cipher_rotor: String,
    rotor_1st_cipher_rotor_reversed: bool,
    rotor_1st_cipher_rotor_initial_value: String,
    rotor_2nd_cipher_rotor: String,
    rotor_2nd_cipher_rotor_reversed: bool,
    rotor_2nd_cipher_rotor_initial_value: String,
    rotor_3rd_cipher_rotor: String,
    rotor_3rd_cipher_rotor_reversed: bool,
    rotor_3rd_cipher_rotor_initial_value: String,
    rotor_4th_cipher_rotor: String,
    rotor_4th_cipher_rotor_reversed: bool,
    rotor_4th_cipher_rotor_initial_value: String,
    rotor_5th_cipher_rotor: String,
    rotor_5th_cipher_rotor_reversed: bool,
    rotor_5th_cipher_rotor_initial_value: String,
    rotor_1st_control_rotor: String,
    rotor_1st_control_rotor_reversed: bool,
    rotor_1st_control_rotor_initial_value: String,
    rotor_2nd_control_rotor: String,
    rotor_2nd_control_rotor_reversed: bool,
    rotor_2nd_control_rotor_initial_value: String,
    rotor_3rd_control_rotor: String,
    rotor_3rd_control_rotor_reversed: bool,
    rotor_3rd_control_rotor_initial_value: String,
    rotor_4th_control_rotor: String,
    rotor_4th_control_rotor_reversed: bool,
    rotor_4th_control_rotor_initial_value: String,
    rotor_5th_control_rotor: String,
    rotor_5th_control_rotor_reversed: bool,
    rotor_5th_control_rotor_initial_value: String,
    rotor_1st_index_rotor: String,
    rotor_1st_index_rotor_initial_value: String,
    rotor_2nd_index_rotor: String,
    rotor_2nd_index_rotor_initial_value: String,
    rotor_3rd_index_rotor: String,
    rotor_3rd_index_rotor_initial_value: String,
    rotor_4th_index_rotor: String,
    rotor_4th_index_rotor_initial_value: String,
    rotor_5th_index_rotor: String,
    rotor_5th_index_rotor_initial_value: String,
    sigaba_mode: SigabaModeChoice,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            rotor_1st_cipher_rotor: "SRGWANHPJZFXVIDQCEUKBYOLMT".into(),
            rotor_1st_cipher_rotor_reversed: false,
            rotor_1st_cipher_rotor_initial_value: "A".into(),
            rotor_2nd_cipher_rotor: "SRGWANHPJZFXVIDQCEUKBYOLMT".into(),
            rotor_2nd_cipher_rotor_reversed: false,
            rotor_2nd_cipher_rotor_initial_value: "A".into(),
            rotor_3rd_cipher_rotor: "SRGWANHPJZFXVIDQCEUKBYOLMT".into(),
            rotor_3rd_cipher_rotor_reversed: false,
            rotor_3rd_cipher_rotor_initial_value: "A".into(),
            rotor_4th_cipher_rotor: "SRGWANHPJZFXVIDQCEUKBYOLMT".into(),
            rotor_4th_cipher_rotor_reversed: false,
            rotor_4th_cipher_rotor_initial_value: "A".into(),
            rotor_5th_cipher_rotor: "SRGWANHPJZFXVIDQCEUKBYOLMT".into(),
            rotor_5th_cipher_rotor_reversed: false,
            rotor_5th_cipher_rotor_initial_value: "A".into(),
            rotor_1st_control_rotor: "SRGWANHPJZFXVIDQCEUKBYOLMT".into(),
            rotor_1st_control_rotor_reversed: false,
            rotor_1st_control_rotor_initial_value: "A".into(),
            rotor_2nd_control_rotor: "SRGWANHPJZFXVIDQCEUKBYOLMT".into(),
            rotor_2nd_control_rotor_reversed: false,
            rotor_2nd_control_rotor_initial_value: "A".into(),
            rotor_3rd_control_rotor: "SRGWANHPJZFXVIDQCEUKBYOLMT".into(),
            rotor_3rd_control_rotor_reversed: false,
            rotor_3rd_control_rotor_initial_value: "A".into(),
            rotor_4th_control_rotor: "SRGWANHPJZFXVIDQCEUKBYOLMT".into(),
            rotor_4th_control_rotor_reversed: false,
            rotor_4th_control_rotor_initial_value: "A".into(),
            rotor_5th_control_rotor: "SRGWANHPJZFXVIDQCEUKBYOLMT".into(),
            rotor_5th_control_rotor_reversed: false,
            rotor_5th_control_rotor_initial_value: "A".into(),
            rotor_1st_index_rotor: "6201348957".into(),
            rotor_1st_index_rotor_initial_value: "0".into(),
            rotor_2nd_index_rotor: "6201348957".into(),
            rotor_2nd_index_rotor_initial_value: "0".into(),
            rotor_3rd_index_rotor: "6201348957".into(),
            rotor_3rd_index_rotor_initial_value: "0".into(),
            rotor_4th_index_rotor: "6201348957".into(),
            rotor_4th_index_rotor_initial_value: "0".into(),
            rotor_5th_index_rotor: "6201348957".into(),
            rotor_5th_index_rotor_initial_value: "0".into(),
            sigaba_mode: SigabaModeChoice::V0,
        }
    }
}
impl crate::registry::Operation for Params {
    fn validate(&self) -> crate::engine::Result<()> {
        if self.rotor_1st_cipher_rotor.len() != 26
            || !"ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                .chars()
                .all(|c| self.rotor_1st_cipher_rotor.contains(c))
        {
            return Err(super::invalid("Invalid wiring for rotor_1st_cipher_rotor"));
        }
        if self.rotor_1st_cipher_rotor_initial_value.len() != 1
            || !"ABCDEFGHIJKLMNOPQRSTUVWXYZ".contains(&self.rotor_1st_cipher_rotor_initial_value)
        {
            return Err(super::invalid(
                "Invalid value for rotor_1st_cipher_rotor_initial_value",
            ));
        }
        if self.rotor_2nd_cipher_rotor.len() != 26
            || !"ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                .chars()
                .all(|c| self.rotor_2nd_cipher_rotor.contains(c))
        {
            return Err(super::invalid("Invalid wiring for rotor_2nd_cipher_rotor"));
        }
        if self.rotor_2nd_cipher_rotor_initial_value.len() != 1
            || !"ABCDEFGHIJKLMNOPQRSTUVWXYZ".contains(&self.rotor_2nd_cipher_rotor_initial_value)
        {
            return Err(super::invalid(
                "Invalid value for rotor_2nd_cipher_rotor_initial_value",
            ));
        }
        if self.rotor_3rd_cipher_rotor.len() != 26
            || !"ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                .chars()
                .all(|c| self.rotor_3rd_cipher_rotor.contains(c))
        {
            return Err(super::invalid("Invalid wiring for rotor_3rd_cipher_rotor"));
        }
        if self.rotor_3rd_cipher_rotor_initial_value.len() != 1
            || !"ABCDEFGHIJKLMNOPQRSTUVWXYZ".contains(&self.rotor_3rd_cipher_rotor_initial_value)
        {
            return Err(super::invalid(
                "Invalid value for rotor_3rd_cipher_rotor_initial_value",
            ));
        }
        if self.rotor_4th_cipher_rotor.len() != 26
            || !"ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                .chars()
                .all(|c| self.rotor_4th_cipher_rotor.contains(c))
        {
            return Err(super::invalid("Invalid wiring for rotor_4th_cipher_rotor"));
        }
        if self.rotor_4th_cipher_rotor_initial_value.len() != 1
            || !"ABCDEFGHIJKLMNOPQRSTUVWXYZ".contains(&self.rotor_4th_cipher_rotor_initial_value)
        {
            return Err(super::invalid(
                "Invalid value for rotor_4th_cipher_rotor_initial_value",
            ));
        }
        if self.rotor_5th_cipher_rotor.len() != 26
            || !"ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                .chars()
                .all(|c| self.rotor_5th_cipher_rotor.contains(c))
        {
            return Err(super::invalid("Invalid wiring for rotor_5th_cipher_rotor"));
        }
        if self.rotor_5th_cipher_rotor_initial_value.len() != 1
            || !"ABCDEFGHIJKLMNOPQRSTUVWXYZ".contains(&self.rotor_5th_cipher_rotor_initial_value)
        {
            return Err(super::invalid(
                "Invalid value for rotor_5th_cipher_rotor_initial_value",
            ));
        }
        if self.rotor_1st_control_rotor.len() != 26
            || !"ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                .chars()
                .all(|c| self.rotor_1st_control_rotor.contains(c))
        {
            return Err(super::invalid("Invalid wiring for rotor_1st_control_rotor"));
        }
        if self.rotor_1st_control_rotor_initial_value.len() != 1
            || !"ABCDEFGHIJKLMNOPQRSTUVWXYZ".contains(&self.rotor_1st_control_rotor_initial_value)
        {
            return Err(super::invalid(
                "Invalid value for rotor_1st_control_rotor_initial_value",
            ));
        }
        if self.rotor_2nd_control_rotor.len() != 26
            || !"ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                .chars()
                .all(|c| self.rotor_2nd_control_rotor.contains(c))
        {
            return Err(super::invalid("Invalid wiring for rotor_2nd_control_rotor"));
        }
        if self.rotor_2nd_control_rotor_initial_value.len() != 1
            || !"ABCDEFGHIJKLMNOPQRSTUVWXYZ".contains(&self.rotor_2nd_control_rotor_initial_value)
        {
            return Err(super::invalid(
                "Invalid value for rotor_2nd_control_rotor_initial_value",
            ));
        }
        if self.rotor_3rd_control_rotor.len() != 26
            || !"ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                .chars()
                .all(|c| self.rotor_3rd_control_rotor.contains(c))
        {
            return Err(super::invalid("Invalid wiring for rotor_3rd_control_rotor"));
        }
        if self.rotor_3rd_control_rotor_initial_value.len() != 1
            || !"ABCDEFGHIJKLMNOPQRSTUVWXYZ".contains(&self.rotor_3rd_control_rotor_initial_value)
        {
            return Err(super::invalid(
                "Invalid value for rotor_3rd_control_rotor_initial_value",
            ));
        }
        if self.rotor_4th_control_rotor.len() != 26
            || !"ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                .chars()
                .all(|c| self.rotor_4th_control_rotor.contains(c))
        {
            return Err(super::invalid("Invalid wiring for rotor_4th_control_rotor"));
        }
        if self.rotor_4th_control_rotor_initial_value.len() != 1
            || !"ABCDEFGHIJKLMNOPQRSTUVWXYZ".contains(&self.rotor_4th_control_rotor_initial_value)
        {
            return Err(super::invalid(
                "Invalid value for rotor_4th_control_rotor_initial_value",
            ));
        }
        if self.rotor_5th_control_rotor.len() != 26
            || !"ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                .chars()
                .all(|c| self.rotor_5th_control_rotor.contains(c))
        {
            return Err(super::invalid("Invalid wiring for rotor_5th_control_rotor"));
        }
        if self.rotor_5th_control_rotor_initial_value.len() != 1
            || !"ABCDEFGHIJKLMNOPQRSTUVWXYZ".contains(&self.rotor_5th_control_rotor_initial_value)
        {
            return Err(super::invalid(
                "Invalid value for rotor_5th_control_rotor_initial_value",
            ));
        }
        if self.rotor_1st_index_rotor.len() != 10
            || !"0123456789"
                .chars()
                .all(|c| self.rotor_1st_index_rotor.contains(c))
        {
            return Err(super::invalid("Invalid wiring for rotor_1st_index_rotor"));
        }
        if self.rotor_1st_index_rotor_initial_value.len() != 1
            || !"0123456789".contains(&self.rotor_1st_index_rotor_initial_value)
        {
            return Err(super::invalid(
                "Invalid value for rotor_1st_index_rotor_initial_value",
            ));
        }
        if self.rotor_2nd_index_rotor.len() != 10
            || !"0123456789"
                .chars()
                .all(|c| self.rotor_2nd_index_rotor.contains(c))
        {
            return Err(super::invalid("Invalid wiring for rotor_2nd_index_rotor"));
        }
        if self.rotor_2nd_index_rotor_initial_value.len() != 1
            || !"0123456789".contains(&self.rotor_2nd_index_rotor_initial_value)
        {
            return Err(super::invalid(
                "Invalid value for rotor_2nd_index_rotor_initial_value",
            ));
        }
        if self.rotor_3rd_index_rotor.len() != 10
            || !"0123456789"
                .chars()
                .all(|c| self.rotor_3rd_index_rotor.contains(c))
        {
            return Err(super::invalid("Invalid wiring for rotor_3rd_index_rotor"));
        }
        if self.rotor_3rd_index_rotor_initial_value.len() != 1
            || !"0123456789".contains(&self.rotor_3rd_index_rotor_initial_value)
        {
            return Err(super::invalid(
                "Invalid value for rotor_3rd_index_rotor_initial_value",
            ));
        }
        if self.rotor_4th_index_rotor.len() != 10
            || !"0123456789"
                .chars()
                .all(|c| self.rotor_4th_index_rotor.contains(c))
        {
            return Err(super::invalid("Invalid wiring for rotor_4th_index_rotor"));
        }
        if self.rotor_4th_index_rotor_initial_value.len() != 1
            || !"0123456789".contains(&self.rotor_4th_index_rotor_initial_value)
        {
            return Err(super::invalid(
                "Invalid value for rotor_4th_index_rotor_initial_value",
            ));
        }
        if self.rotor_5th_index_rotor.len() != 10
            || !"0123456789"
                .chars()
                .all(|c| self.rotor_5th_index_rotor.contains(c))
        {
            return Err(super::invalid("Invalid wiring for rotor_5th_index_rotor"));
        }
        if self.rotor_5th_index_rotor_initial_value.len() != 1
            || !"0123456789".contains(&self.rotor_5th_index_rotor_initial_value)
        {
            return Err(super::invalid(
                "Invalid value for rotor_5th_index_rotor_initial_value",
            ));
        }
        Ok(())
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("sigaba", self, data, max, |input, args| {
            SigabaOp.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("sigaba",4710,super::Bytes,super::Text).with_metadata(info!("crypto","Simulate a historical SIGABA machine with custom wheel settings.",["互操作"],"HELLO","text"))}
