// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Scrypt operation.
 * -----------------------------------------------------------------------------
 */

use scrypt::scrypt;

use super::{Failure, Param};

/// Scrypt operation
struct ScryptOp;

impl ScryptOp {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let salt_bytes = args
            .first()
            .map(super::key_bytes)
            .transpose()?
            .unwrap_or_default();
        let n = args.get(1).and_then(|v| v.as_f64()).unwrap_or(16384.0) as u32;
        let r = args.get(2).and_then(|v| v.as_f64()).unwrap_or(8.0) as u32;
        let p = args.get(3).and_then(|v| v.as_f64()).unwrap_or(1.0) as u32;
        let key_len = args.get(4).and_then(|v| v.as_f64()).unwrap_or(64.0) as usize;

        if n < 2 || (n & (n - 1)) != 0 {
            return Err(Failure::InvalidArgument {
                name: "Iterations (N)".to_string(),
                reason: "N must be a power of 2 greater than 1".to_string(),
            });
        }
        let log_n = (n as f32).log2() as u8;

        let params =
            scrypt::Params::new(log_n, r, p, key_len).map_err(|e| Failure::InvalidArgument {
                name: "Parameters".to_string(),
                reason: format!("Invalid scrypt parameters: {}", e),
            })?;

        let mut output = vec![0u8; key_len];
        scrypt(&input, &salt_bytes, &params, &mut output)
            .map_err(|e| Failure::ProcessingError(format!("Scrypt failed: {}", e)))?;

        Ok(hex::encode(output).into_bytes())
    }
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    salt: String,
    #[schemars(range(min = 2, max = 65536))]
    iterations_n: i64,
    #[schemars(range(min = 1, max = 16))]
    memory_factor_r: i64,
    #[schemars(range(min = 1, max = 4))]
    parallelization_factor_p: i64,
    #[schemars(range(min = 10, max = 128))]
    key_length: i64,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            salt: "".into(),
            iterations_n: 16384,
            memory_factor_r: 8,
            parallelization_factor_p: 1,
            key_length: 64,
        }
    }
}
impl crate::registry::Operation for Params {
    fn validate(&self) -> crate::engine::Result<()> {
        if !(2..=65536).contains(&self.iterations_n) {
            return Err(super::invalid("iterations_n outside 2..65536"));
        }
        if !(1..=16).contains(&self.memory_factor_r) {
            return Err(super::invalid("memory_factor_r outside 1..16"));
        }
        if !(1..=4).contains(&self.parallelization_factor_p) {
            return Err(super::invalid("parallelization_factor_p outside 1..4"));
        }
        if !(10..=128).contains(&self.key_length) {
            return Err(super::invalid("key_length outside 10..128"));
        }
        if !(self.iterations_n as u64).is_power_of_two()
            || self.iterations_n * self.memory_factor_r > 524288
        {
            return Err(super::invalid("Invalid scrypt work factors"));
        }
        Ok(())
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("scrypt", self, data, max, |input, args| {
            ScryptOp.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("scrypt",4170,super::Bytes,super::Text).with_metadata(info!("crypto","Apply Scrypt to local input.",["互操作"],"ABC","text")).with_sample_args("{\"salt\":\"salt\",\"iterations_n\":1024}")}
