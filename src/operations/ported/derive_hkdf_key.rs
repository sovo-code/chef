// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Derive HKDF key operation.
 * -----------------------------------------------------------------------------
 */

use ring::{hkdf, hkdf::KeyType};

use super::{Failure, Param};

/// Derive HKDF key operation
struct DeriveHKDFKey;

impl DeriveHKDFKey {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let salt_bytes = self.parse_arg_bytes(args.first())?;
        let info_bytes = self.parse_arg_bytes(args.get(1))?;
        let hash_func = args.get(2).and_then(|v| v.as_str()).unwrap_or("SHA256");
        let extract_mode = args.get(3).and_then(|v| v.as_str()).unwrap_or("with salt");
        let l = args.get(4).and_then(|v| v.as_usize()).unwrap_or(16);

        let algorithm = match hash_func {
            "SHA1" => hkdf::HKDF_SHA1_FOR_LEGACY_USE_ONLY,
            "SHA256" => hkdf::HKDF_SHA256,
            "SHA384" => hkdf::HKDF_SHA384,
            "SHA512" => hkdf::HKDF_SHA512,
            _ => {
                return Err(Failure::InvalidArgument {
                    name: "Hashing function".to_string(),
                    reason: format!(
                        "Unsupported hashing function: {}. Supported: SHA1, SHA256, SHA384, SHA512",
                        hash_func
                    ),
                });
            }
        };

        let prk = match extract_mode {
            "with salt" => {
                let salt = hkdf::Salt::new(algorithm, &salt_bytes);
                salt.extract(&input)
            }
            "no salt" => {
                let salt = hkdf::Salt::new(algorithm, &vec![0u8; algorithm.len()]);
                salt.extract(&input)
            }
            "skip" => {
                // In "skip" mode, the input is already the PRK
                hkdf::Prk::new_less_safe(algorithm, &input)
            }
            _ => {
                return Err(Failure::InvalidArgument {
                    name: "Extract mode".to_string(),
                    reason: format!("Unsupported extract mode: {}", extract_mode),
                });
            }
        };

        let mut okm = vec![0u8; l];
        let info = [info_bytes.as_slice()];
        prk.expand(&info, CustomOkm(l))
            .map_err(|_| Failure::ProcessingError("HKDF expansion failed".to_string()))?
            .fill(&mut okm)
            .map_err(|_| Failure::ProcessingError("HKDF fill failed".to_string()))?;

        Ok(hex::encode(okm).into_bytes())
    }
}

impl DeriveHKDFKey {
    fn parse_arg_bytes(&self, arg: Option<&Param>) -> Result<Vec<u8>, Failure> {
        arg.map(super::key_bytes)
            .transpose()
            .map(Option::unwrap_or_default)
    }
}

struct CustomOkm(usize);

impl hkdf::KeyType for CustomOkm {
    fn len(&self) -> usize {
        self.0
    }
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum HashingFunctionChoice {
    #[serde(rename = "SHA1")]
    V0,
    #[serde(rename = "SHA256")]
    V1,
    #[serde(rename = "SHA384")]
    V2,
    #[serde(rename = "SHA512")]
    V3,
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum ExtractModeChoice {
    #[serde(rename = "with salt")]
    V0,
    #[serde(rename = "no salt")]
    V1,
    #[serde(rename = "skip")]
    V2,
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    salt: String,
    info: String,
    hashing_function: HashingFunctionChoice,
    extract_mode: ExtractModeChoice,
    #[schemars(range(min = 1, max = 4096))]
    l_number_of_output_octets: i64,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            salt: "".into(),
            info: "".into(),
            hashing_function: HashingFunctionChoice::V1,
            extract_mode: ExtractModeChoice::V0,
            l_number_of_output_octets: 16,
        }
    }
}
impl crate::registry::Operation for Params {
    fn validate(&self) -> crate::engine::Result<()> {
        if !(1..=4096).contains(&self.l_number_of_output_octets) {
            return Err(super::invalid("l_number_of_output_octets outside 1..4096"));
        }
        Ok(())
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("derive_hkdf_key", self, data, max, |input, args| {
            DeriveHKDFKey.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("derive_hkdf_key",4070,super::Bytes,super::Text).with_metadata(info!("crypto","A simple Hashed Message Authenticaton Code (HMAC)-based key derivation function (HKDF), defined in RFC5869.",["互操作"],"ABC","text")).with_sample_args("{}")}
