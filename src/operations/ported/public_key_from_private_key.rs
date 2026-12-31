// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Public Key from Private Key operation.
 * -----------------------------------------------------------------------------
 */

use k256::SecretKey as K256SecretKey;

use p256::SecretKey as P256SecretKey;
use p256::pkcs8::{DecodePrivateKey, EncodePublicKey, LineEnding};
use regex::Regex;

use super::{Failure, Param};
// Removed redundant and failing spki import

/// Public Key from Private Key operation
struct PubKeyFromPrivKeyOp;

impl PubKeyFromPrivKeyOp {
    fn transform(&self, input: Vec<u8>, _args: &[Param]) -> Result<Vec<u8>, Failure> {
        let input_str = String::from_utf8_lossy(&input);
        let mut output = String::new();

        // Regex to find PEM blocks
        let re =
            Regex::new(r"(?s)-----BEGIN (?P<type>[A-Z ]+)-----.*?-----END [A-Z ]+-----").unwrap();

        for caps in re.captures_iter(&input_str) {
            let full_pem = caps.get(0).unwrap().as_str();

            // Try P256 EC (PKCS#8)
            if let Ok(secret_key) = P256SecretKey::from_pkcs8_pem(full_pem) {
                let pub_key = secret_key.public_key();
                if let Ok(pub_pem) = pub_key.to_public_key_pem(LineEnding::LF) {
                    output.push_str(&pub_pem);
                    continue;
                }
            }

            // Try K256 EC (PKCS#8)
            if let Ok(secret_key) = K256SecretKey::from_pkcs8_pem(full_pem) {
                let pub_key = secret_key.public_key();
                if let Ok(pub_pem) = pub_key.to_public_key_pem(LineEnding::LF) {
                    output.push_str(&pub_pem);
                    continue;
                }
            }
        }

        if output.is_empty() {
            return Err(Failure::InvalidInput("Unsupported PKCS#8 PEM key".into()));
        }
        Ok(output.into_bytes())
    }
}
#[derive(Default, serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply(
            "public_key_from_private_key",
            self,
            data,
            max,
            |input, args| PubKeyFromPrivKeyOp.transform(input, args),
        )
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("public_key_from_private_key",4440,super::Bytes,super::Text).with_metadata(info!("format","Extract a P-256 or secp256k1 public key from PKCS#8 PEM.",["互操作"],"-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgQf9XRAhj0WnTd0oE\n6nA8ayawH7ER8R/ei3m9r517R9+hRANCAARX0Tr2+tcoqtLf22Y1UTSJaaYYim4D\nqN8An/fichPZe6S7XOku29xvb9oU5dVC1KLO9XKNXA8WJg38RoFaNNmt\n-----END PRIVATE KEY-----","text")).with_sample_args("{}")}
