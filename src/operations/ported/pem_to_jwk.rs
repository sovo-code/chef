// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the PEM to JWK operation.
 * -----------------------------------------------------------------------------
 */

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use openssl::{pkey::PKey, rsa::Rsa};
use serde_json::{Value, json};
use x509_parser::prelude::*;

use super::{Failure, Param};

/// PEM to JWK operation
struct PEMToJWK;

impl PEMToJWK {
    fn transform(&self, input: Vec<u8>, _args: &[Param]) -> Result<Vec<u8>, Failure> {
        let input_str = String::from_utf8_lossy(&input);
        let mut output = String::new();

        let pem_regex = regex::Regex::new(r"-----BEGIN (?P<type>[A-Z][A-Z ]+[A-Z])-----\s*(?P<data>[^-]+)-----END (?P<type2>[A-Z][A-Z ]+[A-Z])-----").unwrap();

        for cap in pem_regex.captures_iter(&input_str) {
            if cap["type"] != cap["type2"] {
                return Err(Failure::InvalidInput("Mismatched PEM labels".into()));
            }
            let pem_type = &cap["type"];
            let data_str = &cap["data"].replace(|c: char| c.is_whitespace(), "");
            let data = base64::engine::general_purpose::STANDARD
                .decode(data_str)
                .map_err(|_| {
                    Failure::ProcessingError("Failed to decode base64 in PEM".to_string())
                })?;

            let jwk = if pem_type.contains("CERTIFICATE") {
                let (_, cert) = X509Certificate::from_der(&data).map_err(|e| {
                    Failure::ProcessingError(format!("Failed to parse certificate: {}", e))
                })?;
                key_to_jwk(cert.public_key().raw)?
            } else if pem_type.contains("PUBLIC KEY") {
                if pem_type == "RSA PUBLIC KEY" {
                    let rsa = Rsa::public_key_from_der_pkcs1(&data)
                        .map_err(|_| Failure::InvalidInput("Invalid RSA public key".into()))?;
                    json!({"kty":"RSA","n":URL_SAFE_NO_PAD.encode(rsa.n().to_vec()),"e":URL_SAFE_NO_PAD.encode(rsa.e().to_vec())})
                } else {
                    key_to_jwk(&data)?
                }
            } else if pem_type.contains("PRIVATE KEY") {
                let rsa = PKey::private_key_from_der(&data)
                    .and_then(|k| k.rsa())
                    .or_else(|_| Rsa::private_key_from_der(&data))
                    .map_err(|_| Failure::InvalidInput("Expected RSA private key".into()))?;
                let part = |v: Option<&openssl::bn::BigNumRef>| {
                    v.map(|v| URL_SAFE_NO_PAD.encode(v.to_vec()))
                        .ok_or_else(|| Failure::InvalidInput("Incomplete private key".into()))
                };
                json!({"kty":"RSA","n":URL_SAFE_NO_PAD.encode(rsa.n().to_vec()),"e":URL_SAFE_NO_PAD.encode(rsa.e().to_vec()),"d":URL_SAFE_NO_PAD.encode(rsa.d().to_vec()),"p":part(rsa.p())?,"q":part(rsa.q())?,"dp":part(rsa.dmp1())?,"dq":part(rsa.dmq1())?,"qi":part(rsa.iqmp())?})
            } else {
                continue;
            };

            if !output.is_empty() {
                output.push('\n');
            }
            output.push_str(&serde_json::to_string(&jwk).unwrap());
        }

        if output.is_empty() {
            return Err(Failure::InvalidInput("No keys supplied".into()));
        }
        Ok(output.into_bytes())
    }
}

fn key_to_jwk(key_der: &[u8]) -> Result<Value, Failure> {
    // Try to parse as SubjectPublicKeyInfo
    let (_, spki) = SubjectPublicKeyInfo::from_der(key_der)
        .map_err(|e| Failure::ProcessingError(format!("Failed to parse SPKI: {}", e)))?;

    let oid = spki.algorithm.algorithm.to_string();

    // RSA: 1.2.840.113549.1.1.1
    if oid == "1.2.840.113549.1.1.1" {
        let rsa_pub = PKey::public_key_from_der(key_der)
            .and_then(|key| key.rsa())
            .or_else(|_| Rsa::public_key_from_der(key_der))
            .map_err(|e| Failure::ProcessingError(format!("Failed to parse RSA key: {e}")))?;

        return Ok(json!({
            "kty": "RSA",
            "n": URL_SAFE_NO_PAD.encode(rsa_pub.n().to_vec()),
            "e": URL_SAFE_NO_PAD.encode(rsa_pub.e().to_vec()),
        }));
    }

    // EC: 1.2.840.10045.2.1
    if oid == "1.2.840.10045.2.1" {
        return Err(Failure::ProcessingError(
            "EC public-key JWK conversion is not supported; this operation accepts RSA keys"
                .to_string(),
        ));
    }

    Err(Failure::ProcessingError(format!(
        "Unsupported key algorithm OID: {}",
        oid
    )))
}
#[derive(Default, serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("pem_to_jwk", self, data, max, |input, args| {
            PEMToJWK.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("pem_to_jwk",4590,super::Bytes,super::Text).with_metadata(info!("format","Convert PEM RSA keys or certificates to JSON Web Keys.",["互操作"],"-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA54lY+ZXt1qgYJUHGVA/p\ncJV22Xk+1DGVUjURjTOr8E1rYJiJ3yazk41KZbZ3cQ58mn4z681IL48xOJ1fgVIc\n2rSXh/HfzBchFn8o70ibxv3VSeK7QfYPF2VhIM94hT6hUQ+N6sKFkyzcNHj/ROSd\nWfiPnkdO39+c9I/Bsb13OeJavxaeX70suABMKFLHZyCQI2v9+pYEo5ZL3UmnEvHT\n5oAcZVF56/EtlO9OZq4uW6Mutsc2Fn2wuLNWHMrqQ9T45mUw5r0J67ql8hzI1oP9\nEWm3sa/DItpw3+EJzy5mhyyGgT8+L6cdp331EcuprsoGixSnoVqOPUi63RMYh+Aq\nRQIDAQAB\n-----END PUBLIC KEY-----","text"))}
