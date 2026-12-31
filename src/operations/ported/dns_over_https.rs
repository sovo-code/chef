// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the DNS over HTTPS operation.
 * -----------------------------------------------------------------------------
 */

use std::io::Read;

use super::{Failure, Param};

const MAX_RESPONSE_BYTES: u64 = 8 * 1024 * 1024;

fn resolver_url(
    resolver: &str,
    domain: &str,
    request_type: &str,
    disable_dnssec: bool,
) -> Result<url::Url, Failure> {
    let mut url = url::Url::parse(resolver).map_err(|e| Failure::InvalidArgument {
        name: "Resolver".to_string(),
        reason: format!("Invalid Resolver URL: {}", e),
    })?;
    url.query_pairs_mut()
        .append_pair("name", domain.trim())
        .append_pair("type", request_type)
        .append_pair("cd", if disable_dnssec { "true" } else { "false" });
    Ok(url)
}

fn format_response(body: &[u8], just_answer: bool) -> Result<Vec<u8>, Failure> {
    let data: serde_json::Value = serde_json::from_slice(body)
        .map_err(|e| Failure::ProcessingError(format!("Error parsing JSON response: {}", e)))?;

    if just_answer {
        let extracted = data
            .get("Answer")
            .and_then(|answers| answers.as_array())
            .map(|answers| {
                answers
                    .iter()
                    .filter_map(|answer| answer.get("data").cloned())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        return serde_json::to_vec_pretty(&serde_json::Value::Array(extracted))
            .map_err(|e| Failure::ProcessingError(format!("Error serializing response: {}", e)));
    }

    serde_json::to_vec_pretty(&data)
        .map_err(|e| Failure::ProcessingError(format!("Error serializing response: {}", e)))
}

/// DNS over HTTPS operation
struct DnsOverHttps;

impl DnsOverHttps {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let resolver = args
            .first()
            .and_then(|a| a.as_str())
            .unwrap_or("https://cloudflare-dns.com/dns-query");
        let request_type = args.get(1).and_then(|a| a.as_str()).unwrap_or("A");
        let just_answer = args.get(2).and_then(|a| a.as_bool()).unwrap_or(false);
        let disable_dnssec = args.get(3).and_then(|a| a.as_bool()).unwrap_or(false);

        let domain = std::str::from_utf8(&input)
            .map_err(|_| Failure::InvalidInput("Invalid domain".into()))?
            .trim()
            .trim_end_matches('.');
        if domain.len() > 253
            || domain.split('.').any(|s| {
                s.is_empty()
                    || s.len() > 63
                    || s.starts_with('-')
                    || s.ends_with('-')
                    || !s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        {
            return Err(Failure::InvalidInput(
                "Expected a single ASCII domain name".into(),
            ));
        }
        let base = super::http_request::endpoint(resolver, true)?;
        let url = resolver_url(resolver, domain, request_type, disable_dnssec)?;
        if !args[4].as_bool().unwrap_or(false) {
            return Ok(serde_json::json!({"sent":false,"method":"GET","url":url.as_str(),"answer_data_only":just_answer}).to_string().into_bytes());
        }
        let client = super::http_request::direct(&base)?;
        let response = client
            .get(url.clone())
            .header("Accept", "application/dns-json")
            .send()
            .map_err(|e| Failure::ProcessingError(e.without_url().to_string()))?;

        let status = response.status();
        if !status.is_success() {
            return Err(Failure::ProcessingError(format!(
                "HTTP request failed with status: {}",
                status
            )));
        }

        if response
            .content_length()
            .is_some_and(|length| length > MAX_RESPONSE_BYTES)
        {
            return Err(Failure::ProcessingError(
                "DNS response exceeds the 8 MiB limit".to_string(),
            ));
        }
        let mut body = Vec::new();
        response
            .take(MAX_RESPONSE_BYTES + 1)
            .read_to_end(&mut body)
            .map_err(|e| Failure::ProcessingError(format!("Error reading response: {e}")))?;
        if body.len() as u64 > MAX_RESPONSE_BYTES {
            return Err(Failure::ProcessingError(
                "DNS response exceeds the 8 MiB limit".to_string(),
            ));
        }
        format_response(&body, just_answer)
    }
}

#[cfg(test)]
mod tests {
    use super::{format_response, resolver_url};

    const RESPONSE: &[u8] =
        br#"{"Status":0,"Answer":[{"name":"example.com.","type":1,"TTL":60,"data":"192.0.2.1"}]}"#;

    #[test]
    fn resolver_url_encodes_query_and_dnssec_flag() {
        let url = resolver_url(
            "https://resolver.example/dns-query",
            "example.com",
            "AAAA",
            true,
        )
        .unwrap();
        assert_eq!(
            url.as_str(),
            "https://resolver.example/dns-query?name=example.com&type=AAAA&cd=true"
        );
        let pairs = url.query_pairs().collect::<Vec<_>>();
        assert!(
            pairs
                .iter()
                .any(|pair| pair.0 == "name" && pair.1 == "example.com")
        );
        assert!(
            pairs
                .iter()
                .any(|pair| pair.0 == "type" && pair.1 == "AAAA")
        );
        assert!(pairs.iter().any(|pair| pair.0 == "cd" && pair.1 == "true"));
    }

    #[test]
    fn response_formatter_preserves_document_or_extracts_answers() {
        let complete: serde_json::Value =
            serde_json::from_slice(&format_response(RESPONSE, false).unwrap()).unwrap();
        assert_eq!(complete["Status"], 0);
        assert_eq!(complete["Answer"][0]["name"], "example.com.");

        let answers: serde_json::Value =
            serde_json::from_slice(&format_response(RESPONSE, true).unwrap()).unwrap();
        assert_eq!(answers, serde_json::json!(["192.0.2.1"]));
        assert_eq!(
            format_response(RESPONSE, true).unwrap(),
            b"[\n  \"192.0.2.1\"\n]"
        );
    }

    #[test]
    fn response_formatter_rejects_invalid_json() {
        assert!(format_response(b"not json", false).is_err());
    }
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum RequestTypeChoice {
    #[serde(rename = "A")]
    V0,
    #[serde(rename = "AAAA")]
    V1,
    #[serde(rename = "CNAME")]
    V2,
    #[serde(rename = "MX")]
    V3,
    #[serde(rename = "NS")]
    V4,
    #[serde(rename = "TXT")]
    V5,
    #[serde(rename = "SOA")]
    V6,
    #[serde(rename = "CAA")]
    V7,
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    resolver: String,
    request_type: RequestTypeChoice,
    answer_data_only: bool,
    disable_dnssec_validation: bool,
    send: bool,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            resolver: "https://cloudflare-dns.com/dns-query".into(),
            request_type: RequestTypeChoice::V0,
            answer_data_only: false,
            disable_dnssec_validation: false,
            send: false,
        }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("dns_over_https", self, data, max, |input, args| {
            DnsOverHttps.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("dns_over_https",4860,super::Bytes,super::Text).with_metadata(info!("network","Preview or send one direct DNS-over-HTTPS JSON query.",["网络"],"example.org","text"))}
