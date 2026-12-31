// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the HTTP request operation.
 * -----------------------------------------------------------------------------
 */

use std::{io::Read, str::FromStr, time::Duration};

use reqwest::{
    blocking::Client,
    header::{HeaderMap, HeaderName, HeaderValue},
};

use super::{Failure, Param};

/// HTTP request operation
struct HTTPRequest;

impl HTTPRequest {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let method_str = args.first().and_then(|v| v.as_str()).unwrap_or("GET");
        let url = args.get(1).and_then(|v| v.as_str()).unwrap_or("");
        let headers_text = args.get(2).and_then(|v| v.as_str()).unwrap_or("");
        let show_metadata = args.get(4).and_then(|v| v.as_bool()).unwrap_or(false);

        let target = endpoint(url, false)?;
        let send = args[5].as_bool().unwrap_or(false);
        let method =
            reqwest::Method::from_str(method_str).map_err(|_| Failure::InvalidArgument {
                name: "Method".to_string(),
                reason: format!("Invalid method: {}", method_str),
            })?;

        let mut headers = HeaderMap::new();
        for line in headers_text.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            if !line.contains(':') {
                return Err(Failure::InvalidInput("Invalid header".into()));
            }
            let parts: Vec<&str> = line.splitn(2, ':').collect();
            if parts.len() == 2 {
                let key = HeaderName::from_str(parts[0].trim()).map_err(|e| {
                    Failure::InvalidArgument {
                        name: "Headers".to_string(),
                        reason: format!("Invalid header name: {}", e),
                    }
                })?;
                let value = HeaderValue::from_str(parts[1].trim()).map_err(|e| {
                    Failure::InvalidArgument {
                        name: "Headers".to_string(),
                        reason: format!("Invalid header value: {}", e),
                    }
                })?;
                if matches!(
                    key.as_str(),
                    "host"
                        | "content-length"
                        | "connection"
                        | "transfer-encoding"
                        | "upgrade"
                        | "proxy-authorization"
                        | "proxy-connection"
                ) {
                    return Err(Failure::InvalidInput("Reserved transport header".into()));
                }
                headers.insert(key, value);
            }
        }

        if !send {
            return Ok(serde_json::json!({"sent":false,"method":method_str,"url":target.as_str(),"body_bytes":if matches!(method_str,"GET"|"HEAD"){0}else{input.len()},"header_count":headers.len()}).to_string().into_bytes());
        }
        let client = direct(&target)?;
        let mut request = client.request(method, target).headers(headers);

        if method_str != "GET" && method_str != "HEAD" {
            request = request.body(input);
        }

        let response = request
            .send()
            .map_err(|e| Failure::ProcessingError(e.without_url().to_string()))?;

        let status = response.status();
        let resp_headers = response.headers().clone();
        let mut body = Vec::new();
        response
            .take(8388609)
            .read_to_end(&mut body)
            .map_err(|_| Failure::ProcessingError("Could not read HTTP response".into()))?;
        if body.len() > 8388608 {
            return Err(Failure::ProcessingError(
                "HTTP response exceeds 8 MiB".into(),
            ));
        }
        if show_metadata {
            let mut meta = format!("####\n  Status: {}\n  Exposed headers:\n", status);
            for (key, value) in resp_headers.iter() {
                meta.push_str(&format!(
                    "    {}: {}\n",
                    key,
                    value.to_str().unwrap_or("[invalid]")
                ));
            }
            meta.push_str("####\n\n");
            let mut result = meta.into_bytes();
            result.extend_from_slice(&body);
            Ok(result)
        } else {
            Ok(body)
        }
    }
}

pub(super) fn endpoint(raw: &str, dns: bool) -> Result<url::Url, Failure> {
    let bad = || {
        Failure::InvalidInput(
            "Expected an HTTPS URL, or HTTP on loopback, without credentials or fragments".into(),
        )
    };
    let url = url::Url::parse(raw).map_err(|_| bad())?;
    if !(url.scheme() == "https"
        || (!dns
            && url.scheme() == "http"
            && matches!(url.host_str(), Some("127.0.0.1" | "[::1]"))))
        || url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || dns && url.query().is_some()
    {
        return Err(bad());
    }
    Ok(url)
}
pub(super) fn direct(url: &url::Url) -> Result<Client, Failure> {
    let allowed = std::env::var("CHEF_ALLOWED_URL")
        .ok()
        .and_then(|s| url::Url::parse(&s).ok());
    if allowed.as_ref() != Some(url) {
        return Err(Failure::InvalidInput(
            "Set CHEF_ALLOWED_URL to the exact service endpoint to send requests".into(),
        ));
    }
    Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|e| Failure::ProcessingError(e.to_string()))
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum MethodChoice {
    #[serde(rename = "GET")]
    V0,
    #[serde(rename = "HEAD")]
    V1,
    #[serde(rename = "POST")]
    V2,
    #[serde(rename = "PUT")]
    V3,
    #[serde(rename = "PATCH")]
    V4,
    #[serde(rename = "DELETE")]
    V5,
    #[serde(rename = "OPTIONS")]
    V6,
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum ModeChoice {
    #[serde(rename = "Cross-Origin Resource Sharing")]
    V0,
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    method: MethodChoice,
    url: String,
    headers: String,
    mode: ModeChoice,
    show_response_metadata: bool,
    send: bool,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            method: MethodChoice::V0,
            url: "".into(),
            headers: "".into(),
            mode: ModeChoice::V0,
            show_response_metadata: false,
            send: false,
        }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("http_request", self, data, max, |input, args| {
            HTTPRequest.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("http_request",4850,super::Bytes,super::Bytes).with_metadata(info!("network","Preview or send one direct HTTP request.",["网络"],"sample","text")).with_sample_args("{\"url\": \"https://example.invalid/\"}")}
