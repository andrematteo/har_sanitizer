//! har-sanitize — filter a .har file and/or scrub sensitive data from it.
//!
//! Entry filtering (mutually exclusive):
//!   --keep   <substr>...  keep ONLY entries whose URL matches; drop the rest
//!   --remove <substr>...  remove entries whose URL matches; keep the rest
//!
//! Matching is a case-insensitive substring test against the full request URL,
//! so a pattern can target a host ("keycloak"), a path ("/api-xxx/"), or
//! anything in between.
//!
//! Security scrubbing:
//!   --redact   scrub sensitive data that turns a HAR into an attack vector:
//!              session cookies (request + response), Authorization headers,
//!              token-bearing query params, and tokens in response bodies.
//!              Sensitive values are replaced with "REDACTED" rather than
//!              dropped, so the HAR's shape stays intact for analysis/replay.
//!
//! Lighter, targeted strips are also available:
//!   --strip-cookies / --strip-auth   remove just those request headers.
//!
//! All other HAR fields are preserved untouched (we edit the JSON tree, not a
//! typed model), so the output stays a valid HAR.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Parser;
use serde_json::Value;

const REDACTED: &str = "REDACTED";

/// Header names (lowercase) whose values are credentials/secrets.
const SENSITIVE_HEADERS: &[&str] = &[
    "cookie",
    "set-cookie",
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "x-auth-token",
    "x-csrf-token",
    "x-xsrf-token",
];

/// Query-param names (lowercase) that commonly carry secrets.
const SENSITIVE_QUERY: &[&str] = &[
    "access_token",
    "refresh_token",
    "id_token",
    "token",
    "code",
    "client_secret",
    "password",
    "api_key",
    "apikey",
    "sig",
    "signature",
];

/// JSON keys (lowercase) inside request/response bodies that carry secrets.
const SENSITIVE_BODY_KEYS: &[&str] = &[
    "access_token",
    "refresh_token",
    "id_token",
    "token",
    "client_secret",
    "password",
    "secret",
    "authorization",
];

#[derive(Parser, Debug)]
#[command(
    version,
    about = "Filter a .har by URL and/or scrub sensitive data (cookies, tokens, passwords)."
)]
struct Args {
    /// Input .har file.
    input: PathBuf,

    /// Output file (default: <input>.sanitized.har).
    #[arg(short, long)]
    output: Option<PathBuf>,

    /// Keep ONLY entries whose URL contains any of these substrings; drop the rest.
    #[arg(long, num_args = 1.., conflicts_with = "remove")]
    keep: Vec<String>,

    /// Remove entries whose URL contains any of these substrings; keep the rest.
    #[arg(long, num_args = 1..)]
    remove: Vec<String>,

    /// Scrub ALL sensitive data (cookies, auth headers, token query params,
    /// tokens/passwords in bodies). Recommended before sharing a HAR.
    #[arg(long, default_value_t = false)]
    redact: bool,

    /// Strip Cookie headers from request entries (subset of --redact).
    #[arg(long, default_value_t = false)]
    strip_cookies: bool,

    /// Strip Authorization headers from request entries (subset of --redact).
    #[arg(long, default_value_t = false)]
    strip_auth: bool,

    /// Just list the distinct "METHOD url" entries and exit (no output written).
    #[arg(long, default_value_t = false)]
    list: bool,
}

fn main() -> ExitCode {
    match run(Args::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: Args) -> Result<(), Box<dyn std::error::Error>> {
    let raw = std::fs::read_to_string(&args.input)?;
    let mut har: Value = serde_json::from_str(&raw)?;

    let entries = har
        .get_mut("log")
        .and_then(|log| log.get_mut("entries"))
        .and_then(|entries| entries.as_array_mut())
        .ok_or("invalid HAR: missing 'log.entries' array")?;

    // --list: print distinct "METHOD url" with counts, then stop.
    if args.list {
        let mut seen: BTreeMap<String, usize> = BTreeMap::new();
        for entry in entries.iter() {
            let method = entry
                .pointer("/request/method")
                .and_then(Value::as_str)
                .unwrap_or("?");
            let url = entry
                .pointer("/request/url")
                .and_then(Value::as_str)
                .unwrap_or("?");
            *seen.entry(format!("{method} {url}")).or_insert(0) += 1;
        }
        for (line, count) in &seen {
            println!("{count:>5}  {line}");
        }
        eprintln!(
            "\n{} distinct entr(y/ies), {} total",
            seen.len(),
            entries.len()
        );
        return Ok(());
    }

    let before = entries.len();

    // --- 1. Filter entries by URL ---
    let keep: Vec<String> = args.keep.iter().map(|s| s.to_lowercase()).collect();
    let remove: Vec<String> = args.remove.iter().map(|s| s.to_lowercase()).collect();

    entries.retain(|entry| {
        let url = entry
            .pointer("/request/url")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_lowercase();

        if !keep.is_empty() {
            keep.iter().any(|p| url.contains(p))
        } else if !remove.is_empty() {
            !remove.iter().any(|p| url.contains(p))
        } else {
            true
        }
    });

    let after = entries.len();

    // --- 2. Scrub the survivors ---
    let mut redactions = 0usize;
    for entry in entries.iter_mut() {
        if args.redact {
            redactions += redact_entry(entry);
        } else if args.strip_cookies || args.strip_auth {
            // Lighter mode: remove just the requested request headers.
            if let Some(headers) = entry
                .pointer_mut("/request/headers")
                .and_then(Value::as_array_mut)
            {
                headers.retain(|h| {
                    let name = header_name(h);
                    !((args.strip_cookies && name == "cookie")
                        || (args.strip_auth && name == "authorization"))
                });
            }
        }
    }

    // Borrow of `har` via `entries` ends here.
    let output = args
        .output
        .clone()
        .unwrap_or_else(|| default_output(&args.input));

    let json = serde_json::to_string_pretty(&har)?;
    std::fs::write(&output, json)?;

    eprintln!(
        "Entries: {before} -> {after} (removed {})",
        before.saturating_sub(after)
    );
    if args.redact {
        eprintln!("Redacted {redactions} sensitive value(s)");
    }
    eprintln!("Wrote {}", output.display());
    Ok(())
}

/// Scrubs every known sensitive location in one HAR entry. Returns how many
/// values were redacted. Sensitive values become "REDACTED" (kept, not dropped)
/// so the file remains structurally a valid, analyzable HAR.
fn redact_entry(entry: &mut Value) -> usize {
    let mut n = 0;

    // Headers in both request and response.
    for path in ["/request/headers", "/response/headers"] {
        if let Some(headers) = entry.pointer_mut(path).and_then(Value::as_array_mut) {
            for h in headers.iter_mut() {
                if SENSITIVE_HEADERS.contains(&header_name(h).as_str()) {
                    if let Some(v) = h.get_mut("value") {
                        *v = Value::String(REDACTED.into());
                        n += 1;
                    }
                }
            }
        }
    }

    // Cookie arrays in both request and response.
    for path in ["/request/cookies", "/response/cookies"] {
        if let Some(cookies) = entry.pointer_mut(path).and_then(Value::as_array_mut) {
            for c in cookies.iter_mut() {
                if let Some(v) = c.get_mut("value") {
                    *v = Value::String(REDACTED.into());
                    n += 1;
                }
            }
        }
    }

    // Token-bearing query params (the parsed array form).
    if let Some(query) = entry
        .pointer_mut("/request/queryString")
        .and_then(Value::as_array_mut)
    {
        for q in query.iter_mut() {
            let name = q
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
            if SENSITIVE_QUERY.contains(&name.as_str()) {
                if let Some(v) = q.get_mut("value") {
                    *v = Value::String(REDACTED.into());
                    n += 1;
                }
            }
        }
    }

    // Request and response bodies (postData.text / content.text), when JSON.
    for path in ["/request/postData/text", "/response/content/text"] {
        if let Some(text_node) = entry.pointer_mut(path) {
            if let Some(text) = text_node.as_str() {
                if let Ok(mut body) = serde_json::from_str::<Value>(text) {
                    let hits = redact_json_body(&mut body);
                    if hits > 0 {
                        // Re-serialize the scrubbed JSON back into the text field.
                        if let Ok(s) = serde_json::to_string(&body) {
                            *text_node = Value::String(s);
                            n += hits;
                        }
                    }
                }
            }
        }
    }

    n
}

/// Recursively redacts sensitive keys in a parsed JSON body. Returns hit count.
fn redact_json_body(value: &mut Value) -> usize {
    let mut n = 0;
    match value {
        Value::Object(map) => {
            for (key, val) in map.iter_mut() {
                if SENSITIVE_BODY_KEYS.contains(&key.to_ascii_lowercase().as_str()) {
                    *val = Value::String(REDACTED.into());
                    n += 1;
                } else {
                    n += redact_json_body(val);
                }
            }
        }
        Value::Array(arr) => {
            for v in arr.iter_mut() {
                n += redact_json_body(v);
            }
        }
        _ => {}
    }
    n
}

fn header_name(header: &Value) -> String {
    header
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase()
}

/// ".har" -> ".sanitized.har"
fn default_output(input: &Path) -> PathBuf {
    input.with_extension("sanitized.har")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    // ----------------------------------------------------------------- helpers

    fn sample_entry() -> Value {
        json!({
            "request": {
                "method": "POST",
                "url": "https://api.example.com/login?token=abc123&keep=1",
                "headers": [
                    {"name": "Cookie",        "value": "session=deadbeef"},
                    {"name": "Authorization", "value": "Bearer xyz"},
                    {"name": "Accept",        "value": "application/json"}
                ],
                "cookies": [
                    {"name": "session", "value": "deadbeef"}
                ],
                "queryString": [
                    {"name": "token", "value": "abc123"},
                    {"name": "keep",  "value": "1"}
                ],
                "postData": {
                    "text": "{\"password\":\"hunter2\",\"username\":\"alice\"}"
                }
            },
            "response": {
                "headers": [
                    {"name": "Set-Cookie", "value": "session=newvalue"}
                ],
                "cookies": [
                    {"name": "session", "value": "newvalue"}
                ],
                "content": {
                    "text": "{\"access_token\":\"tok\",\"data\":\"ok\"}"
                }
            }
        })
    }

    // ----------------------------------------------------------- header_name

    #[test]
    fn header_name_lowercases() {
        assert_eq!(
            header_name(&json!({"name": "Cookie", "value": "x"})),
            "cookie"
        );
        assert_eq!(
            header_name(&json!({"name": "AUTHORIZATION"})),
            "authorization"
        );
    }

    #[test]
    fn header_name_missing_returns_empty() {
        assert_eq!(header_name(&json!({"value": "x"})), "");
        assert_eq!(header_name(&json!({})), "");
    }

    // --------------------------------------------------------- default_output

    #[test]
    fn default_output_replaces_har_extension() {
        assert_eq!(
            default_output(Path::new("capture.har")),
            PathBuf::from("capture.sanitized.har")
        );
    }

    #[test]
    fn default_output_keeps_directory() {
        assert_eq!(
            default_output(Path::new("/tmp/logs/capture.har")),
            PathBuf::from("/tmp/logs/capture.sanitized.har")
        );
    }

    #[test]
    fn default_output_no_extension() {
        assert_eq!(
            default_output(Path::new("capture")),
            PathBuf::from("capture.sanitized.har")
        );
    }

    // -------------------------------------------------------- redact_json_body

    #[test]
    fn body_redacts_top_level_secret_only() {
        let mut v = json!({"password": "hunter2", "user": "alice"});
        assert_eq!(redact_json_body(&mut v), 1);
        assert_eq!(v["password"], json!(REDACTED));
        assert_eq!(v["user"], json!("alice")); // não sensível: intacto
    }

    #[test]
    fn body_key_match_is_case_insensitive() {
        let mut v = json!({"Access_Token": "a", "ID_TOKEN": "b"});
        assert_eq!(redact_json_body(&mut v), 2);
        assert_eq!(v["Access_Token"], json!(REDACTED));
        assert_eq!(v["ID_TOKEN"], json!(REDACTED));
    }

    #[test]
    fn body_recurses_into_nested_objects() {
        let mut v = json!({"data": {"auth": {"token": "secret", "exp": 99}}});
        assert_eq!(redact_json_body(&mut v), 1);
        assert_eq!(v["data"]["auth"]["token"], json!(REDACTED));
        assert_eq!(v["data"]["auth"]["exp"], json!(99));
    }

    #[test]
    fn body_recurses_into_arrays() {
        let mut v = json!({"items": [{"secret": "a"}, {"secret": "b"}, {"keep": "c"}]});
        assert_eq!(redact_json_body(&mut v), 2);
        assert_eq!(v["items"][0]["secret"], json!(REDACTED));
        assert_eq!(v["items"][1]["secret"], json!(REDACTED));
        assert_eq!(v["items"][2]["keep"], json!("c"));
    }

    #[test]
    fn body_sensitive_subtree_is_replaced_not_descended() {
        let mut v = json!({"token": {"nested": "ainda-secreto"}});
        assert_eq!(redact_json_body(&mut v), 1);
        assert_eq!(v["token"], json!(REDACTED));
    }

    #[test]
    fn body_without_secrets_is_noop() {
        let mut v = json!({"a": 1, "b": [2, 3], "c": {"d": "e"}});
        let before = v.clone();
        assert_eq!(redact_json_body(&mut v), 0);
        assert_eq!(v, before);
    }

    // ------------------------------------------------------------ redact_entry

    #[test]
    fn entry_counts_every_redaction() {
        let mut e = sample_entry();
        assert_eq!(redact_entry(&mut e), 8);
    }

    #[test]
    fn entry_redacts_request_headers_selectively() {
        let mut e = sample_entry();
        redact_entry(&mut e);
        let headers = e.pointer("/request/headers").unwrap().as_array().unwrap();
        let value_of = |name: &str| {
            headers
                .iter()
                .find(|h| h["name"] == json!(name))
                .map(|h| h["value"].clone())
        };
        assert_eq!(value_of("Cookie"), Some(json!(REDACTED)));
        assert_eq!(value_of("Authorization"), Some(json!(REDACTED)));
        assert_eq!(value_of("Accept"), Some(json!("application/json"))); // intacto
    }

    #[test]
    fn entry_redacts_response_set_cookie() {
        let mut e = sample_entry();
        redact_entry(&mut e);
        assert_eq!(
            e.pointer("/response/headers/0/value").unwrap(),
            &json!(REDACTED)
        );
    }

    #[test]
    fn entry_redacts_cookie_arrays_in_both_directions() {
        let mut e = sample_entry();
        redact_entry(&mut e);
        assert_eq!(
            e.pointer("/request/cookies/0/value").unwrap(),
            &json!(REDACTED)
        );
        assert_eq!(
            e.pointer("/response/cookies/0/value").unwrap(),
            &json!(REDACTED)
        );
    }

    #[test]
    fn entry_redacts_query_string_selectively() {
        let mut e = sample_entry();
        redact_entry(&mut e);
        let qs = e
            .pointer("/request/queryString")
            .unwrap()
            .as_array()
            .unwrap();
        let token = qs.iter().find(|q| q["name"] == json!("token")).unwrap();
        let keep = qs.iter().find(|q| q["name"] == json!("keep")).unwrap();
        assert_eq!(token["value"], json!(REDACTED));
        assert_eq!(keep["value"], json!("1")); // não sensível: intacto
    }

    #[test]
    fn entry_redacts_json_bodies() {
        let mut e = sample_entry();
        redact_entry(&mut e);

        let req: Value = serde_json::from_str(
            e.pointer("/request/postData/text")
                .unwrap()
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(req["password"], json!(REDACTED));
        assert_eq!(req["username"], json!("alice"));

        let resp: Value = serde_json::from_str(
            e.pointer("/response/content/text")
                .unwrap()
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(resp["access_token"], json!(REDACTED));
        assert_eq!(resp["data"], json!("ok"));
    }

    #[test]
    fn entry_leaves_non_json_body_untouched() {
        let mut e = json!({
            "request": { "postData": { "text": "isto nao e json, texto puro" } }
        });
        assert_eq!(redact_entry(&mut e), 0);
        assert_eq!(
            e.pointer("/request/postData/text").unwrap(),
            &json!("isto nao e json, texto puro")
        );
    }

    #[test]
    fn entry_with_missing_sections_does_not_panic() {
        let mut e = json!({"request": {"url": "https://x/"}});
        assert_eq!(redact_entry(&mut e), 0);
    }

    #[test]
    fn entry_sensitive_header_without_value_is_not_counted() {
        let mut e = json!({"request": {"headers": [{"name": "Authorization"}]}});
        assert_eq!(redact_entry(&mut e), 0);
    }

    #[test]
    fn entry_does_not_redact_token_inside_raw_url() {
        let mut e = sample_entry();
        redact_entry(&mut e);
        let url = e.pointer("/request/url").unwrap().as_str().unwrap();
        assert!(url.contains("token=abc123"), "URL crua ainda expõe o token");
    }
}
