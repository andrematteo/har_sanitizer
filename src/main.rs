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
