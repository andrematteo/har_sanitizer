# har-sanitize

A small command-line tool to **filter** a `.har` (HTTP Archive) file down to the
requests you care about, and to **scrub sensitive data** (session cookies,
tokens, passwords) before sharing, archiving, or replaying it.

HAR files are convenient — but they are effectively a dump of live credentials.
A captured session cookie or bearer token in a shared HAR can lead to
unauthorized access or session hijacking. `har-sanitize` helps with both
problems: trimming a capture to the relevant endpoints, and redacting the
secrets that make a HAR an attack vector.

## Installation

```bash
cargo build --release
# binary at target/release/har-sanitize
```

Or run directly during development with `cargo run -- <args>`.

## Quick start

Inspect what's inside a HAR:

```bash
har-sanitize capture.har --list
```

Keep only the endpoint you want to load-test, and scrub leftover secrets:

```bash
har-sanitize capture.har --keep "/api/orders/" --redact -o scenario.har
```

Redact everything before sharing a capture with someone else:

```bash
har-sanitize capture.har --redact -o capture.safe.har
```

## Usage

```
har-sanitize <INPUT> [OPTIONS]
```

| Option | Description |
| --- | --- |
| `<INPUT>` | Path to the input `.har` file. |
| `-o, --output <FILE>` | Output path. Defaults to `<input>.sanitized.har`. |
| `--keep <SUBSTR>...` | Keep ONLY entries whose URL contains any of these substrings; drop the rest. |
| `--remove <SUBSTR>...` | Remove entries whose URL contains any of these substrings; keep the rest. |
| `--redact` | Scrub all sensitive data (see below). Recommended before sharing. |
| `--strip-cookies` | Remove `Cookie` request headers from surviving entries. |
| `--strip-auth` | Remove `Authorization` request headers from surviving entries. |
| `--list` | Print the distinct `METHOD url` entries with counts and exit (writes nothing). |
| `-h, --help` | Show help. |
| `-V, --version` | Show version. |

`--keep` and `--remove` are mutually exclusive. If neither is given, all entries
pass through (scrubbing, if requested, still applies).

## Entry filtering

Matching is a **case-insensitive substring** test against the full request URL,
so a pattern can target a host, a path, or anything in between.

```bash
# Keep only requests to the orders API
har-sanitize capture.har --keep "/api/orders/"

# Keep requests matching any of several substrings
har-sanitize capture.har --keep "/api/orders/" "/api/customers/"

# Drop the auth/login traffic, keep everything else
har-sanitize capture.har --remove keycloak openid-connect logout
```

Use `--list` first to decide which substrings to use:

```bash
har-sanitize capture.har --list
#    12  GET https://app.example.com/api/orders/42
#     3  POST https://auth.example.com/realms/app/protocol/openid-connect/token
#     1  GET https://app.example.com/logout
```

## Security scrubbing (`--redact`)

`--redact` replaces sensitive values with `REDACTED` (values are masked, not
removed, so the file stays a structurally valid HAR). It scrubs:

- **Headers** (request and response): `Cookie`, `Set-Cookie`, `Authorization`,
  `Proxy-Authorization`, `X-Api-Key`, `X-Auth-Token`, `X-CSRF-Token`,
  `X-XSRF-Token`.
- **Cookie arrays** (`request.cookies[]`, `response.cookies[]`) — where parsed
  session cookies live.
- **Query-string params** carrying secrets: `access_token`, `refresh_token`,
  `id_token`, `token`, `code`, `client_secret`, `password`, `api_key`, `apikey`,
  `sig`, `signature`.
- **Request/response bodies** when they are JSON — recursively masking keys such
  as `access_token`, `refresh_token`, `id_token`, `token`, `client_secret`,
  `password`, `secret`, `authorization`.

The lists of sensitive names are defined as constants at the top of
`src/main.rs` and are easy to extend for environment-specific fields.

### `--redact` vs `--strip-cookies` / `--strip-auth`

- `--redact` **masks** values across the whole HAR — use it when **sharing or
  archiving** a capture.
- `--strip-cookies` / `--strip-auth` **remove** just those request headers — use
  them when **replaying** a HAR with a freshly injected token, where stale
  credentials would conflict with the new one.

## How it works

The tool edits the HAR's JSON tree directly rather than mapping it to a typed
model, so every field it doesn't touch is preserved exactly. The output is
pretty-printed JSON and remains a valid HAR.

## Notes & limitations

- Body redaction applies to **JSON** bodies only. Other formats
  (form-urlencoded, XML) are not parsed.
- Filtering and redaction can be combined in a single pass.
- Redaction is **best-effort** based on well-known header/parameter/field names.
  Always review a HAR before sharing it externally.

## License
