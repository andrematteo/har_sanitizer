use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_har_sanitizer");

// ------------------------------------------------------------------- helpers

fn sample_har() -> &'static str {
    r#"{
      "log": {
        "version": "1.2",
        "entries": [
          {
            "request": {
              "method": "GET",
              "url": "https://keycloak.example.com/auth/token",
              "headers": [{"name": "Authorization", "value": "Bearer abc"}],
              "cookies": [],
              "queryString": []
            },
            "response": {"headers": [], "cookies": [], "content": {"text": ""}}
          },
          {
            "request": {
              "method": "GET",
              "url": "https://api.example.com/api-xxx/data",
              "headers": [{"name": "Cookie", "value": "session=secret"}],
              "cookies": [{"name": "session", "value": "secret"}],
              "queryString": [{"name": "token", "value": "qsecret"}]
            },
            "response": {"headers": [], "cookies": [], "content": {"text": ""}}
          },
          {
            "request": {
              "method": "GET",
              "url": "https://cdn.example.com/static/logo.png",
              "headers": [],
              "cookies": [],
              "queryString": []
            },
            "response": {"headers": [], "cookies": [], "content": {"text": ""}}
          }
        ]
      }
    }"#
}

fn tmp(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let mut p = std::env::temp_dir();
    p.push(format!("har-san-{tag}-{}-{nanos}.har", std::process::id()));
    p
}

struct Cleanup(Vec<PathBuf>);
impl Drop for Cleanup {
    fn drop(&mut self) {
        for p in &self.0 {
            let _ = std::fs::remove_file(p);
        }
    }
}

fn write(path: &Path, contents: &str) {
    std::fs::write(path, contents).expect("falha ao escrever HAR temporário");
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).expect("arquivo de saída não foi gerado")
}

fn count(haystack: &str, needle: &str) -> usize {
    haystack.matches(needle).count()
}

fn entries(out_contents: &str) -> usize {
    count(out_contents, "\"url\"")
}

fn run(input: &Path, output: &Path, extra: &[&str]) -> Output {
    Command::new(BIN)
        .arg(input)
        .arg("-o")
        .arg(output)
        .args(extra)
        .output()
        .expect("falha ao executar o binário")
}

// --------------------------------------------------------------------- filtro

#[test]
fn keep_single_pattern_keeps_only_matches() {
    let inp = tmp("keep1-in");
    let outp = tmp("keep1-out");
    let _g = Cleanup(vec![inp.clone(), outp.clone()]);
    write(&inp, sample_har());

    let out = run(&inp, &outp, &["--keep", "keycloak"]);
    assert!(out.status.success());

    let s = read(&outp);
    assert_eq!(entries(&s), 1);
    assert!(s.contains("keycloak"));
    assert!(!s.contains("api-xxx"));
    assert!(!s.contains("cdn.example"));
}

#[test]
fn keep_multiple_patterns_is_union() {
    let inp = tmp("keep2-in");
    let outp = tmp("keep2-out");
    let _g = Cleanup(vec![inp.clone(), outp.clone()]);
    write(&inp, sample_har());

    let out = run(&inp, &outp, &["--keep", "keycloak", "api-xxx"]);
    assert!(out.status.success());

    let s = read(&outp);
    assert_eq!(entries(&s), 2);
    assert!(s.contains("keycloak"));
    assert!(s.contains("api-xxx"));
    assert!(!s.contains("cdn.example"));
}

#[test]
fn remove_drops_matching_entries() {
    let inp = tmp("rm-in");
    let outp = tmp("rm-out");
    let _g = Cleanup(vec![inp.clone(), outp.clone()]);
    write(&inp, sample_har());

    let out = run(&inp, &outp, &["--remove", "cdn"]);
    assert!(out.status.success());

    let s = read(&outp);
    assert_eq!(entries(&s), 2);
    assert!(!s.contains("cdn.example"));
}

#[test]
fn matching_is_case_insensitive() {
    let inp = tmp("ci-in");
    let outp = tmp("ci-out");
    let _g = Cleanup(vec![inp.clone(), outp.clone()]);
    write(&inp, sample_har());

    // "KEYCLOAK" maiúsculo deve casar com o host minúsculo.
    let out = run(&inp, &outp, &["--keep", "KEYCLOAK"]);
    assert!(out.status.success());
    assert_eq!(entries(&read(&outp)), 1);
}

#[test]
fn no_filter_passes_all_entries_through() {
    let inp = tmp("pass-in");
    let outp = tmp("pass-out");
    let _g = Cleanup(vec![inp.clone(), outp.clone()]);
    write(&inp, sample_har());

    let out = run(&inp, &outp, &[]);
    assert!(out.status.success());
    assert_eq!(entries(&read(&outp)), 3);
}

// --------------------------------------------------------------------- redact

#[test]
fn redact_scrubs_secrets_but_keeps_shape() {
    let inp = tmp("red-in");
    let outp = tmp("red-out");
    let _g = Cleanup(vec![inp.clone(), outp.clone()]);
    write(&inp, sample_har());

    let out = run(&inp, &outp, &["--redact"]);
    assert!(out.status.success());

    let s = read(&outp);
    assert!(s.contains("REDACTED"));
    // Segredos sumiram:
    assert!(!s.contains("Bearer abc")); // Authorization
    assert!(!s.contains("session=secret")); // header Cookie
    assert!(!s.contains("qsecret")); // query token
    // Estrutura preservada (3 entradas continuam lá):
    assert_eq!(entries(&s), 3);
}

// --------------------------------------------------------- strip (modo leve)

#[test]
fn strip_auth_removes_only_authorization_header() {
    let inp = tmp("sa-in");
    let outp = tmp("sa-out");
    let _g = Cleanup(vec![inp.clone(), outp.clone()]);
    write(&inp, sample_har());

    let out = run(&inp, &outp, &["--strip-auth"]);
    assert!(out.status.success());

    let s = read(&outp);
    assert!(!s.contains("Authorization"));
    assert!(!s.contains("Bearer abc"));
    // Cookie NÃO é tocado pelo --strip-auth:
    assert!(s.contains("Cookie"));
}

#[test]
fn strip_cookies_removes_only_cookie_header() {
    let inp = tmp("sc-in");
    let outp = tmp("sc-out");
    let _g = Cleanup(vec![inp.clone(), outp.clone()]);
    write(&inp, sample_har());

    let out = run(&inp, &outp, &["--strip-cookies"]);
    assert!(out.status.success());

    let s = read(&outp);
    // O valor do header Cookie ("session=secret") some...
    assert!(!s.contains("session=secret"));
    // ...mas Authorization continua intacto:
    assert!(s.contains("Authorization"));
}

// ----------------------------------------------------------------------- list

#[test]
fn list_prints_entries_and_writes_no_output() {
    let inp = tmp("list-in");
    let outp = tmp("list-out");
    let _g = Cleanup(vec![inp.clone(), outp.clone()]);
    write(&inp, sample_har());

    let out = Command::new(BIN)
        .arg(&inp)
        .arg("-o")
        .arg(&outp)
        .arg("--list")
        .output()
        .expect("falha ao executar");

    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("keycloak"));
    assert!(stdout.contains("api-xxx"));
    // --list NÃO grava arquivo de saída:
    assert!(!outp.exists());
}

// -------------------------------------------------------------- saída padrão

#[test]
fn default_output_path_is_created() {
    let inp = tmp("def-in");
    let expected = inp.with_extension("sanitized.har");
    let _g = Cleanup(vec![inp.clone(), expected.clone()]);
    write(&inp, sample_har());

    let out = Command::new(BIN)
        .arg(&inp)
        .output()
        .expect("falha ao executar");

    assert!(out.status.success());
    assert!(
        expected.exists(),
        "saída padrão não foi criada em {expected:?}"
    );
    assert_eq!(entries(&read(&expected)), 3);
}

// ------------------------------------------------------------ flags em conflito

#[test]
fn keep_and_remove_together_is_rejected() {
    let inp = tmp("conf-in");
    let outp = tmp("conf-out");
    let _g = Cleanup(vec![inp.clone(), outp.clone()]);
    write(&inp, sample_har());

    let out = run(&inp, &outp, &["--keep", "a", "--remove", "b"]);
    assert!(!out.status.success());
}

#[test]
fn missing_input_file_fails_gracefully() {
    let inp = tmp("nope-in"); // nunca criado
    let outp = tmp("nope-out");
    let _g = Cleanup(vec![outp.clone()]);

    let out = run(&inp, &outp, &[]);
    assert!(!out.status.success());
    assert!(!outp.exists());
}
