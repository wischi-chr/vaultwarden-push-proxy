//! vaultwarden-push-proxy
//!
//! A tiny filtering proxy that sits between Vaultwarden and Bitwarden's push
//! relay. It works around the duplicate "login request" notification that
//! appears on the approving phone after a "Log in with device" approval:
//! https://github.com/dani-garcia/vaultwarden/discussions/6755
//!
//! Only `POST /<PROXY_SECRET>/push/{register,delete,send}` is accepted and
//! forwarded unchanged to the relay named by `PUSH_RELAY_URI` (default
//! `https://push.bitwarden.com`, EU: `https://api.bitwarden.eu`), except for
//! `/push/send`:
//!
//! * `MODE=drop` (default): pushes of type 16 (`AuthRequestResponse`) are
//!   answered with 200 and never forwarded.
//! * `MODE=prefix`: `identifier` is rewritten to `<INSTALLATION_ID>_<identifier>`
//!   so the relay can exclude the acting device again. Experimental.
//!
//! The proxy holds no Bitwarden credentials. It passes Vaultwarden's bearer
//! token through and never logs it.

use std::{env, io::Read, process::exit, sync::Arc, thread, time::Duration};

use serde_json::Value;
use tiny_http::{Header, Method, Request, Response, Server};

const AUTH_REQUEST_RESPONSE: u64 = 16;
const MAX_REQUEST_BODY: u64 = 64 * 1024;
const MAX_RESPONSE_BODY: u64 = 1024 * 1024;
const MIN_SECRET_LEN: usize = 24;
const WORKERS: usize = 4;

#[derive(Clone, PartialEq, Debug)]
enum Mode {
    Drop,
    Prefix(String),
}

#[derive(PartialEq, Debug)]
enum Action {
    /// Send this body to the relay.
    Forward(Vec<u8>),
    /// Pretend it was sent.
    Drop,
}

struct Config {
    secret: String,
    upstream: String,
    mode: Mode,
    agent: ureq::Agent,
}

fn main() {
    let listen = env::var("LISTEN").unwrap_or_else(|_| "0.0.0.0:8080".into());
    let config = Arc::new(load_config().unwrap_or_else(|e| fatal(&e)));
    let server = Arc::new(Server::http(&listen).unwrap_or_else(|e| fatal(&format!("cannot listen on {listen}: {e}"))));
    println!("listening on {listen}, upstream {}, mode {:?}", config.upstream, config.mode);

    let workers: Vec<_> = (0..WORKERS)
        .map(|_| {
            let (server, config) = (server.clone(), config.clone());
            thread::spawn(move || {
                for request in server.incoming_requests() {
                    handle(request, &config);
                }
            })
        })
        .collect();
    for worker in workers {
        let _ = worker.join();
    }
}

fn fatal(message: &str) -> ! {
    eprintln!("error: {message}");
    exit(1)
}

fn load_config() -> Result<Config, String> {
    let secret = env::var("PROXY_SECRET").unwrap_or_default();
    if secret.len() < MIN_SECRET_LEN || !secret.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        return Err(format!("PROXY_SECRET must be at least {MIN_SECRET_LEN} characters of A-Z a-z 0-9 - _"));
    }

    let upstream = env::var("PUSH_RELAY_URI").unwrap_or_else(|_| "https://push.bitwarden.com".into());
    let upstream = upstream.trim_end_matches('/').to_string();
    let allow_http = env::var("ALLOW_HTTP_UPSTREAM").is_ok_and(|v| v == "true");
    if !(upstream.starts_with("https://") || (allow_http && upstream.starts_with("http://"))) {
        return Err("PUSH_RELAY_URI must start with https://".into());
    }

    let mode = match env::var("MODE").unwrap_or_else(|_| "drop".into()).as_str() {
        "drop" => Mode::Drop,
        "prefix" => match env::var("INSTALLATION_ID") {
            Ok(id) if !id.trim().is_empty() => Mode::Prefix(id.trim().to_string()),
            _ => return Err("MODE=prefix needs INSTALLATION_ID".into()),
        },
        other => return Err(format!("unknown MODE {other:?}, use drop or prefix")),
    };

    let agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(15)))
        .http_status_as_error(false) // pass relay errors through to Vaultwarden
        .max_redirects(0)
        .build()
        .new_agent();

    Ok(Config { secret, upstream, mode, agent })
}

/// Returns the relay path (`/push/send`, ...) when the request is one we serve.
fn route(method: &Method, url: &str, secret: &str) -> Option<&'static str> {
    let path = url.split('?').next().unwrap_or_default();
    let (given, endpoint) = path.strip_prefix('/')?.split_once('/')?;
    let endpoint = match endpoint {
        "push/register" => "/push/register",
        "push/delete" => "/push/delete",
        "push/send" => "/push/send",
        _ => return None,
    };
    // Always run the comparison, so the answer does not depend on the endpoint.
    (constant_time_eq(given.as_bytes(), secret.as_bytes()) && *method == Method::Post).then_some(endpoint)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |diff, (x, y)| diff | (x ^ y)) == 0
}

/// Decides what happens to a `/push/send` body. Anything we do not understand
/// is forwarded untouched, so a format change never breaks normal pushes.
fn filter_send(body: Vec<u8>, mode: &Mode) -> Action {
    let Ok(Value::Object(mut json)) = serde_json::from_slice::<Value>(&body) else {
        return Action::Forward(body);
    };
    match mode {
        Mode::Drop if json.get("type").and_then(Value::as_u64) == Some(AUTH_REQUEST_RESPONSE) => Action::Drop,
        Mode::Drop => Action::Forward(body),
        Mode::Prefix(installation_id) => {
            let Some(Value::String(identifier)) = json.get("identifier") else {
                return Action::Forward(body);
            };
            let prefixed = format!("{installation_id}_{identifier}");
            json.insert("identifier".into(), Value::String(prefixed));
            Action::Forward(serde_json::to_vec(&json).unwrap_or(body))
        }
    }
}

/// The request path in a form that is safe to log: no query string, no control
/// characters, and neither the secret nor anything that looks like a mistyped
/// one (a long first path segment).
fn loggable_path(url: &str, secret: &str) -> String {
    const MAX_LEN: usize = 80;
    const LOOKS_LIKE_A_SECRET: usize = 16;

    let (path, query) = url.split_once('?').map_or((url, ""), |(path, _)| (path, " (query omitted)"));
    let path: String = path.chars().take(MAX_LEN).map(|c| if c.is_ascii_graphic() { c } else { '?' }).collect();
    let path = path.strip_prefix('/').unwrap_or(&path);
    let (first, rest) = path.split_once('/').map_or((path, String::new()), |(first, rest)| (first, format!("/{rest}")));
    let first = match first.len() {
        _ if first == secret => "<secret>".to_string(),
        n if n >= LOOKS_LIKE_A_SECRET => format!("<{n} chars>"),
        _ => first.to_string(),
    };
    format!("/{first}{}{query}", rest.replace(secret, "<secret>"))
}

fn handle(mut request: Request, config: &Config) {
    let Some(endpoint) = route(request.method(), request.url(), &config.secret) else {
        println!("rejected: {} {}", request.method(), loggable_path(request.url(), &config.secret));
        let _ = request.respond(Response::empty(404));
        return;
    };

    let mut body = Vec::new();
    let read = request.as_reader().take(MAX_REQUEST_BODY + 1).read_to_end(&mut body);
    if read.is_err() || body.len() as u64 > MAX_REQUEST_BODY {
        println!("{endpoint} -> 413");
        let _ = request.respond(Response::empty(413));
        return;
    }

    let body = match if endpoint == "/push/send" { filter_send(body, &config.mode) } else { Action::Forward(body) } {
        Action::Forward(body) => body,
        Action::Drop => {
            println!("{endpoint} -> dropped (AuthRequestResponse)");
            let _ = request.respond(Response::empty(200));
            return;
        }
    };

    let mut upstream = config.agent.post(format!("{}{endpoint}", config.upstream));
    for header in request.headers() {
        if ["authorization", "content-type", "accept"].iter().any(|name| header.field.equiv(name)) {
            upstream = upstream.header(header.field.as_str().as_str(), header.value.as_str());
        }
    }

    let (status, content_type, data) = match upstream.send(&body[..]) {
        Ok(mut response) => {
            let status = response.status().as_u16();
            let content_type = response.headers().get("content-type").map(|v| v.as_bytes().to_vec());
            match response.body_mut().with_config().limit(MAX_RESPONSE_BODY).read_to_vec() {
                Ok(data) => (status, content_type, data),
                Err(e) => {
                    eprintln!("{endpoint} -> relay response unreadable: {e}");
                    (502, None, Vec::new())
                }
            }
        }
        Err(e) => {
            eprintln!("{endpoint} -> relay unreachable: {e}");
            (502, None, Vec::new())
        }
    };

    println!("{endpoint} -> {status}");
    let mut response = Response::from_data(data).with_status_code(status);
    if let Some(Ok(header)) = content_type.map(|v| Header::from_bytes(&b"Content-Type"[..], v)) {
        response.add_header(header);
    }
    let _ = request.respond(response);
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "0123456789abcdefghijklmnop";

    #[test]
    fn routes_only_known_endpoints_with_the_secret() {
        let url = format!("/{SECRET}/push/send");
        assert_eq!(route(&Method::Post, &url, SECRET), Some("/push/send"));
        assert_eq!(route(&Method::Post, &format!("{url}?x=1"), SECRET), Some("/push/send"));
        assert_eq!(route(&Method::Get, &url, SECRET), None);
        assert_eq!(route(&Method::Post, "/wrong/push/send", SECRET), None);
        assert_eq!(route(&Method::Post, "/push/send", SECRET), None);
        assert_eq!(route(&Method::Post, &format!("/{SECRET}/push/other"), SECRET), None);
        assert_eq!(route(&Method::Post, &format!("/{SECRET}/push/send/"), SECRET), None);
    }

    #[test]
    fn logged_paths_never_contain_the_secret() {
        assert_eq!(loggable_path("/", SECRET), "/");
        assert_eq!(loggable_path("/robots.txt", SECRET), "/robots.txt");
        assert_eq!(loggable_path("/?v=1", SECRET), "/ (query omitted)");
        assert_eq!(loggable_path(&format!("/{SECRET}/push/other"), SECRET), "/<secret>/push/other");
        assert_eq!(loggable_path(&format!("/{SECRET}"), SECRET), "/<secret>");
        // A mistyped secret must not end up in the log either.
        assert_eq!(loggable_path("/0123456789abcdefghijklmnoX/push/send", SECRET), "/<26 chars>/push/send");
        assert_eq!(loggable_path("/0123456789abcdefghijklmnoX", SECRET), "/<26 chars>");
        assert_eq!(loggable_path("/a\nb/\u{1b}[31m", SECRET), "/a?b/?[31m");
        assert_eq!(loggable_path(&format!("/{}", "a/".repeat(100)), SECRET).len(), 80);
        assert_eq!(loggable_path(&format!("/x/{SECRET}/y"), SECRET), "/x/<secret>/y");
    }

    #[test]
    fn drop_mode_drops_only_auth_request_responses() {
        let response = br#"{"type":16,"identifier":"abc"}"#.to_vec();
        let request = br#"{"type":15,"identifier":"abc"}"#.to_vec();
        assert_eq!(filter_send(response, &Mode::Drop), Action::Drop);
        assert_eq!(filter_send(request.clone(), &Mode::Drop), Action::Forward(request));
        assert_eq!(filter_send(b"not json".to_vec(), &Mode::Drop), Action::Forward(b"not json".to_vec()));
    }

    #[test]
    fn prefix_mode_rewrites_the_identifier() {
        let mode = Mode::Prefix("inst".into());
        let Action::Forward(out) = filter_send(br#"{"type":16,"identifier":"abc"}"#.to_vec(), &mode) else {
            panic!("must forward");
        };
        let json: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(json["identifier"], "inst_abc");
        assert_eq!(json["type"], 16);

        let without = br#"{"type":1,"identifier":null}"#.to_vec();
        assert_eq!(filter_send(without.clone(), &mode), Action::Forward(without));
    }
}
