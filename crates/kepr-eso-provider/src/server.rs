// HTTP handler for the ESO webhook provider. Uses only std::net so
// there's no HTTP framework dependency — the server handles at most a
// few ESO polling requests per minute.

use std::collections::HashMap;
use std::io::Write;
use std::net::TcpStream;
use std::time::{Duration, Instant};

use kepr_core::generate::ZeroString;
use kepr_core::protocol::{Request, Response, TIMEOUT_SECS};
use serde::{Deserialize, Serialize};

use crate::client::send_request;
use crate::http::{
    ct_eq, parse_request, write_response, HttpRequest, ResponseWriter, MAX_BATCH_KEYS,
};

// Even when every successful value fits in one daemon frame, 100 such
// values per worker can exceed the provider's deployment memory limit.
const MAX_BATCH_VALUE_BYTES: usize = 256 * 1024;

/// Mirror daemon's `store::validate_name` so bad names are rejected early.
fn validate_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("name cannot be empty".into());
    }
    if name.len() > 128 {
        return Err("name too long (max 128 chars)".into());
    }
    for c in name.chars() {
        if !c.is_ascii_alphanumeric() && c != '_' {
            return Err(format!(
                "invalid character '{c}' — only A-Z, 0-9, underscore allowed"
            ));
        }
    }
    Ok(())
}

// ── Webhook API types ─────────────────────────────────────────────────

#[derive(Serialize)]
struct SecretValue<'a> {
    name: &'a str,
    value: ZeroString,
}

#[derive(Serialize)]
struct BatchResponse {
    secrets: HashMap<String, ZeroString>,
    #[serde(skip_serializing_if = "HashMap::is_empty")]
    errors: HashMap<String, String>,
}

#[derive(Debug, Deserialize)]
struct BatchRequest {
    keys: Vec<String>,
}

fn authorized(request: &HttpRequest, expected: Option<&str>) -> bool {
    match expected {
        Some(token) => request
            .authorization
            .as_deref()
            .and_then(|value| value.strip_prefix("Bearer "))
            .is_some_and(|given| ct_eq(given.as_bytes(), token.as_bytes())),
        None => true,
    }
}

fn json_response(writer: &mut impl Write, status: u16, payload: &impl Serialize) {
    let (status, body) = match serde_json::to_string(payload) {
        Ok(body) => (status, ZeroString::from(body)),
        Err(_) => (500, ZeroString::from(r#"{"error":"encode failed"}"#)),
    };
    if let Err(e) = write_response(writer, status, body.as_str()) {
        eprintln!("kepr-eso-provider: write_response failed: {e}");
    }
}

// ── Route dispatch ───────────────────────────────────────────────────

/// Handle one HTTP request. Supported endpoints:
///
///   GET /health            → health check
///   GET /v1/secrets/<NAME> → single secret
///   POST /v1/secrets       → batch (body: {"keys": [...]})
pub fn handle_connection(mut stream: TcpStream, auth_token: Option<&str>) {
    let req = match parse_request(&mut stream) {
        Ok(r) => r,
        Err(_) => {
            json_response(
                &mut ResponseWriter::new(&stream),
                400,
                &serde_json::json!({"error": "bad request"}),
            );
            return;
        }
    };

    let protected = req.path == "/v1/secrets" || req.path.starts_with("/v1/secrets/");
    let authorized = !protected || authorized(&req, auth_token);
    // Release header allocations before writing a response or contacting the daemon.
    drop(req.headers);
    drop(req.authorization.map(ZeroString::from));
    if !authorized {
        json_response(
            &mut ResponseWriter::new(&stream),
            401,
            &serde_json::json!({"error": "unauthorized"}),
        );
        return;
    }

    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/health") => {
            json_response(
                &mut ResponseWriter::new(&stream),
                200,
                &serde_json::json!({"status": "ok"}),
            );
        }
        ("GET", path) if path.starts_with("/v1/secrets/") => {
            let name = path
                .strip_prefix("/v1/secrets/")
                .unwrap_or("")
                .to_ascii_uppercase();
            handle_get_secret(&stream, &name);
        }
        ("POST", "/v1/secrets") => handle_batch_secrets(&stream, &req.body),
        _ => {
            json_response(
                &mut ResponseWriter::new(&stream),
                404,
                &serde_json::json!({"error": "not found"}),
            );
        }
    }
}

fn secret_from_response(name: &str, response: Response) -> Result<ZeroString, &'static str> {
    match response {
        Response::GetOk {
            name: returned,
            value,
        } if returned == name => Ok(value),
        Response::Err { .. } => Err("daemon refused secret request"),
        _ => Err("unexpected daemon response"),
    }
}

fn fetch_secret(name: &str, until: Instant) -> Result<ZeroString, &'static str> {
    if Instant::now() >= until {
        return Err("daemon request deadline reached");
    }
    let req = Request::Get {
        name: name.into(),
        fido2_assertion: None,
    };
    let response = send_request(&req, until).map_err(|e| {
        eprintln!("kepr-eso-provider: daemon request failed: {e}");
        "daemon unreachable"
    })?;
    secret_from_response(name, response)
}

fn handle_get_secret(stream: &TcpStream, name: &str) {
    if let Err(e) = validate_name(name) {
        json_response(
            &mut ResponseWriter::new(stream),
            400,
            &serde_json::json!({"error": e}),
        );
        return;
    }
    match fetch_secret(name, Instant::now() + Duration::from_secs(TIMEOUT_SECS)) {
        Ok(value) => json_response(
            &mut ResponseWriter::new(stream),
            200,
            &SecretValue { name, value },
        ),
        Err(e) => json_response(
            &mut ResponseWriter::new(stream),
            500,
            &serde_json::json!({"error": e}),
        ),
    }
}

fn handle_batch_secrets(stream: &TcpStream, body: &[u8]) {
    let batch_req: BatchRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(_) => {
            json_response(
                &mut ResponseWriter::new(stream),
                400,
                &serde_json::json!({"error": "invalid batch body"}),
            );
            return;
        }
    };

    if batch_req.keys.len() > MAX_BATCH_KEYS {
        json_response(
            &mut ResponseWriter::new(stream),
            400,
            &serde_json::json!({"error": format!(
                "too many keys: {} > {MAX_BATCH_KEYS}", batch_req.keys.len()
            )}),
        );
        return;
    }

    let until = Instant::now() + Duration::from_secs(TIMEOUT_SECS);
    let response = fetch_batch(batch_req, |name| fetch_secret(name, until));
    json_response(&mut ResponseWriter::new(stream), 200, &response);
}

fn fetch_batch(
    batch: BatchRequest,
    mut fetch: impl FnMut(&str) -> Result<ZeroString, &'static str>,
) -> BatchResponse {
    let mut secrets = HashMap::with_capacity(batch.keys.len());
    let mut errors = HashMap::new();
    let mut remaining = MAX_BATCH_VALUE_BYTES;
    for mut name in batch.keys {
        name.make_ascii_uppercase();
        if secrets.contains_key(&name) || errors.contains_key(&name) {
            continue;
        }
        if let Err(e) = validate_name(&name) {
            errors.insert(name, e);
            continue;
        }
        match fetch(&name) {
            Ok(value) if value.len() <= remaining => {
                remaining -= value.len();
                secrets.insert(name, value);
            }
            Ok(_) => {
                errors.insert(name, "batch response limit reached".into());
            }
            Err(e) => {
                errors.insert(name, e.into());
            }
        }
    }
    BatchResponse { secrets, errors }
}

#[cfg(test)]
mod tests {
    use std::io::Read;
    #[test]
    fn ct_eq_and_bounded_lines() {
        assert!(crate::http::ct_eq(b"token", b"token"));
        assert!(!crate::http::ct_eq(b"token", b"tokeN"));
        assert!(!crate::http::ct_eq(b"tok", b"token"));
        let big = vec![b'a'; crate::http::MAX_HEADER_BYTES * 4];
        let mut r = std::io::BufReader::new(&big[..]);
        let mut line = String::new();
        crate::http::read_bounded_line(&mut r, &mut line).unwrap();
        assert_eq!(
            line.len(),
            crate::http::MAX_HEADER_BYTES + 1,
            "never buffers past the limit"
        );
    }

    use super::*;

    #[test]
    fn secret_value_serializes() {
        let r = SecretValue {
            name: "MY_KEY",
            value: "my-value".into(),
        };
        let json = serde_json::to_string(&r).unwrap();
        assert!(json.contains(r#""name":"MY_KEY""#));
        assert!(json.contains(r#""value":"my-value""#));
    }

    #[test]
    fn batch_request_deserializes() {
        let req: BatchRequest = serde_json::from_str(r#"{"keys":["K1","K2"]}"#).unwrap();
        assert_eq!(req.keys, vec!["K1", "K2"]);
    }

    #[test]
    fn batch_response_serializes() {
        let mut secrets = std::collections::HashMap::new();
        secrets.insert("K1".into(), "v1".into());
        secrets.insert("K2".into(), "v2".into());
        let r = BatchResponse {
            secrets,
            errors: HashMap::new(),
        };
        let json = serde_json::to_string(&r).unwrap();
        assert!(json.contains(r#""K1":"v1""#));
        assert!(json.contains(r#""K2":"v2""#));
        // errors: None should be absent from serialized output
        assert!(!json.contains("errors"));
    }

    #[test]
    fn batch_response_serializes_with_errors() {
        let mut secrets = std::collections::HashMap::new();
        secrets.insert("K1".into(), "v1".into());
        let mut errors = std::collections::HashMap::new();
        errors.insert("K2".into(), "invalid name: bad chars".into());
        let r = BatchResponse { secrets, errors };
        let json = serde_json::to_string(&r).unwrap();
        assert!(json.contains(r#""K1":"v1""#));
        assert!(json.contains(r#""errors""#));
        assert!(json.contains(r#""K2":"invalid name: bad chars""#));
    }

    #[test]
    fn bearer_auth_requires_exact_expected_token() {
        let request = HttpRequest {
            method: "GET".into(),
            path: "/v1/secrets/KEY".into(),
            authorization: Some("Bearer secret".into()),
            headers: Vec::new(),
            body: Vec::new(),
        };
        assert!(authorized(&request, Some("secret")));
        assert!(!authorized(&request, Some("other")));
        assert!(!authorized(&request, Some("secret ")));
        assert!(authorized(&request, None));
    }
    #[test]
    fn validate_name_accepts_valid() {
        assert!(validate_name("MY_KEY").is_ok());
        assert!(validate_name("OPENAI_API_KEY").is_ok());
        assert!(validate_name("ABC123").is_ok());
        assert!(validate_name("HELLO_WORLD_42").is_ok());
        assert!(validate_name("A").is_ok());
    }

    #[test]
    fn validate_name_rejects_invalid() {
        assert!(validate_name("").is_err());
        assert!(validate_name("key with space").is_err());
        assert!(validate_name("../../../etc/passwd").is_err());
        assert!(validate_name("key-name").is_err());
        assert!(validate_name(&"X".repeat(129)).is_err());
    }

    fn request(raw: &[u8], token: Option<&str>) -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        client.write_all(raw).unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();
        handle_connection(listener.accept().unwrap().0, token);
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        response
    }

    #[test]
    fn batch_request_rejects_too_many_keys() {
        let keys: Vec<String> = (0..=MAX_BATCH_KEYS).map(|i| format!("K{i}")).collect();
        let body = serde_json::json!({"keys": keys}).to_string();
        let raw = format!(
            "POST /v1/secrets HTTP/1.1\r\nAuthorization: Bearer synthetic\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let response = request(raw.as_bytes(), Some("synthetic"));
        assert!(response.starts_with("HTTP/1.1 400"));
        assert!(response.contains("too many keys"));
    }

    #[test]
    fn credentials_require_unambiguous_auth_and_framing() {
        let no_token = b"GET /v1/secrets/KEY HTTP/1.1\r\n\r\n";
        assert!(request(no_token, Some("synthetic")).starts_with("HTTP/1.1 401"));
        let token = b"GET /v1/secrets/KEY% HTTP/1.1\r\nAuthorization: Bearer synthetic\r\n\r\n";
        assert!(request(token, Some("synthetic")).contains("invalid character"));
        for headers in [
            "Authorization: Bearer synthetic\r\nAuthorization: Bearer synthetic\r\n",
            "Authorization : Bearer synthetic\r\n",
            "Content-Length: 0\r\nContent-Length: 0\r\n",
            "Transfer-Encoding: chunked\r\nContent-Length: 0\r\n",
        ] {
            let raw = format!("GET /v1/secrets/KEY HTTP/1.1\r\n{headers}\r\n");
            let response = request(raw.as_bytes(), Some("synthetic"));
            assert!(response.starts_with("HTTP/1.1 400"));
            assert!(!response.contains("synthetic"));
        }
    }

    #[test]
    fn daemon_reply_must_match_the_requested_secret() {
        let reply = |name: &str| Response::GetOk {
            name: name.into(),
            value: "synthetic-value".into(),
        };
        assert_eq!(
            secret_from_response("MATCH", reply("MATCH"))
                .unwrap()
                .as_str(),
            "synthetic-value"
        );
        assert_eq!(
            secret_from_response("MATCH", reply("OTHER")).unwrap_err(),
            "unexpected daemon response"
        );
        let refusal = Response::Err {
            error: "synthetic-internal-details".into(),
        };
        assert_eq!(
            secret_from_response("MATCH", refusal).unwrap_err(),
            "daemon refused secret request"
        );
    }

    #[test]
    fn batch_deduplicates_names_and_reports_values_over_its_budget() {
        let batch = BatchRequest {
            keys: ["first", "FIRST", "second", "zero"]
                .map(String::from)
                .into(),
        };
        let mut calls = Vec::new();
        let reply = fetch_batch(batch, |name| {
            calls.push(name.to_string());
            Ok(match name {
                "FIRST" => "a".repeat(MAX_BATCH_VALUE_BYTES).into(),
                "SECOND" => "b".into(),
                _ => "".into(),
            })
        });
        assert_eq!(calls, ["FIRST", "SECOND", "ZERO"]);
        assert_eq!(reply.secrets["FIRST"].len(), MAX_BATCH_VALUE_BYTES);
        assert!(reply.secrets["ZERO"].is_empty());
        assert_eq!(reply.errors["SECOND"], "batch response limit reached");
    }

    // ── HTTP protocol tests ──────────────────────────────────────────

    #[test]
    fn parse_request_valid_get() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let t = std::thread::spawn(move || {
            let mut s = std::net::TcpStream::connect(addr).unwrap();
            s.write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .unwrap();
            s.shutdown(std::net::Shutdown::Write).unwrap();
        });
        let (mut s, _) = listener.accept().unwrap();
        let req = parse_request(&mut s).unwrap();
        assert_eq!(req.method, "GET");
        assert_eq!(req.path, "/health");
        assert!(req.body.is_empty());
        t.join().unwrap();
    }

    #[test]
    fn parse_request_rejects_malformed_line() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let t = std::thread::spawn(move || {
            let mut s = std::net::TcpStream::connect(addr).unwrap();
            s.write_all(b"garbage\r\n\r\n").unwrap();
        });
        let (mut s, _) = listener.accept().unwrap();
        assert!(parse_request(&mut s).is_err());
        t.join().unwrap();
    }

    #[test]
    fn parse_request_rejects_large_body() {
        let large = vec![b'X'; 65_537];
        let req = format!("POST / HTTP/1.1\r\nContent-Length: {}\r\n\r\n", large.len());
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let t = std::thread::spawn(move || {
            let mut s = std::net::TcpStream::connect(addr).unwrap();
            s.write_all(req.as_bytes()).unwrap();
        });
        let (mut s, _) = listener.accept().unwrap();
        let err = parse_request(&mut s).unwrap_err();
        assert!(err.contains("body too large"));
        t.join().unwrap();
    }

    #[test]
    fn parse_request_rejects_too_many_headers() {
        let mut raw = "GET / HTTP/1.1\r\n".to_string();
        for i in 0..65 {
            raw.push_str(&format!("X-Hdr: {i}\r\n"));
        }
        raw.push_str("\r\n");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let t = std::thread::spawn(move || {
            let mut s = std::net::TcpStream::connect(addr).unwrap();
            s.write_all(raw.as_bytes()).unwrap();
        });
        let (mut s, _) = listener.accept().unwrap();
        let err = parse_request(&mut s).unwrap_err();
        assert!(err.contains("too many headers"));
        t.join().unwrap();
    }

    #[test]
    fn write_response_200_format() {
        let mut buf = Vec::new();
        write_response(&mut buf, 200, r#"{"status":"ok"}"#).unwrap();
        let resp = String::from_utf8(buf).unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(resp.contains("Content-Length: 15\r\n"));
        assert!(resp.contains("Cache-Control: no-store\r\n"));
        assert!(resp.ends_with("\r\n\r\n{\"status\":\"ok\"}"));
    }

    #[test]
    fn handle_connection_parse_error_returns_400() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let t = std::thread::spawn(move || {
            let mut s = std::net::TcpStream::connect(addr).unwrap();
            s.write_all(b"garbage\r\n\r\n").unwrap();
            let mut resp = String::new();
            s.read_to_string(&mut resp).unwrap();
            assert!(resp.contains("400 Bad Request"));
        });
        let (stream, _) = listener.accept().unwrap();
        handle_connection(stream, None);
        t.join().unwrap();
    }

    #[test]
    fn handle_connection_unknown_route_returns_404() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let t = std::thread::spawn(move || {
            let mut s = std::net::TcpStream::connect(addr).unwrap();
            s.write_all(b"PUT /v1/secrets HTTP/1.1\r\n\r\n").unwrap();
            let mut resp = String::new();
            s.read_to_string(&mut resp).unwrap();
            assert!(resp.contains("404 Not Found"));
        });
        let (stream, _) = listener.accept().unwrap();
        handle_connection(stream, None);
        t.join().unwrap();
    }

    // ── validate_name boundary tests ─────────────────────────────────

    #[test]
    fn validate_name_accepts_128_chars() {
        let name = "A".repeat(128);
        assert!(validate_name(&name).is_ok());
    }

    #[test]
    fn validate_name_rejects_non_ascii() {
        assert!(validate_name("KÉY").is_err());
        assert!(validate_name("キー").is_err());
        assert!(validate_name("ключ").is_err());
    }

    // ── Content-Length edge cases ────────────────────────────────────

    #[test]
    fn parse_request_rejects_negative_content_length() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let t = std::thread::spawn(move || {
            let mut s = std::net::TcpStream::connect(addr).unwrap();
            s.write_all(b"POST / HTTP/1.1\r\nContent-Length: -1\r\n\r\n")
                .unwrap();
        });
        let (mut s, _) = listener.accept().unwrap();
        let err = parse_request(&mut s).unwrap_err();
        assert!(err.contains("invalid Content-Length"));
        t.join().unwrap();
    }

    #[test]
    fn parse_request_rejects_non_numeric_content_length() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let t = std::thread::spawn(move || {
            let mut s = std::net::TcpStream::connect(addr).unwrap();
            s.write_all(b"POST / HTTP/1.1\r\nContent-Length: abc\r\n\r\n")
                .unwrap();
        });
        let (mut s, _) = listener.accept().unwrap();
        let err = parse_request(&mut s).unwrap_err();
        assert!(err.contains("invalid Content-Length"));
        t.join().unwrap();
    }

    // ── Route dispatch integration tests ─────────────────────────────

    #[test]
    fn handle_connection_get_health_returns_200() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let t = std::thread::spawn(move || {
            let mut s = std::net::TcpStream::connect(addr).unwrap();
            s.write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .unwrap();
            let mut resp = String::new();
            s.read_to_string(&mut resp).unwrap();
            assert!(resp.contains("200 OK"));
            assert!(resp.contains("Content-Type: application/json"));
            assert!(resp.contains(r#"{"status":"ok"}"#));
        });
        let (stream, _) = listener.accept().unwrap();
        handle_connection(stream, None);
        t.join().unwrap();
    }

    #[test]
    fn error_response_includes_content_type_json() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let t = std::thread::spawn(move || {
            let mut s = std::net::TcpStream::connect(addr).unwrap();
            s.write_all(b"garbage\r\n\r\n").unwrap();
            let mut resp = String::new();
            s.read_to_string(&mut resp).unwrap();
            assert!(resp.contains("Content-Type: application/json"));
        });
        let (stream, _) = listener.accept().unwrap();
        handle_connection(stream, None);
        t.join().unwrap();
    }

    // ── write_response status code tests ─────────────────────────────

    #[test]
    fn write_response_400_format() {
        let mut buf = Vec::new();
        write_response(&mut buf, 400, r#"{"error":"bad"}"#).unwrap();
        let resp = String::from_utf8(buf).unwrap();
        assert!(resp.starts_with("HTTP/1.1 400 Bad Request\r\n"));
    }

    #[test]
    fn write_response_404_format() {
        let mut buf = Vec::new();
        write_response(&mut buf, 404, r#"{"error":"nf"}"#).unwrap();
        let resp = String::from_utf8(buf).unwrap();
        assert!(resp.starts_with("HTTP/1.1 404 Not Found\r\n"));
    }

    #[test]
    fn write_response_500_format() {
        let mut buf = Vec::new();
        write_response(&mut buf, 500, r#"{"error":"ise"}"#).unwrap();
        let resp = String::from_utf8(buf).unwrap();
        assert!(resp.starts_with("HTTP/1.1 500 Internal Server Error\r\n"));
    }

    #[test]
    fn json_response_writes_to_vec() {
        let mut buf = Vec::new();
        json_response(&mut buf, 200, &serde_json::json!({"key": "val"}));
        let resp = String::from_utf8(buf).unwrap();
        assert!(resp.contains(r#"{"key":"val"}"#));
        assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(resp.contains("Content-Type: application/json"));
        assert!(resp.contains("Cache-Control: no-store"));
        assert!(resp.contains("X-Content-Type-Options: nosniff"));
    }
}
