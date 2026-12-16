//! The forwarding proxy (T1.10): verify the placeholder, swap in the
//! real key, run the DLP check, forward over TLS, stream the answer.

use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Instant;

use bytes::Bytes;
use http_body_util::{combinators::BoxBody, BodyExt, Limited};
use hyper::body::Incoming;
use hyper::{Request, Response, StatusCode};

use crate::forward;
use crate::journal::Log;
use crate::limits::{reports_usage, UsageMeter};
use crate::routes;

pub(crate) use crate::reply::{json, kepr_error, limit_response};

pub type Body = BoxBody<Bytes, hyper::Error>;
pub const MAX_BODY: usize = 8 * 1024 * 1024;

#[path = "routing.rs"]
mod routing;
#[path = "proxy_state.rs"]
mod state;
pub(crate) use state::build_client;
pub use state::State;
pub(crate) use state::UpstreamClient;

pub struct Route {
    pub cred: String,
    pub slot: u16,
}

fn capability_ok(state: &State, req: &Request<Incoming>) -> bool {
    let Some(expected) = state.capability.as_ref() else {
        return true;
    };
    let Some(given) = req
        .headers()
        .get(hyper::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
    else {
        return false;
    };
    kepr_core::http_lite::ct_eq(given.as_bytes(), expected.as_str().as_bytes())
}

pub async fn handle(
    state: Arc<State>,
    req: Request<Incoming>,
) -> Result<Response<Body>, Infallible> {
    let path = req.uri().path().to_string();
    if path == "/__kepr/health" {
        return Ok(json(StatusCode::OK, "\"ok\"".into()));
    }
    if !capability_ok(&state, &req) {
        return Ok(kepr_error(
            StatusCode::UNAUTHORIZED,
            "kepr",
            "invalid or missing gate capability",
        ));
    }
    if req.method() == hyper::Method::CONNECT {
        return Ok(crate::egress::connect(state, req).await);
    }
    let Some((pname, rest)) = routes::split_path(&path) else {
        return Ok(kepr_error(
            StatusCode::NOT_FOUND,
            "kepr",
            "unknown kepr route",
        ));
    };
    let (pname, rest) = (pname.to_string(), rest.to_string());
    proxy_request(state, &pname, &rest, req).await
}

/// Everything after routing, shared by base-URL requests and requests
/// arriving through the egress proxy: placeholder check, limits, key
/// resolve, DLP, forward over TLS, stream back (metering tokens).
pub async fn proxy_request(
    state: Arc<State>,
    pname: &str,
    rest: &str,
    req: Request<Incoming>,
) -> Result<Response<Body>, Infallible> {
    proxy_request_to(state, pname, None, rest, req).await
}
/// Dispatch an egress request to the configured exact-host route selected by its placeholder.
pub async fn proxy_request_for_routes(
    state: Arc<State>,
    routes: Arc<HashMap<String, String>>,
    rest: &str,
    req: Request<Incoming>,
) -> Result<Response<Body>, Infallible> {
    let placeholders = crate::rewrite::placeholders_in(req.headers(), req.uri().query());
    let Some((pname, slot)) = state.route_index.select(&state, &routes, &placeholders) else {
        return Ok(kepr_error(
            StatusCode::UNAUTHORIZED,
            "kepr",
            "invalid destination credential",
        ));
    };
    proxy_request_to_with_slot(state, pname, None, rest, req, Some(slot)).await
}

/// `proxy_request` toward `host` instead of the provider's own host
/// (T2.04: a bound host under a provider domain, e.g. gcloud's).
pub async fn proxy_request_to(
    state: Arc<State>,
    pname: &str,
    host: Option<String>,
    rest: &str,
    req: Request<Incoming>,
) -> Result<Response<Body>, Infallible> {
    proxy_request_to_with_slot(state, pname, host, rest, req, None).await
}

async fn proxy_request_to_with_slot(
    state: Arc<State>,
    pname: &str,
    host: Option<String>,
    rest: &str,
    req: Request<Incoming>,
    slot: Option<u16>,
) -> Result<Response<Body>, Infallible> {
    if !capability_ok(&state, &req) {
        return Ok(kepr_error(
            StatusCode::UNAUTHORIZED,
            "kepr",
            "invalid or missing gate capability",
        ));
    }
    if state.privacy.enabled()
        && (!kepr_core::privacy::supports_provider(pname)
            || host
                .as_deref()
                .is_some_and(|h| routes::lookup(pname).is_none_or(|p| p.host != h)))
    {
        return Ok(kepr_error(
            StatusCode::FORBIDDEN,
            "kepr_blocked",
            "uninspected privacy destination",
        ));
    }
    if pname == "git" {
        return crate::git_http::handle(state, rest, req).await; // T12.07: smart-HTTP only
    }
    let not_found = || kepr_error(StatusCode::NOT_FOUND, "kepr", "unknown kepr route");
    let Some(base_route) = state.routes.get(pname) else {
        return Ok(not_found());
    };
    let route_override = slot.map(|slot| Route {
        cred: base_route.cred.clone(),
        slot,
    });
    let route = route_override.as_ref().unwrap_or(base_route);
    let destination = routes::lookup(pname)
        .map(|p| p.host)
        .or_else(|| kepr_core::http_route::parse(pname).map(|(h, _)| h));
    let Some(destination) = destination else {
        return Ok(not_found());
    };
    // A configured HTTPS route cannot be redirected by the egress caller.
    if kepr_core::http_route::parse(pname).is_some()
        && host.as_deref().is_some_and(|h| h != destination)
    {
        return Ok(not_found());
    }
    let host = host.unwrap_or_else(|| destination.to_string());
    let method = req.method().to_string();
    let log = Log {
        state: &state,
        provider: pname,
        host: &host,
        method: &method,
        path: rest,
        start: Instant::now(),
    };
    let (value, inject) = match forward::admit(&log, route, req.headers(), req.uri().query()).await
    {
        Ok(v) => v,
        Err(r) => return Ok(*r),
    };

    let (mut parts, body) = req.into_parts();
    if let Some(expected) = state.capability.as_ref() {
        if let Some(given) = parts
            .headers
            .get(hyper::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
        {
            if kepr_core::http_lite::ct_eq(given.as_bytes(), expected.as_str().as_bytes()) {
                parts.headers.remove(hyper::header::AUTHORIZATION);
            }
        }
    }
    let bytes = match Limited::new(body, MAX_BODY).collect().await {
        Ok(c) => c.to_bytes(),
        Err(_) => {
            let r = kepr_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "kepr",
                "request body too large for kepr",
            );
            return Ok(log.reply(r, 0, None));
        }
    };

    if crate::gcp_guard::mints_credentials(&method, &host, rest) {
        let r = kepr_error(
            StatusCode::FORBIDDEN,
            "kepr_blocked",
            "kepr does not forward requests that create credentials the session could keep",
        );
        return Ok(log.reply(r, bytes.len(), Some("credential-minting")));
    }
    let body = crate::canary::screen(&state.cache, &parts.headers, None, Some(&bytes));
    if let Some((r, why)) = body.await {
        return Ok(log.reply(r, bytes.len(), Some(why)));
    }
    let (clean, mut redactions) =
        match crate::prompt::checked(rest, &parts, &bytes, &state.cache.values()) {
            Ok(result) => result,
            Err(msg) => {
                let r = kepr_error(StatusCode::FORBIDDEN, "kepr_blocked", &msg);
                return Ok(log.reply(r, bytes.len(), Some("dlp")));
            }
        };
    let bytes = match clean {
        std::borrow::Cow::Borrowed(_) => bytes,
        std::borrow::Cow::Owned(clean) => Bytes::from(clean),
    };

    let privacy_path =
        if state.privacy.enabled() && inject == kepr_core::binding::Inject::CloudflareGateway {
            match crate::cloudflare::privacy_path(&log, &parts, value.as_str(), &bytes) {
                Some(path) => path,
                None => {
                    let r = kepr_error(
                        StatusCode::FORBIDDEN,
                        "kepr_privacy",
                        "unsupported private Cloudflare endpoint",
                    );
                    return Ok(log.reply(r, bytes.len(), Some("privacy")));
                }
            }
        } else {
            rest
        };
    let bytes = match state.privacy.prepare(privacy_path, &mut parts, &bytes) {
        Ok((Some(clean), count)) => {
            redactions += count;
            Bytes::from(clean)
        }
        Ok((None, _)) => bytes,
        Err(msg) => {
            let r = kepr_error(StatusCode::FORBIDDEN, "kepr_privacy", &msg);
            return Ok(log.reply(r, bytes.len(), Some("privacy")));
        }
    };
    let intent = match log.decision(parts.uri.query(), Some(&bytes)) {
        Ok(intent) => intent,
        Err(r) => return Ok(*r),
    };

    let conn = state.recorder.http_request(pname, &method, rest, &bytes);
    let response =
        crate::responses::send(&log, route, &parts, &inject, value.as_str(), bytes.clone()).await;
    drop(value);
    match response {
        Ok((mut p, b)) => {
            let status = p.status.as_u16();
            let _ = crate::journal::record_result(
                &state,
                &intent,
                kepr_core::gate_journal::ResultOutcome::Ok,
                status,
                bytes.len(),
            );
            if redactions > 0 {
                p.headers.insert("x-kepr-redactions", redactions.into());
            }
            let line = log.line(p.status, bytes.len(), None);
            let b = (state.recorder).http_response(conn, pname, status, b);
            if !state.limiter.meters_tokens() && !reports_usage(&p.headers) {
                crate::journal::push(&state.journal, line);
                return Ok(Response::from_parts(p, b));
            }
            let mut meter = UsageMeter::new(state.limiter.clone())
                .daily(&state.cache, &route.cred)
                .journal(state.journal.clone(), line); // T9.07
            let b = b.map_frame(move |f| {
                if let Some(d) = f.data_ref() {
                    meter.observe(d);
                }
                f
            });
            Ok(Response::from_parts(p, b.boxed()))
        }
        Err(r) => {
            let status = r.status().as_u16();
            let _ = crate::journal::record_result(
                &state,
                &intent,
                kepr_core::gate_journal::ResultOutcome::Err,
                status,
                bytes.len(),
            );
            Ok(log.reply(*r, bytes.len(), None))
        }
    }
}

/// Accept loop shared by `main` and the tests.
pub async fn serve(listener: tokio::net::TcpListener, state: Arc<State>) {
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            continue;
        };
        let st = state.clone();
        tokio::spawn(async move {
            let io = hyper_util::rt::TokioIo::new(stream);
            let svc = hyper::service::service_fn(move |req| handle(st.clone(), req));
            // with_upgrades: CONNECT (egress proxy) takes over the socket.
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(io, svc)
                .with_upgrades()
                .await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::placeholder;
    use crate::rewrite::{placeholders_in, upstream_headers, upstream_query};
    use crate::vault::Cache;
    use http_body_util::Full;
    use hyper::header::{HeaderMap, HeaderValue, AUTHORIZATION};
    use hyper_util::client::legacy::connect::HttpConnector;
    use kepr_core::binding::Inject;
    use kepr_core::secmem::SplitKey;

    impl State {
        /// Send upstream traffic to a plain-HTTP base URL.
        fn with_test_upstream(mut self, base: String) -> Self {
            self.client = build_client(true);
            self.base_override = Some(base);
            self
        }
    }
    use crate::vault::{Resolve, DEFAULT_TTL};
    use hyper_util::client::legacy::Client as PlainClient;
    use kepr_core::generate::ZeroString;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::mpsc;

    const SID: &str = "0123456789abcdef";
    const KEY: [u8; 32] = [9u8; 32];
    const REAL: &str = "real-key-1234567890";

    struct Fixed;
    impl Resolve for Fixed {
        fn generation(&self) -> Result<u64, String> {
            Ok(1)
        }
        fn resolve(&self, _: &str, _: &str, _: u16) -> Result<(ZeroString, Inject), String> {
            Ok((
                ZeroString::from_string(REAL.into()),
                Inject::Header {
                    name: "x-api-key".into(),
                },
            ))
        }
    }

    /// Raw HTTP/1.1 upstream: reports each request it receives and
    /// answers with two chunks 500 ms apart.
    async fn fake_upstream() -> (String, mpsc::UnboundedReceiver<String>) {
        fake_upstream_with(None).await
    }

    /// `reply`: a fixed full response instead of the slow chunked one.
    async fn fake_upstream_with(
        reply: Option<&'static [u8]>,
    ) -> (String, mpsc::UnboundedReceiver<String>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        let (tx, rx) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let tx = tx.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    loop {
                        let n = s.read(&mut chunk).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        let text = String::from_utf8_lossy(&buf).to_string();
                        if let Some(h) = text.find("\r\n\r\n") {
                            let len = text[..h]
                                .lines()
                                .find_map(|l| {
                                    l.to_ascii_lowercase()
                                        .strip_prefix("content-length:")
                                        .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                                })
                                .unwrap_or(0);
                            if buf.len() >= h + 4 + len {
                                break;
                            }
                        }
                    }
                    let _ = tx.send(String::from_utf8_lossy(&buf).to_string());
                    if let Some(r) = reply {
                        let _ = s.write_all(r).await;
                        return;
                    }
                    let _ = s.write_all(b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\nkeep-alive: timeout=5\r\n\r\n5\r\nfirst\r\n").await;
                    let _ = s.flush().await;
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    let _ = s.write_all(b"6\r\nsecond\r\n0\r\n\r\n").await;
                });
            }
        });
        (base, rx)
    }

    async fn start_gate(upstream: String) -> String {
        start_gate_with(upstream, Default::default()).await
    }

    async fn start_gate_with(
        upstream: String,
        limits: kepr_core::gate_protocol::GateLimits,
    ) -> String {
        start_gate_full(
            upstream,
            limits,
            Arc::new(crate::recording::Recorder::new(false)),
        )
        .await
    }

    async fn start_gate_full(
        upstream: String,
        limits: kepr_core::gate_protocol::GateLimits,
        recorder: Arc<crate::recording::Recorder>,
    ) -> String {
        start_gate_journal(upstream, limits, recorder, Arc::default()).await
    }

    async fn start_gate_journal(
        upstream: String,
        limits: kepr_core::gate_protocol::GateLimits,
        recorder: Arc<crate::recording::Recorder>,
        journal: Arc<crate::journal::Queue>,
    ) -> String {
        serve_test_gate(
            upstream,
            limits,
            recorder,
            journal,
            Cache::new(Box::new(Fixed), DEFAULT_TTL),
        )
        .await
    }

    async fn serve_test_gate(
        upstream: String,
        limits: kepr_core::gate_protocol::GateLimits,
        recorder: Arc<crate::recording::Recorder>,
        journal: Arc<crate::journal::Queue>,
        cache: Cache,
    ) -> String {
        let mut routes = HashMap::new();
        routes.insert(
            "anthropic".to_string(),
            Route {
                cred: "ANTHROPIC_API_KEY".into(),
                slot: 0,
            },
        );
        routes.insert(
            "agentrouter".into(),
            Route {
                cred: "AGENTROUTER_API_KEY".into(),
                slot: 0,
            },
        );
        let mut state = State::new(
            SID.into(),
            SplitKey::new(&KEY).unwrap(),
            routes,
            Arc::new(cache),
        )
        .with_test_upstream(upstream)
        .with_limits(limits)
        .with_recorder(recorder);
        state.journal = journal;
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(serve(l, Arc::new(state)));
        addr
    }

    async fn send(gate: &str, ph: &str, body: &str) -> Response<Incoming> {
        let client: PlainClient<HttpConnector, Full<Bytes>> =
            PlainClient::builder(hyper_util::rt::TokioExecutor::new()).build_http();
        let req = Request::post(format!("{gate}/anthropic/v1/messages?beta=true"))
            .header("x-api-key", ph)
            .header("proxy-authorization", "Basic abc")
            .header("anthropic-version", "2023-06-01")
            .body(Full::new(Bytes::from(body.to_string())))
            .unwrap();
        client.request(req).await.unwrap()
    }

    #[tokio::test]
    async fn privacy_masks_actual_upstream_bytes_and_blocks_unsupported_requests() {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let (upstream, mut captured) =
            fake_upstream_with(Some(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n{}")).await;
        let routes = HashMap::from([(
            "anthropic".into(),
            Route {
                cred: "ANTHROPIC_API_KEY".into(),
                slot: 0,
            },
        )]);
        let state = State::new(
            SID.into(),
            SplitKey::new(&KEY).unwrap(),
            routes,
            Arc::new(Cache::new(Box::new(Fixed), DEFAULT_TTL)),
        )
        .with_test_upstream(upstream)
        .with_privacy_enforcing(Some(kepr_core::privacy::Policy::default()))
        .unwrap()
        .validated()
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gate = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(serve(listener, Arc::new(state)));
        let client: PlainClient<HttpConnector, Full<Bytes>> =
            PlainClient::builder(hyper_util::rt::TokioExecutor::new()).build_http();
        let ph = placeholder::make(&KEY, SID, 0);
        let payloads = [
            (
                serde_json::json!({"model":"test", "messages":[{"role":"user", "content":"Mail alice@example.invalid"}],
                "metadata":{"user_id":"private-device"}}),
                true,
            ),
            (
                serde_json::json!({"model":"test", "messages":[
                    {"role":"assistant", "content":[{"type":"tool_use", "id":"toolu_example", "name":"lookup", "input":{"id":"alice@example.invalid"}}]},
                    {"role":"user", "content":[{"type":"tool_result", "tool_use_id":"toolu_example", "content":"Mail alice@example.invalid"}]}
                ]}),
                true,
            ),
            (
                serde_json::json!({"model":"test", "messages":[{"role":"user", "content":[{"type":"image", "source":{"data":"opaque"}}]}]}),
                false,
            ),
            (
                serde_json::json!({"model":"test", "messages":[{"role":"user", "content":STANDARD.encode("alice@example.invalid")}]}),
                false,
            ),
            (
                serde_json::json!({"model":"test", "messages":[{"role":"user", "content":"alice%40example.invalid"}]}),
                false,
            ),
            (
                serde_json::json!({"model":"test", "messages":[{"role":"user", "content":"alice\\u0040example.invalid"}]}),
                false,
            ),
            (
                serde_json::json!({"model":"test", "messages":[], "tools":[{"type":"web_search_20250305", "name":"web_search"}]}),
                false,
            ),
        ];
        for (index, (payload, allowed)) in payloads.into_iter().enumerate() {
            let request = Request::post(format!("{gate}/anthropic/v1/messages"))
                .header("x-api-key", &ph)
                .header("authorization", "Bearer header-personal@example.invalid")
                .header("x-goog-api-key", "header-personal@example.invalid")
                .header("cf-aig-authorization", "header-personal@example.invalid")
                .header("content-type", "application/json")
                .header("user-agent", "private-device")
                .header("anthropic-version", "2023-06-01")
                .body(Full::new(Bytes::from(
                    serde_json::to_vec(&payload).unwrap(),
                )))
                .unwrap();
            let response = client.request(request).await.unwrap();
            if allowed {
                assert_eq!(response.status(), StatusCode::OK);
                let wire = tokio::time::timeout(Duration::from_secs(2), captured.recv())
                    .await
                    .unwrap()
                    .unwrap();
                assert!(!wire.contains("alice@example.invalid"));
                assert!(!wire.contains("private-device"));
                assert!(!wire.contains("header-personal@example.invalid"));
                assert!(wire.contains("kepr-private-email-"));
                assert!(wire.contains(&format!("x-api-key: {REAL}")));
                assert!(!wire.contains(&ph));
                if index == 1 {
                    assert_eq!(wire.matches("toolu_example").count(), 2);
                }
            } else {
                assert_eq!(response.status(), StatusCode::FORBIDDEN);
                assert!(
                    tokio::time::timeout(Duration::from_millis(250), captured.recv())
                        .await
                        .is_err()
                );
            }
            response.into_body().collect().await.unwrap();
        }
    }

    #[tokio::test]
    async fn swaps_placeholder_and_streams() {
        let (up, mut rx) = fake_upstream().await;
        let gate = start_gate(up).await;
        let ph = placeholder::make(&KEY, SID, 0);
        let resp = send(&gate, &ph, r#"{"model":"x"}"#).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(resp.headers().get("keep-alive").is_none());
        let seen = rx.recv().await.unwrap().to_ascii_lowercase();
        assert!(seen.contains(&format!("x-api-key: {REAL}")), "{seen}");
        assert!(!seen.contains("kepr-ph-"));
        assert!(!seen.contains("proxy-authorization"));
        assert!(seen.contains("anthropic-version: 2023-06-01"));
        assert!(seen.starts_with("post /v1/messages?beta=true "), "{seen}");

        let start = Instant::now();
        let mut body = resp.into_body();
        let first = body.frame().await.unwrap().unwrap().into_data().unwrap();
        assert_eq!(&first[..], b"first");
        assert!(
            start.elapsed() < Duration::from_millis(400),
            "first chunk was buffered"
        );
        let rest = body.collect().await.unwrap().to_bytes();
        assert_eq!(&rest[..], b"second");
    }

    #[tokio::test]
    async fn recording_keeps_what_the_agent_sent_and_received_never_the_key() {
        let (up, mut rx) = fake_upstream().await;
        let rec = Arc::new(crate::recording::Recorder::new(true));
        let gate = start_gate_full(up, Default::default(), rec.clone()).await;
        let ph = placeholder::make(&KEY, SID, 0);
        let body = format!(r#"{{"model":"x","note":"{ph}"}}"#);
        let resp = send(&gate, &ph, &body).await;
        let got = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&got[..], b"firstsecond");
        assert!(
            rx.recv().await.unwrap().contains(REAL),
            "upstream got the key"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
        let chunks: Vec<_> = rec.take().into_iter().flat_map(|b| b.chunks).collect();
        let side = |dir: &str| {
            let b: Vec<u8> = chunks
                .iter()
                .filter(|c| c.dir == dir)
                .flat_map(|c| c.bytes())
                .collect();
            String::from_utf8(b).unwrap()
        };
        assert_eq!(side("i"), format!("POST /v1/messages\n\n{body}"));
        assert_eq!(side("o"), "HTTP 200\n\nfirstsecond");
        assert!(!side("i").contains(REAL) && !side("o").contains(REAL));
        assert!(chunks.iter().all(|c| c.conn == chunks[0].conn));
    }

    #[tokio::test]
    async fn the_journal_keeps_the_agents_request_line_never_the_key() {
        let (up, mut rx) =
            fake_upstream_with(Some(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n{}")).await;
        let journal = Arc::new(crate::journal::Queue::default());
        let rec = Arc::new(crate::recording::Recorder::new(false));
        let gate = start_gate_journal(up, Default::default(), rec, journal.clone()).await;
        let ph = placeholder::make(&KEY, SID, 0);
        assert_eq!(send(&gate, &ph, "{}").await.status(), StatusCode::OK);
        assert!(
            rx.recv().await.unwrap().contains(REAL),
            "upstream got the key"
        );
        let bad = send(
            &gate,
            "kepr-ph-0123456789abcdef-0000-0000000000000000",
            "{}",
        )
        .await;
        assert_eq!(bad.status(), StatusCode::UNAUTHORIZED);
        tokio::time::sleep(Duration::from_millis(50)).await;
        let got = journal.take();
        assert_eq!(got.len(), 2, "{got:?}");
        let (ok, refused) = (&got[0], &got[1]);
        assert_eq!(
            (ok.provider.as_str(), ok.host.as_str(), ok.method.as_str()),
            ("anthropic", "api.anthropic.com", "POST")
        );
        assert_eq!(
            (ok.path.as_str(), ok.status, ok.session.as_str()),
            ("/v1/messages", 200, SID)
        );
        assert_eq!(refused.status, 401);
        for e in &got {
            let line = crate::journal::format(e);
            assert!(
                !line.contains(REAL) && !line.contains("beta") && !line.contains("kepr-ph-"),
                "{line}"
            );
        }
    }

    #[tokio::test]
    async fn a_metered_response_journals_its_tokens() {
        const USAGE: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 48\r\n\r\n{\"usage\":{\"input_tokens\":30,\"output_tokens\":12}}";
        let (up, _rx) = fake_upstream_with(Some(USAGE)).await;
        let journal = Arc::new(crate::journal::Queue::default());
        let rec = Arc::new(crate::recording::Recorder::new(false));
        let gate = start_gate_journal(up, Default::default(), rec, journal.clone()).await;
        let ph = placeholder::make(&KEY, SID, 0);
        let r = send(&gate, &ph, "{}").await;
        assert_eq!(r.status(), StatusCode::OK);
        r.into_body().collect().await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let got = journal.take();
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!((got[0].status, got[0].tokens), (200, Some(42)));
    }

    #[tokio::test]
    async fn an_upstream_echoing_the_key_is_masked_for_the_agent() {
        const ECHO: &[u8] = b"HTTP/1.1 401 Unauthorized\r\ncontent-length: 39\r\nx-debug: real-key-1234567890\r\n\r\n{\"error\":\"bad key real-key-1234567890\"}";
        let (up, _rx) = fake_upstream_with(Some(ECHO)).await;
        let rec = Arc::new(crate::recording::Recorder::new(true));
        let gate = start_gate_full(up, Default::default(), rec.clone()).await;
        let ph = placeholder::make(&KEY, SID, 0);
        let resp = send(&gate, &ph, "{}").await;
        assert_eq!(resp.headers()["x-debug"], "*".repeat(REAL.len()).as_str());
        assert_eq!(resp.headers()["content-length"], "39");
        let got = resp.into_body().collect().await.unwrap().to_bytes();
        let agent = String::from_utf8(got.to_vec()).unwrap();
        assert!(!agent.contains(REAL), "{agent}");
        assert!(
            agent.contains(&format!("bad key {}", "*".repeat(19))),
            "{agent}"
        );
        assert_eq!(got.len(), 39, "the upstream's length");
        tokio::time::sleep(Duration::from_millis(50)).await;
        let recorded: Vec<u8> = rec
            .take()
            .into_iter()
            .flat_map(|b| b.chunks)
            .flat_map(|c| c.bytes())
            .collect();
        let text = String::from_utf8(recorded).unwrap();
        assert!(!text.contains(REAL), "{text}");
        assert!(text.contains("bad key *******************"), "{text}");
    }

    #[tokio::test]
    async fn request_cap_stops_the_session_without_contacting_upstream() {
        let (up, mut rx) =
            fake_upstream_with(Some(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n{}")).await;
        let limits = kepr_core::gate_protocol::GateLimits {
            max_requests: Some(1),
            ..Default::default()
        };
        let gate = start_gate_with(up, limits).await;
        let ph = placeholder::make(&KEY, SID, 0);
        assert_eq!(send(&gate, &ph, "{}").await.status(), StatusCode::OK);
        rx.recv().await.unwrap();
        let r = send(&gate, &ph, "{}").await;
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
        let body =
            String::from_utf8(r.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
        assert!(
            body.contains("kepr_limit") && body.contains("limit of 1 requests"),
            "{body}"
        );
        assert!(tokio::time::timeout(Duration::from_millis(200), rx.recv())
            .await
            .is_err());
    }

    #[tokio::test]
    async fn token_cap_counts_usage_from_responses() {
        let (up, _rx) = fake_upstream_with(Some(
            b"HTTP/1.1 200 OK\r\ncontent-length: 48\r\n\r\n{\"usage\":{\"input_tokens\":30,\"output_tokens\":20}}",
        ))
        .await;
        let limits = kepr_core::gate_protocol::GateLimits {
            max_tokens: Some(50),
            ..Default::default()
        };
        let gate = start_gate_with(up, limits).await;
        let ph = placeholder::make(&KEY, SID, 0);
        let r = send(&gate, &ph, "{}").await;
        assert_eq!(r.status(), StatusCode::OK);
        r.into_body().collect().await.unwrap(); // the meter sees the body
        assert_eq!(send(&gate, &ph, "{}").await.status(), StatusCode::FORBIDDEN);
    }

    /// T9.06: the daemon's per-day counters, shared by every session.
    #[derive(Clone, Default)]
    struct Daily(Arc<std::sync::Mutex<HashMap<String, (u64, u64)>>>);
    impl Resolve for Daily {
        fn generation(&self) -> Result<u64, String> {
            Fixed.generation()
        }
        fn resolve(&self, n: &str, h: &str, p: u16) -> Result<(ZeroString, Inject), String> {
            Fixed.resolve(n, h, p)
        }
        fn day_usage(&self, name: &str, r: u64, t: u64) -> Result<(u64, u64), String> {
            let mut m = self.0.lock().unwrap();
            let e = m.entry(name.to_string()).or_default();
            *e = (e.0 + r, e.1 + t);
            Ok(*e)
        }
    }

    async fn start_daily_gate(upstream: String, day: Daily) -> String {
        let limits = kepr_core::gate_protocol::GateLimits {
            max_requests_day: Some(2),
            ..Default::default()
        };
        start_gate_resolver(upstream, Box::new(day), limits).await
    }

    async fn start_gate_resolver(
        upstream: String,
        resolver: Box<dyn Resolve>,
        limits: kepr_core::gate_protocol::GateLimits,
    ) -> String {
        let cache = Arc::new(Cache::new(resolver, DEFAULT_TTL));
        let mut routes = HashMap::new();
        let cred = "ANTHROPIC_API_KEY".to_string();
        routes.insert("anthropic".to_string(), Route { cred, slot: 0 });
        let state = State::new(SID.into(), SplitKey::new(&KEY).unwrap(), routes, cache)
            .with_test_upstream(upstream)
            .with_limits(limits);
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(serve(l, Arc::new(state)));
        addr
    }

    #[tokio::test]
    async fn daily_cap_holds_across_sessions() {
        let (up, _rx) =
            fake_upstream_with(Some(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n{}")).await;
        let day = Daily::default();
        let a = start_daily_gate(up.clone(), day.clone()).await;
        let b = start_daily_gate(up, day.clone()).await;
        let ph = placeholder::make(&KEY, SID, 0);
        assert_eq!(send(&a, &ph, "{}").await.status(), StatusCode::OK);
        assert_eq!(send(&b, &ph, "{}").await.status(), StatusCode::OK);
        let r = send(&a, &ph, "{}").await;
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
        let body =
            String::from_utf8(r.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
        assert!(
            body.contains("kepr_limit") && body.contains("daily limit of 2"),
            "{body}"
        );
        assert_eq!(day.0.lock().unwrap()["ANTHROPIC_API_KEY"].0, 3);
    }

    /// T9.08: the daemon's side of the canary check, one decoy planted.
    #[derive(Clone)]
    struct Planted(String, Arc<std::sync::Mutex<u32>>);
    impl Resolve for Planted {
        fn generation(&self) -> Result<u64, String> {
            Fixed.generation()
        }
        fn resolve(&self, n: &str, h: &str, p: u16) -> Result<(ZeroString, Inject), String> {
            Fixed.resolve(n, h, p)
        }
        fn canary(&self, fps: Vec<String>) -> Result<bool, String> {
            let hit = fps.contains(&kepr_core::canary::fingerprint(self.0.as_bytes()));
            *self.1.lock().unwrap() += u32::from(hit);
            Ok(hit)
        }
    }

    #[tokio::test]
    async fn a_planted_canary_is_refused_and_reported() {
        let (up, mut rx) =
            fake_upstream_with(Some(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n{}")).await;
        let decoy = kepr_core::canary::make("anthropic").unwrap();
        let planted = Planted(decoy.clone(), Arc::default());
        let gate = start_gate_resolver(up, Box::new(planted.clone()), Default::default()).await;
        // Sent where the placeholder goes, and inside a body.
        let r = send(&gate, &decoy, "{}").await;
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
        let body =
            String::from_utf8(r.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
        assert!(
            body.contains("kepr_blocked") && !body.contains("canary"),
            "{body}"
        );
        let ph = placeholder::make(&KEY, SID, 0);
        let body = serde_json::json!({"messages":[{"role":"user", "content":decoy}]}).to_string();
        let r = send(&gate, &ph, &body).await;
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
        assert_eq!(*planted.1.lock().unwrap(), 2, "both reported to the daemon");
        // A clean request still goes through; the refused ones never left.
        assert_eq!(send(&gate, &ph, "{}").await.status(), StatusCode::OK);
        assert!(!rx.recv().await.unwrap().contains(&decoy));
        assert!(rx.try_recv().is_err());
    }

    async fn start_egress_gate(
        upstream: String,
        tunnel: bool,
    ) -> (String, Arc<crate::ca::SessionCa>) {
        let ca = Arc::new(crate::ca::SessionCa::new(&["api.anthropic.com".into()]).unwrap());
        let cache = Arc::new(Cache::new(Box::new(Fixed), DEFAULT_TTL));
        let mut routes = HashMap::new();
        routes.insert(
            "anthropic".to_string(),
            Route {
                cred: "ANTHROPIC_API_KEY".into(),
                slot: 0,
            },
        );
        let state = State::new(SID.into(), SplitKey::new(&KEY).unwrap(), routes, cache)
            .with_test_upstream(upstream)
            .with_egress(Some(ca.clone()), tunnel);
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        tokio::spawn(serve(l, Arc::new(state)));
        (addr, ca)
    }

    /// Send CONNECT and return the stream plus the status line.
    async fn connect_to(gate: &str, target: &str) -> (tokio::net::TcpStream, String) {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
        let mut s = tokio::net::TcpStream::connect(gate).await.unwrap();
        s.write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut r = tokio::io::BufReader::new(&mut s);
        let mut status = String::new();
        r.read_line(&mut status).await.unwrap();
        loop {
            let mut l = String::new();
            r.read_line(&mut l).await.unwrap();
            if l == "\r\n" || l.is_empty() {
                break;
            }
        }
        (s, status)
    }

    #[tokio::test]
    async fn egress_intercepts_bound_host_and_swaps_the_placeholder() {
        let (up, mut rx) =
            fake_upstream_with(Some(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")).await;
        let (gate, ca) = start_egress_gate(up, false).await;
        let (stream, status) = connect_to(&gate, "api.anthropic.com:443").await;
        assert!(status.contains("200"), "{status}");
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca.ca_der()).unwrap();
        let tls_cfg =
            rustls::ClientConfig::builder_with_provider(Arc::new(crate::tls_provider::provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
        let tls = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg))
            .connect("api.anthropic.com".try_into().unwrap(), stream)
            .await
            .expect("TLS with the session CA");
        let (mut sender, conn) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tls))
                .await
                .unwrap();
        tokio::spawn(conn);
        let ph = placeholder::make(&KEY, SID, 0);
        let req = Request::post("/v1/messages")
            .header("host", "api.anthropic.com")
            .header("x-api-key", ph.as_str())
            .body(Full::new(Bytes::from_static(b"{}")))
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let seen = rx.recv().await.unwrap();
        assert!(seen.contains(REAL), "upstream got the real key");
        assert!(
            !seen.contains("kepr-ph-"),
            "placeholder must not reach upstream"
        );
    }

    #[tokio::test]
    async fn egress_refuses_unbound_hosts_without_tunnel() {
        let (up, _rx) = fake_upstream().await;
        let (gate, _) = start_egress_gate(up, false).await;
        let (_s, status) = connect_to(&gate, "example.com:443").await;
        assert!(status.contains("403"), "{status}");
        // A bound name on another port is not intercepted either.
        let (_s, status) = connect_to(&gate, "api.anthropic.com:8443").await;
        assert!(status.contains("403"), "{status}");
    }

    #[tokio::test]
    async fn rejects_bad_placeholders_without_contacting_upstream() {
        let (up, mut rx) = fake_upstream().await;
        let gate = start_gate(up).await;
        let other_key = placeholder::make(&[1u8; 32], SID, 0);
        let wrong_slot = placeholder::make(&KEY, SID, 1);
        for ph in [other_key.as_str(), wrong_slot.as_str(), "sk-ant-real"] {
            assert_eq!(
                send(&gate, ph, "{}").await.status(),
                StatusCode::UNAUTHORIZED,
                "{ph}"
            );
        }
        assert!(tokio::time::timeout(Duration::from_millis(200), rx.recv())
            .await
            .is_err());
    }

    #[tokio::test]
    async fn dlp_blocks_stored_secret_and_names_it() {
        let (up, mut rx) = fake_upstream().await;
        let gate = start_gate(up).await;
        let ph = placeholder::make(&KEY, SID, 0);
        let resp = send(&gate, &ph, &format!(r#"{{"content":"{REAL}"}}"#)).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let text = String::from_utf8_lossy(&body);
        assert!(
            text.contains("ANTHROPIC_API_KEY") && text.contains("kepr_blocked"),
            "{text}"
        );
        assert!(!text.contains(REAL));
        assert!(tokio::time::timeout(Duration::from_millis(200), rx.recv())
            .await
            .is_err());
        let resp = send(&gate, &ph, r#"{"c":"AKIAABCDEFGHIJKLMNOP"}"#).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn query_and_placeholder_helpers() {
        let ph = placeholder::make(&KEY, SID, 0);
        let q = format!("a=1&key={ph}");
        let mut h = HeaderMap::new();
        h.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {ph}")).unwrap(),
        );
        assert_eq!(placeholders_in(&h, Some(&q)).len(), 2);
        let mut lower = HeaderMap::new();
        lower.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("bearer {ph}")).unwrap(),
        );
        assert_eq!(placeholders_in(&lower, None), vec![ph.clone()]);
        let inject = Inject::Query {
            param: "key".into(),
        };
        assert_eq!(
            upstream_query(Some(&q), &inject, "a b").as_deref(),
            Some("a=1&key=a%20b")
        );
        assert_eq!(
            upstream_query(Some(&format!("key={ph}")), &Inject::Bearer, "v"),
            None
        );
        let out = upstream_headers(&h, &Inject::Bearer, "v").unwrap();
        assert_eq!(out.get(AUTHORIZATION).unwrap(), "Bearer v");
    }

    async fn response_sequence(
        replies: Vec<(StatusCode, String)>,
    ) -> (String, mpsc::UnboundedReceiver<serde_json::Value>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        let replies = Arc::new(std::sync::Mutex::new(std::collections::VecDeque::from(
            replies,
        )));
        let (tx, rx) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((stream, _)) = l.accept().await {
                let (replies, tx) = (replies.clone(), tx.clone());
                tokio::spawn(async move {
                    let svc = hyper::service::service_fn(move |req: Request<Incoming>| {
                        let (replies, tx) = (replies.clone(), tx.clone());
                        async move {
                            let body = req.into_body().collect().await.unwrap().to_bytes();
                            tx.send(serde_json::from_slice(&body).unwrap()).unwrap();
                            let (status, body) = replies.lock().unwrap().pop_front().unwrap_or((
                                StatusCode::INTERNAL_SERVER_ERROR,
                                "extra request".into(),
                            ));
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .status(status)
                                    .body(Full::new(Bytes::from(body)))
                                    .unwrap(),
                            )
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(hyper_util::rt::TokioIo::new(stream), svc)
                        .await;
                });
            }
        });
        (base, rx)
    }

    fn resource_error() -> String {
        serde_json::json!({"error":{"message":"The requested item was created under a different test OpenAI resource. Use the same resource that created the item to access it."}}).to_string()
    }

    fn response_history() -> serde_json::Value {
        serde_json::json!({"input":[
            {"role":"user","content":"full previous context"},
            {"type":"message", "id":"msg_saved", "role":"assistant", "content":[{"type":"output_text", "text":"working"}]},
            {"type":"function_call", "id":"fc_saved", "call_id":"call_saved", "name":"read", "arguments":"{}"},
            {"type":"function_call_output", "call_id":"call_saved", "output":"full result"}
        ]})
    }

    async fn send_responses(gate: &str, body: serde_json::Value) -> Response<Incoming> {
        let client: PlainClient<HttpConnector, Full<Bytes>> =
            PlainClient::builder(hyper_util::rt::TokioExecutor::new()).build_http();
        let req = Request::post(format!("{gate}/agentrouter/v1/responses"))
            .header("x-api-key", placeholder::make(&KEY, SID, 0))
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(body.to_string())))
            .unwrap();
        client.request(req).await.unwrap()
    }

    #[tokio::test]
    async fn conversation_redaction_reaches_upstream_without_touching_links() {
        let (up, mut seen) = response_sequence(vec![(StatusCode::OK, "{}".into())]).await;
        let gate = start_gate(up).await;
        let token = format!("sk-proj-{}", "a".repeat(24));
        let mut body = response_history();
        body["input"][3]["output"] = serde_json::json!(token);
        let response = send_responses(&gate, body).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()["x-kepr-redactions"], "1");
        let body = seen.recv().await.unwrap();
        assert!(!body.to_string().contains(&token));
        assert_eq!(body["input"][3]["call_id"], "call_saved");
        assert_eq!(body["input"][1]["id"], "msg_saved");
        assert!(body.get("system").is_none());
    }

    #[tokio::test]
    async fn provider_refuses_to_send_without_durable_decision() {
        let (up, mut seen) = response_sequence(vec![(StatusCode::OK, "ok".into())]).await;
        let cache = Cache::new(Box::new(Fixed), DEFAULT_TTL).with_durable_decisions();
        let gate = serve_test_gate(
            up,
            Default::default(),
            Arc::new(crate::recording::Recorder::new(false)),
            Arc::default(),
            cache,
        )
        .await;
        let response = send_responses(&gate, response_history()).await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(seen.try_recv().is_err());
    }

    #[tokio::test]
    async fn resource_mismatch_retries_once_with_complete_items() {
        use kepr_core::gate_journal::{DecisionRecord, ResultOutcome, ResultRecord};
        use std::sync::Mutex;

        struct Audited(Arc<Mutex<Vec<String>>>);
        impl Resolve for Audited {
            fn generation(&self) -> Result<u64, String> {
                Fixed.generation()
            }
            fn resolve(
                &self,
                name: &str,
                host: &str,
                port: u16,
            ) -> Result<(ZeroString, Inject), String> {
                Fixed.resolve(name, host, port)
            }
            fn decision(&self, record: DecisionRecord) -> Result<(), String> {
                self.0.lock().unwrap().push(record.intent_id);
                Ok(())
            }
            fn result(&self, record: ResultRecord) -> Result<(), String> {
                assert_eq!(record.outcome, ResultOutcome::Ok);
                self.0.lock().unwrap().push(record.intent_id);
                Ok(())
            }
        }

        let (up, mut seen) = response_sequence(vec![
            (StatusCode::BAD_REQUEST, resource_error()),
            (StatusCode::OK, "ok".into()),
        ])
        .await;
        let records = Arc::new(Mutex::new(Vec::new()));
        let cache =
            Cache::new(Box::new(Audited(records.clone())), DEFAULT_TTL).with_durable_decisions();
        let gate = serve_test_gate(
            up,
            Default::default(),
            Arc::new(crate::recording::Recorder::new(false)),
            Arc::default(),
            cache,
        )
        .await;
        let response = send_responses(&gate, response_history()).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()["x-kepr-responses-retry"], "item-ids");
        assert_eq!(
            response.into_body().collect().await.unwrap().to_bytes(),
            "ok"
        );
        let first = seen.recv().await.unwrap();
        let second = seen.recv().await.unwrap();
        assert_eq!(first["input"][1]["id"], "msg_saved");
        assert!(second["input"][1].get("id").is_none());
        assert_eq!(second["input"][2]["call_id"], "call_saved");
        assert_eq!(second["input"][3]["output"], "full result");
        assert!(seen.try_recv().is_err());
        let records = records.lock().unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0], records[1]);
    }

    #[tokio::test]
    async fn persistent_resource_mismatch_is_returned_after_one_retry() {
        let (up, mut seen) =
            response_sequence(vec![(StatusCode::BAD_REQUEST, resource_error()); 2]).await;
        let gate = start_gate(up).await;
        let response = send_responses(&gate, response_history()).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            response.into_body().collect().await.unwrap().to_bytes(),
            resource_error()
        );
        assert!(seen.try_recv().is_ok());
        assert!(seen.try_recv().is_ok());
        assert!(seen.try_recv().is_err());
    }

    #[tokio::test]
    async fn chained_history_and_auth_errors_are_not_retried() {
        for chained in [true, false] {
            let status = if chained {
                StatusCode::BAD_REQUEST
            } else {
                StatusCode::UNAUTHORIZED
            };
            let (up, mut seen) = response_sequence(vec![(status, resource_error())]).await;
            let gate = start_gate(up).await;
            let mut body = response_history();
            if chained {
                body["previous_response_id"] = serde_json::json!("resp_saved");
            }
            let response = send_responses(&gate, body).await;
            assert_eq!(response.status(), status);
            assert!(response.headers().get("x-kepr-responses-retry").is_none());
            assert!(seen.try_recv().is_ok());
            assert!(seen.try_recv().is_err());
        }
    }

    #[tokio::test]
    async fn resource_retry_obeys_request_limit() {
        let (up, mut seen) =
            response_sequence(vec![(StatusCode::BAD_REQUEST, resource_error())]).await;
        let limits = kepr_core::gate_protocol::GateLimits {
            max_requests: Some(1),
            ..Default::default()
        };
        let gate = start_gate_with(up, limits).await;
        let response = send_responses(&gate, response_history()).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(seen.try_recv().is_ok());
        assert!(seen.try_recv().is_err());
    }

    #[tokio::test]
    async fn capability_required_and_not_forwarded() {
        let (tx, mut rx) = mpsc::channel::<String>(1);
        let upstream = tokio::spawn(async move {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = l.local_addr().unwrap().port();
            tokio::spawn(async move {
                let (mut s, _) = l.accept().await.unwrap();
                let mut buf = vec![0u8; 4096];
                let n = s.read(&mut buf).await.unwrap();
                tx.send(String::from_utf8_lossy(&buf[..n]).into_owned())
                    .await
                    .unwrap();
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
                    .await;
            });
            format!("http://127.0.0.1:{port}")
        })
        .await
        .unwrap();

        let cache = Arc::new(Cache::new(Box::new(Fixed), DEFAULT_TTL));
        let mut routes = HashMap::new();
        routes.insert(
            "anthropic".into(),
            Route {
                cred: "ANTHROPIC_API_KEY".into(),
                slot: 0,
            },
        );
        let cap = "cap-test-1234";
        let state = State::new(SID.into(), SplitKey::new(&KEY).unwrap(), routes, cache)
            .with_test_upstream(upstream)
            .with_capability(Some(ZeroString::from_string(cap.into())));
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(serve(l, Arc::new(state)));

        let client: PlainClient<HttpConnector, Full<Bytes>> =
            PlainClient::builder(hyper_util::rt::TokioExecutor::new()).build_http();

        let health = Request::get(format!("{addr}/__kepr/health"))
            .body(Full::new(Bytes::new()))
            .unwrap();
        let resp = client.request(health).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let ph = placeholder::make(&KEY, SID, 0);
        let no_cap = Request::post(format!("{addr}/anthropic/v1/messages"))
            .header("x-api-key", &ph)
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from("{}")))
            .unwrap();
        let resp = client.request(no_cap).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        let wrong = Request::post(format!("{addr}/anthropic/v1/messages"))
            .header("authorization", "Bearer wrong")
            .header("x-api-key", &ph)
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from("{}")))
            .unwrap();
        let resp = client.request(wrong).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        let ok = Request::post(format!("{addr}/anthropic/v1/messages"))
            .header("authorization", format!("Bearer {cap}"))
            .header("x-api-key", &ph)
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from("{}")))
            .unwrap();
        let resp = client.request(ok).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let wire = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(!wire.contains(cap));
    }
}
