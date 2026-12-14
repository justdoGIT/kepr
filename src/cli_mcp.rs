// cli_mcp.rs — `kepr mcp`: a Model Context Protocol server on stdio
// (agent vault T1.21). Tools never return secret values:
//   list_secrets  names, sealed flag and bound hosts
//   call_api      make a provider API call; the key is injected by a
//                 kepr-gate session this server starts on first use
//   db_query, ssh_run  (T9.05) through the gate's database proxy and
//                 the daemon's sign-only SSH keys: cli_gatex/mcp_tools.rs
// Newline-delimited JSON-RPC 2.0, as MCP's stdio transport specifies.

use std::collections::HashMap;
use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use kepr_core::protocol::Response;
use serde_json::{json, Value};

use crate::cli_gatex::mcp_tools::{self, with_gate, Attempt, Budget, Gate, GateSession, McpConfig};

#[path = "cli_mcp_io.rs"]
mod io;

const PROTOCOL_VERSIONS: &[&str] = &["2025-06-18", "2025-03-26", "2024-11-05"];
use io::MAX_BODY;

pub struct SecretInfo {
    pub name: String,
    pub hosts: Vec<String>,
}

pub trait Backend {
    fn list(&mut self) -> Result<Vec<SecretInfo>, String>;
    fn call(
        &mut self,
        provider: &str,
        method: &str,
        path: &str,
        body: Option<&str>,
        headers: &HashMap<String, String>,
    ) -> Result<(u16, String), String>;
    /// T9.05: `kepr mcp`'s flags (read-only, ssh hosts, ai_context notes).
    fn config(&self) -> &McpConfig {
        &mcp_tools::NO_CONFIG
    }
    /// T9.05: one SQL statement through the gate's database proxy.
    fn db_query(&mut self, _target: &str, _sql: &str, _read_only: bool) -> Result<String, String> {
        Err("database tools are not available here".into())
    }
    /// T9.05: a command over ssh, signed with a daemon-held key.
    fn ssh_run(&mut self, _host: &str, _cmd: &str) -> Result<String, String> {
        Err("ssh tools are not available here".into())
    }
}

fn tools(cfg: &McpConfig) -> Value {
    json!([
        {
            "name": "list_secrets",
            "description": "List the user's sealed API keys (names and the hosts each may be sent to). Never returns values.",
            "inputSchema": {"type": "object", "properties": {}}
        },
        {
            "name": "call_api",
            "description": "Call an HTTP API using a sealed key on its bound host. Use a built-in provider name or an explicit HTTPS route. The key is added by kepr; never include keys yourself.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "provider": {"type": "string", "description": "Built-in provider name, or https+HOST+NAME using an exact host:443 binding and a sealed credential NAME from list_secrets."},
                    "method": {"type": "string", "enum": ["GET", "POST", "PUT", "PATCH", "DELETE"]},
                    "path": {"type": "string", "description": "Path on the provider's API host, e.g. /v1/models"},
                    "body": {"type": "string", "description": "Request body (usually JSON)"},
                    "headers": {"type": "object", "additionalProperties": {"type": "string"}}
                },
                "required": ["provider", "method", "path"]
            }
        }
    ])
    .as_array()
    .into_iter()
    .flatten()
    .cloned()
    .chain(mcp_tools::tools(cfg))
    .collect()
}

fn text_result(text: String, is_error: bool) -> Value {
    json!({"content": [{"type": "text", "text": text}], "isError": is_error})
}

fn call_tool(backend: &mut dyn Backend, name: &str, args: &Value) -> Value {
    match name {
        "list_secrets" => match backend.list() {
            Ok(list) => {
                let lines: Vec<String> = list
                    .iter()
                    .filter(|s| backend.config().permits_credential(&s.name))
                    .map(|s| format!("{} → {}", s.name, s.hosts.join(", ")))
                    .collect();
                text_result(
                    if lines.is_empty() {
                        "no sealed keys".into()
                    } else {
                        lines.join("\n")
                    },
                    false,
                )
            }
            Err(e) => text_result(e, true),
        },
        "call_api" => {
            let s = |k: &str| args.get(k).and_then(Value::as_str);
            let (Some(provider), Some(method), Some(path)) =
                (s("provider"), s("method"), s("path"))
            else {
                return text_result("provider, method and path are required".into(), true);
            };
            let headers =
                match io::validate_api(provider, method, path, s("body"), args.get("headers")) {
                    Ok(headers) => headers,
                    Err(e) => return text_result(e, true),
                };
            if backend.config().credentials.is_empty() {
                return text_result(
                    "no API credentials granted; operator must pass --credential NAME".into(),
                    true,
                );
            }
            match backend.call(provider, method, path, s("body"), &headers) {
                Ok((status, mut body)) => {
                    if body.len() > MAX_BODY {
                        let mut cut = MAX_BODY;
                        while !body.is_char_boundary(cut) {
                            cut -= 1;
                        }
                        body.truncate(cut);
                        body.push_str("\n…[truncated]");
                    }
                    text_result(format!("HTTP {status}\n{body}"), status >= 400)
                }
                Err(e) => text_result(e, true),
            }
        }
        other => mcp_tools::call(backend, other, args)
            .unwrap_or_else(|| text_result(format!("unknown tool {other}"), true)),
    }
}

#[derive(Default, PartialEq, Eq)]
enum Lifecycle {
    #[default]
    New,
    AwaitingNotification,
    Ready,
}

/// Dispatch within one stdio connection. Notifications receive no reply.
fn handle(lifecycle: &mut Lifecycle, backend: &mut dyn Backend, msg: &Value) -> Option<Value> {
    let method = msg
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let version_ok = msg.get("jsonrpc").and_then(Value::as_str) == Some("2.0");
    let Some(id) = msg.get("id") else {
        if version_ok
            && method == "notifications/initialized"
            && *lifecycle == Lifecycle::AwaitingNotification
        {
            *lifecycle = Lifecycle::Ready;
        }
        return None;
    };
    let valid_id = id.is_string() || id.is_number();
    let error = |code, message| {
        Some(
            json!({"jsonrpc": "2.0", "id": if valid_id { id } else { &Value::Null }, "error": {"code": code, "message": message}}),
        )
    };
    if !version_ok || !valid_id || method.is_empty() {
        return error(-32600, "invalid request");
    }
    let params = msg.get("params").unwrap_or(&Value::Null);
    let result = match method {
        "initialize" => {
            if *lifecycle != Lifecycle::New {
                return error(-32600, "session has already been initialized");
            }
            *lifecycle = Lifecycle::AwaitingNotification;
            let asked = params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let version = PROTOCOL_VERSIONS
                .iter()
                .find(|v| **v == asked)
                .unwrap_or(&PROTOCOL_VERSIONS[0]);
            json!({
                "protocolVersion": version,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "kepr", "version": env!("CARGO_PKG_VERSION")}
            })
        }
        "ping" => json!({}),
        "tools/list" | "tools/call" if *lifecycle != Lifecycle::Ready => {
            return error(-32002, "MCP session is not initialized");
        }
        "tools/list" => json!({"tools": tools(backend.config())}),
        "tools/call" => {
            let name = params
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default();
            call_tool(
                backend,
                name,
                params.get("arguments").unwrap_or(&Value::Null),
            )
        }
        _ => return error(-32601, "method not found"),
    };
    Some(json!({"jsonrpc": "2.0", "id": id, "result": result}))
}

/// Production backend: the daemon for listing; a lazily started gate
/// session (owned by this process) for API calls and database queries;
/// an in-process ssh-agent socket for ssh_run.
#[derive(Default)]
struct Live {
    gate: GateSession,
    budget: Budget,
    cfg: McpConfig,
    ssh: Option<crate::cli_gatex::mcp_ssh::Agent>,
}

fn list_sealed(cfg: &McpConfig) -> Result<Vec<SecretInfo>, String> {
    if cfg.credentials.is_empty() {
        return Ok(Vec::new());
    }
    Ok(mcp_tools::sealed()?
        .into_iter()
        .filter(|c| cfg.permits_credential(&c.name))
        .map(|c| SecretInfo {
            name: c.name,
            hosts: c.bound_hosts.unwrap_or_default(),
        })
        .collect())
}

impl Backend for Live {
    fn list(&mut self) -> Result<Vec<SecretInfo>, String> {
        list_sealed(&self.cfg)
    }

    fn call(
        &mut self,
        provider: &str,
        method: &str,
        path: &str,
        body: Option<&str>,
        headers: &HashMap<String, String>,
    ) -> Result<(u16, String), String> {
        self.budget.charge(Instant::now())?;
        with_gate(&mut self.gate, &self.cfg, |g| {
            io::http_attempt(g, provider, method, path, body, headers)
        })
    }

    fn config(&self) -> &McpConfig {
        &self.cfg
    }

    fn db_query(&mut self, target: &str, sql: &str, read_only: bool) -> Result<String, String> {
        self.budget.charge(Instant::now())?;
        with_gate(&mut self.gate, &self.cfg, |g| {
            mcp_tools::db_attempt(g, target, sql, read_only)
        })
    }

    fn ssh_run(&mut self, host: &str, cmd: &str) -> Result<String, String> {
        if matches!(self.gate, GateSession::Closed) {
            return Err("MCP gate authorization ended; operator must start a new session".into());
        }
        self.budget.charge(Instant::now())?;
        let names = self.cfg.ssh_keys.clone();
        let keys = || -> Arc<dyn crate::cli_ssh_agent::Keys + Send + Sync> {
            Arc::new(crate::cli_gatex::mcp_ssh::SelectedKeys::new(
                Arc::new(crate::cli_ssh_agent::Daemon),
                names,
            ))
        };
        crate::cli_gatex::mcp_ssh::ssh_run(&mut self.ssh, keys, Path::new("ssh"), host, cmd)
    }
}

pub fn cmd_mcp() -> Response {
    let cfg = match McpConfig::parse(&mcp_tools::own_args()) {
        Ok(c) => c,
        Err(e) => return Response::fail(e),
    };
    let mut backend = Live {
        budget: Budget::new(&cfg),
        cfg,
        ..Live::default()
    };
    let stdin = std::io::stdin();
    let mut out = std::io::stdout();
    let mut input = stdin.lock();
    let mut lifecycle = Lifecycle::default();
    loop {
        let line = match io::read_frame(&mut input) {
            Ok(Some(line)) => line,
            Ok(None) => break,
            Err(reason) => {
                let r = json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32700, "message": reason}});
                let _ = writeln!(out, "{r}").and_then(|_| out.flush());
                break;
            }
        };
        if line.trim().is_empty() {
            continue;
        }
        let reply = match serde_json::from_str::<Value>(&line) {
            Ok(msg) => handle(&mut lifecycle, &mut backend, &msg),
            Err(_) => Some(
                json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32700, "message": "parse error"}}),
            ),
        };
        if let Some(r) = reply {
            if writeln!(out, "{r}").and_then(|_| out.flush()).is_err() {
                break;
            }
        }
    }
    Response::Pong
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fake {
        cfg: McpConfig,
        calls: Vec<(String, String, String, HashMap<String, String>)>,
    }
    impl Default for Fake {
        fn default() -> Self {
            let cfg = McpConfig {
                credentials: vec!["OPENAI_API_KEY".into(), "ANTHROPIC_API_KEY".into()],
                ..Default::default()
            };
            Self {
                cfg,
                calls: Vec::new(),
            }
        }
    }
    impl Backend for Fake {
        fn config(&self) -> &McpConfig {
            &self.cfg
        }
        fn list(&mut self) -> Result<Vec<SecretInfo>, String> {
            Ok(vec![SecretInfo {
                name: "ANTHROPIC_API_KEY".into(),
                hosts: vec!["api.anthropic.com:443".into()],
            }])
        }
        fn call(
            &mut self,
            p: &str,
            m: &str,
            path: &str,
            _: Option<&str>,
            h: &HashMap<String, String>,
        ) -> Result<(u16, String), String> {
            self.calls
                .push((p.into(), m.into(), path.into(), h.clone()));
            Ok((200, "{\"ok\":true}".into()))
        }
    }

    fn rpc(b: &mut Fake, method: &str, params: Value) -> Value {
        handle(
            &mut Lifecycle::Ready,
            b,
            &json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}),
        )
        .unwrap()
    }

    #[test]
    fn initialize_and_list_tools() {
        let mut b = Fake::default();
        let mut lifecycle = Lifecycle::default();
        let r = handle(
            &mut lifecycle,
            &mut b,
            &json!({
                "jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": {"protocolVersion": "2025-03-26"}
            }),
        )
        .unwrap();
        assert_eq!(r["result"]["protocolVersion"], "2025-03-26");
        assert!(handle(
            &mut lifecycle,
            &mut b,
            &json!({"jsonrpc": "2.0", "method": "notifications/initialized"})
        )
        .is_none());
        let r = handle(
            &mut lifecycle,
            &mut b,
            &json!({
                "jsonrpc": "2.0", "id": 2, "method": "tools/list"
            }),
        )
        .unwrap();
        let names: Vec<&str> = r["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, vec!["list_secrets", "call_api", "db_query"]);
        assert_eq!(rpc(&mut b, "nope", json!({}))["error"]["code"], -32601);
    }

    #[test]
    fn list_secrets_never_contains_values() {
        let mut b = Fake::default();
        let r = rpc(
            &mut b,
            "tools/call",
            json!({"name": "list_secrets", "arguments": {}}),
        );
        let text = r["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("ANTHROPIC_API_KEY") && text.contains("api.anthropic.com"));
    }

    #[test]
    fn call_api_validates_and_forwards() {
        let mut b = Fake::default();
        let bad = rpc(
            &mut b,
            "tools/call",
            json!({"name": "call_api", "arguments": {"provider": "openai", "method": "GET", "path": "https://evil.example/x"}}),
        );
        assert_eq!(bad["result"]["isError"], true);
        let ok = rpc(
            &mut b,
            "tools/call",
            json!({"name": "call_api", "arguments": {"provider": "openai", "method": "GET", "path": "/v1/models", "headers": {"X-Trace": "1"}}}),
        );
        assert_eq!(ok["result"]["isError"], false);
        assert!(ok["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .starts_with("HTTP 200"));
        assert_eq!(b.calls[0].2, "/v1/models");
        assert_eq!(b.calls[0].3.get("x-trace").map(String::as_str), Some("1"));
    }
    #[test]
    fn call_api_schema_accepts_explicit_https_routes() {
        let mut b = Fake::default();
        let r = rpc(&mut b, "tools/list", json!({}));
        let provider = &r["result"]["tools"][1]["inputSchema"]["properties"]["provider"];
        assert!(provider.get("enum").is_none());
        assert!(provider["description"].as_str().unwrap().contains("https+"));
        let r = rpc(
            &mut b,
            "tools/call",
            json!({
                "name": "call_api", "arguments": {
                    "provider": "https+forgejo.kepr.dev+FORGEJO_API_TOKEN",
                    "method": "GET", "path": "/api/v1/user"
                }
            }),
        );
        assert_eq!(r["result"]["isError"], false);
        assert_eq!(b.calls[0].0, "https+forgejo.kepr.dev+FORGEJO_API_TOKEN");
    }

    #[test]
    fn call_api_rejects_unvalidated_provider_routes() {
        let mut b = Fake::default();
        for provider in [
            "unknown",
            "https+github.com+GH_TOKEN",
            "https+forgejo.kepr.dev:3000+TOKEN",
            "https+forgejo.kepr.dev+lowercase",
        ] {
            let r = rpc(
                &mut b,
                "tools/call",
                json!({
                    "name": "call_api", "arguments": {"provider": provider, "method": "GET", "path": "/api/v1/user"}
                }),
            );
            assert_eq!(r["result"]["isError"], true, "{provider}");
        }
        assert!(b.calls.is_empty());
    }

    #[test]
    fn sec_003_rejects_unknown_method_before_backend() {
        let mut b = Fake::default();
        let r = rpc(
            &mut b,
            "tools/call",
            json!({"name": "call_api", "arguments": {
                "provider": "openai", "method": "CONNECT", "path": "/v1/models"
            }}),
        );
        assert_eq!(r["result"]["isError"], true);
        assert!(b.calls.is_empty());
    }

    #[test]
    fn sec_003_rejects_oversized_body_before_backend() {
        let mut b = Fake::default();
        let r = rpc(
            &mut b,
            "tools/call",
            json!({"name": "call_api", "arguments": {
                "provider": "openai", "method": "POST", "path": "/v1/responses",
                "body": "x".repeat(MAX_BODY + 1)
            }}),
        );
        assert_eq!(r["result"]["isError"], true);
        assert!(b.calls.is_empty());
    }

    #[test]
    fn empty_operator_grant_lists_nothing_and_cannot_call_api() {
        let mut b = Fake {
            cfg: McpConfig::default(),
            calls: Vec::new(),
        };
        let list = rpc(
            &mut b,
            "tools/call",
            json!({"name": "list_secrets", "arguments": {}}),
        );
        assert_eq!(list["result"]["content"][0]["text"], "no sealed keys");
        let call = rpc(
            &mut b,
            "tools/call",
            json!({"name": "call_api", "arguments": {
                "provider": "openai", "method": "GET", "path": "/v1/models"
            }}),
        );
        assert_eq!(call["result"]["isError"], true);
        assert!(b.calls.is_empty());
    }
}
