//! Generate session configuration; never copy host auth, history or credentials.

use super::{
    io::{self},
    session::Session,
};
use crate::cli_sandbox_workspace::{VIRTUAL_ROOT, WORKSPACE};

fn replace(env: &mut Vec<(String, String)>, key: &str, value: String) {
    env.retain(|(name, _)| name != key);
    env.push((key.into(), value));
}

fn private_env(harness: &str, port: u16, prefix: &str, ca: bool, env: &mut Vec<(String, String)>) {
    for (key, value) in [
        ("PATH", crate::cli_sandbox_runtime::SEARCH_PATH.to_string()),
        ("SHELL", "/bin/sh".into()),
        ("HOME", format!("{VIRTUAL_ROOT}/home")),
        ("PWD", WORKSPACE.into()),
        ("TMPDIR", format!("{VIRTUAL_ROOT}/tmp")),
        ("XDG_CONFIG_HOME", format!("{VIRTUAL_ROOT}/home/.config")),
        ("XDG_CACHE_HOME", format!("{VIRTUAL_ROOT}/home/.cache")),
        ("XDG_DATA_HOME", format!("{VIRTUAL_ROOT}/home/.local/share")),
        (
            "XDG_STATE_HOME",
            format!("{VIRTUAL_ROOT}/home/.local/state"),
        ),
        ("XDG_RUNTIME_DIR", format!("{VIRTUAL_ROOT}/tmp/runtime")),
    ] {
        replace(env, key, value);
    }
    env.retain(|(key, _)| {
        !matches!(
            key.as_str(),
            "CODEX_HOME"
                | "PI_CODING_AGENT_DIR"
                | "CLAUDE_CONFIG_DIR"
                | "GEMINI_CLI_HOME"
                | "KEPR_BIN"
        )
    });
    match harness {
        "omp" => {
            replace(
                env,
                "PI_CODING_AGENT_DIR",
                format!("{VIRTUAL_ROOT}/home/omp"),
            );
            replace(env, "KEPR_BIN", format!("{prefix}/bin/kepr"));
        }
        "codex" => replace(env, "CODEX_HOME", format!("{VIRTUAL_ROOT}/home/codex")),
        _ => {}
    }
    if ca {
        for key in [
            "HTTPS_PROXY",
            "https_proxy",
            "HTTP_PROXY",
            "http_proxy",
            "ALL_PROXY",
            "all_proxy",
        ] {
            replace(env, key, format!("http://127.0.0.1:{port}"));
        }
        for key in ["NO_PROXY", "no_proxy"] {
            replace(env, key, "127.0.0.1,localhost".into());
        }
        for key in [
            "NODE_EXTRA_CA_CERTS",
            "SSL_CERT_FILE",
            "REQUESTS_CA_BUNDLE",
            "CURL_CA_BUNDLE",
            "GIT_SSL_CAINFO",
        ] {
            replace(env, key, format!("{prefix}/gate-ca.crt"));
        }
    }
}

pub(super) fn stage(
    session: &Session,
    harness: &str,
    port: u16,
    ca: Option<&str>,
    models: Option<&str>,
    env: &mut Vec<(String, String)>,
) -> Result<(), &'static str> {
    let name = format!("launch-{}", io::random_id()?);
    let config = session
        .root
        .child("config", false, true)?
        .new_child(&name)?;
    let prefix = format!("{VIRTUAL_ROOT}/config/{name}");
    let home = session.root.child("home", false, true)?;
    session
        .root
        .child("tmp", false, true)?
        .new_child("runtime")?;
    if let Some(ca) = ca {
        if ca.len() > 64 * 1024
            || !ca.starts_with("-----BEGIN CERTIFICATE-----")
            || kepr_core::leak::looks_like_key(ca.as_bytes())
        {
            return Err("private workspace gate certificate invalid");
        }
        config.write_named("gate-ca.crt", ca.as_bytes(), 0o400)?;
    }
    if harness == "omp" {
        let agent = home.new_child("omp")?;
        if port == 0 && ca.is_none() {
            // Gate-less fallback (no sealed cloud credentials): prefer a local
            // provider so the workspace is still usable offline/on-host.
            agent.write_named(
                "models.yml",
                b"providers:\n  local-decider:\n    baseUrl: http://127.0.0.1:8710\n    api: typesafe\n    auth: none\n    models:\n      - id: decider-qwen35-2b\n        name: Local Decider (Qwen3.5-2B readout)\n        contextWindow: 8192\n        maxTokens: 1\n",
                0o600,
            )?;
            agent.write_named(
                "config.yml",
                b"defaultProvider: local-decider\ndefaultModel: decider-qwen35-2b\nmodelRoles:\n  default: local-decider/decider-qwen35-2b\n  smol: local-decider/decider-qwen35-2b\n",
                0o600,
            )?;
        } else {
            agent.write_named(
                "models.yml",
                models.unwrap_or("providers: {}\n").as_bytes(),
                0o600,
            )?;
        }
    } else if harness == "codex" {
        home.new_child("codex")?.write_named(
            "AGENTS.md",
            crate::cli_agent_plugin::SKILL.as_bytes(),
            0o600,
        )?;
    }
    private_env(harness, port, &prefix, ca.is_some(), env);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn private_environment_keeps_only_private_home_config_and_certificate_paths() {
        let mut env = vec![
            ("HOME".into(), "/home/operator/original".into()),
            ("PATH".into(), "/home/operator/bin".into()),
            ("CODEX_HOME".into(), "/home/operator/auth".into()),
            ("PI_CODING_AGENT_DIR".into(), "/home/operator/omp".into()),
            ("CLAUDE_CONFIG_DIR".into(), "/home/operator/claude".into()),
            ("GEMINI_CLI_HOME".into(), "/home/operator/gemini".into()),
            ("SSL_CERT_FILE".into(), "/tmp/host-ca.crt".into()),
            ("KEPR_GATE_URL".into(), "http://127.0.0.1:7000".into()),
        ];
        private_env(
            "omp",
            7000,
            "/session/private/config/launch-example",
            true,
            &mut env,
        );
        let env: HashMap<_, _> = env.into_iter().collect();
        assert_eq!(env["HOME"], "/session/private/home");
        assert_eq!(env["PWD"], WORKSPACE);
        assert_eq!(env["KEPR_GATE_URL"], "http://127.0.0.1:7000");
        assert_eq!(env["PI_CODING_AGENT_DIR"], "/session/private/home/omp");
        assert!(!env.contains_key("CODEX_HOME"));
        assert!(!env.contains_key("CLAUDE_CONFIG_DIR"));
        assert!(!env.contains_key("GEMINI_CLI_HOME"));
        assert_eq!(
            env["SSL_CERT_FILE"],
            "/session/private/config/launch-example/gate-ca.crt"
        );
        assert_eq!(env["PATH"], crate::cli_sandbox_runtime::SEARCH_PATH);

        assert!(!env
            .values()
            .any(|v| v.contains("/home/operator") || v.contains("/tmp/host-ca")));
    }
    #[test]
    fn selected_claude_and_gemini_cannot_restore_host_config_roots() {
        for harness in ["claude", "gemini"] {
            let mut env = vec![
                ("CLAUDE_CONFIG_DIR".into(), "/synthetic/host-claude".into()),
                ("GEMINI_CLI_HOME".into(), "/synthetic/host-gemini".into()),
            ];
            private_env(
                harness,
                7000,
                "/session/private/config/test",
                false,
                &mut env,
            );
            assert!(!env.iter().any(|(name, _)| {
                matches!(name.as_str(), "CLAUDE_CONFIG_DIR" | "GEMINI_CLI_HOME")
            }));
            assert!(env
                .iter()
                .any(|(name, value)| { name == "HOME" && value == "/session/private/home" }));
        }
    }
}
