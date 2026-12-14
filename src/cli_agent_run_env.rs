//! The environment a gated harness starts with, split out of
//! `cli_agent_run.rs` (`file_size_limit`): inherited filtering, the
//! harness's own variables, proxy, cloud, database and OMP routes, then the
//! private workspace's staged configuration.

use std::collections::HashMap;

use kepr_core::gate_protocol::GateRoute;
use kepr_core::generate::ZeroString;

use crate::cli_agent_adapters::Adapter;

/// Split inherited variables into those passed on and the names of those
/// withheld because their value looks like a real API key or private key
/// (an `OPENAI_API_KEY` exported in ~/.bashrc must not reach a Claude
/// session just because Claude doesn't use it).
pub fn keep_safe_env(
    vars: impl Iterator<Item = (String, String)>,
) -> (Vec<(String, String)>, Vec<String>) {
    let (mut keep, mut withheld) = (Vec::new(), Vec::new());
    for (k, v) in vars {
        if kepr_core::leak::looks_like_key(v.as_bytes()) {
            withheld.push(k);
        } else {
            keep.push((k, v));
        }
    }
    withheld.sort();
    (keep, withheld)
}

/// Everything `cmd_run` holds once the gate started.
pub(super) struct Inputs<'a> {
    pub harness: &'a str,
    pub adapter: &'a Adapter<'a>,
    pub port: u16,
    pub placeholders: &'a HashMap<String, String>,
    pub capability: Option<&'a ZeroString>,
    pub ca_pem: Option<&'a str>,
    pub db_ports: &'a HashMap<String, u16>,
    pub routes: &'a [GateRoute],
    pub private: Option<&'a crate::cli_workspace::launch::PreparedLaunch>,
}

/// Build the complete child environment. The private workspace's stage runs
/// last because it writes the harness's own config and the variables that
/// point at it.
pub(super) fn assemble(inputs: Inputs<'_>) -> Result<Vec<(String, String)>, String> {
    let Inputs {
        harness,
        adapter,
        port: gate_port,
        placeholders,
        capability,
        ca_pem,
        db_ports,
        routes,
        private,
    } = inputs;
    // Egress proxy (P2.1): drop inherited proxy/CA settings and the real
    // tokens the egress placeholders replace, then add ours.
    let shadowed = crate::cli_agent_egress::shadowed(placeholders);
    let drop_var = |k: &str| {
        k == "KEPR_GATE_URL"
            || k == "KEPR_GATE_CAPABILITY"
            || k == "KEPR_AGENT_HARNESS"
            || k.starts_with("KEPR_OMP_")
            || (harness == "omp" && routes.iter().any(|r| r.cred == k))
            || crate::cli_agent_egress::PROXY_VARS.contains(&k)
            || crate::cli_agent_db::DB_VARS.contains(&k)
            || shadowed.contains(&k)
            || crate::cli_aws::session::shadowed(placeholders, k)
    };
    let (inherited, withheld) = keep_safe_env(std::env::vars().filter(|(k, _)| !drop_var(k)));
    if !withheld.is_empty() {
        crate::cli_ui::warn(&format!(
            "not passed to the agent (they hold real keys): {}; store them with `kepr agent add`",
            withheld.join(", ")
        ));
    }
    let mut env = super::build_env(adapter, gate_port, placeholders, inherited.into_iter());
    if let Some(cap) = capability {
        env.push(("KEPR_GATE_CAPABILITY".into(), cap.as_str().to_string()));
    }
    if harness == "omp" && private.is_none() {
        // An ordinary OMP session reads the model providers from its agent
        // directory; the installed `models.yml` names that fixed gate port.
        let Some(home) = std::env::var_os("HOME") else {
            return Err("HOME is required to locate OMP configuration".into());
        };
        let directory = crate::cli_agent_install::omp_agent_dir(
            std::path::Path::new(&home),
            std::env::var_os("PI_CODING_AGENT_DIR"),
            std::env::var_os("XDG_CONFIG_HOME"),
        );
        env.retain(|(name, _)| name != "PI_CODING_AGENT_DIR");
        env.push((
            "PI_CODING_AGENT_DIR".into(),
            directory.to_string_lossy().into_owned(),
        ));
    }
    env.extend(crate::cli_agent_db::env(routes, placeholders, db_ports));
    env.extend(crate::cli_gatex::tunnel::env(db_ports));
    // Lets harness integrations find the gate.
    env.push((
        "KEPR_GATE_URL".into(),
        format!("http://127.0.0.1:{gate_port}"),
    ));
    // T6.11: policy.toml `agent` / `harness` rules match on this.
    env.push(("KEPR_AGENT_HARNESS".into(), harness.to_string()));
    if private.is_none() {
        if let Some(pem) = ca_pem {
            let kube = crate::cli_agent_kube::entries(routes, placeholders);
            env.extend(crate::cli_agent_egress::env(
                gate_port,
                pem,
                placeholders,
                &kube,
            )?);
        }
    }
    env.extend(crate::cli_aws::session::env(placeholders, &env)); // T2.02
    if harness == "omp" {
        env.extend(crate::cli_agent_omp::env(routes, placeholders)?);
    }
    if let Some(private) = private {
        // A private OMP session re-points its bundled providers at this
        // session's gate; other harnesses stage no model configuration.
        let models = (harness == "omp").then(|| crate::cli_agent_omp::models(routes, gate_port));
        private.stage(harness, gate_port, ca_pem, models.as_deref(), &mut env)?;
    }
    Ok(env)
}
