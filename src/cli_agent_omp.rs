//! OMP loads its providers from `models.yml` in its agent directory: the
//! base URLs point at this session's gate and each `apiKey` is the *name*
//! of an environment variable holding a placeholder. No extension exists
//! any more, and no credential value ever leaves the daemon.
use kepr_core::{gate_protocol::GateRoute, protocol::CredInfo};
use std::collections::{BTreeMap, HashMap};

/// (kepr provider name, OMP provider id, catalog base path): the
/// providers OMP bundles. A credential bound to any other host keeps an
/// `https+host+credential` route (the egress proxy still serves it) but
/// OMP cannot select it — `models.yml` only overrides bundled providers.
pub(crate) const OMP_PROVIDERS: &[(&str, &str, &str)] = &[
    ("anthropic", "anthropic", ""),
    ("openai", "openai", "/v1"),
    ("google", "google", "/v1beta"),
    ("xai", "xai", "/v1"),
    ("groq", "groq", "/openai/v1"),
    ("openrouter", "openrouter", "/api/v1"),
    ("fireworks", "fireworks", "/inference/v1"),
    ("moonshot", "moonshot", "/v1"),
    ("venice", "venice", "/api/v1"),
    ("deepseek", "deepseek", "/v1"),
    ("mistral", "mistral", "/v1"),
    // kepr's Cloudflare AI Gateway login is OMP's provider of this name;
    // the gate serves it under `/cloudflare/compat`.
    ("cloudflare", "cloudflare-ai-gateway", "/compat"),
];

/// The environment variable the generated `apiKey` names.
pub fn provider_variable(kepr_provider: &str) -> String {
    format!(
        "{}{}",
        kepr_core::providers::GIT_PH_PREFIX,
        kepr_provider.to_ascii_uppercase().replace('-', "_")
    )
}

pub fn routes(sealed: &[CredInfo]) -> Result<Vec<GateRoute>, String> {
    let mut destinations = BTreeMap::new();
    for credential in sealed
        .iter()
        .filter(|c| c.sealed == Some(true) && c.db_kind.is_none() && c.aws_sigv4 != Some(true))
    {
        for bound in credential.bound_hosts.iter().flatten() {
            let Some(host) = bound.strip_suffix(":443") else {
                continue;
            };
            match kepr_core::providers::by_host(host) {
                // A bundled provider is addressed by its name, and only
                // once: an OMP provider names a single placeholder
                // variable, so the first account listed wins. Other
                // accounts stay reachable through the egress proxy.
                Some(provider)
                    if OMP_PROVIDERS
                        .iter()
                        .any(|(kepr, ..)| *kepr == provider.name) =>
                {
                    destinations
                        .entry(provider.name.to_string())
                        .or_insert_with(|| credential.name.clone());
                }
                // Anything else keeps one route per account (the egress
                // proxy matches the placeholder in the CONNECT).
                _ => {
                    if let Some(key) = kepr_core::http_route::key(host, &credential.name) {
                        destinations.insert(key, credential.name.clone());
                    }
                }
            }
        }
    }
    if !destinations
        .keys()
        .any(|provider| OMP_PROVIDERS.iter().any(|(kepr, ..)| *kepr == provider))
    {
        return Err(
            "OMP needs a sealed API credential for a model provider it bundles (anthropic, \
             openai, google, xai, groq, openrouter, fireworks, moonshot, venice, deepseek, \
             mistral, cloudflare); use `kepr agent add NAME`"
                .into(),
        );
    }
    let routes: Vec<_> = destinations
        .into_iter()
        .enumerate()
        .map(|(slot, (provider, cred))| GateRoute {
            provider,
            cred,
            slot: slot as u16,
            target: None,
        })
        .collect();
    kepr_core::gate_protocol::validate_routes(&routes)?;
    Ok(routes)
}

/// Required privacy grants only exact hosts with reviewed text adapters.
pub fn privacy_routes(sealed: &[CredInfo]) -> Result<Vec<GateRoute>, String> {
    let mut routes: Vec<_> = routes(sealed)?
        .into_iter()
        .filter(|r| kepr_core::privacy::supports_provider(&r.provider))
        .collect();
    if routes.is_empty() {
        return Err(
            "OMP privacy needs a sealed credential for a supported model-provider host".into(),
        );
    }
    for (slot, route) in routes.iter_mut().enumerate() {
        route.slot = slot as u16;
    }
    kepr_core::privacy::Policy::default().validate_routes(&routes, false)?;
    Ok(routes)
}

/// The `providers:` entries for one gate port, in `models.yml` order: every
/// bundled provider this session routes, with its gate URL and the name of
/// its placeholder variable.
pub(crate) fn entries(
    routes: &[GateRoute],
    port: u16,
) -> Vec<(&'static str, &'static str, String)> {
    OMP_PROVIDERS
        .iter()
        .filter(|(kepr, ..)| routes.iter().any(|route| route.provider == *kepr))
        .map(|(kepr, id, path)| (*id, *kepr, format!("http://127.0.0.1:{port}/{kepr}{path}")))
        .collect()
}

/// The `models.yml` a private session stages: OMP's own providers,
/// re-pointed at the gate. `providers: {}` when the session has no route
/// (OMP then offers only its bundled model list, which fails closed).
pub fn models(routes: &[GateRoute], port: u16) -> String {
    crate::cli_agent_omp_config::apply("", &entries(routes, port))
}

/// Only the placeholder variables the generated `models.yml` names. The
/// adapter already exports the providers it declares; this covers the rest.
pub fn env(
    routes: &[GateRoute],
    placeholders: &HashMap<String, String>,
) -> Result<Vec<(String, String)>, String> {
    let mut env = BTreeMap::new();
    for (kepr_provider, ..) in OMP_PROVIDERS {
        if !routes.iter().any(|route| route.provider == *kepr_provider) {
            continue;
        }
        let placeholder = placeholders
            .get(*kepr_provider)
            .filter(|p| p.starts_with("kepr-ph-"))
            .ok_or("OMP did not receive its route placeholders")?;
        env.insert(provider_variable(kepr_provider), placeholder.clone());
    }
    Ok(env.into_iter().collect())
}

/// The gate port `kepr agent install omp --port N` wrote into the agent
/// directory, so an ordinary session can find the port it was set up for.
pub fn installed_port() -> Result<u16, String> {
    let home = std::env::var_os("HOME").ok_or("HOME is required to locate OMP configuration")?;
    let path = crate::cli_agent_install::omp_config(
        std::path::Path::new(&home),
        std::env::var_os("PI_CODING_AGENT_DIR"),
        std::env::var_os("XDG_CONFIG_HOME"),
    );
    let text = std::fs::read_to_string(&path).map_err(|_| {
        "OMP is not configured for kepr; run `kepr agent install omp --port PORT`, or pass --port"
            .to_string()
    })?;
    port_in(&text).ok_or_else(|| {
        "OMP does not route through a kepr gate port; run `kepr agent install omp --port PORT`, \
         or pass --port"
            .to_string()
    })
}

/// The first `baseUrl` pointing at a loopback gate (not, say, a local
/// model provider on another port).
pub fn port_in(text: &str) -> Option<u16> {
    crate::cli_agent_omp_config::gate_port(text)
}

#[cfg(test)]
#[path = "cli_agent_omp_tests.rs"]
mod tests;
