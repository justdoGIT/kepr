// OMP provider routing: plain provider names, one route per bundled
// provider, and the models.yml / placeholder pair the gate needs.
use super::*;
use std::collections::BTreeMap;

fn credential(name: &str, hosts: &[&str]) -> CredInfo {
    CredInfo {
        name: name.into(),
        sealed: Some(true),
        bound_hosts: Some(hosts.iter().map(|s| s.to_string()).collect()),
        ..Default::default()
    }
}

fn placeholders(routes: &[GateRoute]) -> HashMap<String, String> {
    routes
        .iter()
        .map(|r| (r.provider.clone(), format!("kepr-ph-example-{}", r.slot)))
        .collect()
}

#[test]
fn bundled_providers_use_their_plain_name_once() {
    let mut unsealed = credential("UNSEALED", &["api.anthropic.com:443"]);
    unsealed.sealed = None;
    let mut db = credential("DB", &["api.openai.com:443"]);
    db.db_kind = Some("postgres".into());
    let routes = routes(&[
        credential(
            "WORK",
            &[
                "api.anthropic.com:443",
                "api.example.com:443",
                "insecure.example.com:80",
            ],
        ),
        credential("PERSONAL", &["api.anthropic.com:443"]),
        unsealed,
        db,
    ])
    .unwrap();
    // anthropic once (the first account listed); the unknown host keeps a
    // per-account route the egress proxy can resolve.
    assert_eq!(routes.len(), 2);
    assert_eq!(routes[0].provider, "anthropic");
    assert_eq!(routes[0].cred, "WORK");
    assert_eq!(routes[1].provider, "https+api.example.com+WORK");
    kepr_core::gate_protocol::validate_routes(&routes).unwrap();
}

#[test]
fn models_yml_overrides_every_routed_bundled_provider() {
    let routes = routes(&[
        credential("A", &["api.anthropic.com:443"]),
        credential("B", &["api.openai.com:443"]),
        credential("C", &["gateway.ai.cloudflare.com:443"]),
    ])
    .unwrap();
    assert_eq!(
        models(&routes, 7000),
        "providers:
  anthropic:
    baseUrl: http://127.0.0.1:7000/anthropic
    apiKey: KEPR_PH_ANTHROPIC
  openai:
    baseUrl: http://127.0.0.1:7000/openai/v1
    apiKey: KEPR_PH_OPENAI
  cloudflare-ai-gateway:
    baseUrl: http://127.0.0.1:7000/cloudflare/compat
    apiKey: KEPR_PH_CLOUDFLARE
"
    );
    assert_eq!(models(&[], 7000), "providers: {}\n");
    assert_eq!(provider_variable("cloudflare"), "KEPR_PH_CLOUDFLARE");
}

#[test]
fn env_exports_only_the_placeholder_variables_models_yml_names() {
    let routes = routes(&[
        credential("ANTHROPIC_API_KEY", &["api.anthropic.com:443"]),
        credential("CUSTOM", &["api.example.com:443"]),
    ])
    .unwrap();
    let placeholders = placeholders(&routes);
    let vars: BTreeMap<_, _> = env(&routes, &placeholders).unwrap().into_iter().collect();
    assert_eq!(vars.len(), 1);
    assert_eq!(vars["KEPR_PH_ANTHROPIC"], placeholders["anthropic"]);
    assert!(vars.values().all(|v| v.starts_with("kepr-ph-")));
    // no placeholder for a bundled provider -> the models.yml name is dead
    assert!(env(&routes, &HashMap::new()).is_err());
}

#[test]
fn an_inventory_without_a_bundled_provider_is_refused() {
    assert!(routes(&[]).is_err());
    // github is a route for the egress proxy, not an OMP model provider.
    assert!(routes(&[credential("ADMIN", &["api.github.com:443"])]).is_err());
    let oversized: Vec<_> = (0..=kepr_core::http_route::MAX_ROUTES)
        .map(|i| credential(&format!("KEY_{i}"), &["api.example.com:443"]))
        .collect();
    assert!(routes(&oversized).is_err());
}

#[test]
fn privacy_routes_keep_one_route_per_supported_provider() {
    let routes = privacy_routes(&[
        credential("WORK", &["api.openai.com:443"]),
        credential("PERSONAL", &["api.openai.com:443"]),
        credential("ADMIN", &["api.github.com:443"]),
        credential("CUSTOM", &["uninspected.example.invalid:443"]),
    ])
    .unwrap();
    assert_eq!(routes.len(), 1);
    assert_eq!(
        (
            routes[0].provider.as_str(),
            routes[0].cred.as_str(),
            routes[0].slot
        ),
        ("openai", "WORK", 0)
    );
    assert!(privacy_routes(&[credential("ADMIN", &["api.github.com:443"])]).is_err());
}

#[test]
fn a_local_gate_base_url_carries_the_installed_port() {
    let installed = models(
        &routes(&[credential("A", &["api.anthropic.com:443"])]).unwrap(),
        7878,
    );
    assert_eq!(port_in(&installed), Some(7878));
    assert_eq!(port_in("providers: {}\n"), None);
    assert_eq!(port_in("    baseUrl: https://example.test:443/\n"), None);
    assert_eq!(port_in("    baseUrl: http://127.0.0.1:notaport/x\n"), None);
    // A provider on another loopback port (no kepr route after it) is not
    // the gate: an ordinary session must not adopt it as --port.
    assert_eq!(port_in("    baseUrl: http://127.0.0.1:8710\n"), None);
}
