use super::*;
use std::collections::{HashMap, HashSet};

const PROFILE: &str = r#"
program = "example-agent"
[[routes]]
provider = "openai"
credential = "WORK_KEY"
key_env = "EXAMPLE_API_KEY"
base_url_env = "EXAMPLE_BASE_URL"
path = "/v1"
"#;

#[test]
fn profile_supplies_gate_urls_and_placeholders_not_inherited_keys() {
    let config = HarnessConfig::parse(PROFILE).unwrap();
    let tables = config.tables();
    let adapter = config.adapter("example", &tables);
    let routes =
        crate::cli_agent_run::routes_for(&adapter, &HashSet::from(["WORK_KEY".into()])).unwrap();
    assert_eq!(
        (routes[0].provider.as_str(), routes[0].cred.as_str()),
        ("openai", "WORK_KEY")
    );
    let env = crate::cli_agent_run::build_env(
        &adapter,
        7001,
        &HashMap::from([("openai".into(), "kepr-ph-test".into())]),
        [("EXAMPLE_API_KEY".into(), "synthetic-secret".into())].into_iter(),
    );
    assert!(env.contains(&("EXAMPLE_API_KEY".into(), "kepr-ph-test".into())));
    assert!(env.contains(&(
        "EXAMPLE_BASE_URL".into(),
        "http://127.0.0.1:7001/openai/v1".into()
    )));
    assert!(!env.iter().any(|(_, value)| value == "synthetic-secret"));
    assert!(crate::cli_agent_run::routes_for(&adapter, &HashSet::new()).is_err());
}

#[test]
fn custom_host_uses_exact_destination_bound_gate_route() {
    let config = HarnessConfig::parse(
        &PROFILE.replace("provider = \"openai\"", "host = \"api.example.com\""),
    )
    .unwrap();
    let tables = config.tables();
    let adapter = config.adapter("example", &tables);
    let routes =
        crate::cli_agent_run::routes_for(&adapter, &HashSet::from(["WORK_KEY".into()])).unwrap();
    assert_eq!(routes[0].provider, "https+api.example.com+WORK_KEY");
    assert!(kepr_core::gate_protocol::validate_routes(&routes).is_ok());
}

#[test]
fn profiles_cannot_override_runtime_controls_or_cross_gate_routes() {
    for bad in [
        PROFILE.replace("EXAMPLE_API_KEY", "LD_PRELOAD"),
        PROFILE.replace("EXAMPLE_API_KEY", "HTTP_PROXY"),
        PROFILE.replace("EXAMPLE_API_KEY", "KEPR_GATE_URL"),
        PROFILE.replace("EXAMPLE_API_KEY", "WAYLAND_DISPLAY"),
        PROFILE.replace("EXAMPLE_API_KEY", "DISPLAY"),
        PROFILE.replace("EXAMPLE_API_KEY", "XAUTHORITY"),
        PROFILE.replace("EXAMPLE_API_KEY", "XDG_RUNTIME_DIR"),
        PROFILE.replace("EXAMPLE_API_KEY", "EXAMPLE_BASE_URL"),
        PROFILE.replace("/v1", "/../openai"),
        PROFILE.replace("/v1", "/%2e%2e/openai"),
        PROFILE.replace("/v1", "//evil?query"),
        PROFILE.replace("WORK_KEY", "lowercase"),
        PROFILE.replace("example-agent", "../example-agent"),
        PROFILE.replace("example-agent", "codex"),
        PROFILE.replace("example-agent", "omp"),
        PROFILE.replace(
            "provider = \"openai\"",
            "host = \"https://api.example.com\"",
        ),
        PROFILE.replace("provider = \"openai\"", "host = \"github.com\""),
        PROFILE.replace("provider = \"openai\"", "provider = \"unknown\""),
        PROFILE.replace(
            "credential = \"WORK_KEY\"",
            "credential = \"WORK_KEY\"\ntoken = \"not-a-key\"",
        ),
    ] {
        assert!(HarnessConfig::parse(&bad).is_err());
    }
}

#[test]
fn duplicate_provider_is_rejected() {
    let duplicate = format!("{PROFILE}\n[[routes]]\nprovider = \"openai\"\ncredential = \"OTHER_KEY\"\nkey_env = \"OTHER_API_KEY\"\nbase_url_env = \"OTHER_BASE_URL\"\n");
    assert!(
        matches!(HarnessConfig::parse(&duplicate), Err(error) if error == "duplicate harness route destination")
    );
}

#[test]
fn shared_credential_uses_the_placeholder_for_each_destination() {
    let text = format!("{PROFILE}\n[[routes]]\nprovider = \"anthropic\"\ncredential = \"WORK_KEY\"\nkey_env = \"OTHER_API_KEY\"\nbase_url_env = \"OTHER_BASE_URL\"\n");
    let config = HarnessConfig::parse(&text).unwrap();
    let tables = config.tables();
    let adapter = config.adapter("example", &tables);
    let placeholders = HashMap::from([
        ("openai".into(), "kepr-ph-openai".into()),
        ("anthropic".into(), "kepr-ph-anthropic".into()),
    ]);
    let env = crate::cli_agent_run::build_env(&adapter, 7001, &placeholders, std::iter::empty());
    assert!(env.contains(&("EXAMPLE_API_KEY".into(), "kepr-ph-openai".into())));
    assert!(env.contains(&("OTHER_API_KEY".into(), "kepr-ph-anthropic".into())));
}
#[test]
fn config_loading_rejects_path_traversal_and_oversized_files() {
    let dir = tempfile::tempdir().unwrap();
    let profiles = dir.path().join("kepr/harnesses");
    std::fs::create_dir_all(&profiles).unwrap();
    std::fs::write(profiles.join("example.toml"), PROFILE).unwrap();
    assert_eq!(
        HarnessConfig::load_from("example", dir.path())
            .unwrap()
            .unwrap()
            .program(),
        "example-agent"
    );
    assert!(HarnessConfig::load_from("../example", dir.path())
        .unwrap()
        .is_none());
    assert!(HarnessConfig::load_from("missing", dir.path())
        .unwrap()
        .is_none());
    std::fs::write(
        profiles.join("large.toml"),
        vec![b' '; MAX_CONFIG_BYTES as usize + 1],
    )
    .unwrap();
    assert!(HarnessConfig::load_from("large", dir.path()).is_err());
}
