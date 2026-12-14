use super::*;
use crate::cli_agent_install::upsert_grok;

fn is_ok(c: &Check) -> bool {
    matches!(c, Check::Ok(_))
}
fn is_problem(c: &Check) -> bool {
    matches!(c, Check::Problem(_))
}

#[test]
fn configs_route_through_the_gate_or_not() {
    let installed =
        crate::cli_agent_omp_config::apply("", &crate::cli_agent_omp_config::all_entries(7879));
    assert!(is_ok(&check_config(Some(&installed), Some(7879), omp_edit)));
    assert!(is_ok(&check_config(Some(&installed), None, omp_edit)));
    assert!(is_problem(&check_config(
        Some(&installed),
        Some(9000),
        omp_edit
    )));
    assert!(is_problem(&check_config(
        Some("providers: {}\n"),
        None,
        omp_edit
    )));
    assert!(matches!(
        check_config(None, None, omp_edit),
        Check::NotInstalled
    ));

    let fixed = upsert_grok("", Some(7879));
    assert!(is_ok(&check_config(Some(&fixed), Some(7879), grok_edit)));
    let dynamic = upsert_grok("", None);
    assert!(is_ok(&check_config(Some(&dynamic), None, grok_edit)));
    assert!(is_problem(&check_config(
        Some(&dynamic),
        Some(9000),
        grok_edit
    )));
    assert!(matches!(
        check_config(None, None, grok_edit),
        Check::NotInstalled
    ));
}

#[test]
fn an_omp_file_without_a_route_is_a_problem_until_installed() {
    assert!(is_problem(&check_config(
        Some("providers: {}\n"),
        None,
        omp_edit
    )));
    assert!(is_problem(&check_config(
        Some("other = 1\n"),
        None,
        grok_edit
    )));
}

#[test]
fn problems_carry_the_fix_and_never_file_contents() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    let omp = home.join(".config/omp/agent/models.yml");
    std::fs::create_dir_all(omp.parent().unwrap()).unwrap();
    std::fs::write(
        &omp,
        "providers:\n  mine:\n    apiKey: PRIVATE_CONFIG_MARKER\n",
    )
    .unwrap();
    let r = reports_at(home, None, None, None, &|_| Ok(()));
    let omp_r = r.iter().find(|r| r.harness == "omp").unwrap();
    let p = omp_r.problems();
    assert!(
        p.iter().any(|m| m.contains("kepr agent install omp")),
        "{p:?}"
    );
    assert!(p.iter().all(|m| !m.contains("PRIVATE_CONFIG_MARKER")));
    let grok_r = r.iter().find(|r| r.harness == "grok").unwrap();
    assert!(grok_r.problems().is_empty(), "grok isn't installed here");
}

#[test]
fn healthy_harness_and_one_json_entry_each() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    let omp = home.join(".config/omp/agent/models.yml");
    crate::cli_agent_install::apply(&omp, |t| {
        crate::cli_agent_omp_config::apply(t, &crate::cli_agent_omp_config::all_entries(7878))
    })
    .unwrap();
    let grok = home.join(".grok/config.toml");
    crate::cli_agent_install::apply(&grok, |t| upsert_grok(t, Some(7878))).unwrap();
    let r = reports_at(home, Some(7878), None, None, &|_| Ok(()));
    let res = results(&r);
    assert_eq!(res.len(), 2);
    assert_eq!(res["omp"], "ok");
    assert_eq!(res["grok"], "ok");
    assert!(r.iter().all(|r| r.problems().is_empty()));
    let none = reports_at(&home.join("nobody"), None, None, None, &|_| {
        panic!("uninstalled harness must not start a gate")
    });
    let res = results(&none);
    assert_eq!(
        (res["omp"].as_str(), res["grok"].as_str()),
        ("not installed", "not installed")
    );
}

#[test]
fn startup_failure_does_not_hide_config_problems() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    let grok = home.join(".grok/config.toml");
    std::fs::create_dir_all(grok.parent().unwrap()).unwrap();
    std::fs::write(&grok, "other = 'PRIVATE_CONFIG_MARKER'\n").unwrap();
    let calls = std::cell::RefCell::new(Vec::new());
    let reports = reports_at(home, None, None, None, &|harness| {
        calls.borrow_mut().push(harness.to_string());
        Err("kepr-gate readiness timed out".into())
    });
    assert_eq!(*calls.borrow(), ["grok"]);
    let result = &results(&reports)["grok"];
    assert!(result.starts_with("problem: "));
    assert!(result.contains("does not route through the session gate"));
    assert!(result.contains("gate startup failed: kepr-gate readiness timed out"));
    assert!(!result.contains("PRIVATE_CONFIG_MARKER"));
}

#[test]
fn parses_port_and_json() {
    assert_eq!(parse(&[]).unwrap(), (None, false));
    let a: Vec<String> = ["--port", "9000", "--json"].map(String::from).into();
    assert_eq!(parse(&a).unwrap(), (Some(9000), true));
    assert!(parse(&["--port".to_string()]).is_err());
    assert!(parse(&["x".to_string()]).is_err());
}
