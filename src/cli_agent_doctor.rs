// cli_agent_doctor.rs — `kepr agent doctor [--port N] [--json]` (T12.16).
// For the harnesses `kepr agent install` configures through a file (omp,
// Grok Build): does the config still route through the gate on PORT, and
// is kepr's plugin installed and current? Every problem names its fix,
// and any problem makes the exit code non-zero (Response::CheckOk, as
// `kepr doctor`). Config files are only read, and only their paths are
// printed: a harness config can hold a key. Harnesses configured through
// the environment alone (claude, codex, grok-cli, aider) have no file.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use kepr_core::protocol::Response;

use crate::cli_agent_install::upsert_grok;
use crate::cli_ui;

#[path = "cli_agent_doctor_startup.rs"]
mod startup;
const USAGE: &str = "usage: kepr agent doctor [--port N] [--json]";

/// kepr's edit of a config file: `None` when the file offers no route to
/// compare against (an OMP file with no gate line, so nothing is stale).
type Edit = fn(&str, Option<u16>) -> Option<String>;

/// OMP's providers are a fixed map in the agent directory: the expected
/// file routes them at `--port`, or at the port it already carries.
fn omp_edit(text: &str, port: Option<u16>) -> Option<String> {
    let port = port.or_else(|| crate::cli_agent_omp::port_in(text))?;
    crate::cli_agent_omp_config::retarget(text, port)
}

fn grok_edit(text: &str, port: Option<u16>) -> Option<String> {
    Some(upsert_grok(text, port))
}

/// (harness, config file under HOME, kepr's edit of it)
const HARNESSES: &[(&str, &str, Edit)] = &[
    ("omp", ".config/omp/agent/models.yml", omp_edit),
    ("grok", ".grok/config.toml", grok_edit),
];

pub enum Check {
    Ok(String),
    Problem(String),
    NotInstalled,
}

/// Configured iff kepr's own edit would leave the file as it is (the
/// edits end a file with one newline, so a missing one isn't drift).
fn check_config(text: Option<&str>, port: Option<u16>, edit: Edit) -> Check {
    let Some(text) = text else {
        return Check::NotInstalled;
    };
    let target = port.map_or_else(|| "the session gate".to_string(), |p| format!("port {p}"));
    match edit(text, port) {
        Some(expected) if expected.trim_end() == text.trim_end() => {
            Check::Ok(format!("routes through {target}"))
        }
        _ => Check::Problem(format!("does not route through {target}")),
    }
}

fn read_config(path: &Path, port: Option<u16>, edit: Edit) -> Check {
    match std::fs::read_to_string(path) {
        Ok(t) => check_config(Some(&t), port, edit),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Check::NotInstalled,
        Err(e) => Check::Problem(format!("cannot be read ({})", e.kind())),
    }
}

pub struct Report {
    pub harness: &'static str,
    port: Option<u16>,
    config_path: PathBuf,
    config: Check,
    startup: Option<Result<(), String>>,
}

impl Report {
    fn installed(&self) -> bool {
        !matches!(self.config, Check::NotInstalled)
    }

    fn fix(&self) -> String {
        match (self.harness, self.port) {
            (harness, Some(p)) => format!("kepr agent install {harness} --port {p}"),
            ("omp", None) => "kepr agent install omp --port PORT".into(),
            (harness, None) => format!("kepr agent install {harness}"),
        }
    }

    /// What's wrong, each with its fix; nothing for a harness not set up.
    pub fn problems(&self) -> Vec<String> {
        if !self.installed() {
            return Vec::new();
        }
        let mut p = Vec::new();
        let cfg = self.config_path.display();
        match &self.config {
            Check::Problem(m) => p.push(format!("{cfg} {m}")),
            Check::NotInstalled => p.push(format!("{cfg} is missing")),
            Check::Ok(_) => {}
        }
        let fix = self.fix();
        let mut problems: Vec<_> = p.into_iter().map(|m| format!("{m} — fix: {fix}")).collect();
        if let Some(Err(error)) = &self.startup {
            problems.push(format!(
                "gate startup failed: {error} — fix: check the kepr-gate installation, then rerun kepr agent doctor"
            ));
        }
        problems
    }

    fn render(&self) {
        let h = self.harness;
        if !self.installed() {
            return cli_ui::info(&format!("{h}: not installed"));
        }
        if let Check::Ok(m) = &self.config {
            cli_ui::ok(&format!("{h}: {} {m}", self.config_path.display()));
        }
        if matches!(&self.startup, Some(Ok(()))) {
            cli_ui::ok(&format!(
                "{h}: gate startup ready (credential-free diagnostic)"
            ));
        }
        for p in self.problems() {
            cli_ui::err(&format!("{h}: {p}"));
        }
    }
}

pub fn reports(home: &Path, port: Option<u16>) -> Vec<Report> {
    reports_at(
        home,
        port,
        std::env::var_os("PI_CODING_AGENT_DIR"),
        std::env::var_os("XDG_CONFIG_HOME"),
        &startup::check,
    )
}

fn reports_at(
    home: &Path,
    port: Option<u16>,
    agent_dir: Option<std::ffi::OsString>,
    xdg: Option<std::ffi::OsString>,
    gate_startup: &dyn Fn(&str) -> Result<(), String>,
) -> Vec<Report> {
    HARNESSES
        .iter()
        .map(|&(harness, rel, edit)| {
            let config_path = if harness == "omp" {
                crate::cli_agent_install::omp_config(home, agent_dir.clone(), xdg.clone())
            } else {
                home.join(rel)
            };
            let mut r = Report {
                harness,
                port,
                config: read_config(&config_path, port, edit),
                config_path,
                startup: None,
            };
            if r.installed() {
                r.startup = Some(gate_startup(harness));
            }
            r
        })
        .collect()
}

/// One entry per harness: "ok", "not installed" or "problem: …".
pub fn results(reports: &[Report]) -> HashMap<String, String> {
    reports
        .iter()
        .map(|r| {
            let p = r.problems();
            let v = match (r.installed(), p.is_empty()) {
                (false, _) => "not installed".to_string(),
                (true, true) => "ok".to_string(),
                (true, false) => format!("problem: {}", p.join("; ")),
            };
            (r.harness.to_string(), v)
        })
        .collect()
}

fn parse(raw: &[String]) -> Result<(Option<u16>, bool), String> {
    let (mut port, mut json) = (None, false);
    let mut it = raw.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--port" => {
                port = Some(
                    it.next()
                        .and_then(|p| p.parse().ok())
                        .filter(|p| *p > 0)
                        .ok_or("--port must be 1-65535")?,
                );
            }
            "--json" => json = true,
            other => return Err(format!("unexpected argument: {other}\n{USAGE}")),
        }
    }
    Ok((port, json))
}

pub fn cmd_doctor(raw: &[String]) -> Response {
    let (port, json) = match parse(raw) {
        Ok(v) => v,
        Err(e) => return Response::fail(e),
    };
    let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
        return Response::fail("HOME is not set");
    };
    let reports = reports(&home, port);
    if !(json || cli_ui::json_mode()) {
        reports.iter().for_each(Report::render);
    }
    let results = results(&reports);
    Response::CheckOk {
        count: results.len(),
        all_ok: reports.iter().all(|r| r.problems().is_empty()),
        results,
    }
}

#[cfg(test)]
#[path = "cli_agent_doctor_tests.rs"]
mod tests;
