//! Real helpers, isolated user daemons and synthetic login envelopes only.
use kepr_core::helper_names::{docker_name, legacy_docker_name};
use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

const DOCKER: &str = env!("CARGO_BIN_EXE_docker-credential-kepr");
const GIT: &str = env!("CARGO_BIN_EXE_git-credential-kepr");
const CLI: &str = env!("CARGO_BIN_EXE_kepr");
const A: &str = "registry.example.test";
const B: &str = "registry-example.test";

struct Fixture {
    child: Child,
    home: tempfile::TempDir,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn isolated(binary: &str, home: &std::path::Path) -> Command {
    let mut cmd = Command::new(binary);
    cmd.env_clear()
        .env("HOME", home)
        .env("XDG_DATA_HOME", home.join("data"))
        .env("XDG_RUNTIME_DIR", home.join("run"))
        .env("XDG_STATE_HOME", home.join("state"))
        .env("KEPR_NO_AUTOSTART", "1")
        .env("KEPR_LOCK_ON_SLEEP", "0");
    cmd
}

impl Fixture {
    fn new(image: bool) -> Self {
        let home = tempfile::tempdir().unwrap();
        fs::create_dir(home.path().join("run")).unwrap();
        let f = Self::start(home, image);
        if image {
            f.ok(CLI, &["vault", "init", "--size", "4"], "");
        }
        f
    }

    fn start(home: tempfile::TempDir, image: bool) -> Self {
        let mut cmd = isolated(env!("CARGO_BIN_EXE_kepr-daemon"), home.path());
        if image {
            cmd.env("KEPR_STORE", "image");
        }
        let child = cmd
            .arg("--user")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut f = Self { child, home };
        f.wait_ready();
        f
    }

    fn wait_ready(&mut self) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while UnixStream::connect(self.home.path().join("run/kepr/kepr.sock")).is_err() {
            assert!(self.child.try_wait().unwrap().is_none() && Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(25));
        }
    }

    fn run(&self, bin: &str, args: &[&str], input: &str) -> Output {
        let mut child = isolated(bin, self.home.path())
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    }

    fn ok(&self, bin: &str, args: &[&str], input: &str) -> String {
        let out = self.run(bin, args, input);
        assert!(
            out.status.success(),
            "{} failed: {}",
            args[0],
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    }

    fn seed(&self, name: &str, url: &str) {
        self.ok(CLI, &["set", name, "--value", &login(url, "original")], "");
    }

    fn docker_get(&self, host: &str, expected: &str) {
        let reply: Value = serde_json::from_str(&self.ok(DOCKER, &["get"], host)).unwrap();
        assert_eq!(reply, json!({"Username":"test", "Secret":expected}));
    }
}

fn login(url: &str, secret: &str) -> String {
    json!({"ServerURL":url,"Username":"test","Secret":secret}).to_string()
}

#[test]
fn lookalike_registries_remain_independent_on_both_backends() {
    for image in [false, true] {
        let f = Fixture::new(image);
        let legacy = legacy_docker_name(A).unwrap();
        let url = "https://Registry.Example.test/v2/";
        f.seed(&legacy, url);
        assert!(!f.run(DOCKER, &["get"], B).status.success());
        f.ok(DOCKER, &["erase"], B);
        assert!(f.ok(DOCKER, &["store"], &login(B, "second")).is_empty());
        f.docker_get(A, "original");
        f.docker_get(B, "second");
        let list: Value = serde_json::from_str(&f.ok(DOCKER, &["list"], "")).unwrap();
        assert_eq!(list[url], "test");
        assert_eq!(list[B], "test");
        f.ok(DOCKER, &["store"], &login(A, "updated"));
        f.docker_get(A, "updated");
        f.ok(DOCKER, &["erase"], A);
        assert!(!f.run(DOCKER, &["get"], A).status.success());
        f.docker_get(B, "second");
    }
}

#[test]
fn failures_never_fall_back_to_an_older_login() {
    for kind in [
        "protected",
        "malformed",
        "wrong registry",
        "bad metadata",
        "bad ciphertext",
    ] {
        let f = Fixture::new(false);
        let current = docker_name(A);
        let legacy = legacy_docker_name(A).unwrap();
        f.seed(&legacy, A);
        match kind {
            "protected" => {
                f.ok(
                    CLI,
                    &[
                        "set",
                        &current,
                        "--value",
                        &login(A, "protected"),
                        "--requires-consent",
                    ],
                    "",
                );
            }
            "malformed" => {
                f.ok(CLI, &["set", &current, "--value", "incomplete"], "");
            }
            "wrong registry" => f.seed(&current, B),
            _ => {
                f.seed(&current, A);
                let suffix = current.to_ascii_lowercase().replace('_', "-");
                let path = fs::read_dir(f.home.path().join("data/kepr/credentials"))
                    .unwrap()
                    .map(|p| p.unwrap().path())
                    .find(|p| p.to_string_lossy().ends_with(&suffix))
                    .unwrap();
                let path = if kind == "bad metadata" {
                    path.with_extension("meta")
                } else {
                    path
                };
                fs::write(path, b"interrupted").unwrap();
            }
        }
        for action in ["get", "store", "erase"] {
            let input = login(A, "unwanted");
            let out = f.run(
                DOCKER,
                &[action],
                if action == "store" { &input } else { A },
            );
            assert!(
                !out.status.success() && out.stdout.is_empty(),
                "{kind} {action}"
            );
            assert!(!String::from_utf8_lossy(&out.stderr).contains("original"));
        }
        let value = f.ok(CLI, &["get", &legacy, "--quiet"], "");
        assert_eq!(value.trim(), login(A, "original"));
    }
}

#[test]
fn credential_events_survive_a_kill_and_an_interrupted_append() {
    let mut f = Fixture::new(false);
    let state = f.home.path().join("state/kepr");
    let path = state.join("audit.log");
    f.ok(DOCKER, &["store"], &login(A, "synthetic-private-payload"));
    f.docker_get(A, "synthetic-private-payload");
    f.ok(DOCKER, &["erase"], A);
    f.child.kill().unwrap();
    f.child.wait().unwrap();
    let committed = fs::read_to_string(&path).unwrap();
    assert!(!committed.contains("synthetic-private-payload"));
    let name = docker_name(A);
    let mut ops = Vec::new();
    for line in committed.lines() {
        let event: Value = serde_json::from_str(line).unwrap();
        if event["name"] == name && event["result"] == "ok" {
            ops.push(event["op"].as_str().unwrap().to_owned());
        }
    }
    assert!(ops.starts_with(&["set".into(), "get".into()]));
    assert_eq!(ops.last().map(String::as_str), Some("trash"));
    let incomplete = b"{\"seq\":999,\"op\":\"interrupted";
    fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap()
        .write_all(incomplete)
        .unwrap();
    f.child = isolated(env!("CARGO_BIN_EXE_kepr-daemon"), f.home.path())
        .arg("--user")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    f.wait_ready();
    f.ok(CLI, &["audit", "verify"], "");
    let log = fs::read_to_string(path).unwrap();
    assert!(log.starts_with(&committed));
    assert!(!log.contains("interrupted"));
    assert!(log.contains("audit_verify"));
    let evidence = fs::read_dir(state)
        .unwrap()
        .map(Result::unwrap)
        .find(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("audit.log.torn-")
        })
        .unwrap();
    assert_eq!(fs::read(evidence.path()).unwrap(), incomplete);
    assert!(!f.run(DOCKER, &["get"], A).status.success());
}

#[test]
fn git_keeps_whitespace_and_scopes_erase_to_the_observed_login() {
    let f = Fixture::new(false);
    let target = "protocol=https\nhost=code-host.test:8443\n";
    let login = format!("{target}username=test\npassword=  synthetic=  \n\n");
    f.ok(GIT, &["store"], &login);
    for mismatch in ["username=other", "password=outdated"] {
        f.ok(GIT, &["erase"], &format!("{target}{mismatch}\n\n"));
    }
    let get = || f.ok(GIT, &["get"], &format!("{target}\n"));
    assert_eq!(get(), "username=test\npassword=  synthetic=  \n");
    f.ok(GIT, &["erase"], &login);
    assert!(get().is_empty());
}

#[test]
fn discover_respects_legacy_slots_overwrite_and_old_ignore_rules() {
    let f = Fixture::new(false);
    let home = f.home.path();
    fs::create_dir(home.join(".docker")).unwrap();
    fs::create_dir_all(home.join(".config/kepr")).unwrap();
    fs::write(
        home.join(".config/kepr/discover.toml"),
        "[[rule]]\nmatch='docker:DOCKER_IGNORED_TEST'\naction='ignore'\n",
    )
    .unwrap();
    fs::write(home.join(".docker/config.json"),r#"{"auths":{"registry.example.test":{"auth":"dGVzdDpuZXc="},"registry-example.test":{"auth":"dGVzdDpuZXc="},"ignored.test":{"auth":"dGVzdDpuZXc="}}}"#).unwrap();
    fs::write(
        home.join(".git-credentials"),
        "https://test:synthetic@code-host.test:8443\n",
    )
    .unwrap();
    f.seed(&legacy_docker_name(A).unwrap(), A);
    f.ok(CLI, &["discover", "--yes"], "");
    f.docker_get(A, "original");
    f.docker_get(B, "new");
    assert!(!f.run(DOCKER, &["get"], "ignored.test").status.success());
    assert_eq!(
        f.ok(
            GIT,
            &["get"],
            "protocol=https\nhost=code-host.test:8443\n\n"
        ),
        "username=test\npassword=synthetic\n"
    );
    f.ok(CLI, &["discover", "--overwrite", "--yes"], "");
    f.docker_get(A, "new");
    f.ok(DOCKER, &["erase"], A);
    assert!(!f.run(DOCKER, &["get"], A).status.success());
}
