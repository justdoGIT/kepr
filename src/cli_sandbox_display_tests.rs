use super::*;
use std::io::{Read, Write};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};

fn runtime_dir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

fn inputs(runtime: &Path, wayland: &str) -> Inputs {
    Inputs {
        runtime: Some(runtime.display().to_string()),
        wayland: Some(wayland.into()),
        x11: None,
        authority: None,
        home: None,
    }
}

#[test]
fn wayland_relative_and_absolute_paths_import_only_the_selected_endpoint() {
    let runtime = runtime_dir();
    let socket = runtime.path().join("wayland-7");
    let _listener = UnixListener::bind(&socket).unwrap();
    let _bus = UnixListener::bind(runtime.path().join("bus")).unwrap();
    for name in ["wayland-7".into(), socket.display().to_string()] {
        let display = Display::prepare("wayland", inputs(runtime.path(), &name), &[], &[]).unwrap();
        let mut env = VARIABLES
            .iter()
            .map(|key| (key.to_string(), "untrusted".into()))
            .collect();
        display.environment(&mut env);
        assert!(env.contains(&("WAYLAND_DISPLAY".into(), "wayland-0".into())));
        assert!(env.contains(&("XDG_SESSION_TYPE".into(), "wayland".into())));
        assert!(env.contains(&(
            "XDG_RUNTIME_DIR".into(),
            display.runtime.display().to_string()
        )));
        assert!(!env
            .iter()
            .any(
                |(k, v)| ["DISPLAY", "WAYLAND_SOCKET", "XAUTHORITY"].contains(&k.as_str())
                    || v == "untrusted"
                    || v == &runtime.path().display().to_string()
            ));
        assert!(display.endpoint.local().is_ok());
    }
}

#[test]
fn invalid_wayland_paths_permissions_and_hidden_services_are_refused() {
    let runtime = runtime_dir();
    let socket = runtime.path().join("wayland-7");
    let _listener = UnixListener::bind(&socket).unwrap();
    for value in [
        "",
        "..",
        "../wayland-7",
        "wayland-7/..",
        "wayland-7/nested",
        "bus",
        "wayland-",
        "wayland-a",
        "/wayland-7",
        "wayland-7\0",
    ] {
        assert!(
            Display::prepare("wayland", inputs(runtime.path(), value), &[], &[]).is_err(),
            "{value:?}"
        );
    }
    assert!(Display::prepare("wayland", inputs(runtime.path(), "wayland-8"), &[], &[]).is_err());
    assert!(Display::prepare(
        "wayland",
        inputs(runtime.path(), "wayland-7"),
        &[runtime.path().to_path_buf()],
        &[]
    )
    .is_err());
    assert!(Display::prepare(
        "wayland",
        inputs(runtime.path(), "wayland-7"),
        &[],
        std::slice::from_ref(&socket)
    )
    .is_err());
    std::fs::write(runtime.path().join("wayland-8"), b"not a socket").unwrap();
    assert!(Display::prepare("wayland", inputs(runtime.path(), "wayland-8"), &[], &[]).is_err());
    symlink(&socket, runtime.path().join("wayland-9")).unwrap();
    assert!(Display::prepare("wayland", inputs(runtime.path(), "wayland-9"), &[], &[]).is_err());
    symlink(runtime.path(), runtime.path().join("linked-runtime")).unwrap();
    assert!(Display::prepare(
        "wayland",
        inputs(&runtime.path().join("linked-runtime"), "wayland-7"),
        &[],
        &[]
    )
    .is_err());
    std::fs::set_permissions(runtime.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(Display::prepare("wayland", inputs(runtime.path(), "wayland-7"), &[], &[]).is_err());
    assert!(Display::prepare(
        "wayland",
        inputs(Path::new("relative"), "wayland-7"),
        &[],
        &[]
    )
    .is_err());
    let mut input = inputs(runtime.path(), "wayland-7");
    input.runtime = None;
    assert!(Display::prepare("wayland", input, &[], &[]).is_err());
}

#[test]
fn replaced_socket_identity_is_not_forwarded() {
    let runtime = runtime_dir();
    let socket = runtime.path().join("wayland-0");
    let first = UnixListener::bind(&socket).unwrap();
    let display =
        Display::prepare("wayland", inputs(runtime.path(), "wayland-0"), &[], &[]).unwrap();
    drop(first);
    std::fs::remove_file(&socket).unwrap();
    let _replacement = UnixListener::bind(&socket).unwrap();
    assert!(display.endpoint.local().is_err());
}

#[test]
fn x11_accepts_only_local_numeric_displays() {
    for (value, expected, socket) in [
        (":0", ":0", "X0"),
        (":12.1", ":12.1", "X12"),
        ("unix:9.0", ":9.0", "X9"),
        (":0002", ":2", "X2"),
    ] {
        assert_eq!(
            x11(value).unwrap(),
            (
                expected.into(),
                PathBuf::from("/tmp/.X11-unix").join(socket)
            )
        );
    }
    for value in [
        "",
        ":",
        ":-1",
        ":1.",
        ":1.2.3",
        ":65536",
        ":1.65536",
        ":/tmp/socket",
        "unix:../bus",
        "host:0",
        "localhost:10.0",
        "tcp/host:0",
        "unix:@socket",
        ":0\0",
    ] {
        assert!(x11(value).is_err(), "{value:?}");
    }
}

fn authorization(number: &[u8]) -> Vec<u8> {
    let mut bytes = 256u16.to_be_bytes().to_vec();
    for value in [
        b"test-host".as_slice(),
        number,
        b"MIT-MAGIC-COOKIE-1",
        &[7; 16],
    ] {
        bytes.extend_from_slice(&(value.len() as u16).to_be_bytes());
        bytes.extend_from_slice(value);
    }
    bytes
}

#[test]
fn xauthority_rejects_links_permissions_wrong_display_and_oversized_input() {
    let directory = tempfile::tempdir().unwrap();
    let auth = directory.path().join("auth");
    std::fs::write(&auth, authorization(b"0").as_slice()).unwrap();
    std::fs::set_permissions(&auth, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(xauthority::load(&auth, "0").is_ok());
    assert!(xauthority::load(&auth, "1").is_err());
    symlink(&auth, directory.path().join("link")).unwrap();
    assert!(xauthority::load(&directory.path().join("link"), "0").is_err());
    std::fs::set_permissions(&auth, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(xauthority::load(&auth, "0").is_err());
    std::fs::set_permissions(&auth, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::write(&auth, vec![0; 65537]).unwrap();
    assert!(xauthority::load(&auth, "0").is_err());
    assert!(xauthority::load(directory.path(), "0").is_err());
}

#[test]
fn absent_opt_in_never_reads_display_environment_and_protected_modes_refuse_it() {
    use crate::cli_agent_run::SandboxMode;
    for mode in [SandboxMode::Auto, SandboxMode::Off, SandboxMode::Required] {
        assert!(prepare_launch(None, mode, false).unwrap().is_none());
    }
    for mode in [SandboxMode::Off, SandboxMode::Required] {
        assert!(prepare_launch(Some("wayland"), mode, true).is_err());
    }
    assert!(prepare_launch(Some("wayland"), SandboxMode::Auto, false).is_err());
}

#[test]
fn native_display_sockets_work_without_exposing_runtime_services() {
    if let Err(error) = crate::cli_agent_sandbox::probe(true) {
        eprintln!("skip: display namespace regression requires sandbox support: {error}");
        return;
    }
    for backend in ["wayland", "x11"] {
        // SAFETY: test-only child owns its mount namespace; the parent only waits.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            // Bound fixture sockets remain outside the subsequently nested sandbox.
            // Private /tmp keeps the real X11 socket directory completely untouched.
            crate::cli_sandbox_sys::private_tmp().unwrap();
            run_socket_fixture(backend);
        }
        let mut status = 0;
        // SAFETY: wait for the test-owned fixture child.
        assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
        assert!(libc::WIFEXITED(status), "{backend}");
        assert_eq!(libc::WEXITSTATUS(status), 0, "{backend}");
    }
}

fn run_socket_fixture(backend: &str) -> ! {
    let fixture = Path::new("/tmp/display-fixture");
    std::fs::create_dir(fixture).unwrap();
    std::fs::set_permissions(fixture, std::fs::Permissions::from_mode(0o700)).unwrap();
    let socket = if backend == "x11" {
        std::fs::create_dir("/tmp/.X11-unix").unwrap();
        PathBuf::from("/tmp/.X11-unix/X66")
    } else {
        fixture.join("wayland-7")
    };
    let listener = UnixListener::bind(&socket).unwrap();
    let mut hidden = Vec::new();
    let mut blocked = Vec::new();
    let mut guards = Vec::new();
    for name in ["kepr", "keyring"] {
        let dir = fixture.join(name);
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("service.sock");
        guards.push(UnixListener::bind(&path).unwrap());
        blocked.push(path);
        hidden.push(dir);
    }
    let bus = fixture.join("bus");
    guards.push(UnixListener::bind(&bus).unwrap());
    blocked.push(bus.clone());
    let auth = fixture.join("auth");
    std::fs::write(&auth, authorization(b"66").as_slice()).unwrap();
    std::fs::set_permissions(&auth, std::fs::Permissions::from_mode(0o600)).unwrap();
    let mut input = inputs(fixture, "wayland-7");
    input.x11 = Some(":66".into());
    input.authority = Some(auth);
    let display = Display::prepare(backend, input, &hidden, std::slice::from_ref(&bus)).unwrap();
    let mut env = vec![
        ("KEPR_TEST_DISPLAY_CLIENT".into(), backend.into()),
        (
            "KEPR_TEST_BLOCKED".into(),
            blocked
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(":"),
        ),
    ];
    display.environment(&mut env);
    let argv = [
        "/proc/self/exe",
        "--exact",
        "cli_agent_sandbox::display::tests::socket_client",
        "--ignored",
        "--nocapture",
    ]
    .map(str::to_owned);
    let mut plan = crate::cli_agent_sandbox::Plan::new(&argv, env, 0, true).unwrap();
    plan.hide.extend(hidden.iter().map(|p| cpath(p).unwrap()));
    plan.hide_files.push(cpath(&bus).unwrap());
    plan.display = Some(display);
    // SAFETY: the server is a test-owned child, bounded by alarm and reaped below.
    let server = unsafe { libc::fork() };
    assert!(server >= 0);
    if server == 0 {
        // SAFETY: bound the test server even if the client never connects.
        unsafe { libc::alarm(10) };
        let (mut stream, _) = listener.accept().unwrap();
        let mut request = [0; 4];
        stream.read_exact(&mut request).unwrap();
        assert_eq!(&request, b"read");
        stream.write_all(b"synthetic clipboard").unwrap();
        // SAFETY: exit the test-owned server without running inherited destructors.
        unsafe { libc::_exit(0) }
    }
    drop(listener);
    drop(guards);
    let code = crate::cli_agent_sandbox::run_status(plan);
    if code != 0 {
        // SAFETY: kill only the test-owned server on client failure.
        unsafe { libc::kill(server, libc::SIGKILL) };
    }
    let mut status = 0;
    // SAFETY: reap the test-owned server.
    unsafe { libc::waitpid(server, &mut status, 0) };
    let success = code == 0 && libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0;
    // SAFETY: exit only this test's namespace fixture process.
    unsafe { libc::_exit(if success { 0 } else { 1 }) }
}

#[test]
#[ignore = "executed only inside the display socket regression sandbox"]
fn socket_client() {
    let backend = std::env::var("KEPR_TEST_DISPLAY_CLIENT").unwrap();
    let runtime = PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR").unwrap());
    assert_ne!(runtime, Path::new("/tmp/display-fixture"));
    let entries: Vec<_> = std::fs::read_dir(&runtime)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    let target = if backend == "x11" {
        assert_eq!(std::env::var("DISPLAY").unwrap(), ":66");
        assert!(std::env::var_os("WAYLAND_DISPLAY").is_none());
        assert_eq!(entries, [std::ffi::OsString::from("Xauthority")]);
        let auth = PathBuf::from(std::env::var_os("XAUTHORITY").unwrap());
        assert_eq!(auth, runtime.join("Xauthority"));
        assert!(xauthority::load(&auth, "66").is_ok());
        assert_eq!(
            std::fs::read_dir("/tmp/.X11-unix")
                .unwrap()
                .map(|e| e.unwrap().file_name())
                .collect::<Vec<_>>(),
            [std::ffi::OsString::from("X66")]
        );
        PathBuf::from("/tmp/.X11-unix/X66")
    } else {
        assert!(std::env::var_os("DISPLAY").is_none());
        assert!(std::env::var_os("XAUTHORITY").is_none());
        assert_eq!(entries, [std::ffi::OsString::from("wayland-0")]);
        runtime.join(std::env::var("WAYLAND_DISPLAY").unwrap())
    };
    for path in std::env::var("KEPR_TEST_BLOCKED").unwrap().split(':') {
        assert!(
            UnixStream::connect(path).is_err(),
            "runtime service must remain blocked"
        );
    }
    let mut stream = UnixStream::connect(target).unwrap();
    stream.write_all(b"read").unwrap();
    let mut clipboard = String::new();
    stream.read_to_string(&mut clipboard).unwrap();
    assert_eq!(clipboard, "synthetic clipboard");
}
