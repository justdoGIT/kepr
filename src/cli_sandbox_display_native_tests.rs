use super::*;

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
