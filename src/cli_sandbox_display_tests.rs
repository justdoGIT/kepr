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

#[cfg(test)]
#[path = "cli_sandbox_display_native_tests.rs"]
mod native;
