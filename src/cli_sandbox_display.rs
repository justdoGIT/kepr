//! Explicit compatibility-only access to one host display, never its runtime tree.

use crate::cli_workspace::io::Dir;
use std::ffi::CString;
use std::fs::{File, Metadata};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

#[path = "cli_sandbox_xauthority.rs"]
mod xauthority;

const ERROR: &str = "display access refused: invalid, inaccessible or changed display endpoint";
const VARIABLES: &[&str] = &[
    "WAYLAND_DISPLAY",
    "WAYLAND_SOCKET",
    "DISPLAY",
    "XAUTHORITY",
    "XDG_RUNTIME_DIR",
    "XDG_SESSION_TYPE",
];

pub(crate) fn prepare_launch(
    backend: Option<&str>,
    mode: crate::cli_agent_run::SandboxMode,
    isolate_net: bool,
) -> Result<Option<Display>, String> {
    if backend.is_some() && (mode != crate::cli_agent_run::SandboxMode::Auto || !isolate_net) {
        return Err("--display requires sandboxed --compatibility with network isolation".into());
    }
    let display = backend.map(Display::from_env).transpose()?;
    if display.is_some() {
        crate::cli_ui::warn("host display access enabled: the agent can read/write the clipboard and may capture screens or control input; this is not a protected launch");
    }
    Ok(display)
}
pub(crate) struct Inputs {
    pub wayland: Option<String>,
    pub runtime: Option<String>,
    pub x11: Option<String>,
    pub authority: Option<PathBuf>,
    pub home: Option<PathBuf>,
}

struct Endpoint {
    path: PathBuf,
    source: File,
}

pub(crate) struct Display {
    endpoint: Endpoint,
    runtime: PathBuf,
    x11: Option<String>,
    authority: zeroize::Zeroizing<Vec<u8>>,
}

fn path(value: &Path) -> Result<(), String> {
    if !value.is_absolute()
        || value.parent().is_none()
        || value.components().any(|c| {
            !matches!(
                c,
                std::path::Component::RootDir | std::path::Component::Normal(_)
            )
        })
        || value.as_os_str().as_encoded_bytes().contains(&0)
    {
        return Err(ERROR.into());
    }
    Ok(())
}

fn cpath(value: &Path) -> Result<CString, String> {
    CString::new(value.as_os_str().as_encoded_bytes()).map_err(|_| ERROR.into())
}

pub(super) fn open(value: &Path, flags: i32) -> Result<File, String> {
    path(value)?;
    let parent = Dir::absolute(value.parent().ok_or(ERROR)?, false, true).map_err(|_| ERROR)?;
    let name = cpath(Path::new(value.file_name().ok_or(ERROR)?))?;
    // SAFETY: parent owns a directory descriptor and name is one terminated component.
    let fd = unsafe {
        libc::openat(
            parent.fd(),
            name.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(ERROR.into());
    }
    // SAFETY: openat returned a new owned descriptor.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn identity(m: &Metadata) -> (u64, u64, u32) {
    (m.dev(), m.ino(), m.mode())
}

impl Endpoint {
    fn pin(
        path: PathBuf,
        wayland: bool,
        hidden: &[PathBuf],
        files: &[PathBuf],
    ) -> Result<Self, String> {
        if hidden.iter().any(|h| path.starts_with(h)) || files.contains(&path) {
            return Err("display access cannot expose a hidden service".into());
        }
        let source = open(&path, libc::O_PATH)?;
        let m = source.metadata().map_err(|_| ERROR)?;
        // SAFETY: geteuid cannot fail.
        let uid = unsafe { libc::geteuid() };
        if m.mode() & libc::S_IFMT != libc::S_IFSOCK
            || (m.uid() != uid && (wayland || m.uid() != 0))
        {
            return Err(ERROR.into());
        }
        Ok(Self { path, source })
    }

    fn local(&self) -> Result<File, String> {
        // A descriptor from the old mount namespace cannot be bind-mounted in a
        // less privileged namespace. Reopen without links and verify the pinned inode.
        let local = open(&self.path, libc::O_PATH)?;
        if identity(&local.metadata().map_err(|_| ERROR)?)
            != identity(&self.source.metadata().map_err(|_| ERROR)?)
        {
            return Err(ERROR.into());
        }
        Ok(local)
    }
}

pub(super) fn x11(value: &str) -> Result<(String, PathBuf), String> {
    let value = value.strip_prefix("unix:").or_else(|| value.strip_prefix(':')).ok_or("--display x11 requires local DISPLAY=:N[.SCREEN] or unix:N[.SCREEN]; TCP displays are unsupported")?;
    let (number, screen) = value
        .split_once('.')
        .map_or((value, None), |(n, s)| (n, Some(s)));
    let decimal = |s: &str| {
        !s.is_empty()
            && s.len() <= 5
            && s.bytes().all(|b| b.is_ascii_digit())
            && s.parse::<u16>().is_ok()
    };
    if !decimal(number) || screen.is_some_and(|s| !decimal(s)) {
        return Err("--display x11 requires a valid local display number".into());
    }
    let number = number.parse::<u16>().map_err(|_| ERROR)?;
    let display = screen.map_or_else(|| format!(":{number}"), |s| format!(":{number}.{s}"));
    Ok((display, PathBuf::from(format!("/tmp/.X11-unix/X{number}"))))
}

impl Display {
    pub(crate) fn from_env(backend: &str) -> Result<Self, String> {
        if crate::cli_sandbox_bus::allowed() {
            return Err(
                "--display requires desktop keyring isolation; remove KEPR_SANDBOX_DBUS=allow"
                    .into(),
            );
        }
        Self::prepare(
            backend,
            Inputs {
                wayland: std::env::var("WAYLAND_DISPLAY").ok(),
                runtime: std::env::var("XDG_RUNTIME_DIR").ok(),
                x11: std::env::var("DISPLAY").ok(),
                authority: std::env::var_os("XAUTHORITY").map(PathBuf::from),
                home: std::env::var_os("HOME").map(PathBuf::from),
            },
            &crate::cli_sandbox_dirs::hide_dirs(),
            &crate::cli_sandbox_bus::hidden_files(),
        )
    }

    fn prepare(
        backend: &str,
        input: Inputs,
        hidden: &[PathBuf],
        files: &[PathBuf],
    ) -> Result<Self, String> {
        let (endpoint, x11, authority) = match backend {
            "wayland" => {
                let runtime = PathBuf::from(
                    input
                        .runtime
                        .ok_or("--display wayland needs XDG_RUNTIME_DIR")?,
                );
                path(&runtime)?;
                let dir = Dir::absolute(&runtime, false, true).map_err(|_| ERROR)?;
                let m = dir.metadata().map_err(|_| ERROR)?;
                // SAFETY: geteuid cannot fail.
                if m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o077 != 0 {
                    return Err("--display wayland requires an owner-only XDG_RUNTIME_DIR".into());
                }
                let value = input
                    .wayland
                    .ok_or("--display wayland needs WAYLAND_DISPLAY")?;
                let socket = Path::new(&value);
                let socket = if socket.is_absolute() {
                    socket.to_path_buf()
                } else {
                    runtime.join(socket)
                };
                path(&socket)?;
                let name = socket.file_name().and_then(|n| n.to_str()).ok_or(ERROR)?;
                if socket.parent() != Some(runtime.as_path())
                    || !name
                        .strip_prefix("wayland-")
                        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
                {
                    return Err("--display wayland requires a wayland-N socket directly inside XDG_RUNTIME_DIR (absolute paths are accepted)".into());
                }
                (
                    Endpoint::pin(socket, true, hidden, files)?,
                    None,
                    zeroize::Zeroizing::new(Vec::new()),
                )
            }
            "x11" => {
                let (display, socket) = x11(&input.x11.ok_or("--display x11 needs DISPLAY")?)?;
                let endpoint = Endpoint::pin(socket, false, hidden, files).map_err(|_| "--display x11 needs an accessible filesystem X11 socket; abstract-only and TCP displays are unsupported")?;
                let auth = input
                    .authority
                    .or_else(|| input.home.map(|h| h.join(".Xauthority")))
                    .ok_or("--display x11 needs XAUTHORITY or HOME/.Xauthority")?;
                if hidden.iter().any(|h| auth.starts_with(h)) || files.contains(&auth) {
                    return Err("display access cannot expose hidden authentication".into());
                }
                let number = display[1..].split('.').next().ok_or(ERROR)?;
                let authority = xauthority::load(&auth, number)?;
                (endpoint, Some(display), authority)
            }
            _ => return Err("--display needs wayland or x11".into()),
        };
        // mkdtemp atomically creates an owner-only mountpoint; the host directory
        // stays empty, and is removed by the launcher after the namespace exits.
        let mut template = b"/tmp/kepr-display-XXXXXX\0".to_vec();
        // SAFETY: mkdtemp receives a writable, NUL-terminated template.
        if unsafe { libc::mkdtemp(template.as_mut_ptr().cast()) }.is_null() {
            return Err("display runtime directory creation failed".into());
        }
        template.pop();
        use std::os::unix::ffi::OsStringExt;
        let runtime = PathBuf::from(std::ffi::OsString::from_vec(template));
        Ok(Self {
            endpoint,
            runtime,
            x11,
            authority,
        })
    }

    pub(crate) fn environment(&self, env: &mut Vec<(String, String)>) {
        env.retain(|(k, _)| !VARIABLES.contains(&k.as_str()));
        let runtime = self.runtime.to_string_lossy().into_owned();
        env.push(("XDG_RUNTIME_DIR".into(), runtime.clone()));
        if let Some(display) = &self.x11 {
            env.push(("DISPLAY".into(), display.clone()));
            env.push(("XAUTHORITY".into(), format!("{runtime}/Xauthority")));
            env.push(("XDG_SESSION_TYPE".into(), "x11".into()));
        } else {
            env.push(("WAYLAND_DISPLAY".into(), "wayland-0".into()));
            env.push(("XDG_SESSION_TYPE".into(), "wayland".into()));
        }
    }

    pub(crate) fn setup(&self) -> Result<(), String> {
        let source = self.endpoint.local()?;
        tmpfs(&self.runtime)?;
        let target = if self.x11.is_some() {
            // Replace the directory with an empty mount, then import only XN.
            // Network isolation prevents libX11's abstract-socket fallback.
            Dir::absolute(Path::new("/tmp/.X11-unix"), false, true).map_err(|_| ERROR)?;
            tmpfs(Path::new("/tmp/.X11-unix"))?;
            std::fs::write(self.runtime.join("Xauthority"), self.authority.as_slice())
                .map_err(|_| "display authorization staging failed")?;
            self.endpoint.path.clone()
        } else {
            self.runtime.join("wayland-0")
        };
        File::create(&target).map_err(|_| "display socket mountpoint creation failed")?;
        let source =
            CString::new(format!("/proc/self/fd/{}", source.as_raw_fd())).expect("numeric FD");
        mount(Some(&source), &target, None, libc::MS_BIND, None)?;
        let attrs = libc::mount_attr {
            attr_set: libc::MOUNT_ATTR_RDONLY
                | libc::MOUNT_ATTR_NOSUID
                | libc::MOUNT_ATTR_NODEV
                | libc::MOUNT_ATTR_NOEXEC,
            attr_clr: 0,
            propagation: 0,
            userns_fd: 0,
        };
        let target = cpath(&target)?;
        // SAFETY: target and attributes outlive the syscall; size matches its ABI.
        if unsafe {
            libc::syscall(
                libc::SYS_mount_setattr,
                libc::AT_FDCWD,
                target.as_ptr(),
                0u32,
                &attrs,
                std::mem::size_of::<libc::mount_attr>(),
            )
        } != 0
        {
            return Err("display socket mount restrictions failed".into());
        }
        Ok(())
    }
}

impl Drop for Display {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir(&self.runtime);
    }
}

fn mount(
    source: Option<&CString>,
    target: &Path,
    fs: Option<&CString>,
    flags: libc::c_ulong,
    data: Option<&CString>,
) -> Result<(), String> {
    let target = cpath(target)?;
    let ptr = |s: Option<&CString>| s.map_or(std::ptr::null(), |s| s.as_ptr());
    // SAFETY: all optional strings and the target outlive mount.
    if unsafe {
        libc::mount(
            ptr(source),
            target.as_ptr(),
            ptr(fs),
            flags,
            ptr(data).cast(),
        )
    } != 0
    {
        return Err(format!(
            "display mount failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

fn tmpfs(target: &Path) -> Result<(), String> {
    mount(
        Some(&c"kepr-display".to_owned()),
        target,
        Some(&c"tmpfs".to_owned()),
        libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
        Some(&c"size=64k,mode=0700".to_owned()),
    )
}

#[cfg(test)]
#[path = "cli_sandbox_display_tests.rs"]
mod tests;
