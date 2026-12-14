// cli_sandbox_display_mount.rs — the mounts that expose one display endpoint
// inside the sandbox mount namespace.

use super::cpath;
use std::ffi::CString;
use std::path::Path;

pub(super) fn mount(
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

pub(super) fn tmpfs(target: &Path) -> Result<(), String> {
    mount(
        Some(&c"kepr-display".to_owned()),
        target,
        Some(&c"tmpfs".to_owned()),
        libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
        Some(&c"size=64k,mode=0700".to_owned()),
    )
}
