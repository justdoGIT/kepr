//! Running the helper as the logging-in user: the user lookup, the
//! stdin that cannot raise SIGPIPE in the host, and the bounded wait.

use std::ffi::c_int;
#[cfg(not(test))]
use std::ffi::{c_char, CStr, CString};
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

#[cfg(not(test))]
use crate::logic;
use crate::logic::Secret;

/// Time allowed for the initial helper, including its stdin and any reply.
const HELPER_WAIT: Duration = Duration::from_secs(10);
const MAX_REPLY: usize = 1024;

#[cfg(not(test))]
pub struct User {
    pub uid: u32,
    pub gid: u32,
    pub home: String,
    pub name: CString,
}

#[cfg(not(test))]
pub fn lookup(name: CString) -> Option<User> {
    let mut buf = vec![0 as c_char; 16 * 1024];
    // SAFETY: an all-zero passwd is a valid value of this plain C struct.
    let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
    let mut out: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: getpwnam_r fills `pw` and `buf` (valid for their sizes) and sets `out`.
    let rc = unsafe {
        libc::getpwnam_r(
            name.as_ptr(),
            &mut pw,
            buf.as_mut_ptr(),
            buf.len(),
            &mut out,
        )
    };
    if rc != 0 || out.is_null() || pw.pw_dir.is_null() {
        return None;
    }
    // SAFETY: pw_dir is a NUL-terminated string inside `buf`.
    let home = unsafe { CStr::from_ptr(pw.pw_dir) }
        .to_string_lossy()
        .into_owned();
    Some(User {
        uid: pw.pw_uid,
        gid: pw.pw_gid,
        home,
        name,
    })
}

#[cfg(not(test))]
fn groups(u: &User) -> io::Result<Vec<libc::gid_t>> {
    let mut n = 64;
    let mut groups = vec![0; n as usize];
    // SAFETY: each call receives a buffer with room for `n` group IDs.
    let count = unsafe { libc::getgrouplist(u.name.as_ptr(), u.gid, groups.as_mut_ptr(), &mut n) };
    let count = if count < 0 && n > groups.len() as c_int {
        groups.resize(n as usize, 0);
        // SAFETY: the resized buffer now holds the requested `n` group IDs.
        unsafe { libc::getgrouplist(u.name.as_ptr(), u.gid, groups.as_mut_ptr(), &mut n) }
    } else {
        count
    };
    if count < 0 {
        return Err(io::Error::other(
            "could not determine the PAM user's supplementary groups",
        ));
    }
    groups.truncate(count as usize);
    Ok(groups)
}

/// A stdin for the helper that cannot raise SIGPIPE in this process (the
/// host's, not ours, if the helper exits before reading): a socket pair,
/// written with MSG_NOSIGNAL. Returns (the helper's end, our end).
fn stdin_pair() -> std::io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0 as c_int; 2];
    // SAFETY: socketpair fills two descriptors.
    let rc = unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
            0,
            fds.as_mut_ptr(),
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: both descriptors are new and owned by nobody else.
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

fn wait_interval(until: Instant) -> io::Result<()> {
    let remaining = until.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "kepr PAM helper timed out",
        ));
    }
    std::thread::sleep(remaining.min(Duration::from_millis(10)));
    Ok(())
}

fn send_all(fd: &OwnedFd, mut data: &[u8], until: Instant) -> io::Result<()> {
    while !data.is_empty() {
        // SAFETY: `data` is valid for its length. A closed peer produces an error,
        // and a full socket returns immediately so we can observe the deadline.
        let n = unsafe {
            libc::send(
                fd.as_raw_fd(),
                data.as_ptr().cast(),
                data.len(),
                libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT,
            )
        };
        if n <= 0 {
            if n == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            let e = io::Error::last_os_error();
            if matches!(
                e.kind(),
                io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
            ) {
                wait_interval(until)?;
                continue;
            }
            return Err(e);
        }
        data = &data[n as usize..];
    }
    Ok(())
}

fn wait_for_helper(
    child: &mut Child,
    mut stdout: Option<File>,
    until: Instant,
) -> io::Result<Vec<u8>> {
    if let Some(out) = &stdout {
        let fd = out.as_raw_fd();
        // SAFETY: both operations affect only this owned read descriptor.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    let mut buf = [0; MAX_REPLY + 1];
    let mut len = 0;
    loop {
        let status = child.try_wait()?;
        if let Some(out) = &mut stdout {
            loop {
                match out.read(&mut buf[len..]) {
                    Ok(0) => break,
                    Ok(n) => {
                        len += n;
                        if len > MAX_REPLY {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "kepr PAM reply too long",
                            ));
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => wait_interval(until)?,
                    Err(e) => return Err(e),
                }
            }
        }
        if let Some(status) = status {
            return if status.success() {
                Ok(buf[..len].to_vec())
            } else {
                Err(io::Error::other(format!(
                    "kepr PAM helper exited with {status}"
                )))
            };
        }
        wait_interval(until)?;
    }
}

fn communicate(
    mut child: Child,
    stdin: OwnedFd,
    input: Secret,
    until: Instant,
) -> io::Result<Vec<u8>> {
    let sent = send_all(&stdin, input.as_bytes(), until);
    drop(input);
    drop(stdin); // EOF for the helper, even after a write error.
    let stdout = child.stdout.take().map(OwnedFd::from).map(File::from);
    let result = sent.and_then(|()| wait_for_helper(&mut child, stdout, until));
    if result.is_err() && matches!(child.try_wait(), Ok(None)) && child.kill().is_ok() {
        let _ = child.wait();
    }
    result
}

/// Mark inherited descriptors close-on-exec in the child. The fallback uses
/// raw syscalls and a stack buffer, so it can also run between fork and exec.
fn seal_descriptors() -> io::Result<()> {
    // SAFETY: the syscall changes only the current process's descriptor flags.
    if unsafe {
        libc::syscall(
            libc::SYS_close_range,
            3u32,
            u32::MAX,
            libc::CLOSE_RANGE_CLOEXEC,
        )
    } == 0
    {
        return Ok(());
    }
    seal_descriptors_from_proc()
}

fn seal_descriptors_from_proc() -> io::Result<()> {
    // SAFETY: `open` receives a fixed C string and flags that require no mode.
    let dir = unsafe {
        libc::open(
            c"/proc/self/fd".as_ptr(),
            libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if dir < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the returned descriptor belongs exclusively to this function.
    let dir = unsafe { OwnedFd::from_raw_fd(dir) };
    let mut buf = [0u8; 4096];
    loop {
        // SAFETY: getdents64 writes at most the size of `buf`.
        let n = unsafe {
            libc::syscall(
                libc::SYS_getdents64,
                dir.as_raw_fd(),
                buf.as_mut_ptr(),
                buf.len(),
            )
        };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        if n == 0 {
            return Ok(());
        }
        let mut entries = &buf[..n as usize];
        while !entries.is_empty() {
            // Linux dirent64 has two 8-byte fields, the record length, then type and name.
            let Some(&[length_lo, length_hi]) = entries.get(16..18) else {
                return Err(io::Error::from_raw_os_error(libc::EIO));
            };
            let len = usize::from(u16::from_ne_bytes([length_lo, length_hi]));
            let Some(name) = entries.get(19..len) else {
                return Err(io::Error::from_raw_os_error(libc::EIO));
            };
            let end = name.iter().position(|&b| b == 0).unwrap_or(name.len());
            if let Some(fd) = std::str::from_utf8(&name[..end])
                .ok()
                .and_then(|name| name.parse::<c_int>().ok())
                .filter(|&fd| fd >= 3)
            {
                // SAFETY: these are live descriptors in the current, single-threaded child.
                if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            entries = &entries[len..];
        }
    }
}

/// Send the password to a helper running as `u` and reap its initial process.
/// The normal unlock helper detaches after reading stdin.
#[cfg(not(test))]
pub fn run_helper(
    u: &User,
    kepr: &std::path::Path,
    args: &[&str],
    input: Secret,
    capture: bool,
) -> io::Result<Vec<u8>> {
    let gids = groups(u)?;
    let (uid, gid) = (u.uid, u.gid);
    let (theirs, ours) = stdin_pair()?;
    let mut cmd = Command::new(kepr);
    cmd.args(args)
        .env_clear()
        .envs(logic::helper_env(uid, &u.home))
        .current_dir("/")
        .stdin(Stdio::from(theirs))
        .stdout(if capture {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stderr(Stdio::null());
    // SAFETY: only async-signal-safe syscalls run between fork and exec.
    unsafe {
        cmd.pre_exec(move || {
            // The host may have descriptors with access the login user lacks.
            // CLOEXEC keeps Command's spawn error pipe available until exec.
            seal_descriptors()?;
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1usize, 0usize, 0usize, 0usize) != 0
                || libc::setgroups(gids.len(), gids.as_ptr()) != 0
                || libc::setgid(gid) != 0
                || libc::setuid(uid) != 0
            {
                return Err(io::Error::last_os_error());
            }
            if libc::setuid(0) == 0 {
                return Err(io::Error::from_raw_os_error(libc::EPERM));
            }
            Ok(())
        });
    }
    let child = cmd.spawn()?;
    drop(cmd); // the helper's end of the socket is closed here
    communicate(child, ours, input, Instant::now() + HELPER_WAIT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_inherited_descriptor_is_closed_on_exec() {
        for seal in [seal_descriptors, seal_descriptors_from_proc] {
            let (socket, _) = stdin_pair().unwrap();
            // SAFETY: fcntl allocates a distinct descriptor with CLOEXEC set.
            let fd = unsafe { libc::fcntl(socket.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 100) };
            assert!(fd >= 100, "{}", io::Error::last_os_error());
            // SAFETY: fcntl returned a new owned descriptor.
            let fd = unsafe { OwnedFd::from_raw_fd(fd) };
            let mut cmd = Command::new("/bin/sh");
            cmd.args(["-c", "test ! -e \"$1\"", "sh"])
                .arg(format!("/proc/self/fd/{}", fd.as_raw_fd()));
            // SAFETY: only the child changes its descriptor flags.
            unsafe {
                cmd.pre_exec(move || {
                    if libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, 0) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    seal()
                });
            }
            assert!(cmd.status().unwrap().success());
        }
    }

    #[test]
    fn a_full_stdin_socket_obeys_the_deadline() {
        let (_reader, writer) = stdin_pair().unwrap();
        let block = [0; 4096];
        // SAFETY: fill the private socket with synthetic bytes without blocking.
        loop {
            let n = unsafe {
                libc::send(
                    writer.as_raw_fd(),
                    block.as_ptr().cast(),
                    block.len(),
                    libc::MSG_DONTWAIT,
                )
            };
            if n < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                assert_eq!(e.kind(), io::ErrorKind::WouldBlock);
                break;
            }
        }
        let err = send_all(&writer, b"synthetic", Instant::now()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn closed_helper_stdin_reports_a_write_error() {
        let (reader, writer) = stdin_pair().unwrap();
        drop(reader);
        let err = send_all(&writer, b"synthetic", Instant::now() + HELPER_WAIT).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }

    #[test]
    fn an_exited_helper_reply_does_not_need_stdout_eof() {
        let (reader, writer) = stdin_pair().unwrap();
        let mut child = Command::new("/bin/sh")
            .args(["-c", "printf '0 fixture\\n'"])
            .stdout(Stdio::from(writer.try_clone().unwrap()))
            .spawn()
            .unwrap();
        let out = wait_for_helper(
            &mut child,
            Some(File::from(reader)),
            Instant::now() + HELPER_WAIT,
        )
        .unwrap();
        assert_eq!(out, b"0 fixture\n");
        drop(writer);
    }

    #[test]
    fn an_overlong_reply_is_rejected() {
        let (stdin, writer) = stdin_pair().unwrap();
        let child = Command::new("/bin/sh")
            .args(["-c", "printf '%01025d\\n' 0"])
            .stdin(Stdio::from(stdin))
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let err = communicate(
            child,
            writer,
            Secret::new(b""),
            Instant::now() + HELPER_WAIT,
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn a_nonzero_exit_discards_the_reply() {
        let (stdin, writer) = stdin_pair().unwrap();
        let child = Command::new("/bin/sh")
            .args(["-c", "printf '0 fixture\\n'; exit 1"])
            .stdin(Stdio::from(stdin))
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let err = communicate(
            child,
            writer,
            Secret::new(b""),
            Instant::now() + HELPER_WAIT,
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Other);
    }

    #[test]
    fn a_helper_without_a_reply_is_bounded_and_reaped() {
        let (stdin, writer) = stdin_pair().unwrap();
        let child = Command::new("/bin/sleep")
            .arg("30")
            .stdin(Stdio::from(stdin))
            .spawn()
            .unwrap();
        let pid = child.id() as libc::pid_t;
        let err = communicate(
            child,
            writer,
            Secret::new(b""),
            Instant::now() + Duration::from_millis(25),
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        // SAFETY: WNOHANG tests only whether our specific child remains waitable.
        assert_eq!(
            unsafe { libc::waitpid(pid, std::ptr::null_mut(), libc::WNOHANG) },
            -1
        );
        assert_eq!(
            io::Error::last_os_error().raw_os_error(),
            Some(libc::ECHILD)
        );
    }
}
