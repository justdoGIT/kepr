//! One file descriptor over a Unix socket (SCM_RIGHTS). Shared by the
//! agent sandbox's connection relay, the system daemon handing a session
//! channel to the gate service, and that service receiving it.

use std::os::unix::io::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;

#[repr(C)]
struct Control<const N: usize> {
    align: [libc::cmsghdr; 0],
    bytes: [u8; N],
}

impl<const N: usize> Control<N> {
    fn new() -> Self {
        Self {
            align: [],
            bytes: [0; N],
        }
    }
}

fn os_err(what: &str) -> String {
    format!("{what}: {}", std::io::Error::last_os_error())
}

/// Send one fd over a Unix socket (SCM_RIGHTS).
pub fn send_fd(sock: &UnixStream, fd: RawFd) -> Result<(), String> {
    send_rights::<64>(sock, &[fd])
}

fn send_rights<const N: usize>(sock: &UnixStream, fds: &[RawFd]) -> Result<(), String> {
    let mut byte = [0u8; 1];
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr() as *mut _,
        iov_len: 1,
    };
    let mut control = Control::<N>::new();
    let bytes = std::mem::size_of_val(fds) as u32;
    // SAFETY: the aligned buffer is checked against CMSG_SPACE before writing.
    unsafe {
        let needed = libc::CMSG_SPACE(bytes) as usize;
        assert!(needed <= N);
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.bytes.as_mut_ptr().cast();
        msg.msg_controllen = needed as _;
        let header = libc::CMSG_FIRSTHDR(&msg);
        (*header).cmsg_level = libc::SOL_SOCKET;
        (*header).cmsg_type = libc::SCM_RIGHTS;
        (*header).cmsg_len = libc::CMSG_LEN(bytes) as _;
        std::ptr::copy_nonoverlapping(fds.as_ptr(), libc::CMSG_DATA(header).cast(), fds.len());
        if libc::sendmsg(sock.as_raw_fd(), &msg, libc::MSG_NOSIGNAL) < 0 {
            return Err(os_err("sendmsg"));
        }
    }
    Ok(())
}

/// Receive one fd sent with `send_fd`. `Ok(None)` on EOF.
pub fn recv_fd(sock: &UnixStream) -> Result<Option<RawFd>, String> {
    let mut byte = [0u8; 1];
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr() as *mut _,
        iov_len: 1,
    };
    let mut control = Control::<64>::new();
    // SAFETY: recvmsg writes kernel-validated messages into the aligned buffer
    // and installs each delivered SCM_RIGHTS descriptor with close-on-exec.
    unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.bytes.as_mut_ptr().cast();
        msg.msg_controllen = control.bytes.len() as _;
        let n = libc::recvmsg(sock.as_raw_fd(), &mut msg, libc::MSG_CMSG_CLOEXEC);
        if n == 0 {
            return Ok(None);
        }
        if n < 0 {
            return Err(os_err("recvmsg"));
        }

        let mut fd = None;
        let mut surplus = false;
        let mut header = libc::CMSG_FIRSTHDR(&msg);
        while !header.is_null() {
            if (*header).cmsg_level == libc::SOL_SOCKET && (*header).cmsg_type == libc::SCM_RIGHTS {
                let bytes = ((*header).cmsg_len - libc::CMSG_LEN(0) as usize) as usize;
                let data = libc::CMSG_DATA(header).cast::<RawFd>();
                for index in 0..bytes / std::mem::size_of::<RawFd>() {
                    // The kernel closes rights outside the buffer. Own every
                    // delivered descriptor so rejected messages close theirs too.
                    let received = OwnedFd::from_raw_fd(data.add(index).read());
                    surplus |= fd.replace(received).is_some();
                }
            }
            header = libc::CMSG_NXTHDR(&msg, header);
        }
        if surplus || msg.msg_flags & libc::MSG_CTRUNC != 0 {
            return Err("recvmsg: expected one complete fd".into());
        }
        fd.map(IntoRawFd::into_raw_fd)
            .map(Some)
            .ok_or_else(|| "recvmsg: no fd".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::time::Duration;

    #[test]
    fn rejected_surplus_and_truncated_rights_close_every_fd() {
        for count in [2, 24] {
            let (sender, receiver) = UnixStream::pair().unwrap();
            let (mut probe, peer) = UnixStream::pair().unwrap();
            probe
                .set_read_timeout(Some(Duration::from_secs(1)))
                .unwrap();
            send_rights::<256>(&sender, &vec![peer.as_raw_fd(); count]).unwrap();
            drop(peer);
            assert!(recv_fd(&receiver).is_err());
            assert_eq!(probe.read(&mut [0]).unwrap(), 0);
        }
    }

    #[test]
    fn fd_passing_round_trip() {
        let (a, b) = UnixStream::pair().unwrap();
        let (mut x, y) = UnixStream::pair().unwrap();
        send_fd(&a, y.as_raw_fd()).unwrap();
        drop(y);
        let fd = recv_fd(&b).unwrap().unwrap();
        // SAFETY: recv_fd just handed us ownership of this fd.
        let mut received = unsafe { UnixStream::from_raw_fd(fd) };
        x.write_all(b"hi").unwrap();
        let mut buf = [0u8; 2];
        received.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"hi");
        drop(a);
        assert_eq!(recv_fd(&b).unwrap(), None);
    }
}
