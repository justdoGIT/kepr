// Unix socket client to the kepr daemon.

use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::time::Instant;

use kepr_core::auth::{PeerAuthenticator, PlatformPeerAuthenticator};
use kepr_core::framing::{read_frame, write_frame};
use kepr_core::generate::ZeroString;
use kepr_core::protocol::{socket_path, Request, Response, MAX_MSG_BYTES};

fn user_uid() -> u32 {
    unsafe extern "C" {
        fn getuid() -> u32;
    }
    // SAFETY: getuid has no preconditions.
    unsafe { getuid() }
}

fn verify_peer(stream: &UnixStream, expected_uid: u32) -> Result<(), String> {
    let peer = PlatformPeerAuthenticator.authenticate(stream.as_raw_fd())?;
    if peer.uid != expected_uid {
        return Err("unexpected kepr daemon UID".into());
    }
    Ok(())
}

struct DaemonStream<'a> {
    stream: &'a UnixStream,
    until: Instant,
}

impl Read for DaemonStream<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream
            .set_read_timeout(Some(crate::time_left(self.until)?))?;
        self.stream.read(buf)
    }
}

impl Write for DaemonStream<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.stream
            .set_write_timeout(Some(crate::time_left(self.until)?))?;
        self.stream.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

pub fn send_request(req: &Request, until: Instant) -> Result<Response, String> {
    crate::time_left(until).map_err(|e| format!("request deadline: {e}"))?;
    let stream = UnixStream::connect(socket_path()).map_err(|e| format!("connect: {e}"))?;
    let expected_uid = if std::env::var_os("KEPR_SYSTEM_MODE").is_some() {
        0
    } else {
        user_uid()
    };
    verify_peer(&stream, expected_uid)?;

    let json = serde_json::to_vec(req).map_err(|e| format!("encode: {e}"))?;
    let mut peer = DaemonStream {
        stream: &stream,
        until,
    };
    write_frame(&mut peer, &json).map_err(|e| format!("send: {e}"))?;
    let buf = read_frame(&mut peer, MAX_MSG_BYTES).map_err(|e| format!("recv: {e}"))?;
    let json = ZeroString::from(String::from_utf8(buf).map_err(|_| "invalid daemon response")?);
    serde_json::from_slice(json.as_bytes()).map_err(|_| "invalid daemon response".into())
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod tests {
    use super::*;

    #[test]
    fn daemon_peer_must_have_the_expected_uid() {
        let (client, _peer) = UnixStream::pair().unwrap();
        let uid = user_uid();
        assert!(verify_peer(&client, uid).is_ok());
        assert!(verify_peer(&client, uid ^ 1).is_err());
    }

    #[test]
    fn daemon_frame_io_refuses_an_expired_deadline() {
        let (client, mut server) = UnixStream::pair().unwrap();
        write_frame(&mut server, b"buffered response").unwrap();
        let mut peer = DaemonStream {
            stream: &client,
            until: Instant::now(),
        };
        assert_eq!(
            write_frame(&mut peer, b"request").unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(
            read_frame(&mut peer, MAX_MSG_BYTES).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        peer.until = Instant::now() + std::time::Duration::from_secs(2);
        assert_eq!(
            read_frame(&mut peer, MAX_MSG_BYTES).unwrap().as_slice(),
            b"buffered response"
        );
    }
}
