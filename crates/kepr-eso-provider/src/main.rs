use std::env;
use std::io::{self, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use kepr_core::generate::ZeroString;

mod client;
mod http;
mod server;

const WORKERS: usize = 8;

fn time_left(until: Instant) -> io::Result<Duration> {
    let left = until.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(io::ErrorKind::TimedOut.into());
    }
    Ok(left)
}

fn validate_listener(
    address: SocketAddr,
    has_token: bool,
    allow_unauthenticated_loopback: bool,
) -> Result<(), &'static str> {
    if has_token {
        return Ok(());
    }
    if !address.ip().is_loopback() {
        return Err("KEPR_ESO_AUTH_TOKEN is required when listening outside loopback");
    }
    if !allow_unauthenticated_loopback {
        return Err(
            "set KEPR_ESO_AUTH_TOKEN (any local user can reach a loopback port). \
             KEPR_ESO_INSECURE_NO_AUTH=1 overrides on single-user hosts",
        );
    }
    Ok(())
}

// Keep the lock only while receiving. If it is poisoned, all workers retire
// and the listener observes a disconnected channel on its next dispatch.
fn next_connection(queue: &Mutex<mpsc::Receiver<TcpStream>>) -> Option<TcpStream> {
    queue.lock().ok()?.recv().ok()
}

fn main() {
    let listen = env::var("KEPR_ESO_LISTEN").unwrap_or_else(|_| "127.0.0.1:8080".into());
    let auth_token = Arc::new(
        env::var("KEPR_ESO_AUTH_TOKEN")
            .ok()
            .filter(|token| !token.trim().is_empty())
            .map(ZeroString::from),
    );
    let (listener, address) = match TcpListener::bind(&listen)
        .and_then(|listener| listener.local_addr().map(|address| (listener, address)))
    {
        Ok(bound) => bound,
        Err(e) => {
            eprintln!("kepr-eso-provider: cannot bind {listen}: {e}");
            std::process::exit(1);
        }
    };
    if let Err(e) = validate_listener(
        address,
        auth_token.is_some(),
        env::var("KEPR_ESO_INSECURE_NO_AUTH").as_deref() == Ok("1"),
    ) {
        eprintln!("kepr-eso-provider: {e}");
        std::process::exit(1);
    }
    let (tx, rx) = mpsc::sync_channel::<TcpStream>(WORKERS * 2);
    let rx = Arc::new(Mutex::new(rx));
    for _ in 0..WORKERS {
        let rx = Arc::clone(&rx);
        let token = Arc::clone(&auth_token);
        thread::spawn(move || {
            while let Some(stream) = next_connection(&rx) {
                server::handle_connection(stream, token.as_deref());
            }
        });
    }
    drop(rx); // Only workers should keep the queue connected.
    eprintln!("kepr-eso-provider: listening on {address} with {WORKERS} workers");
    for stream in listener.incoming() {
        match stream {
            Ok(s) => match tx.try_send(s) {
                Ok(()) => {}
                Err(mpsc::TrySendError::Full(mut s)) => {
                    // An overloaded listener must keep accepting even if the peer cannot read.
                    if s.set_nonblocking(true).is_ok() {
                        let _ = s.write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n");
                    }
                }
                Err(mpsc::TrySendError::Disconnected(_)) => {
                    eprintln!("kepr-eso-provider: worker queue closed");
                    std::process::exit(1);
                }
            },
            Err(e) => {
                eprintln!("kepr-eso-provider: accept error: {e}");
                thread::sleep(Duration::from_millis(100));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn poisoned_queue_closes_without_serving_pending_requests() {
        let (tx, rx) = mpsc::sync_channel(1);
        let queue = Mutex::new(rx);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let _client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        tx.try_send(listener.accept().unwrap().0).unwrap();
        let interrupted = std::panic::catch_unwind(|| {
            let _guard = queue.lock().unwrap();
            panic!("interrupted receiver");
        });
        assert!(interrupted.is_err());
        assert!(next_connection(&queue).is_none());
        let pending = queue.into_inner().unwrap_err().into_inner();
        let stream = pending.try_recv().unwrap();
        drop(pending);
        assert!(matches!(
            tx.try_send(stream),
            Err(mpsc::TrySendError::Disconnected(_))
        ));
    }

    #[test]
    fn unauthenticated_listener_requires_actual_loopback_and_opt_in() {
        for address in ["127.0.0.1:0", "[::1]:0"] {
            let address = address.parse().unwrap();
            assert!(validate_listener(address, false, true).is_ok());
            assert!(validate_listener(address, false, false).is_err());
        }
        for address in ["0.0.0.0:0", "[::]:0", "192.0.2.1:0"] {
            let address = address.parse().unwrap();
            assert!(validate_listener(address, false, true).is_err());
            assert!(validate_listener(address, true, false).is_ok());
        }
    }
}
