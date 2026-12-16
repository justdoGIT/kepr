#![allow(unused_unsafe)]

// daemon.rs — kepr-daemon entry, accept loop, and request dispatcher.
//
// Root systemd service. Owns all encryption/decryption operations and audit
// logging. Per-connection: read peer uid via SO_PEERCRED, parse framed JSON,
// dispatch, emit framed JSON response. Connections are handled by a bounded
// worker pool so a flood can't spawn unbounded threads.

mod atomic_file;
mod audit;
mod audit_chain;
mod audit_chain_recovery;
mod audit_checkpoint;
mod audit_verify;
mod cred_meta;
mod crypto;
mod crypto_inproc;
mod daemon_audit;
mod daemon_aws;
mod daemon_cache;
mod daemon_client;
mod daemon_cloudflare;
mod daemon_credlock;
mod daemon_dispatch;
mod daemon_eco;
mod daemon_expiry;
mod daemon_extra;
mod daemon_gate;
mod daemon_gate_deadline;
mod daemon_gate_registry;
mod daemon_gate_service;
mod daemon_gatex;
mod daemon_handlers;
mod daemon_handlers_get;
mod daemon_handlers_list;
mod daemon_health;
mod daemon_history;
mod daemon_lock;
mod daemon_memlock;
mod daemon_peer;
mod daemon_platform;
mod daemon_policy;
mod daemon_polkit;
mod daemon_pool;
mod daemon_ratelimit;
mod daemon_records;
mod daemon_recordsx;
mod daemon_recovery;
mod daemon_seal;
mod daemon_session;
mod daemon_share;
mod daemon_share_seen;
mod daemon_sharing;
mod daemon_singleton;
mod daemon_sleepwatch;
mod daemon_socket;
mod daemon_ssh;
mod daemon_store;
mod daemon_syncx;
mod daemon_usage;
mod daemon_vault;
mod expiry;
mod fido2;
mod key_unlock;
mod master_key;
mod store;
mod version_state;

mod daemon_desktop;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::sync::OnceLock;

use crate::daemon_client::handle_client;
use crate::daemon_memlock::{disable_core_dumps, lock_memory};
use crate::daemon_pool::Pool;
use daemon_ratelimit::RateLimiter;
use daemon_socket::{
    effective_uid, set_socket_permissions, setup_socket_dir, tighten_umask_for_socket,
};

// Worker pool sizing. Connections are short-lived (1 req / 1 resp) but each
// may fork+exec the credential backend, so we want some slack over CPU count.
const POOL_WORKERS: usize = 16;
const POOL_QUEUE: usize = 64;

// Per-peer-uid rate limit. A peer that stays under ~10 ops/sec sees no
// impact; a peer that bursts past 30 outstanding requests is throttled
// per-token-deficit until the bucket refills. See daemon_ratelimit.
const RATE_LIMIT_CAPACITY: f64 = 30.0;
const RATE_LIMIT_REFILL_PER_SEC: f64 = 10.0;

static RATE_LIMITER: OnceLock<RateLimiter> = OnceLock::new();

fn rate_limiter() -> &'static RateLimiter {
    RATE_LIMITER.get_or_init(|| RateLimiter::new(RATE_LIMIT_CAPACITY, RATE_LIMIT_REFILL_PER_SEC))
}

fn user_mode() -> bool {
    std::env::var_os("KEPR_USER_MODE").is_some() || effective_uid() != 0
}

fn state_dir() -> std::path::PathBuf {
    let base = if user_mode() {
        std::env::var_os("XDG_STATE_HOME")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| {
                std::path::PathBuf::from(std::env::var_os("HOME").unwrap_or_default())
                    .join(".local/state")
            })
            .join("kepr")
    } else {
        std::path::PathBuf::from("/var/lib/kepr")
    };
    kepr_core::profile::nest(base)
}

fn master_key_path() -> std::path::PathBuf {
    state_dir().join("master.key")
}

fn protected_master_key_path() -> std::path::PathBuf {
    state_dir().join("master.key.argon2id")
}

fn version_state_path() -> std::path::PathBuf {
    state_dir().join("cred-versions.json")
}

fn audit_chain_path() -> std::path::PathBuf {
    state_dir().join("audit.log")
}

fn print_help() {
    println!(
        "kepr-daemon — Kepr credential-store daemon\n\nUSAGE:\n  kepr-daemon [user | --user]\n  kepr-daemon help\n\nThe daemon serves the Kepr client over its Unix socket. Credential commands\nsuch as `list` and `unlock` belong to `kepr`, not `kepr-daemon`."
    );
}

fn user_mode_requested(args: &[String]) -> bool {
    args.iter()
        .any(|arg| matches!(arg.as_str(), "user" | "--user"))
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args
        .iter()
        .any(|arg| matches!(arg.as_str(), "help" | "--help" | "-h"))
    {
        print_help();
        return;
    }

    lock_memory();
    disable_core_dumps();

    let user = user_mode_requested(&args) || effective_uid() != 0;
    if user {
        std::env::remove_var("KEPR_SYSTEM_MODE");
        std::env::set_var("KEPR_USER_MODE", "1");
    } else {
        std::env::remove_var("KEPR_USER_MODE");
        std::env::set_var("KEPR_SYSTEM_MODE", "1");
    }
    daemon_session::check_profile_or_exit();

    atomic_file::create_state_dir(&state_dir()).unwrap_or_else(|e| {
        eprintln!("[kepr-daemon] cannot create state directory: {e}");
        std::process::exit(1);
    });
    fs::set_permissions(state_dir(), std::fs::Permissions::from_mode(0o700)).unwrap_or_else(|e| {
        eprintln!("[kepr-daemon] cannot secure state directory: {e}");
        std::process::exit(1);
    });
    // Refuse to start a second instance against the same state
    // directory. See `daemon_singleton::acquire_singleton_lock` —
    // concurrent daemons corrupted the audit chain by racing on the
    // same `next_seq`.
    let _daemon_lock_guard = daemon_singleton::acquire_singleton_lock(&state_dir());
    let chain = audit_chain::AuditChain::open(audit_chain_path()).unwrap_or_else(|e| {
        eprintln!("[kepr-daemon] cannot open audit chain: {e}");
        std::process::exit(1);
    });
    audit::install_chain(std::sync::Arc::new(chain)).unwrap_or_else(|e| {
        eprintln!("[kepr-daemon] cannot install audit chain: {e}");
        std::process::exit(1);
    });
    if let Err(error) = daemon_gatex::decisions::reconcile(&state_dir()) {
        eprintln!("[kepr-daemon] cannot reconcile agent decisions: {error}");
        std::process::exit(1);
    }
    atomic_file::create_state_dir(&crate::store::store_dir()).unwrap_or_else(|e| {
        eprintln!("[kepr-daemon] cannot create credential directory: {e}");
        std::process::exit(1);
    });
    // 0700 in both modes: the daemon is the sole reader/writer of
    // ciphertext files (system mode runs as root; user mode runs as the
    // owning uid). Other kepr-group members reach their own credentials
    // only through the socket, never by listing this directory, so the
    // previous group-readable 0755 in system mode only ever leaked
    // credential names, per-uid policy flags, and value lengths (file
    // size) to every local user.
    fs::set_permissions(
        crate::store::store_dir(),
        std::fs::Permissions::from_mode(0o700),
    )
    .unwrap_or_else(|e| {
        eprintln!("[kepr-daemon] cannot secure credential directory: {e}");
        std::process::exit(1);
    });
    let versions = std::sync::Arc::new(
        version_state::VersionState::load(version_state_path()).unwrap_or_else(|e| {
            eprintln!("[kepr-daemon] cannot load version state: {e}");
            std::process::exit(1);
        }),
    );
    let versions_for_sweeper = std::sync::Arc::clone(&versions);
    daemon_seal::startup::start(user, versions);
    if user {
        daemon_session::unlock_wait::start();
    }

    daemon_expiry::spawn_sweeper(versions_for_sweeper);

    daemon_policy::init();

    let socket = kepr_core::protocol::socket_path();
    setup_socket_dir();
    let _ = fs::remove_file(&socket);
    tighten_umask_for_socket();
    let listener = UnixListener::bind(&socket).expect("cannot bind socket");
    set_socket_permissions();
    daemon_socket::private_umask_after_bind();
    if user {
        daemon_session::idle::spawn(effective_uid());
        daemon_sleepwatch::spawn(effective_uid());
    }

    let pool = Pool::new(POOL_WORKERS, POOL_QUEUE, handle_client);
    eprintln!(
        "[kepr-daemon] listening on {} (workers={POOL_WORKERS})",
        socket.display()
    );
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => pool.dispatch(stream),
            Err(e) => eprintln!("[kepr-daemon] accept error: {e}"),
        }
    }
}
