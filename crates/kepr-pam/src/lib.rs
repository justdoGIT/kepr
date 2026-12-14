//! `pam_kepr.so` — unlock the kepr store with the login password.
//!
//! Add to the session stack (after the module that checks the password):
//!
//! ```text
//! auth     optional  pam_kepr.so
//! session  optional  pam_kepr.so
//! ```
//!
//! `auth` only remembers the password the authentication stack collected
//! (`PAM_AUTHTOK`), in memory, until the session opens. `session` then runs
//! `kepr pam-unlock` as the user, detached, and gives it the password on
//! stdin. Every hook returns `PAM_IGNORE`. Kepr leaves root and unknown
//! users alone and launches only through paths controlled by root. The
//! module allows up to 10 seconds for the initial helper's stdin, reply,
//! and exit after launch. Login unlock requires the store passphrase to
//! match the login password.
//!
//! Options: `kepr=/abs/path` (default `/usr/bin/kepr`, then
//! `/usr/local/bin/kepr`), `debug` (syslog the steps, never the password).

pub mod logic;

#[cfg(not(test))]
mod ffi;
mod spawn;
