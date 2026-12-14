//! The decisions the PAM entry points make, without any PAM call, so they
//! test on their own.

use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

pub const DEFAULT_KEPR: &[&str] = &["/usr/bin/kepr", "/usr/local/bin/kepr"];

// Flags (Linux-PAM's values).
pub const PAM_SILENT: i32 = 0x8000;
const PAM_ESTABLISH_CRED: i32 = 0x2;
pub const PAM_DELETE_CRED: i32 = 0x4;
const PAM_REINITIALIZE_CRED: i32 = 0x8;
const PAM_REFRESH_CRED: i32 = 0x10;
const PAM_PRELIM_CHECK: i32 = 0x4000;
const PAM_UPDATE_AUTHTOK: i32 = 0x2000;

/// Answer codes of `kepr pam-passwd` / `pam-unlock --hint` (the first word
/// of their stdout line; src/cli_session/pam_helper.rs).
pub const REPLY_DONE: u32 = 0;
pub const REPLY_OFF: u32 = 10;
pub const REPLY_NOT_RUNNING: u32 = 11;

/// The CLI accepts up to 1024 bytes per PAM token.
pub const MAX_PASSWORD: usize = 1024;

/// Where, besides the session, the password is handed over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Early {
    /// Only when the session opens.
    No,
    /// Also when the application establishes or refreshes credentials,
    /// which it does only after a successful authentication (screen
    /// lockers that call `pam_setcred`).
    Setcred,
    /// Also straight from the authentication hook. For lockers that call
    /// nothing else; the stack must not reach this module after a failed
    /// password (Debian's `common-auth` layout, or `requisite`).
    Auth,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Opts {
    /// Candidate `kepr` paths, in order.
    pub kepr: Vec<PathBuf>,
    pub debug: bool,
    pub early: Early,
    /// Say why kepr stays locked when a login had no password.
    pub hint: bool,
}

/// Module arguments from the PAM config line. An unknown or relative
/// `kepr=` is dropped (the default stands), never guessed at.
pub fn parse_opts(args: &[String]) -> Opts {
    let mut o = Opts {
        kepr: Vec::new(),
        debug: false,
        early: Early::No,
        hint: false,
    };
    for a in args {
        match a.split_once('=') {
            Some(("kepr", p)) if Path::new(p).is_absolute() => o.kepr = vec![p.into()],
            Some(("unlock", "auth")) => o.early = Early::Auth,
            None if a == "unlock" && o.early == Early::No => o.early = Early::Setcred,
            None if a == "debug" => o.debug = true,
            None if a == "hint" => o.hint = true,
            _ => {}
        }
    }
    if o.kepr.is_empty() {
        o.kepr = DEFAULT_KEPR.iter().map(PathBuf::from).collect();
    }
    o
}

/// Check every component before following a symlink. A root-owned sticky
/// directory may contain a root-owned subdirectory (for example, under /tmp),
/// but writable parents can admit hard links to existing files.
fn trusted_path(path: &Path) -> Option<PathBuf> {
    if !path.is_absolute() {
        return None;
    }
    let mut pending = path.to_path_buf();
    // Linux limits resolution to 40 symlinks.
    'resolve: for _ in 0..=40 {
        let mut checked = PathBuf::new();
        let mut writable_parent = false;
        let mut components = pending.components().peekable();
        while let Some(component) = components.next() {
            let last = components.peek().is_none();
            if component == Component::ParentDir {
                if last {
                    return None;
                }
                if checked.pop() {
                    writable_parent = checked.symlink_metadata().ok()?.mode() & 0o022 != 0;
                }
                continue;
            }
            checked.push(component.as_os_str());
            let meta = checked.symlink_metadata().ok()?;
            if meta.uid() != 0 || (writable_parent && !meta.is_dir()) {
                return None;
            }
            if meta.file_type().is_symlink() {
                let target = checked.read_link().ok()?;
                checked.pop();
                checked.push(target);
                checked.extend(components.map(|part| part.as_os_str()));
                pending = checked;
                continue 'resolve;
            }
            let mode = meta.mode();
            let trusted = if last {
                meta.is_file() && mode & 0o022 == 0 && mode & 0o111 != 0
            } else {
                meta.is_dir() && (mode & 0o022 == 0 || mode & 0o1000 != 0)
            };
            if !trusted {
                return None;
            }
            writable_parent = mode & 0o022 != 0;
        }
        return Some(checked);
    }
    None
}

/// Return the checked path itself so execution does not resolve the original alias again.
pub fn pick_kepr(candidates: &[PathBuf]) -> Option<PathBuf> {
    candidates.iter().find_map(|p| trusted_path(p))
}

/// The environment the helper gets: nothing inherited from the login.
pub fn helper_env(uid: u32, home: &str) -> Vec<(String, String)> {
    vec![
        ("HOME".into(), home.into()),
        ("PATH".into(), "/usr/bin:/bin".into()),
        ("XDG_RUNTIME_DIR".into(), format!("/run/user/{uid}")),
        ("KEPR_PAM_WAIT".into(), "20".into()),
    ]
}

/// Does PAM data for this login mean anything to us? Root is left alone.
pub fn applies_to(uid: u32) -> bool {
    uid != 0
}

/// Is this `pam_setcred` call one that follows a successful login?
pub fn credentials_established(flags: i32) -> bool {
    flags & PAM_DELETE_CRED == 0
        && flags & (PAM_ESTABLISH_CRED | PAM_REINITIALIZE_CRED | PAM_REFRESH_CRED) != 0
}

/// `pam_chauthtok`: the preliminary check changes nothing; the update does.
pub fn is_update(flags: i32) -> bool {
    flags & PAM_UPDATE_AUTHTOK != 0 && flags & PAM_PRELIM_CHECK == 0
}

/// A password that wipes itself when dropped.
pub struct Secret(Vec<u8>);

impl Secret {
    pub fn new(bytes: &[u8]) -> Self {
        Secret(bytes.to_vec())
    }

    fn single(bytes: &[u8]) -> Self {
        let mut v = Vec::with_capacity(bytes.len() + 1);
        v.extend_from_slice(bytes);
        v.push(0);
        Secret(v)
    }

    /// `a NUL b NUL`: what the helpers read for two passwords.
    pub fn pair(a: &[u8], b: &[u8]) -> Self {
        let mut v = Vec::with_capacity(a.len() + b.len() + 2);
        v.extend_from_slice(a);
        v.push(0);
        v.extend_from_slice(b);
        v.push(0);
        Secret(v)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Zero `buf` in a way the optimiser may not remove.
pub fn wipe(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: a volatile write to a byte we own, so the wipe is not optimised out.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        wipe(&mut self.0);
        self.0.clear();
    }
}

/// What one login remembers between the PAM calls: the user the
/// authentication was for and their password, optionally the new password
/// they set during the same login.
pub struct Stash {
    user: Vec<u8>,
    input: Option<Secret>,
}

impl Stash {
    pub fn new(user: &[u8], password: &[u8]) -> Self {
        Stash {
            user: user.to_vec(),
            input: (!password.is_empty()).then(|| Secret::single(password)),
        }
    }

    /// Move the prepared input out of the PAM handle, once per login.
    /// A session for a different user leaves it untouched.
    pub fn take_input_for(&mut self, user: &[u8]) -> Option<Secret> {
        if self.user != user {
            return None;
        }
        self.input.take()
    }

    /// The password changed during this login (`old` → `new`), `code` is
    /// what `kepr pam-passwd` answered. The store passphrase now is `new`
    /// (done), is still `old` and will be moved to `new` at the session
    /// (kepr was not running yet), or is still `old` (refused, or kepr is
    /// not in use: the unlock then tries the old one and fails quietly).
    pub fn changed(&mut self, user: &[u8], code: Option<u32>, (old, new): (&[u8], &[u8])) {
        if self.user != user {
            self.user = user.to_vec();
        }
        self.input = Some(match code {
            Some(REPLY_DONE) => Secret::single(new),
            Some(REPLY_NOT_RUNNING) => Secret::pair(old, new),
            _ => Secret::single(old),
        });
    }
}

/// `CODE [MESSAGE]` from a helper's stdout. The message is for the user's
/// terminal: control characters are dropped, at most 300 characters.
pub fn parse_reply(out: &[u8]) -> Option<(u32, Option<String>)> {
    let text = std::str::from_utf8(out).ok()?;
    let line = text.lines().next()?.trim();
    let (code, rest) = line.split_once(' ').unwrap_or((line, ""));
    let code = code.parse().ok()?;
    let msg: String = rest.chars().filter(|c| !c.is_control()).take(300).collect();
    Some((code, (!msg.is_empty()).then_some(msg)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn options() {
        assert_eq!(parse_opts(&[]).kepr.len(), 2);
        let o = parse_opts(&s(&["kepr=/opt/kepr/bin/kepr", "debug", "hint"]));
        assert_eq!(o.kepr, [PathBuf::from("/opt/kepr/bin/kepr")]);
        assert!(o.debug && o.hint);
        assert_eq!(o.early, Early::No);
        // A relative path is ignored; so is anything unknown.
        let o = parse_opts(&s(&["kepr=kepr", "wat=1", "nodebug"]));
        assert_eq!(o.kepr.len(), 2);
        assert!(!o.debug && !o.hint);
        assert_eq!(parse_opts(&s(&["unlock"])).early, Early::Setcred);
        assert_eq!(parse_opts(&s(&["unlock=auth"])).early, Early::Auth);
        // `auth` wins whatever the order.
        assert_eq!(
            parse_opts(&s(&["unlock=auth", "unlock"])).early,
            Early::Auth
        );
        assert_eq!(parse_opts(&s(&["unlock=never"])).early, Early::No);
    }

    #[test]
    fn only_a_root_owned_closed_executable_path_is_trusted() {
        use std::os::unix::fs::{symlink, DirBuilderExt};

        let d = std::env::temp_dir().join(format!("kepr-pam-test-{}", std::process::id()));
        std::fs::DirBuilder::new().mode(0o700).create(&d).unwrap();
        let f = d.join("kepr");
        std::fs::write(&f, b"#!/bin/sh\n").unwrap();
        for mode in [0o644, 0o775, 0o757, 0o777] {
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(pick_kepr(std::slice::from_ref(&f)), None, "{mode:o}");
        }
        assert_eq!(pick_kepr(&[d.clone(), d.join("missing")]), None);
        let system = PathBuf::from("/bin/true");
        let alias = d.join("alias");
        symlink(&system, &alias).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o775)).unwrap();
        assert_eq!(pick_kepr(std::slice::from_ref(&alias)), None);
        assert_eq!(
            pick_kepr(&[alias, system.clone()]),
            Some(system.canonicalize().unwrap())
        );
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn the_helper_gets_a_clean_environment() {
        let env = helper_env(1000, "/home/a");
        let get = |k: &str| env.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
        assert_eq!(get("XDG_RUNTIME_DIR"), Some("/run/user/1000"));
        assert_eq!(get("HOME"), Some("/home/a"));
        assert_eq!(get("PATH"), Some("/usr/bin:/bin"));
        assert!(env.iter().all(|(k, _)| !k.contains("PASS")));
    }

    #[test]
    fn root_is_left_alone() {
        assert!(!applies_to(0));
        assert!(applies_to(1000));
    }

    #[test]
    fn only_a_successful_login_establishes_credentials() {
        assert!(credentials_established(PAM_ESTABLISH_CRED));
        assert!(credentials_established(PAM_REINITIALIZE_CRED | PAM_SILENT));
        assert!(credentials_established(PAM_REFRESH_CRED));
        assert!(!credentials_established(PAM_DELETE_CRED));
        assert!(!credentials_established(0));
        assert!(is_update(PAM_UPDATE_AUTHTOK));
        assert!(!is_update(PAM_PRELIM_CHECK));
        assert!(!is_update(PAM_UPDATE_AUTHTOK | PAM_PRELIM_CHECK));
        assert!(!is_update(0));
    }

    #[test]
    fn a_session_for_another_user_gets_no_password() {
        // alice authenticated; `sudo -u bob` opens a session for bob.
        let mut st = Stash::new(b"alice", b"alice-pw");
        assert!(st.take_input_for(b"bob").is_none());
        assert!(st.take_input_for(b"root").is_none());
        assert!(
            st.take_input_for(b"alic").is_none(),
            "a prefix is not the user"
        );
        let got = st.take_input_for(b"alice").unwrap();
        assert_eq!(got.as_bytes(), b"alice-pw\0");
    }

    #[test]
    fn the_password_is_sent_once_per_login() {
        let mut st = Stash::new(b"a", b"pw");
        assert_eq!(st.take_input_for(b"a").unwrap().as_bytes(), b"pw\0");
        assert!(st.take_input_for(b"a").is_none(), "setcred, then session");
        // A new password during the login is a new thing to send.
        st.changed(b"a", Some(REPLY_NOT_RUNNING), (b"pw", b"pw2"));
        assert_eq!(st.take_input_for(b"a").unwrap().as_bytes(), b"pw\0pw2\0");
        assert!(Stash::new(b"a", b"").take_input_for(b"a").is_none());
    }

    #[test]
    fn a_password_changed_during_the_login_follows_the_answer() {
        // Done: the store already has the new one.
        let mut st = Stash::new(b"a", b"old");
        st.changed(b"a", Some(REPLY_DONE), (b"old", b"new"));
        assert_eq!(st.take_input_for(b"a").unwrap().as_bytes(), b"new\0");
        // kepr not running yet: unlock with the old one, then move it.
        let mut st = Stash::new(b"a", b"old");
        st.changed(b"a", Some(REPLY_NOT_RUNNING), (b"old", b"new"));
        assert_eq!(st.take_input_for(b"a").unwrap().as_bytes(), b"old\0new\0");
        // Refused, off, or no answer: the store keeps the old one.
        for code in [Some(12), Some(REPLY_OFF), None] {
            let mut st = Stash::new(b"a", b"x");
            st.changed(b"a", code, (b"old", b"new"));
            assert_eq!(
                st.take_input_for(b"a").unwrap().as_bytes(),
                b"old\0",
                "{code:?}"
            );
        }
    }

    #[test]
    fn helper_answers() {
        assert_eq!(parse_reply(b"0\n"), Some((0, None)));
        assert_eq!(
            parse_reply(b"12 kepr: not changed (bad)\n"),
            Some((12, Some("kepr: not changed (bad)".into())))
        );
        // Control characters can't reach the terminal.
        assert_eq!(
            parse_reply(b"0 hi\x1b[2J there\x07\n"),
            Some((0, Some("hi[2J there".into())))
        );
        let long = format!("0 {}\n", "x".repeat(1000));
        assert_eq!(parse_reply(long.as_bytes()).unwrap().1.unwrap().len(), 300);
        for bad in [&b""[..], b"\n", b"ok\n", b"x 1\n", &[0xff, 0xfe]] {
            assert_eq!(parse_reply(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn two_passwords_are_nul_terminated() {
        assert_eq!(Secret::pair(b"old", b"new").as_bytes(), b"old\0new\0");
    }

    #[test]
    fn wiping_zeroes_every_byte() {
        let mut b = *b"hunter2";
        wipe(&mut b);
        assert_eq!(b, [0u8; 7]);
        wipe(&mut []);
    }
}
