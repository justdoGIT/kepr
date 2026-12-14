// git_helper.rs — `git-credential-kepr`.
//
// Implements the Git credential helper protocol (get/store/erase over key-value stdin/stdout lines).
//
//   Action | stdin                                | stdout (success)
//   -------+--------------------------------------+-------------------------------------
//   get    | protocol=https\nhost=github.com\n\n  | username=...\npassword=...\n\n
//   store  | protocol=https\nhost=...\npassword=  | (none)
//   erase  | protocol=https\nhost=...\n           | (none)
//
// T12.06: inside `kepr agent run` (KEPR_SESSION set) the helper never
// contacts the daemon. `get` answers an https host with the session
// placeholder from KEPR_PH_GIT_<HOST> (the gate swaps it for the sealed
// token on the wire); `store` and `erase` do nothing.

mod client;
mod helper_client;
mod helper_git;
#[path = "git_migrate.rs"]
mod migration;

use std::collections::HashMap;
use std::io::{self, BufRead};
use std::process::ExitCode;

use helper_git::GitCred;
use kepr_core::generate::ZeroString;
use kepr_core::helper_names::observed;
use kepr_core::protocol::MAX_MSG_BYTES;
use kepr_core::protocol_store::StoreRequest;

#[derive(Default)]
struct Input {
    fields: HashMap<String, String>,
    password: Option<ZeroString>,
}

pub fn host_to_kepr_name(host: &str) -> String {
    kepr_core::providers::git_cred_name(host)
}

type Env<'a> = &'a dyn Fn(&str) -> Option<String>;

fn in_session(env: Env) -> bool {
    env("KEPR_SESSION").is_some()
}

/// T12.06: the `(username, password)` to give git inside an agent
/// session: the placeholder for an https host this session routes, from
/// the environment only. `None` outside a session or for any other host.
pub fn session_answer(env: Env, input: &HashMap<String, String>) -> Option<(String, String)> {
    if !in_session(env) || input.get("protocol").map(String::as_str) != Some("https") {
        return None;
    }
    let host = input.get("host")?.to_ascii_lowercase();
    // Dotted legacy names stay stable; other punctuation receives an exact suffix.
    kepr_core::binding::validate_host(&host).ok()?;
    let var = format!(
        "{}{}",
        kepr_core::providers::GIT_PH_PREFIX,
        host_to_kepr_name(&host)
    );
    let ph = env(&var).filter(|p| p.starts_with("kepr-ph-"))?;
    Some(("x-access-token".to_string(), ph))
}

fn parse_git_input(reader: impl BufRead) -> Result<Input, &'static str> {
    let mut input = Input::default();
    let mut reader = reader.take(MAX_MSG_BYTES as u64 + 1);
    loop {
        let mut line = zeroize::Zeroizing::new(String::new());
        let n = reader.read_line(&mut line).map_err(|_| "invalid input")?;
        if reader.limit() == 0 {
            return Err("input too long");
        }
        let text = line.strip_suffix('\n').unwrap_or(&line);
        let text = text.strip_suffix('\r').unwrap_or(text);
        if n == 0 || text.is_empty() {
            return Ok(input);
        }
        if text.contains(['\0', '\r']) {
            return Err("invalid input");
        }
        let (key, value) = text.split_once('=').ok_or("invalid input")?;
        match key {
            "password" if input.password.is_none() => input.password = Some(value.into()),
            "password" => return Err("duplicate password"),
            "host" | "protocol" | "username" => {
                let duplicate = input.fields.insert(key.into(), value.into()).is_some();
                if duplicate {
                    return Err("duplicate field");
                }
            }
            _ => (), // Other Git attributes may repeat, including arrays.
        }
    }
}

fn process_env(k: &str) -> Option<String> {
    std::env::var(k).ok()
}

fn get_or_erase(input: Input, erase: bool) -> Result<(), &'static str> {
    if in_session(&process_env) {
        if !erase {
            if let Some((user, ph)) = session_answer(&process_env, &input.fields) {
                println!("username={user}\npassword={ph}");
            }
        }
        return Ok(());
    }
    let Some(host) = input.fields.get("host").filter(|h| !h.is_empty()) else {
        return Ok(());
    };
    let protocol = input
        .fields
        .get("protocol")
        .map(String::as_str)
        .unwrap_or("");
    let name = host_to_kepr_name(host);
    let value = match helper_client::lookup(&name) {
        Ok(Some(value)) => value,
        Ok(None) => return Ok(()),
        Err(e) if erase => return Err(e),
        Err(_) => return Ok(()), // Git can try another helper on a miss.
    };
    let Ok(cred) = serde_json::from_str::<GitCred>(&value) else {
        return if erase {
            Err(helper_client::UNAVAILABLE)
        } else {
            Ok(())
        };
    };
    if !cred.accepts(host, protocol)
        || input
            .fields
            .get("username")
            .is_some_and(|u| *u != cred.username)
    {
        return Ok(());
    }
    if erase {
        if !protocol.is_empty()
            && cred.protocol == protocol
            && input
                .password
                .as_ref()
                .is_none_or(|p| kepr_core::http_lite::ct_eq(p.as_bytes(), cred.password.as_bytes()))
        {
            helper_client::change(StoreRequest::HelperErase {
                name,
                expected: observed(&value),
            })?;
        }
    } else {
        println!(
            "username={}\npassword={}",
            cred.username,
            cred.password.as_str()
        );
    }
    Ok(())
}

fn login(env: Env, mut input: Input) -> Result<Option<GitCred>, &'static str> {
    if in_session(env) {
        return Ok(None);
    }
    let Some(password) = input.password.filter(|p| !p.is_empty()) else {
        return Ok(None);
    };
    if password.starts_with("kepr-ph-") {
        return Err("refusing to store a kepr session placeholder");
    }
    let Some(host) = input.fields.remove("host").filter(|h| !h.is_empty()) else {
        return Ok(None);
    };
    Ok(Some(GitCred {
        host,
        protocol: input.fields.remove("protocol").unwrap_or_default(),
        username: input
            .fields
            .remove("username")
            .unwrap_or_else(|| "git".into()),
        password,
    }))
}

fn store(input: Input) -> Result<(), &'static str> {
    let Some(cred) = login(&process_env, input)? else {
        return Ok(());
    };
    let (name, previous) = cred.destination()?;
    let expected = previous.as_deref().map(observed);
    let value = serde_json::to_string(&cred).map_err(|_| "cannot encode the login")?;
    helper_client::change(StoreRequest::HelperSet {
        name,
        expected,
        value: value.into(),
    })
}

fn main() -> ExitCode {
    let action = std::env::args().nth(1).unwrap_or_default();
    if !matches!(action.as_str(), "get" | "erase" | "store" | "migrate") {
        return ExitCode::FAILURE;
    }
    let result = match parse_git_input(io::stdin().lock()) {
        Ok(input) if action == "migrate" => return migration::run(input.fields),
        Ok(input) if action == "store" => store(input),
        Ok(input) => get_or_erase(input, action == "erase"),
        Err(e) => Err(e),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("git-credential-kepr: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn test_host_to_kepr_name() {
        assert_eq!(host_to_kepr_name("github.com"), "GIT_GITHUB_COM");
        let port = host_to_kepr_name("gitlab.internal.net:8443");
        assert_ne!(port, host_to_kepr_name("gitlab.internal.net:443"));
        assert!(port.len() <= 128);
    }

    const PH: &str = "kepr-ph-0123456789abcdef-0003-0011223344556677";

    fn session_env(k: &str) -> Option<String> {
        match k {
            "KEPR_SESSION" => Some("0123456789abcdef".into()),
            "KEPR_PH_GIT_GITHUB_COM" => Some(PH.into()),
            _ => None,
        }
    }

    fn no_session(k: &str) -> Option<String> {
        (k != "KEPR_SESSION").then(|| session_env(k)).flatten()
    }

    fn input(s: &str) -> HashMap<String, String> {
        parse_git_input(Cursor::new(s)).unwrap().fields
    }

    #[test]
    fn a_session_answers_with_the_placeholder_from_the_environment() {
        let gh = input("protocol=https\nhost=github.com\n\n");
        assert_eq!(
            session_answer(&session_env, &gh),
            Some(("x-access-token".to_string(), PH.to_string()))
        );
        let other = input("protocol=https\nhost=gitlab.com\n\n");
        assert_eq!(session_answer(&session_env, &other), None);
        let http = input("protocol=http\nhost=github.com\n\n");
        assert_eq!(session_answer(&session_env, &http), None);
        assert_eq!(session_answer(&no_session, &gh), None);
        let folded = input("protocol=https\nhost=github-com\n\n");
        assert_eq!(session_answer(&session_env, &folded), None);
    }

    #[test]
    fn store_does_nothing_in_a_session_and_refuses_placeholders_outside() {
        let text = "protocol=https\nhost=github.com\nusername=me\npassword=  value=  \r\n\r\n";
        let parse = |s: &str| parse_git_input(Cursor::new(s)).unwrap();
        assert!(login(&session_env, parse(text)).unwrap().is_none());
        let stored = login(&no_session, parse(text)).unwrap().unwrap();
        assert_eq!(stored.password.as_str(), "  value=  ");
        let ph = format!("protocol=https\nhost=github.com\npassword={PH}\n\n");
        assert!(!login(&no_session, parse(&ph)).err().unwrap().contains(PH));
        assert!(login(&session_env, parse(&ph)).unwrap().is_none());
    }

    #[test]
    fn test_parse_git_input() {
        let input = "protocol=https\nhost=github.com\nusername=alice\n\n";
        let map = parse_git_input(Cursor::new(input)).unwrap().fields;
        for invalid in [
            "host=a\nusername=x\rpassword=y\n",
            "host=a\nhost=b\n",
            "host=a\npassword=p\nbroken\n",
        ] {
            assert!(parse_git_input(Cursor::new(invalid)).is_err());
        }
        let long = format!("host=a\npassword={}\n", "x".repeat(MAX_MSG_BYTES));
        assert!(parse_git_input(Cursor::new(long)).is_err());
        assert_eq!(map.get("protocol").map(String::as_str), Some("https"));
        assert_eq!(map.get("host").map(String::as_str), Some("github.com"));
        assert_eq!(map.get("username").map(String::as_str), Some("alice"));
    }
}
