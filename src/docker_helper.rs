//! Docker's credential-helper protocol. Secrets stay in wiped buffers and
//! daemon diagnostics never cross the helper boundary.
mod client;
mod helper_client;
mod helper_docker;

use helper_client::{lookup, UNAVAILABLE};
use helper_docker::{resolve, DockerCred};
use kepr_core::helper_names::{docker_name, legacy_docker_name, observed, registry_host};
use kepr_core::protocol::{Request, Response, MAX_MSG_BYTES};
use kepr_core::protocol_store::StoreRequest;
use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::process::ExitCode;
use zeroize::Zeroizing;

const MISSING: &str = "credentials not found in native keychain";
const INVALID: &str = "invalid input";

fn read_input(input: impl Read) -> Result<Zeroizing<String>, &'static str> {
    let mut buf = Zeroizing::new(String::new());
    input
        .take(MAX_MSG_BYTES as u64 + 1)
        .read_to_string(&mut buf)
        .map_err(|_| INVALID)?;
    if buf.len() > MAX_MSG_BYTES || buf.trim().is_empty() {
        return Err(INVALID);
    }
    Ok(buf)
}

fn output(value: &impl serde::Serialize) -> Result<(), &'static str> {
    let mut out = io::stdout().lock();
    serde_json::to_writer(&mut out, value).map_err(|_| "write failed")?;
    writeln!(out).map_err(|_| "write failed")
}

fn cmd_get(url: &str) -> Result<(), &'static str> {
    #[derive(serde::Serialize)]
    #[serde(rename_all = "PascalCase")]
    struct Reply<'a> {
        username: &'a str,
        secret: &'a str,
    }
    let host = registry_host(url).ok_or(INVALID)?;
    let (_, cred) = resolve(&host)?.previous.ok_or(MISSING)?;
    output(&Reply {
        username: &cred.username,
        secret: &cred.secret,
    })
}

fn cmd_store(json: &str) -> Result<(), &'static str> {
    let cred: DockerCred = serde_json::from_str(json).map_err(|_| INVALID)?;
    let slot = resolve(&cred.host()?)?;
    let expected = slot.previous.as_ref().map(|(value, _)| observed(value));
    let value = serde_json::to_string(&cred).map_err(|_| INVALID)?;
    helper_client::change(StoreRequest::HelperSet {
        name: slot.name,
        expected,
        value: value.into(),
    })
}

fn cmd_erase(url: &str) -> Result<(), &'static str> {
    let host = registry_host(url).ok_or(INVALID)?;
    let slot = resolve(&host)?;
    if let Some((value, _)) = slot.previous {
        helper_client::change(StoreRequest::HelperErase {
            name: slot.name,
            expected: observed(&value),
        })?;
    }
    Ok(())
}

fn cmd_list() -> Result<(), &'static str> {
    let Ok(Response::ListOk { credentials, .. }) = client::send_request(&Request::List) else {
        return Err(UNAVAILABLE);
    };
    let mut out = BTreeMap::new();
    for info in credentials {
        let name = info.name;
        if !name.starts_with("DOCKER2_") && !name.starts_with("DOCKER_") {
            continue;
        }
        // As before, skip individual unreadable entries. A legacy record is
        // visible only when its current slot is confirmed empty.
        let Ok(Some(value)) = lookup(&name) else {
            continue;
        };
        let Ok(cred) = serde_json::from_str::<DockerCred>(&value) else {
            continue;
        };
        let Ok(host) = cred.host() else { continue };
        let current = docker_name(&host);
        if name == current
            || (legacy_docker_name(&host).as_ref() == Some(&name)
                && matches!(lookup(&current), Ok(None)))
        {
            out.insert(cred.server_url, cred.username);
        }
    }
    output(&out)
}

fn run(action: &str) -> Result<(), &'static str> {
    match action {
        "list" => cmd_list(),
        "get" => cmd_get(read_input(io::stdin().lock())?.trim()),
        "store" => cmd_store(&read_input(io::stdin().lock())?),
        "erase" => cmd_erase(read_input(io::stdin().lock())?.trim()),
        _ => Err("expected get, store, erase or list"),
    }
}

fn main() -> ExitCode {
    match run(&std::env::args().nth(1).unwrap_or_default()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("docker-credential-kepr: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn docker_cred_round_trips_wire_json_and_whitespace() {
        let wire = r#"{"ServerURL":"https://ghcr.io","Username":"x","Secret":" y "}"#;
        let cred: DockerCred = serde_json::from_str(wire).unwrap();
        assert_eq!(cred.host().unwrap(), "ghcr.io");
        assert_eq!(cred.secret.as_str(), " y ");
        assert_eq!(serde_json::to_string(&cred).unwrap(), wire);
    }

    #[test]
    fn overlong_input_is_rejected_instead_of_truncated() {
        let mut data = vec![b'a'; MAX_MSG_BYTES];
        assert_eq!(read_input(&data[..]).unwrap().len(), MAX_MSG_BYTES);
        data.push(b'b');
        assert!(read_input(&data[..]).is_err());
    }
}
