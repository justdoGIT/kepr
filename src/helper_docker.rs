//! Docker logins are identified by authority. The old name alone is ambiguous.
use crate::helper_client::{lookup, UNAVAILABLE};
use kepr_core::generate::ZeroString;
use kepr_core::helper_names::{docker_name, legacy_docker_name, registry_host};

#[derive(serde::Serialize, serde::Deserialize)]
pub(crate) struct DockerCred {
    #[serde(rename = "ServerURL")]
    pub server_url: String,
    #[serde(rename = "Username")]
    pub username: String,
    #[serde(rename = "Secret")]
    pub secret: ZeroString,
}

impl DockerCred {
    pub(crate) fn host(&self) -> Result<String, &'static str> {
        registry_host(&self.server_url).ok_or(UNAVAILABLE)
    }
}

pub(crate) struct Slot {
    pub name: String,
    pub previous: Option<(ZeroString, DockerCred)>,
}

/// Only an explicit miss permits a second lookup. A different registry in a
/// valid legacy slot owns that slot. Never write a second copy for the same host.
pub(crate) fn resolve(host: &str) -> Result<Slot, &'static str> {
    let name = docker_name(host);
    if let Some(value) = lookup(&name)? {
        let cred: DockerCred = serde_json::from_str(&value).map_err(|_| UNAVAILABLE)?;
        if cred.host()? != host {
            return Err(UNAVAILABLE);
        }
        return Ok(Slot {
            name,
            previous: Some((value, cred)),
        });
    }
    if let Some(legacy) = legacy_docker_name(host) {
        if let Some(value) = lookup(&legacy)? {
            let cred: DockerCred = serde_json::from_str(&value).map_err(|_| UNAVAILABLE)?;
            let other = cred.host()?;
            if other == host {
                return Ok(Slot {
                    name: legacy,
                    previous: Some((value, cred)),
                });
            }
            if legacy_docker_name(&other).as_deref() != Some(&legacy) {
                return Err(UNAVAILABLE);
            }
        }
    }
    Ok(Slot {
        name,
        previous: None,
    })
}
