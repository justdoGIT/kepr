//! Discovery rule names are historical labels. Resolve helper destinations only
//! after the rules run, then retain the observation until the approved write.
use crate::cli_import_parse::Entry;
use crate::helper_client::{self, UNAVAILABLE};
use crate::helper_docker::{self, DockerCred};
use crate::helper_git::GitCred;
use kepr_core::helper_names::observed;
use kepr_core::protocol_store::StoreRequest;
use std::collections::{HashMap, HashSet};

#[derive(Default)]
pub(crate) struct Logins(HashMap<String, Option<[u8; 32]>>);

impl Logins {
    pub(crate) fn prepare(
        &mut self,
        entry: &mut Entry,
        existing: &mut HashSet<String>,
        canaries: &crate::cli_policy::Canaries,
    ) -> Result<(), &'static str> {
        let (name, previous) = if entry.name.starts_with("DOCKER_") {
            let cred: DockerCred = serde_json::from_str(&entry.value).map_err(|_| UNAVAILABLE)?;
            if canaries.contains(&cred.secret) {
                return Err(crate::cli_policy::CANARY_SKIP);
            }
            let slot = helper_docker::resolve(&cred.host()?)?;
            (slot.name, slot.previous.map(|(value, _)| value))
        } else if entry.name.starts_with("GIT_") {
            let cred: GitCred = serde_json::from_str(&entry.value).map_err(|_| UNAVAILABLE)?;
            if canaries.contains(&cred.password) {
                return Err(crate::cli_policy::CANARY_SKIP);
            }
            cred.destination()?
        } else {
            return Ok(());
        };
        entry.name = name;
        // The first occurrence wins, including its precondition. The generic
        // planner will report duplicate entries, even with --overwrite.
        if let std::collections::hash_map::Entry::Vacant(slot) = self.0.entry(entry.name.clone()) {
            if previous.is_some() {
                existing.insert(entry.name.clone());
            } else {
                existing.remove(&entry.name);
            }
            slot.insert(previous.as_deref().map(observed));
        }
        Ok(())
    }

    pub(crate) fn store(&mut self, entry: Entry, seal: bool) -> Result<bool, String> {
        match self.0.remove(&entry.name) {
            Some(expected) => helper_client::change(StoreRequest::HelperSet {
                name: entry.name,
                expected,
                value: entry.value,
            })
            .map(|()| false)
            .map_err(String::from),
            None => crate::cli_import::store(entry, seal),
        }
    }
}
