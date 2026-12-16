//! One Git login envelope for discovery, normal operation and migration.
use crate::helper_client::{lookup, UNAVAILABLE};
use kepr_core::generate::ZeroString;
use kepr_core::providers::git_cred_name;

#[derive(serde::Serialize, serde::Deserialize)]
pub(crate) struct GitCred {
    pub host: String,
    #[serde(default)]
    pub protocol: String,
    pub username: String,
    pub password: ZeroString,
}

impl GitCred {
    pub(crate) fn accepts(&self, host: &str, protocol: &str) -> bool {
        self.host.eq_ignore_ascii_case(host)
            && (self.protocol == protocol || (self.protocol.is_empty() && protocol == "https"))
            && !self.username.contains(['\r', '\n', '\0'])
            && !self.password.contains(['\r', '\n', '\0'])
    }

    pub(crate) fn destination(&self) -> Result<(String, Option<ZeroString>), &'static str> {
        if self.password.starts_with("kepr-ph-") || !self.accepts(&self.host, &self.protocol) {
            return Err("invalid login");
        }
        let name = git_cred_name(&self.host);
        let previous = lookup(&name)?;
        if let Some(value) = &previous {
            let old: GitCred = serde_json::from_str(value).map_err(|_| UNAVAILABLE)?;
            if !old.accepts(&self.host, &self.protocol) {
                return Err(UNAVAILABLE);
            }
        }
        Ok((name, previous))
    }
}
