//! Data-only harness profiles. Provider policy remains in the gate.

use std::collections::HashSet;
use std::io::Read;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use super::{Adapter, EnvVar, Value};

const MAX_CONFIG_BYTES: u64 = 64 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    program: String,
    routes: Vec<RouteInput>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RouteInput {
    provider: Option<String>,
    host: Option<String>,
    credential: String,
    key_env: String,
    base_url_env: String,
    #[serde(default)]
    path: String,
}

struct Route {
    provider: String,
    credential: String,
    key_env: String,
    base_url_env: String,
    path: String,
}

pub(crate) struct HarnessConfig {
    program: String,
    routes: Vec<Route>,
}

pub(crate) struct Tables<'a> {
    creds: Vec<(&'a str, &'a str)>,
    env: Vec<EnvVar<'a>>,
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' || c == b'_')
}

fn valid_program(program: &str) -> bool {
    !program.is_empty()
        && program.len() <= 255
        && program != "."
        && program != ".."
        && program
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._+-".contains(&c))
}

fn valid_credential(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_')
}

fn valid_env(name: &str) -> bool {
    let mut bytes = name.bytes();
    name.len() <= 128
        && bytes
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == b'_')
        && bytes.all(|c| c.is_ascii_alphanumeric() || c == b'_')
        && !crate::cli_agent_run::reserved_environment_name(name)
}

fn valid_path(path: &str) -> bool {
    (path.is_empty() || path.starts_with('/'))
        && path.len() <= 1024
        && path
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"/._-".contains(&c))
        && !path.split('/').any(|part| part == "." || part == "..")
}

impl HarnessConfig {
    fn parse(text: &str) -> Result<Self, String> {
        // Do not include parser diagnostics or file contents: a malformed
        // profile might accidentally contain a credential.
        let input: Input = toml::from_str(text).map_err(|_| "invalid harness configuration")?;
        if !valid_program(&input.program)
            || super::ADAPTERS
                .iter()
                .any(|adapter| adapter.program == input.program)
            || input.routes.is_empty()
            || input.routes.len() > kepr_core::http_route::MAX_ROUTES
        {
            return Err("invalid harness program or route count".into());
        }
        let mut providers = HashSet::new();
        let mut variables = HashSet::new();
        let mut routes = Vec::with_capacity(input.routes.len());
        for route in input.routes {
            if !valid_credential(&route.credential)
                || !valid_env(&route.key_env)
                || !valid_env(&route.base_url_env)
                || !valid_path(&route.path)
                || !variables.insert(route.key_env.to_ascii_uppercase())
                || !variables.insert(route.base_url_env.to_ascii_uppercase())
            {
                return Err("invalid harness route or environment mapping".into());
            }
            let provider = match (route.provider, route.host) {
                (Some(provider), None) if kepr_core::providers::lookup(&provider).is_some() => {
                    provider
                }
                (None, Some(host)) => kepr_core::http_route::key(&host, &route.credential)
                    .ok_or("invalid harness route destination")?,
                _ => return Err("invalid harness route destination".into()),
            };
            if !providers.insert(provider.clone()) {
                return Err("duplicate harness route destination".into());
            }
            routes.push(Route {
                provider,
                credential: route.credential,
                key_env: route.key_env,
                base_url_env: route.base_url_env,
                path: route.path,
            });
        }
        Ok(Self {
            program: input.program,
            routes,
        })
    }

    fn load_from(name: &str, config_home: &Path) -> Result<Option<Self>, String> {
        if !valid_name(name) {
            return Ok(None);
        }
        let path = config_home
            .join("kepr")
            .join("harnesses")
            .join(format!("{name}.toml"));
        let file = match std::fs::File::open(path) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err("harness configuration is unavailable".into()),
        };
        let mut bytes = Vec::new();
        file.take(MAX_CONFIG_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| "harness configuration is unreadable")?;
        if bytes.len() as u64 > MAX_CONFIG_BYTES {
            return Err("harness configuration is too large".into());
        }
        let text = std::str::from_utf8(&bytes).map_err(|_| "invalid harness configuration")?;
        Self::parse(text).map(Some)
    }

    pub(crate) fn load(name: &str) -> Result<Option<Self>, String> {
        let config_home = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")));
        match config_home {
            Some(home) => Self::load_from(name, &home),
            None => Ok(None),
        }
    }

    pub(crate) fn program(&self) -> &str {
        &self.program
    }

    pub(crate) fn tables(&self) -> Tables<'_> {
        let mut creds = Vec::with_capacity(self.routes.len());
        let mut env = Vec::with_capacity(self.routes.len() * 2);
        for route in &self.routes {
            creds.push((route.provider.as_str(), route.credential.as_str()));
            env.push(EnvVar {
                name: &route.key_env,
                value: Value::RoutePlaceholder(&route.provider),
            });
            env.push(EnvVar {
                name: &route.base_url_env,
                value: Value::BaseUrl(&route.provider, &route.path),
            });
        }
        Tables { creds, env }
    }

    pub(crate) fn adapter<'a>(&'a self, name: &'a str, tables: &'a Tables<'a>) -> Adapter<'a> {
        Adapter {
            harness: name,
            program: &self.program,
            creds: &tables.creds,
            env: &tables.env,
            port: None,
        }
    }
}

#[cfg(test)]
#[path = "cli_agent_adapter_config_tests.rs"]
mod tests;
