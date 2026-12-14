//! `models.yml` editing for OMP: the one harness file kepr writes. OMP
//! reads providers only from its agent directory, so both a private
//! workspace and `kepr agent install omp` point OMP's own bundled providers
//! at the session gate by overriding `baseUrl` + `apiKey` in place. Plain
//! line editing keeps the YAML crate out of the binary; every other line,
//! key and comment in the file is preserved.
//!
//! kepr owns `baseUrl`/`apiKey` under the providers it routes (an explicit
//! `install omp --port N` may replace a user's own value there) and its own
//! legacy `kepr-anthropic` block. A file whose `providers:` is an inline map
//! is left untouched rather than rewritten blindly.

use crate::cli_agent_omp::provider_variable;

/// The four-space-indented value of a provider key.
fn value_of<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    line.strip_prefix("    ")?
        .strip_prefix(key)?
        .strip_prefix(':')
        .map(str::trim)
}

/// The provider id of a two-space-indented block header.
fn provider_id(line: &str) -> Option<&str> {
    let rest = line.strip_prefix("  ")?;
    if rest.starts_with([' ', '\t', '#']) {
        return None;
    }
    let id = rest.split(':').next()?;
    rest[id.len()..].starts_with(':').then_some(id)
}

fn bundled(id: &str) -> bool {
    crate::cli_agent_omp::OMP_PROVIDERS
        .iter()
        .any(|(_, omp, _)| *omp == id)
}

/// `baseUrl: http://127.0.0.1:<port>/<kepr provider>...` — the only shape
/// kepr writes, so a harness-local loopback provider is not mistaken for it.
fn gate_line(line: &str) -> Option<(u16, &str)> {
    let rest = value_of(line, "baseUrl")?.strip_prefix("http://127.0.0.1:")?;
    let (port, tail) = rest.split_once('/')?;
    if kepr_core::providers::lookup(tail.split('/').next()?).is_none() {
        return None;
    }
    Some((port.parse().ok()?, tail))
}

/// Every bundled provider, for `kepr agent install omp --port N`: the file
/// then routes them all at one gate port until a session rewrites it.
pub(crate) fn all_entries(port: u16) -> Vec<(&'static str, &'static str, String)> {
    crate::cli_agent_omp::OMP_PROVIDERS
        .iter()
        .map(|(kepr, id, path)| (*id, *kepr, format!("http://127.0.0.1:{port}/{kepr}{path}")))
        .collect()
}

/// The gate port an installed `models.yml` routes to.
pub(crate) fn gate_port(text: &str) -> Option<u16> {
    text.lines().find_map(|line| Some(gate_line(line)?.0))
}

fn join(lines: &[String]) -> String {
    let mut text = lines.join("\n");
    text.push('\n');
    text
}

fn entry_values(kepr_provider: &str, url: &str) -> [String; 2] {
    [
        format!("    baseUrl: {url}"),
        format!("    apiKey: {}", provider_variable(kepr_provider)),
    ]
}

fn entry_lines(id: &str, kepr_provider: &str, url: &str) -> [String; 3] {
    let [base_url, api_key] = entry_values(kepr_provider, url);
    [format!("  {id}:"), base_url, api_key]
}

fn rewrite_region(
    lines: &[String],
    entries: &[(&'static str, &'static str, String)],
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let Some(first) = lines.iter().position(|line| provider_id(line).is_some()) else {
        out.extend(lines.iter().cloned());
        return append_entries(out, entries.iter());
    };
    out.extend(lines[..first].iter().cloned());
    let mut seen: Vec<&str> = Vec::new();
    let mut i = first;
    while i < lines.len() {
        let Some(id) = provider_id(&lines[i]) else {
            out.push(lines[i].clone());
            i += 1;
            continue;
        };
        let body_start = i + 1;
        let next = lines[body_start..]
            .iter()
            .position(|line| provider_id(line).is_some())
            .map_or(lines.len(), |offset| body_start + offset);
        let entry = entries.iter().find(|(omp_id, ..)| *omp_id == id);
        // kepr's pre-migration fixed-port provider cannot select a model:
        // drop it instead of leaving a dead block behind.
        if id == "kepr-anthropic" && entry.is_none() {
            i = next;
            continue;
        }
        seen.push(id);
        let mut removed = false;
        let mut body: Vec<String> = Vec::new();
        for line in &lines[body_start..next] {
            let ours = bundled(id)
                && (value_of(line, "baseUrl").is_some_and(|v| v.starts_with("http://127.0.0.1:"))
                    || value_of(line, "apiKey").is_some_and(|v| v.starts_with("KEPR_PH_")));
            if ours {
                removed = true;
            } else {
                body.push(line.clone());
            }
        }
        if let Some((_, kepr_provider, url)) = entry {
            body.retain(|line| {
                value_of(line, "baseUrl").is_none() && value_of(line, "apiKey").is_none()
            });
            // The block header is already in `out`; only its values are new.
            body.splice(0..0, entry_values(kepr_provider, url));
        }
        let empty = !body.iter().any(|line| !line.trim().is_empty());
        if entry.is_some() || !(removed && empty) {
            out.push(lines[i].clone());
            out.extend(body);
        }
        i = next;
    }
    append_entries(out, entries.iter().filter(|(id, ..)| !seen.contains(id)))
}

fn append_entries<'e>(
    mut out: Vec<String>,
    entries: impl Iterator<Item = &'e (&'static str, &'static str, String)>,
) -> Vec<String> {
    let at = out
        .iter()
        .rposition(|line| !line.trim().is_empty())
        .map_or(0, |last| last + 1);
    for (offset, (id, kepr_provider, url)) in entries.enumerate() {
        out.splice(
            at + offset * 3..at + offset * 3,
            entry_lines(id, kepr_provider, url),
        );
    }
    out
}

/// Set (or remove, with no entries) kepr's provider overrides.
pub(crate) fn apply(text: &str, entries: &[(&'static str, &'static str, String)]) -> String {
    let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
    let header = lines.iter().position(|line| line.starts_with("providers:"));
    let Some(header) = header else {
        if entries.is_empty() {
            return if text.trim().is_empty() {
                "providers: {}\n".into()
            } else {
                text.to_string()
            };
        }
        if lines.last().is_some_and(|line| !line.trim().is_empty()) {
            lines.push(String::new());
        }
        lines.push("providers:".into());
        for (id, kepr_provider, url) in entries {
            lines.extend(entry_lines(id, kepr_provider, url));
        }
        return join(&lines);
    };
    if !matches!(
        lines[header].trim_end(),
        "providers:" | "providers: {}" | "providers:{}"
    ) {
        return text.to_string();
    }
    let start = header + 1;
    let end = lines[start..]
        .iter()
        .position(|line| !line.is_empty() && !line.starts_with([' ', '\t']))
        .map_or(lines.len(), |offset| start + offset);
    let region = rewrite_region(&lines[start..end], entries);
    let has_entries = region
        .iter()
        .any(|line| !line.trim().is_empty() && !line.trim_start().starts_with('#'));
    lines.splice(start..end, region);
    lines[header] = if has_entries {
        "providers:"
    } else {
        "providers: {}"
    }
    .into();
    join(&lines)
}

/// kepr's edit for the doctor: `None` when this file has no kepr-managed
/// route at all; otherwise the text with every gate port set to `port`.
pub(crate) fn retarget(text: &str, port: u16) -> Option<String> {
    if !text.lines().any(|line| gate_line(line).is_some()) {
        return None;
    }
    let lines = text
        .lines()
        .map(|line| match gate_line(line) {
            Some((_, tail)) => format!("    baseUrl: http://127.0.0.1:{port}/{tail}"),
            None => line.to_string(),
        })
        .collect::<Vec<_>>();
    Some(join(&lines))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(
        omp: &'static str,
        kepr: &'static str,
        port: u16,
    ) -> (&'static str, &'static str, String) {
        let path = crate::cli_agent_omp::OMP_PROVIDERS
            .iter()
            .find(|(k, ..)| *k == kepr)
            .unwrap()
            .2;
        (omp, kepr, format!("http://127.0.0.1:{port}/{kepr}{path}"))
    }

    #[test]
    fn inserts_nested_blocks_idempotently_and_keeps_user_content() {
        let user = "# mine\nproviders:\n  mine:\n    baseUrl: https://example.test/v1\n    apiKey: MY_KEY\n\nmodels:\n  - id: x\n";
        let first = apply(user, &[entry("anthropic", "anthropic", 7878)]);
        assert!(
            first.contains("  mine:\n    baseUrl: https://example.test/v1\n    apiKey: MY_KEY\n")
        );
        assert!(first.contains("  anthropic:\n    baseUrl: http://127.0.0.1:7878/anthropic\n    apiKey: KEPR_PH_ANTHROPIC\n"));
        assert!(first.ends_with("models:\n  - id: x\n"));
        assert_eq!(
            apply(&first, &[entry("anthropic", "anthropic", 7878)]),
            first
        );
    }

    #[test]
    fn replaces_kepr_values_and_removes_them_again() {
        let user = "providers:\n  openai:\n    api: openai-responses\n";
        let added = apply(user, &[entry("openai", "openai", 7878)]);
        assert!(added.contains("    api: openai-responses\n"));
        assert!(added.contains("    baseUrl: http://127.0.0.1:7878/openai/v1\n"));
        assert_eq!(apply(&added, &[]), user);
        assert_eq!(apply(&apply("", &[]), &[]), apply("", &[]));
        assert_eq!(apply("", &[]), "providers: {}\n");
    }

    #[test]
    fn install_replaces_a_user_value_only_under_a_routed_provider() {
        let user = "providers:\n  openai:\n    apiKey: sk-real\n  mine:\n    apiKey: sk-mine\n";
        let added = apply(user, &[entry("openai", "openai", 7878)]);
        assert!(!added.contains("sk-real"));
        assert!(
            added.contains("sk-mine"),
            "untouched providers keep their key"
        );
        assert!(added.contains("apiKey: KEPR_PH_OPENAI"));
    }

    #[test]
    fn keeps_loopback_providers_it_did_not_write() {
        let local =
            "providers:\n  local-decider:\n    baseUrl: http://127.0.0.1:8710\n    api: typesafe\n";
        assert_eq!(apply(local, &[]), local);
        assert!(apply(local, &[entry("anthropic", "anthropic", 7878)])
            .contains("http://127.0.0.1:8710"));
    }

    #[test]
    fn drops_the_legacy_fixed_port_provider() {
        let legacy = "providers:\n  kepr-anthropic:\n    baseUrl: http://127.0.0.1:7000/anthropic\n    api: anthropic-messages\n    apiKey: KEPR_PH_ANTHROPIC\n";
        assert_eq!(apply(legacy, &[]), "providers: {}\n");
    }

    #[test]
    fn retargets_gate_ports_and_reports_a_plain_file() {
        let added = apply("", &[entry("cloudflare", "cloudflare", 7878)]);
        assert_eq!(gate_port(&added), Some(7878));
        let moved = retarget(&added, 9000).unwrap();
        assert!(moved.contains("/cloudflare/compat") && moved.contains(":9000/"));
        assert_eq!(retarget(moved.as_str(), 9000).unwrap(), moved);
        assert!(retarget("providers: {}\n", 9000).is_none());
        assert!(retarget(
            "providers:\n  mine:\n    baseUrl: http://127.0.0.1:8710\n",
            9000
        )
        .is_none());
    }
}
