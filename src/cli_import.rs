// cli_import.rs — `kepr import FILE [--format auto|csv|json|env]
// [--prefix P] [--seal] [--overwrite] [--yes]` (agent vault P10.2).
//
// Shows the plan (names only, never values) and stores nothing without
// --yes. Names already in kepr, or repeated within the file, are
// skipped unless --overwrite. --seal stores values that look like a
// known provider's API key write-only, bound to that provider, the way
// `kepr agent add` does.

use std::collections::HashSet;

use kepr_core::protocol::{Request, Response};
use kepr_core::providers;
use zeroize::Zeroizing;

use crate::cli_import_parse::{self, Entry};
use crate::{cli_ui, client};

pub struct Opts<'a> {
    pub format: &'a str,
    pub prefix: Option<&'a str>,
    pub seal: bool,
    pub overwrite: bool,
    pub yes: bool,
}

fn existing_names() -> Result<HashSet<String>, &'static str> {
    match client::send_request(&Request::List) {
        Ok(Response::ListOk { credentials, .. }) => {
            Ok(credentials.into_iter().map(|c| c.name).collect())
        }
        _ => Err("could not list existing credentials"),
    }
}

/// Same rule as the daemon's `validate_name` (it re-checks).
fn valid_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 128
        && n.bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

/// Entries to store and `(name, reason)` pairs skipped.
pub fn plan(
    entries: Vec<Entry>,
    existing: &HashSet<String>,
    overwrite: bool,
) -> (Vec<Entry>, Vec<(String, &'static str)>) {
    let (mut keep, mut skipped, mut seen) = (Vec::new(), Vec::new(), HashSet::new());
    for e in entries {
        if !valid_name(&e.name) {
            skipped.push((e.name, "not a valid credential name"));
        } else if !seen.insert(e.name.clone()) {
            skipped.push((e.name, "appears more than once in the file"));
        } else if existing.contains(&e.name) && !overwrite {
            skipped.push((e.name, "already in kepr (use --overwrite)"));
        } else {
            keep.push(e);
        }
    }
    (keep, skipped)
}

pub(crate) fn store(e: Entry, seal: bool) -> Result<bool, String> {
    let provider = seal
        .then(|| providers::detect(None, e.value.as_str()))
        .flatten();
    let req = Request::Set {
        name: e.name,
        value: Some(e.value),
        generate: None,
        ttl_secs: None,
        requires_consent: None,
        requires_fido2: None,
        sealed: provider.map(|_| true),
        bindings: provider.map(|p| vec![p.binding()]),
    };
    match client::send_request(&req)? {
        Response::SetOk { .. } => Ok(provider.is_some()),
        Response::Err { error } => Err(error),
        _ => Err("unexpected daemon response".into()),
    }
}

pub fn cmd_import(file: &str, o: &Opts) -> Response {
    if crate::cli_syncx::is_bundle(file) {
        return crate::cli_syncx::import_bundle(file, o); // T6.09
    }
    if let Some(r) = crate::cli_platform::kdbx::cmd_import(file, o) {
        return r; // T10.02 (batch: platform)
    }
    let text = match std::fs::read_to_string(file) {
        Ok(t) => Zeroizing::new(t),
        Err(e) => return Response::fail(format!("{file}: {e}")),
    };
    let entries = match cli_import_parse::parse(o.format, file, &text) {
        Ok(e) => e,
        Err(e) => return Response::fail(e),
    };
    import_entries(entries, o, Some(file))
}

/// Plan, print, and (with --yes) store `entries`. `file` is the export
/// to remind the user to delete.
pub fn import_entries(entries: Vec<Entry>, o: &Opts, file: Option<&str>) -> Response {
    run_import(entries, o, file, false)
}

pub(crate) fn import_discovered(entries: Vec<Entry>, o: &Opts) -> Response {
    run_import(entries, o, None, true)
}

fn run_import(mut entries: Vec<Entry>, o: &Opts, file: Option<&str>, discovered: bool) -> Response {
    if let Some(p) = o.prefix {
        let p = cli_import_parse::kepr_name(p);
        for e in &mut entries {
            e.name = format!("{p}_{}", e.name);
        }
    }
    let mut existing = match existing_names() {
        Ok(names) => names,
        Err(e) => return Response::fail(e),
    };
    let canaries = crate::cli_policy::Canaries::planted();
    let mut logins = crate::helper_store::Logins::default();
    let mut failed = false;
    entries.retain_mut(|entry| {
        let reason = if canaries.contains(&entry.value) {
            crate::cli_policy::CANARY_SKIP
        } else if discovered {
            match logins.prepare(entry, &mut existing, &canaries) {
                Ok(()) => return true,
                Err(reason) => reason,
            }
        } else {
            return true;
        };
        failed |= reason != crate::cli_policy::CANARY_SKIP;
        cli_ui::warn(&format!("skipping {}: {reason}", entry.name));
        false
    });
    let (keep, skipped) = plan(entries, &existing, o.overwrite);
    for e in &keep {
        let sealed = o.seal && providers::detect(None, e.value.as_str()).is_some();
        println!("{}{}", e.name, if sealed { "  (sealed)" } else { "" });
    }
    for (name, why) in &skipped {
        cli_ui::warn(&format!("skipping {name}: {why}"));
    }
    if keep.is_empty() {
        return Response::fail("nothing to import");
    }
    if !o.yes {
        cli_ui::info(&format!(
            "{} credential(s) to import; re-run with --yes",
            keep.len()
        ));
        return Response::Pong;
    }
    let (mut stored, mut sealed) = (0, 0);
    for e in keep {
        let name = e.name.clone();
        match logins.store(e, o.seal) {
            Ok(s) => {
                stored += 1;
                sealed += usize::from(s);
            }
            Err(err) => {
                failed = true;
                cli_ui::err(&format!("{name}: {err}"));
            }
        }
    }
    cli_ui::ok(&format!("imported {stored} credential(s), {sealed} sealed"));
    if failed {
        return Response::fail("some credentials could not be imported");
    }
    if let Some(file) = file {
        cli_ui::warn(&format!(
            "{file} holds every value in plain text; delete it (shred -u {file})"
        ));
    }
    Response::Pong
}

#[cfg(test)]
mod tests {
    use super::*;
    use kepr_core::generate::ZeroString;

    fn e(name: &str) -> Entry {
        Entry {
            name: name.into(),
            value: ZeroString::from_string("v".into()),
        }
    }

    #[test]
    fn plan_skips_duplicates_existing_and_invalid() {
        let existing: HashSet<String> = ["OLD".to_string()].into();
        let (keep, skipped) = plan(vec![e("A"), e("A"), e("OLD"), e("")], &existing, false);
        assert_eq!(
            keep.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(),
            ["A"]
        );
        assert_eq!(skipped.len(), 3);
        let (keep, _) = plan(vec![e("OLD")], &existing, true);
        assert_eq!(keep.len(), 1);
    }
}
