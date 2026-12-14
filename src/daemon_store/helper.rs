//! Exact, non-interactive helper operations. Hold the credential stripe from
//! the first presence check through comparison and mutation.
use crate::daemon_handlers::{handle_set, SetFlags};
use crate::daemon_session::{audit_op, quiet::handle_get_quiet};
use crate::{crypto, daemon_credlock, daemon_policy, daemon_vault, expiry, store};
use kepr_core::generate::ZeroString;
use kepr_core::protocol::{Request, Response};
use kepr_core::protocol_store::{StoreRequest, StoreResponse};
use std::path::Path;

pub(super) enum Operation<'a> {
    Lookup,
    Set(Option<&'a [u8; 32]>, &'a ZeroString),
    Erase(&'a [u8; 32]),
}

// A dangling link, a special file or an inaccessible path is not absence.
fn regular(path: &Path) -> Result<bool, ()> {
    match path.symlink_metadata() {
        Ok(m) if m.is_file() => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        _ => Err(()),
    }
}

fn inspect(uid: u32, name: &str) -> Result<Option<expiry::CredMeta>, ()> {
    if crypto::backend_is_locked() {
        return Err(());
    }
    let path = store::cred_path(uid, name);
    let mp = expiry::meta_path_for(&path);
    let present = match daemon_vault::active() {
        Some(image) => image.exists_checked(uid, name).map_err(|_| ())?,
        None => {
            regular(&mp)?;
            regular(&path)?
        }
    };
    let meta = expiry::read_meta(&mp).transpose().map_err(|_| ())?;
    if !present && meta.is_none() {
        return Ok(None);
    }
    let m = meta.unwrap_or_default();
    if !present
        || m.alias_of.is_some()
        || m.gated().is_some()
        || m.record_type.is_some()
        || m.desktop_item == Some(true)
        || m.checkout.is_some()
        || m.approvals.is_some()
    {
        return Err(());
    }
    Ok(Some(m))
}

pub(super) fn handle(uid: u32, pid: i32, user: &str, name: &str, op: Operation<'_>) -> Response {
    let verb = match op {
        Operation::Lookup => "get",
        Operation::Set(..) => "set",
        Operation::Erase(_) => "delete",
    };
    let unavailable = || Response::fail(crypto::SANITIZED_LOOKUP_ERROR);
    if store::validate_name(name).is_err() {
        audit_op(verb, None, uid, user, Err("invalid helper name"));
        return unavailable();
    }
    let upper = name.to_ascii_uppercase();
    let name = upper.as_str();
    let refuse = || {
        audit_op(verb, Some(name), uid, user, Err("helper operation refused"));
        unavailable()
    };
    if !["DOCKER_", "DOCKER2_", "GIT_", "GIT2_"]
        .iter()
        .any(|p| name.starts_with(p))
    {
        return refuse();
    }
    // Dispatch enforces set. A comparison also needs permission to read.
    if matches!(op, Operation::Set(Some(_), _)) {
        let request = Request::Store(StoreRequest::HelperLookup { name: name.into() });
        if let Some(denied) = daemon_policy::enforce(uid, pid, user, &request) {
            return denied;
        }
    }
    let _lock = daemon_credlock::lock(uid, name);
    let meta = match inspect(uid, name) {
        Ok(m) => m,
        Err(()) => return refuse(),
    };
    let expected = match op {
        Operation::Lookup if meta.is_none() => {
            audit_op(verb, Some(name), uid, user, Err("missing"));
            return Response::Store(StoreResponse::HelperMissing);
        }
        Operation::Lookup => {
            return match handle_get_quiet(uid, pid, user, name) {
                ok @ Response::GetOk { .. } => ok,
                _ => unavailable(),
            };
        }
        Operation::Set(expected, _) => expected,
        Operation::Erase(expected) => Some(expected),
    };
    if expected.is_some() != meta.is_some() {
        return refuse();
    }
    if let Some(expected) = expected {
        let Response::GetOk { value, .. } = handle_get_quiet(uid, pid, user, name) else {
            return refuse();
        };
        let observed = crate::daemon_eco::cipher::sha256(&[value.as_bytes()]);
        if !kepr_core::http_lite::ct_eq(expected, &observed) {
            return refuse();
        }
    }
    let result = match op {
        Operation::Set(_, value) => handle_set(
            uid,
            user,
            name,
            Some(value.as_str()),
            None,
            SetFlags {
                preserve_expires_at: meta.and_then(|m| m.expires_at_unix),
                ..Default::default()
            },
        ),
        Operation::Erase(_) => super::trash::erase_observed(uid, user, name),
        Operation::Lookup => unreachable!(),
    };
    match result {
        Response::SetOk { .. } | Response::DeleteOk { .. } => result,
        _ => unavailable(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon_store::{alias, testkit};
    use kepr_core::helper_names::observed;

    fn run(uid: u32, name: &str, op: Operation<'_>) -> Response {
        handle(uid, 0, "test", name, op)
    }

    #[test]
    fn only_absence_is_a_miss() {
        let uid = testkit::uid();
        assert!(matches!(
            run(uid, "DOCKER2_FREE", Operation::Lookup),
            Response::Store(StoreResponse::HelperMissing)
        ));
        testkit::set(uid, "GIT_REAL", "old");
        testkit::set_sealed(uid, "GIT_BOUND", "old");
        alias::link(uid, "GIT_ALIAS", "GIT_REAL").unwrap();
        let path = store::cred_path(uid, "GIT_CORRUPT");
        std::fs::write(expiry::meta_path_for(&path), b"{").unwrap();
        std::os::unix::fs::symlink(&path, store::cred_path(uid, "GIT_LINK")).unwrap();
        std::fs::write(store::cred_path(uid, "GIT_BAD"), b"invalid").unwrap();
        for name in [
            "GIT_BOUND",
            "GIT_ALIAS",
            "GIT_CORRUPT",
            "GIT_LINK",
            "GIT_BAD",
            "../X",
            "OTHER",
        ] {
            for op in [
                Operation::Lookup,
                Operation::Set(None, &"new".into()),
                Operation::Erase(&observed("old")),
            ] {
                assert_eq!(
                    run(uid, name, op).err_msg(),
                    Some(crypto::SANITIZED_LOOKUP_ERROR)
                );
            }
        }
        assert_eq!(testkit::value(uid, "GIT_REAL").as_deref(), Some("old"));
        assert_eq!(
            alias::target_of(uid, "GIT_ALIAS").as_deref(),
            Some("GIT_REAL")
        );
    }

    #[test]
    fn replacement_and_logout_compare_inside_the_lock() {
        for name in ["GIT_SITE", "DOCKER2_SITE"] {
            let uid = testkit::uid();
            let old = observed("original");
            assert!(run(uid, name, Operation::Set(None, &"original".into())).is_success());
            assert!(!run(uid, name, Operation::Set(None, &"duplicate".into())).is_success());
            let guard = daemon_credlock::lock(uid, name);
            let logout = std::thread::spawn(move || run(uid, name, Operation::Erase(&old)));
            assert!(run(uid, name, Operation::Set(Some(&old), &"updated".into())).is_success());
            drop(guard);
            assert!(!logout.join().unwrap().is_success());
            assert!(!run(uid, name, Operation::Set(Some(&old), &"stale".into())).is_success());
            assert_eq!(testkit::value(uid, name).as_deref(), Some("updated"));
            assert!(run(uid, name, Operation::Erase(&observed("updated"))).is_success());
            assert!(matches!(
                run(uid, name, Operation::Lookup),
                Response::Store(StoreResponse::HelperMissing)
            ));
        }
    }

    #[test]
    fn replacement_preserves_expiry_and_refuses_protection_changes() {
        let uid = testkit::uid();
        let name = "DOCKER2_POLICY";
        testkit::set(uid, name, "one");
        let path = expiry::meta_path_for(&store::cred_path(uid, name));
        let mut m = expiry::CredMeta {
            expires_at_unix: Some(u64::MAX),
            ..Default::default()
        };
        expiry::write_meta(&path, &m).unwrap();
        assert!(run(
            uid,
            name,
            Operation::Set(Some(&observed("one")), &"two".into())
        )
        .is_success());
        assert_eq!(testkit::meta(uid, name).expires_at_unix, m.expires_at_unix);
        m.requires_consent = Some(true);
        expiry::write_meta(&path, &m).unwrap();
        assert!(matches!(
            run(uid, name, Operation::Lookup),
            Response::Err { .. }
        ));
        assert!(!run(uid, name, Operation::Erase(&observed("two"))).is_success());
        assert_eq!(testkit::value(uid, name).as_deref(), Some("two"));
    }
}
