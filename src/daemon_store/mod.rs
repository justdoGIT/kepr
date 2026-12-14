// daemon_store/ — the `store` ticket batch, daemon side: tags and folders
// (T5.01), search (T11.1), trash (T11.2), aliases (T11.5), delete-all
// (T11.9), duplicates (T11.4), verify (T11.10), history diff (T11.3).
// Requests arrive as `Request::Store` via daemon_extra.rs;
// `Request::Delete` comes to `handle_rm` from daemon_dispatch.rs.

mod alias;
mod diff;
mod dupes;
pub mod files;
mod helper;
mod organize;
mod pattern;
mod search;
mod trash;
mod verify;
mod wipe;

use kepr_core::protocol::Response;
use kepr_core::protocol_store::StoreRequest;

/// `kepr ls` hook: aliases have no value file, so list them here.
pub use alias::infos as alias_infos;
/// `Get` hook: an alias reads its target, under the target's policy.
pub use alias::resolve as resolve_alias;
/// `handle_set` hook: keep tags / folder across a value replacement.
pub use organize::carry_over;
/// T6.02 (sync batch): `kepr folder share FOLDER` reads folders the same way.
pub use organize::normalize_folder;
/// `Request::Delete`: into the trash (T11.2).
pub use trash::handle_rm;
/// The expiry sweeper's hook: purge old trash entries.
pub use trash::sweep as sweep_trash;

pub fn dispatch(uid: u32, peer_pid: i32, username: &str, r: StoreRequest) -> Response {
    match r {
        StoreRequest::HelperLookup { name } => {
            helper::handle(uid, peer_pid, username, &name, helper::Operation::Lookup)
        }
        StoreRequest::HelperSet {
            name,
            expected,
            value,
        } => helper::handle(
            uid,
            peer_pid,
            username,
            &name,
            helper::Operation::Set(expected.as_ref(), &value),
        ),
        StoreRequest::HelperErase { name, expected } => helper::handle(
            uid,
            peer_pid,
            username,
            &name,
            helper::Operation::Erase(&expected),
        ),
        StoreRequest::Organize {
            name,
            add_tags,
            remove_tags,
            folder,
        } => organize::handle_organize(
            uid,
            username,
            &name,
            (&add_tags, &remove_tags),
            folder.as_deref(),
        ),
        StoreRequest::Search { pattern } => search::handle_search(uid, username, &pattern),
        StoreRequest::TrashList => trash::handle_list(uid, username),
        StoreRequest::TrashRestore { name } => trash::handle_restore(uid, username, &name),
        StoreRequest::TrashPurge { name } => trash::handle_purge(uid, username, name.as_deref()),
        StoreRequest::DeleteNow { name } => alias::remove_if_alias(uid, username, &name)
            .unwrap_or_else(|| crate::daemon_handlers::handle_delete(uid, username, &name)),
        StoreRequest::Link { alias, target } => alias::handle_link(uid, username, &alias, &target),
        StoreRequest::DeleteAll { confirm } => wipe::handle_delete_all(uid, username, confirm),
        StoreRequest::Dupes => dupes::handle_dupes(uid, username),
        StoreRequest::DupesMerge { keep } => dupes::handle_merge(uid, username, &keep),
        StoreRequest::VerifyStore => verify::handle_verify(uid, username),
        StoreRequest::HistoryDiff { name, from, to } => {
            diff::handle_diff(uid, username, &name, from, to)
        }
    }
}

#[cfg(test)]
pub mod testkit;
