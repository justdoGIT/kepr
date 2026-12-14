// main.rs — kepr user CLI entry point.
//
// Thin client. Speaks to kepr-daemon over a Unix socket; never calls the
// credential backend directly, never needs root/sudo. The `kepr` group
// membership is the only access control — see DOCS.md.

mod cli_activity;
mod cli_agent_adapters;
mod cli_agent_adopt;
mod cli_agent_adopt_harness;
mod cli_agent_adopt_history;
mod cli_agent_adopt_remove;
mod cli_agent_cloudflare;
mod cli_agent_cmd;
mod cli_agent_codex;
mod cli_agent_db;
mod cli_agent_db_rotate;
mod cli_agent_detect;
mod cli_agent_doctor;
mod cli_agent_egress;
mod cli_agent_install;
mod cli_agent_kube;
mod cli_agent_omp;
mod cli_agent_omp_config;
mod cli_agent_plugin;
mod cli_agent_run;
mod cli_agent_sandbox;
mod cli_agent_shim;
mod cli_args;
mod cli_clip;
mod cli_cmds;
mod cli_copy;
mod cli_discover;
mod cli_doctor;
mod cli_doctor_hardening;
mod cli_doctor_host;
mod cli_endpoint;
mod cli_envdump;
mod cli_exec;
mod cli_extra;
mod cli_fido2;
mod cli_health;
mod cli_help;
mod cli_history;
mod cli_import;
mod cli_import_parse;
mod cli_inject;
mod cli_input;
mod cli_leaked;
mod cli_manifest;
mod cli_mask;
mod cli_mcp;
mod cli_memfs;
mod cli_mode;
mod cli_more;
mod cli_privacy;
mod cli_record;
mod cli_recovery;
mod cli_repo_guard;
mod cli_repo_policy;
mod cli_rotate;
mod cli_sandbox_auth;
mod cli_sandbox_bus; // T13.28
mod cli_sandbox_dirs;
mod cli_sandbox_relay;
mod cli_sandbox_runtime;
mod cli_sandbox_seccomp;
mod cli_sandbox_stdio;
mod cli_sandbox_sys;
mod cli_sandbox_workspace;
mod cli_scan;
mod cli_share;
mod cli_ssh;
mod cli_ssh_agent;
mod cli_status;
mod cli_totp;
mod cli_ui;
mod cli_usage;
mod cli_workspace;
mod client;
mod helper_client;
mod helper_docker;
mod helper_git;
mod helper_store;
mod sync;
mod sync_aws_sm;
mod sync_gcp_sm;
mod sync_http;
mod sync_vault;

// ── P2–P11 ticket batches (2026-10-05): one `cli_<batch>` directory module
// per batch, declared under its own marker (registered in cli_more.rs).
// batch: vault
mod cli_vault;
// batch: seal
mod cli_seal;
// batch: store
mod cli_store;
// batch: records
mod cli_recordsx;
// batch: share
mod cli_sharing;
// batch: sync
mod cli_syncx;
// batch: policy
mod cli_policy;
// batch: gate
mod cli_gatex;
// batch: aws
mod cli_aws;
// batch: eco
mod cli_eco;
// batch: platform
mod cli_platform;
// batch: session
mod cli_sandbox_landlock; // T1.23
mod cli_session;
// batch: desktop
mod cli_desktop;
// end of batches

use cli_args::parse_args;
use cli_ui::{err, json_mode, print_json};
use kepr_core::protocol::Response;

fn main() {
    // Unknown verbs are rejected inside CliActivity::parse (called from
    // parse_args), so when parse_args succeeds, `command` is always one
    // of the known canonical activities — dispatch can't fall through.
    //
    // On parse failure: honour --json mode, if it was already seen on
    // argv, by emitting a Response::Err on stdout with no stderr noise.
    // Verbs with their own small parsers (cli_extra.rs).
    cli_session::profile::apply(); // T11.16: --profile / KEPR_PROFILE
    let raw: Vec<String> = std::env::args().collect();
    if let Some(pos) = raw.iter().skip(1).position(|a| !a.starts_with("--")) {
        let verb = raw[pos + 1].as_str();
        let tail = &raw[pos + 2..];
        if matches!(tail, [flag] if matches!(flag.as_str(), "help" | "--help" | "-h")) {
            if let Some(usage) = cli_help::area_help_text(verb) {
                println!("{usage}");
                return;
            }
        }
        let more = cli_more::is_verb(verb);
        if (more || cli_extra::VERBS.contains(&verb))
            && !(verb == "audit" && cli_args::unanchored_audit_verify(tail))
        {
            cli_mode::init_from_argv(&raw);
            let resp = if more {
                cli_more::dispatch(verb, tail)
            } else {
                cli_extra::dispatch(verb, tail)
            };
            // Use the output mode selected by the original argv.
            if json_mode() {
                print_json(&resp);
            } else if let Response::Err { error } = &resp {
                err(error);
            }
            std::process::exit(if resp.is_success() { 0 } else { 1 });
        }
    }

    let args = match parse_args(&raw) {
        Ok(a) => a,
        Err(e) => {
            if json_mode() {
                print_json(&Response::fail(e));
            } else {
                err(&e);
            }
            std::process::exit(1);
        }
    };

    let resp = args.command.dispatch(&args);

    if args.json {
        print_json(&resp);
    }
    if !resp.is_success() {
        std::process::exit(1);
    }
}
