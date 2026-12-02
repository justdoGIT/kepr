// cli_help.rs — plain `kepr help` and command-specific help.
//
// The request parser and help output live here so the argument parser
// can short-circuit help before attempting a daemon connection.

use crate::cli_args::VERSION;

#[derive(Debug, PartialEq, Eq)]
pub enum HelpRequest {
    General,
    Command(String),
}

pub fn help_request(args: &[String]) -> Option<HelpRequest> {
    match args {
        [first, ..] if first == "help" => match args.get(1) {
            Some(topic) if !topic.starts_with('-') => Some(HelpRequest::Command(topic.clone())),
            _ => Some(HelpRequest::General),
        },
        [first, ..] if first == "--help" || first == "-h" => Some(HelpRequest::General),
        [command, flag, ..] if flag == "help" || flag == "--help" || flag == "-h" => {
            Some(HelpRequest::Command(command.clone()))
        }
        _ => None,
    }
}

fn command_help_text(command: &str) -> Option<&'static str> {
    Some(match command {
"set" => concat!(
    "USAGE:\n  kepr set KEY [stdin | value VALUE | generate] ",
    "[gen-kind KIND] [ttl SECS] [requires-consent] [requires-fido2]\n\n",
    "Store a credential. `stdin` reads from stdin; `value` supplies a value; ",
    "`generate` creates one.",
),
"get" => "USAGE:\n  kepr get KEY [quiet] [export]\n\nDecrypt and print KEY. `quiet` prints only the value; `export` prints a shell assignment.",
"list" | "ls" => "USAGE:\n  kepr list\n\nList stored credential names. Alias: ls.",
"delete" | "rm" => "USAGE:\n  kepr delete KEY [force]\n\nDelete KEY. Alias: rm.",
"check" => "USAGE:\n  kepr check\n\nVerify that stored credentials can be decrypted.",
"lock" => "USAGE:\n  kepr lock\n\nLock the password-protected credential store.",
"unlock" => "USAGE:\n  kepr unlock\n\nUnlock the password-protected credential store with the masked password prompt.",
"status" => "USAGE:\n  kepr status\n\nShow whether the credential store is locked and password-protected.",
"exec" => "USAGE:\n  kepr exec [env CSV | memfd CSV | manifest PATH] [--] COMMAND [ARGS...]\n\nRun COMMAND with selected credentials provided through the environment or sealed memfds. The `--` separator is optional.",
"doctor" => "USAGE:\n  kepr doctor\n\nCheck common Kepr setup requirements.",
"env" => "USAGE:\n  kepr env [env CSV | manifest PATH]\n\nPrint shell export statements for the selected credentials.",
"rotate" => "USAGE:\n  kepr rotate KEY hook PATH [gen-kind KIND]\n\nGenerate a replacement value, validate it with PATH, and commit only when the hook succeeds.",
"audit-verify" => "USAGE:\n  kepr audit-verify\n\nVerify the append-only audit hash chain.",
"sync-push" => "USAGE:\n  kepr sync-push KEY url SCHEME:PATH\n\nPush KEY to a supported remote secret store.",
"sync-pull" => "USAGE:\n  kepr sync-pull KEY url SCHEME:PATH\n\nFetch a remote secret and store it as KEY.",
"fido2-register" => "USAGE:\n  kepr fido2-register LABEL CRED_ID COSE_KEY\n\nRegister a FIDO2 credential for assertions.",
"fido2-list" => "USAGE:\n  kepr fido2-list\n\nList registered FIDO2 credentials.",
"protect-agent" => "USAGE:\n  kepr protect-agent NAME [--] COMMAND [ARGS...]\n\nRun an agent command with Kepr-managed credentials. The `--` separator is optional.",
"agent" => concat!(
    "USAGE:\n  kepr agent add NAME [--for PROVIDER] [--stdin]\n",
    "  kepr agent add-cloudflare\n",
    "  kepr agent run HARNESS [--workspace PATH | --workspace-session SESSION] ",
    "[--compatibility [--display wayland|x11]] [-- ARGV...]\n",
    "  kepr agent install HARNESS\n  kepr agent doctor [--json]\n\n",
    "add-cloudflare seals the existing CLOUDFLARE_AI_GATEWAY_API_KEY together ",
    "with CLOUDFLARE_ACCOUNT_ID and CLOUDFLARE_GATEWAY_ID inside the daemon. ",
    "No credential values are returned. Protected applications receive session ",
    "placeholders and a local gate URL, not the real API key.\n",
    "Custom harnesses use data-only profiles under kepr/harnesses in XDG_CONFIG_HOME.\n",
    "--display opts into host display and clipboard access in sandboxed compatibility ",
    "mode and enables network isolation. It also exposes screen and input control; ",
    "protected launches refuse it.\n",
),
        "daemon" => "USAGE:\n  kepr-daemon\n\nRoot systemd service that owns all encrypt/decrypt/delete operations and audit logging. Starts automatically on boot; rarely invoked directly.",
        "kepr-gate" => "USAGE:\n  kepr-gate [--serve]\n\nLocal proxy for agent sessions. Started by `kepr agent run` (user mode) or `kepr-gate.service` (system mode). Swaps session placeholders for real keys on the way to provider hosts. `--serve` runs as the system daemon's gate endpoint.",
        "kepr-relay" => "USAGE:\n  kepr-relay [--listen ADDR] [--max-ttl SECS] [--rate PER_MINUTE]\n\nOptional relay for one-time share links (`kepr share key send`). Defaults: 127.0.0.1:8737, 7-day TTL, 60 requests/min per address. Put behind a TLS reverse proxy for remote access.",
        "docker-credential-kepr" => "USAGE:\n  docker-credential-kepr [get|store|erase|list]\n\nDocker credential-helper protocol wrapper over the kepr socket. Point `docker login` at this binary instead of storing tokens in ~/.docker/config.json.",
        "git-credential-kepr" => "USAGE:\n  git-credential-kepr [get|store|erase]\n\nGit credential-helper wrapper over the kepr socket. Use as the `credential.helper` so git never stores passwords in plain text.",
        _ => return None,
    })
}

pub fn print_help_for(topic: Option<&str>) -> Result<(), String> {
    match topic {
        None => print_help(),
        Some(command) => {
            let text = command_help_text(command)
                .ok_or_else(|| format!("unknown command for help: {command}"))?;
            println!(
                "{text}\n\nOptions accept bare names or their `--`-prefixed forms (for example, `quiet` and `--quiet`)."
            );
        }
    }
    Ok(())
}

pub fn print_help() {
    print!(
        r#"kepr {VERSION} — credential manager

USAGE:
  kepr [GLOBAL_FLAGS] COMMAND [ARGS...]
  kepr help [COMMAND]
  kepr COMMAND help

COMMANDS:
  help [COMMAND]                       show general or command-specific help
  set KEY [stdin|value V|generate] [gen-kind KIND] [ttl SECS] [requires-consent] [requires-fido2]
  get KEY [quiet] [export]
  list                                 (alias: ls)
  delete KEY [force]                   (alias: rm)
  lock | unlock | status               password-protect or inspect the store
  exec [env CSV|memfd CSV|manifest PATH] [--] COMMAND ARGS
  doctor                               diagnose common setup issues
  env [env CSV|manifest PATH]          emit `export VAR='value'` lines for eval
  rotate KEY hook PATH [gen-kind KIND] atomic rotation
  audit-verify                         verify the hash-chained audit log
  sync-push KEY url SCHEME:PATH        push KEY's value to a remote
  sync-pull KEY url SCHEME:PATH        pull KEY's value from a remote
  fido2-register LABEL CRED_ID COSE_KEY register a FIDO2 key
  fido2-list                           list registered FIDO2 keys
  protect-agent NAME [--] COMMAND ARGS  run CMD with Kepr-managed creds
  agent add-cloudflare                 seal existing Cloudflare login inside the daemon
  agent run HARNESS [--workspace PATH]  protected run; defaults to current folder (or reuse a session)
  agent install HARNESS | agent doctor install or check protected harness integration
  kepr-daemon                          root systemd service; owns encrypt/decrypt/delete + audit log
  kepr-gate [--serve]                  local proxy; swaps session placeholders for real keys
  kepr-relay [--listen ADDR]           one-time share-link relay (defaults 127.0.0.1:8737)
  docker-credential-kepr               docker credential-helper over the kepr socket
  git-credential-kepr                  git credential-helper over the kepr socket
{more_help}

GLOBAL OPTIONS (bare names or `--`-prefixed names are accepted):
  json / --json       machine-readable output; no stderr on clean errors
  color / --color     enable ANSI colours (default is plain text)
  no-color / --no-color force plain text (overrides CLICOLOR_FORCE=1)
  version / --version print the version
  help / --help       print general help; use COMMAND help for command help

ENVIRONMENT:
  NO_COLOR           any value disables colours (overrides color)
  CLICOLOR_FORCE=1   enables colours without color

EXAMPLES:
  kepr help                            # general command reference
  kepr list help                       # command-specific help; no daemon connection
  kepr unlock help
  kepr set OPENAI_API_KEY              # interactive, masked input
  kepr set BOB_TOKEN generate          # auto-generate
  printf '%s\n' secret | kepr set MY_KEY stdin
  kepr set TMP_TOKEN generate ttl 3600 # expires in 1h
  kepr lock                            # Argon2id-protect the master key
  kepr unlock                          # unlock with the masked password prompt
  kepr status                          # show locked/protection state
  kepr set API_KEY requires-fido2  # interactive, masked input
  kepr get OPENAI_API_KEY              # decrypt and print
  kepr get OPENAI_API_KEY export       # print as: export VAR=value
  kepr get OPENAI_API_KEY quiet        # raw value only
  kepr json get OPENAI_API_KEY         # json output for scripts
  kepr ls                              # alias for list
  kepr rm BOB_TOKEN force              # delete without prompt
  kepr check                           # verify all decrypt ok
  kepr exec memfd OPENAI_API_KEY python train.py
  kepr exec env OPENAI_API_KEY python train.py
  kepr doctor                          # ✓/✗ list of setup checks
  kepr rotate STRIPE_KEY hook ./bin/refresh-stripe.sh
  kepr sync-push DB_PASS url vault:secret/team/db_pass
  kepr sync-push DB_PASS url aws-sm:prod/db/password
  kepr sync-push DB_PASS url gcp-sm:projects/myproj/secrets/db_pass
  eval "$(kepr env env DB_PASS,DB_USER)"
  kepr exec python train.py            # .kepr.toml discovery

MANIFEST:
  Place a `.kepr.toml` in the project root:
    [env]
    required = ["DB_PASS", "DB_USER", "OPENAI_API_KEY"]
  Then `kepr exec python train.py` and `kepr env` need no options.
  `env CSV` overrides the manifest; `manifest PATH` pins a different file.

  Every bare option also accepts a `--` prefix (for example, `json` and `--json`).
  For `exec` and `protect-agent`, the optional `--` separates Kepr options from the child command.

  View audit log: journalctl -t kepr-daemon
    journalctl -t kepr-daemon KEPR_OP=get
"#,
        more_help = crate::cli_more::help(),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(args: &[&str]) -> Vec<String> {
        args.iter().map(|arg| (*arg).to_string()).collect()
    }

    #[test]
    fn recognizes_plain_general_and_command_help_forms() {
        assert_eq!(help_request(&words(&["help"])), Some(HelpRequest::General));
        assert_eq!(
            help_request(&words(&["help", "list"])),
            Some(HelpRequest::Command("list".to_string()))
        );
        assert_eq!(
            help_request(&words(&["list", "help"])),
            Some(HelpRequest::Command("list".to_string()))
        );
        assert_eq!(
            help_request(&words(&["unlock", "--help"])),
            Some(HelpRequest::Command("unlock".to_string()))
        );
        assert_eq!(help_request(&words(&["get"])), None);
    }

    #[test]
    fn every_supported_command_and_alias_has_help() {
        for command in [
            "set",
            "get",
            "list",
            "ls",
            "delete",
            "rm",
            "check",
            "lock",
            "unlock",
            "status",
            "exec",
            "doctor",
            "env",
            "rotate",
            "audit-verify",
            "sync-push",
            "sync-pull",
            "fido2-register",
            "fido2-list",
            "protect-agent",
            "daemon",
            "kepr-gate",
            "kepr-relay",
            "docker-credential-kepr",
            "git-credential-kepr",
        ] {
            assert!(
                command_help_text(command).is_some(),
                "missing help for {command}"
            );
        }
    }

    #[test]
    fn command_usage_prefers_bare_option_names() {
        assert!(command_help_text("set")
            .unwrap()
            .contains("[stdin | value VALUE"));
        assert!(command_help_text("get")
            .unwrap()
            .contains("[quiet] [export]"));
        assert!(command_help_text("delete").unwrap().contains("[force]"));
        assert!(command_help_text("rotate")
            .unwrap()
            .contains("KEY hook PATH"));
        assert!(command_help_text("sync-pull")
            .unwrap()
            .contains("KEY url SCHEME:PATH"));
        assert!(command_help_text("exec")
            .unwrap()
            .contains("env CSV | memfd CSV"));
    }
}
