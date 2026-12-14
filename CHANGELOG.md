# Changelog

All notable changes to this project are documented here.
This project adheres to [Semantic Versioning](https://semver.org/).

## [unreleased]
- Replace the embedded harness plugins with configuration edits: `kepr agent
  install omp` now requires a fixed gate port and rewrites only OMP's bundled
  provider ids in `models.yml` (gate URL plus a placeholder variable name),
  while an ordinary run reuses that port and a private workspace stages its
  own file.
- Remove the embedded OMP and Grok Build plugins; harness integrations are
  configuration-only, and the guidance written for Claude Code and Codex is
  unchanged.
- Make `kepr agent doctor` report an OMP `models.yml` that does not route
  through the gate, and refuse an ordinary OMP launch before starting a gate
  when the configured port is missing or differs.
- Check installed agent gate startup with a bounded readiness probe and
  deterministic diagnostics, without retrieving vault credentials.
- Inspect Google generation and SSE requests, scrub structured tool data,
  and reject unreviewed queries, media, cached state and signed-history
  replay instead of forwarding opaque content.
- Own opt-in runit daemon/SSH-agent installation and the Git signing adapter
  in Kepr; establish the daemon-only memory-lock limit before dropping to
  the vault owner, without exporting private SSH keys.
- Wait for live runit control pipes before cutting over Kepr listeners, and
  recover an already-installed service handoff without reinstalling active
  supervisors or starting an unmanaged daemon.
- Extend gated-launch authentication-cache isolation beyond Codex and keep
  newly created harness artifacts private; refuse an unisolated fallback
  when credential caches would otherwise be readable.
- Document locked-store startup, evidence-preserving audit recovery, complete
  audit backups, and the difference between owner-only OAuth files and
  brokered/encrypted credentials.
- Route provider key rotation through a daemon-owned gate: bootstrap names stay
  in Kepr, replacements are validated before commit, and post-create failures
  trigger provider revocation using the returned key identifier. Reviewed flows
  cover OpenAI, OpenRouter and Venice; Fireworks and Moonshot remain manual
  because their control planes do not provide the same key-only lifecycle
  contract.
- Add reviewed OMP routes and privacy coverage for Fireworks, Moonshot CN and
  Venice without allowing unbound or non-placeholder provider configuration.
- Let MCP's parser receive explicit credential grants and request budgets, and
  keep its stdout JSON-RPC-only even when the global `--json` flag is set.
- Restart the installed user daemon during source installation, scoped to its
  authenticated Unix socket/profile; also restart an existing system gate
  service instead of leaving the previous binary running.
- Persist metadata-only gate intent records before outbound requests, fsync them
  through the daemon-owned channel, record bounded results, and reconcile
  missing results as explicit `Unknown` records on daemon startup.
- Bind every `kepr mcp` database and SSH tool call to an operator grant: the
  session's tenant, workspace and connector account are checked with
  `authz::decide` before the target is touched, and `--allow-admin` is required
  for DDL.
- Refuse MCP tool arguments that do not match the declared schema and SQL that
  is not exactly one statement (semicolons and backslash escapes are refused),
  so a `db_query` can neither chain statements nor reach DDL without the
  `admin` action.
- Make protected `kepr agent run HARNESS` snapshot the current folder automatically;
  add `--workspace PATH` for another folder and keep `--workspace-session` for reuse.
- Make private workspace launches reachable: reopen top-level runtime roots such
  as `/usr` from the filesystem root instead of rejecting their `/` parent, so
  a protected `kepr agent run` over a prepared session starts and its edits are
  reviewable.
- Refuse to generate a replacement master key when the credential store is
  non-empty, preventing silent loss of access after an unsealed key disappears.
- Reject cross-credential HTTPS placeholders using immutable destination/slot
  indexes; retain valid aliases for the same credential.
- Bound Git credential names in a separate digest namespace and verify stored
  host/protocol before erasing. Add explicit, identity-checked legacy migration.
- Fail closed when OMP safety checks are missing, malformed, or unavailable;
  reject oversized hook input rather than silently dropping conversation text.
- Bound OMP redaction cache bytes and queued work without retaining sensitive
  input as cache keys; handle child pipe failures without global error suppression.
- Preserve JSON tool-argument structure during PEM redaction and borrow unchanged
  request bodies; map escaped-text matches without per-byte offset allocations.
- Port review-worktree fixes for tracked release Cargo configuration, staged API
  publication, and bounded retry of transient unlock-dialog executable contention.
- Route Cloudflare AI Gateway requests through the gate and protect omp
  harness sessions from broken-pipe (EPIPE) stream terminations.
- Use `/run/user/<uid>/kepr` as the Linux user-socket default instead of a
  home-state runtime; explicit `kepr-daemon --user` overrides inherited
  system mode and keeps password-protected stores locked until unlock.
- Restore daemon policy loading, profile isolation, sealed-key startup,
  idle/sleep locking, per-peer rate limits, absolute request deadlines,
  private file creation, and sealed-descriptor delivery. Reuse existing
  implementations instead of duplicating startup code or suppressing warnings.
- Document boot-time runit/elogind setup and PAM password-token ordering;
  isolate CLI test runtimes, saved checkout tokens, and Git signing/hooks
  from the user's environment.
- Restore `kepr set --profile NAME` implicit generation and the Debian
  removal script's executable permissions.
- Add rsync-backed device sync and an opt-in hourly systemd user timer.

- Recover audit logs that end in crash-written NUL padding, with regression
  coverage for the daemon restart path.
- Support plain `help` and per-command help in both Kepr command binaries;
  complete all CLI verbs and help forms in Bash.
- Accept option names with or without `--`; add bare-option completion and
  optional child-command separators for `exec` and `protect-agent`.

Populated automatically by `git-cliff` on each tagged release via
`.github/workflows/release.yml`.

<!-- git-cliff appends new release sections above this line on tag. -->
