# Harness plugins

Kepr no longer ships or installs harness plugins. Harness integrations are
configuration edits written by `kepr agent install` (`src/cli_agent_install.rs`),
described in `docs/content/docs/guides/ai-agents.mdx`: a provider base URL
pointing at the session gate, and an API key that names a `KEPR_PH_*`
placeholder variable. The former plugin sources are kept under
`archive/plugins/` for historical reference and are not built, installed, or
tested.

`archive/plugins/grok/kepr/skills/kepr/SKILL.md` is written for any harness and
is the one source of kepr's guidance for the model. `kepr agent install claude`
writes it as a Claude Code skill
(`${CLAUDE_CONFIG_DIR:-~/.claude}/skills/kepr/SKILL.md`), and
`kepr agent install codex` puts its body, without the front matter, between
`<!-- kepr:begin -->` and `<!-- kepr:end -->` in
`${CODEX_HOME:-~/.codex}/AGENTS.md`; the rest of that file is left as it is.

The gate, not a harness hook, still redacts key-shaped conversation text for
Responses, Chat Completions, and Messages requests. Stored credentials,
canaries, unsafe headers, and key shapes outside supported text fields block
the request. Changed requests carry replacement markers and the response header
`x-kepr-redactions`. The local saved conversation is not rewritten. Serialized
function arguments are parsed and redacted by string leaf, preserving safe
sibling fields even for truncated PEM text; invalid argument JSON is refused.

For AgentRouter's specific Responses resource-mismatch 400, the gate retries
once without saved item IDs when every item contains its portable content.
Messages, tool-call links and encrypted reasoning remain intact. Requests using
`previous_response_id`, `conversation`, references, or unsupported items are not
retried. Authentication failures are not retried. The retry counts toward
request limits and is reported by `x-kepr-responses-retry: item-ids`. A
persistent mismatch still requires the upstream provider to use the resource
that owns its state.
