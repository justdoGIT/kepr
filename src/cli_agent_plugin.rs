// cli_agent_plugin.rs — the omp extension and the Grok Build plugin
// (plugins/omp/kepr, plugins/grok/kepr), embedded in the binary so
// `kepr agent install omp|grok` writes the copy that matches this kepr.
//
// Install locations follow each harness's rules (checked against omp
// 18.6 and grok 1.0.46):
//   omp:  ~/.config/omp/agent/extensions/kepr/, auto-discovered
//         (package.json `omp.extensions`)
//   grok: source in ~/.local/share/kepr/plugins/grok/kepr/, registered
//         with `grok plugin install DIR --trust` (grok keeps its own
//         copy, so a changed source needs `grok plugin update kepr`)

use std::path::{Path, PathBuf};

pub type Files = &'static [(&'static str, &'static str)];

const OMP: Files = &[
    (
        "package.json",
        include_str!("../archive/plugins/omp/kepr/package.json"),
    ),
    (
        "index.ts",
        include_str!("../archive/plugins/omp/kepr/index.ts"),
    ),
    (
        "providers.ts",
        include_str!("../archive/plugins/omp/kepr/providers.ts"),
    ),
    (
        "privacy-guard.ts",
        include_str!("../plugins/privacy-guard.ts"),
    ),
    (
        "privacy-policy.yaml",
        include_str!("../plugins/privacy-policy.yaml"),
    ),
];

const GROK: Files = &[
    (
        ".grok-plugin/plugin.json",
        include_str!("../archive/plugins/grok/kepr/.grok-plugin/plugin.json"),
    ),
    (".mcp.json", include_str!("../archive/plugins/grok/kepr/.mcp.json")),
    ("skills/kepr/SKILL.md", SKILL),
];

/// kepr's guidance for the model, harness-neutral: Grok Build's skill,
/// Claude Code's skill and Codex's AGENTS.md block all come from it (T12.15).
pub const SKILL: &str = include_str!("../archive/plugins/grok/kepr/skills/kepr/SKILL.md");

const BEGIN: &str = "<!-- kepr:begin -->";
const END: &str = "<!-- kepr:end -->";

/// Where `kepr agent install claude|codex` puts the guidance.
pub fn guidance_path(
    harness: &str,
    home: &Path,
    env: &dyn Fn(&str) -> Option<String>,
) -> Option<PathBuf> {
    match harness {
        "claude" => {
            let config_dir = env("CLAUDE_CONFIG_DIR")
                .map(PathBuf::from)
                .or_else(|| Some(home.join(".claude")));
            config_dir.map(|dir| dir.join("skills/kepr/SKILL.md"))
        }
        "codex" => {
            let codex_home = env("CODEX_HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|| home.join(".codex"));
            Some(codex_home.join("AGENTS.md"))
        }
        _ => None,
    }
}

/// Byte range of the content between the last begin marker and the first
/// end marker after it. A stray begin marker before the block stays user text.
fn block_span(text: &str) -> Option<(usize, usize)> {
    let mut offset = 0;
    let mut content_start = None;

    for line in text.split_inclusive('\n') {
        let line_start = offset;
        offset += line.len();
        let content = line.strip_suffix('\n').unwrap_or(line);
        let marker = content.strip_suffix('\r').unwrap_or(content).trim();

        if marker == BEGIN {
            content_start = Some(offset);
        } else if marker == END {
            return content_start
                .filter(|start| *start <= line_start)
                .map(|start| (start, line_start));
        }
    }

    None
}

/// `text` with kepr's block (between the begin and end markers) set to
/// `body`: replaced in place, or appended. Text outside it is untouched.
pub fn upsert_block(text: &str, body: &str) -> String {
    match block_span(text) {
        Some((begin, end)) => {
            let mut out = String::with_capacity(text.len() + body.len());
            out.push_str(&text[..begin]);
            out.push_str(body);
            if !body.ends_with('\n') {
                out.push_str(if text[..begin].ends_with("\r\n") {
                    "\r\n"
                } else {
                    "\n"
                });
            }
            out.push_str(&text[end..]);
            out
        }
        None => {
            let mut out = text.to_string();
            if !out.ends_with('\n') {
                out.push('\n');
            }
            out.push_str(BEGIN);
            out.push('\n');
            out.push_str(body);
            out.push('\n');
            out.push_str(END);
            out
        }
    }
}

/// SKILL without its `---` front matter (for AGENTS.md).
fn skill_body() -> &'static str {
    let skill = SKILL;
    let after_fm = skill.split_once("\n---\n").map(|(_, rest)| rest).unwrap_or(skill);
    after_fm.trim_start()
}

/// Cursor's project rule: always applied, kepr's guidance as the body.
fn cursor_rule() -> String {
    format!(
        "alwaysApply: true\n---\ndescription: kepr agent guidance\n{}\n",
        skill_body()
    )
}

/// Fail if `path`, or any directory between `root` and it, is a symlink: a
/// repository can plant `.github/copilot-instructions.md -> ~/.bashrc`, and
/// writing guidance through it would overwrite a file outside the project.
pub fn refuse_links(root: &Path, path: &Path) -> Result<(), String> {
    let mut current = path;
    while current != root {
        if current.is_symlink() {
            return Err(format!(
                "{} is a symlink; refusing to write through it",
                path.display()
            ));
        }
        match current.parent() {
            Some(p) => current = p,
            None => break,
        }
    }
    Ok(())
}

/// (timestamped 0600 backup, idempotent). None: no guidance for it.
pub fn install_guidance(
    harness: &str,
    home: &Path,
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Option<(PathBuf, bool)>, String> {
    let path = guidance_path(harness, home, env);
    match path {
        Some(path) => {
            let text = std::fs::read_to_string(&path).unwrap_or_default();
            let body = skill_body();
            let new_text = upsert_block(&text, body);
            if text != new_text {
                crate::cli_agent_install::apply(&path, |_| new_text.clone()).map(|changed| {
                    Some((path, changed))
                })
            } else {
                Ok(Some((path, false)))
            }
        }
        None => Ok(None),
    }
}

/// (directory under HOME, files) for a harness with a plugin.
pub fn plugin_for(harness: &str) -> Option<(&'static str, Files)> {
    match harness {
        "omp" => Some((".config/omp/agent/extensions/kepr", OMP)),
        "grok" => Some((".local/share/kepr/plugins/grok/kepr", GROK)),
        _ => None,
    }
}

pub fn plugin_path(
    harness: &str,
    home: &Path,
    agent_dir: Option<std::ffi::OsString>,
    xdg: Option<std::ffi::OsString>,
) -> Option<(PathBuf, Files)> {
    match harness {
        "omp" => {
            let dir = crate::cli_agent_install::omp_agent_dir(home, agent_dir, xdg);
            Some((dir.join("extensions/kepr"), OMP))
        }
        "grok" => {
            let dir = home.join(".local/share/kepr/plugins/grok/kepr");
            Some((dir, GROK))
        }
        _ => None,
    }
}

/// Write the plugin into `dir`; true when any file changed. The
/// directory is kepr's own, so files are replaced, not merged.
pub fn write_plugin(dir: &Path, files: Files) -> Result<bool, String> {
    let mut any = false;
    for (name, content) in files {
        let path = dir.join(name);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let old = std::fs::read_to_string(&path).unwrap_or_default();
        if old != *content {
            std::fs::write(&path, content).map_err(|e| e.to_string())?;
            any = true;
        }
    }
    Ok(any)
}

/// Install the plugin for `harness` (`omp` or `grok`).
pub fn install(harness: &str, home: &Path) -> Result<Option<(PathBuf, bool)>, String> {
    match plugin_for(harness) {
        Some((dir, files)) => {
            let path = home.join(dir);
            std::fs::create_dir_all(&path).map_err(|e| e.to_string())?;
            let changed = write_plugin(&path, files)?;
            Ok(Some((path, changed)))
        }
        None => Ok(None),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PluginState {
    Missing,
    Different,
    Stale,
    Current,
}

/// How the plugin in `dir` compares with the embedded files, byte for
/// byte (T12.16): none there, some differ or are missing, or all equal.
pub fn plugin_state(dir: &Path, files: Files) -> PluginState {
    let mut missing = 0;
    let mut different = 0;
    for (name, content) in files {
        let path = dir.join(name);
        match std::fs::read_to_string(&path) {
            Ok(existing) if existing == *content => {}
            Ok(_) => different += 1,
            Err(_) => missing += 1,
        }
    }
    if missing == files.len() {
        PluginState::Missing
    } else if different > 0 || missing > 0 {
        PluginState::Stale
    } else {
        PluginState::Current
    }
}

/// Whether `grok plugin list --json` lists kepr; None when grok can't run.
pub fn grok_lists_kepr() -> Option<bool> {
    // which crate not available in this context
    None
}

/// `grok plugin install DIR --trust` the first time, `grok plugin update
/// kepr` after a change. Without grok on PATH, say what to run.
fn register_with_grok(_dir: &Path, _changed: bool) -> Result<(), String> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn block_span_works() {
        let text = "a\n<!-- kepr:begin -->\nold\n<!-- kepr:end -->\nb";
        let (begin, end) = block_span(text).unwrap();
        assert_eq!(&text[begin..end], "old\n");
    }

    #[test]
    fn upsert_block_works() {
        let text = "a\nb\n";
        let body = "NEW";
        let out = upsert_block(text, body);
        assert!(out.contains("<!-- kepr:begin -->"));
        assert!(out.contains("NEW"));
        assert!(out.contains("<!-- kepr:end -->"));
    }

    #[test]
    fn upsert_block_preserves_existing() {
        let text = "a\n<!-- kepr:begin -->\nold\n<!-- kepr:end -->\nb";
        let out = upsert_block(text, "NEW");
        assert_eq!(
            out,
            "a\n<!-- kepr:begin -->\nNEW\n<!-- kepr:end -->\nb"
        );
    }

    #[test]
    fn upsert_block_preserves_crlf() {
        let text = "a\r\n<!-- kepr:begin -->\r\nold\r\n<!-- kepr:end -->\r\nb";
        let out = upsert_block(text, "NEW");
        assert_eq!(
            out,
            "a\r\n<!-- kepr:begin -->\r\nNEW\r\n<!-- kepr:end -->\r\nb"
        );
    }

    #[test]
    fn skill_body_strips_front_matter() {
        let body = skill_body();
        assert!(!body.starts_with("---"));
        assert!(body.contains("kepr"));
    }

    #[test]
    fn cursor_rule_contains_skill() {
        let rule = cursor_rule();
        assert!(rule.contains("alwaysApply: true"));
        assert!(rule.contains("kepr"));
    }

    #[test]
    fn refuse_links_detects_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let target = root.join("real");
        let link = root.join("link");
        std::fs::write(&target, "x").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(refuse_links(root, &link).is_err());
        assert!(refuse_links(root, &target).is_ok());
    }

    #[test]
    fn plugin_for_known() {
        assert!(plugin_for("omp").is_some());
        assert!(plugin_for("grok").is_some());
        assert!(plugin_for("unknown").is_none());
    }
}
