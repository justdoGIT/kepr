// cli_agent_plugin.rs — harness guidance (SKILL/AGENTS.md blocks).
// Kepr no longer ships or installs harness plugins; harness integrations
// are configured through generic harness config.

use std::path::{Path, PathBuf};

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
    let after_fm = skill
        .split_once("\n---\n")
        .map(|(_, rest)| rest)
        .unwrap_or(skill);
    after_fm.trim_start()
}

/// Cursor's project rule: always applied, kepr's guidance as the body.
#[allow(dead_code)]
fn cursor_rule() -> String {
    format!(
        "alwaysApply: true\n---\ndescription: kepr agent guidance\n{}\n",
        skill_body()
    )
}

/// Fail if `path`, or any directory between `root` and it, is a symlink: a
/// repository can plant `.github/copilot-instructions.md -> ~/.bashrc`, and
/// writing guidance through it would overwrite a file outside the project.
#[allow(dead_code)]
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
                crate::cli_agent_install::apply(&path, |_| new_text.clone())
                    .map(|changed| Some((path, changed)))
            } else {
                Ok(Some((path, false)))
            }
        }
        None => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(out, "a\n<!-- kepr:begin -->\nNEW\n<!-- kepr:end -->\nb");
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
}
