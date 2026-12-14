//! Launch an explicit private-workspace command without a provider gate.

use std::collections::HashMap;

use super::{build_env, keep_safe_env, launch};
use crate::cli_agent_adapters::Adapter;

pub(super) fn run(
    private: crate::cli_workspace::launch::PreparedLaunch,
    adapter: &Adapter<'_>,
    harness: &str,
) -> ! {
    crate::cli_ui::warn(
        "protected workspace command: no provider gate was started; cloud credentials are unavailable",
    );
    let (inherited, withheld) = keep_safe_env(std::env::vars());
    if !withheld.is_empty() {
        crate::cli_ui::warn(&format!(
            "not passed to the workspace command (they hold real keys): {}",
            withheld.join(", ")
        ));
    }
    let mut env = build_env(adapter, 0, &HashMap::new(), inherited.into_iter());
    env.push(("KEPR_AGENT_HARNESS".into(), harness.into()));
    if let Err(error) = private.stage(harness, 0, None, None, &mut env) {
        eprintln!("kepr: {error}");
        std::process::exit(125);
    }
    if let Err(error) = launch::validate_final_env(&env, 0) {
        eprintln!("kepr: {error}");
        std::process::exit(125);
    }
    let argv = private.argv.clone();
    private.run(&argv, env, 0)
}
