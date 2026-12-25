//! `shguard init`: the config file it writes and the Claude Code settings
//! snippet it prints.

use std::io::Write;

use serde_json::{Value, json};

use crate::catalog::CONFIG_PATH_NOT_ABSOLUTE;
use crate::config::Location;

/// The config `shguard init` writes.
pub const CONFIG_TEXT: &str = r#"# shguard config. See the README for the full schema.

# What an Ask becomes: "ask" lets Claude Code ask you, "deny" refuses it
# (the default when this line is missing, for sessions nobody watches).
ask_outcome = "ask"

# Append one JSON line per Bash decision to this absolute path, in a
# directory that exists and that the agent cannot write. Each line holds
# the command text, so the file can hold secrets typed on a command line.
# Off unless set.
# decision_log = "/home/you/.local/state/shguard/decisions.jsonl"

# Rows widen what can be allowed; rules only raise a decision. Both use the
# catalog schema (catalog/*.toml in the shguard repository).
# [[rule]]
# id = "ask-every-rm"
# key = ["rm"]
# outcome = "ask"
# reason = "say which files and why"   # optional; added to the hook's reason

# A hint adds text to the reason when a command under its key is Unknown.
# It changes no decision. A key may have one hint only among your
# files; yours replaces an embedded one with the same key (see
# catalog/*.toml).
# [[hint]]
# key = ["make"]
# text = "run the targets through `cargo` instead"
"#;

/// The `hooks` entry for Claude Code's settings.json that runs `exe` before
/// every Bash call. `args` makes Claude Code run `exe` directly rather than
/// through `sh -c`, so a path with a space or a shell character is fine.
/// `onFailure = "block"` makes a crash, a timeout or an exit status other
/// than 0 and 2 refuse the call; without it Claude Code runs the tool.
#[must_use]
pub fn settings_snippet(exe: &str) -> Value {
    json!({
        "hooks": {
            "PreToolUse": [
                {
                    "matcher": "Bash",
                    "hooks": [
                        {
                            "type": "command",
                            "command": exe,
                            "args": [],
                            "onFailure": "block",
                        }
                    ]
                }
            ]
        }
    })
}

/// `exe` is the path the printed settings snippet runs. An existing file is
/// never overwritten. Returns `false`, with the reason on `err`, unless the
/// whole config was written; a failed write can leave a partial file.
#[must_use]
pub fn write_config(
    location: Location,
    exe: &str,
    out: &mut impl Write,
    err: &mut impl Write,
) -> bool {
    let path = match location {
        Location::Default(p) | Location::Explicit(p) => p,
        Location::Relative(p) => {
            drop(writeln!(
                err,
                "shguard init: {CONFIG_PATH_NOT_ABSOLUTE}: {}",
                p.display()
            ));
            return false;
        }
        Location::Nowhere => {
            drop(writeln!(
                err,
                "shguard init: set HOME or SHGUARD_CONFIG to say where the config goes"
            ));
            return false;
        }
    };
    if std::fs::symlink_metadata(&path).is_ok() {
        drop(writeln!(
            err,
            "shguard init: {} exists; move it aside first (a shguard 0.9 config cannot be read by this version)",
            path.display()
        ));
        return false;
    }
    let written = path
        .parent()
        .map_or(Ok(()), std::fs::create_dir_all)
        .and_then(|()| {
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
        })
        .and_then(|mut f| f.write_all(CONFIG_TEXT.as_bytes()));
    if let Err(e) = written {
        drop(writeln!(
            err,
            "shguard init: cannot write {}: {e}",
            path.display()
        ));
        return false;
    }
    let snippet = serde_json::to_string_pretty(&settings_snippet(exe)).unwrap_or_default();
    drop(writeln!(
        out,
        "shguard init: wrote {}\n\n\
         Add this hook to ~/.claude/settings.json (merge it into an existing \"hooks\" key).\n\
         \"onFailure\": \"block\" makes a crash or timeout refuse the call; it needs Claude Code 2.1.295 or later.\n\n\
         {snippet}",
        path.display()
    ));
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{self, AskOutcome, settings};

    #[test]
    fn config_text_loads_with_ask_outcome_ask() {
        let Ok(s) = settings(
            &[],
            Some(config::File {
                name: "init",
                text: CONFIG_TEXT,
            }),
        ) else {
            panic!("the init config does not load");
        };
        assert_eq!(s.ask_outcome, AskOutcome::Ask);
        assert_eq!(s.decision_log, None);
    }

    #[test]
    fn snippet_blocks_on_failure() {
        let v = settings_snippet("/usr/local/bin/shguard");
        let hook = &v["hooks"]["PreToolUse"][0];
        assert_eq!(hook["matcher"], "Bash");
        assert_eq!(hook["hooks"][0]["type"], "command");
        assert_eq!(hook["hooks"][0]["command"], "/usr/local/bin/shguard");
        assert_eq!(hook["hooks"][0]["onFailure"], "block");
        assert_eq!(hook["hooks"][0]["args"], serde_json::json!([]));
    }
}
