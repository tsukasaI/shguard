//! The user config: where it lives, and the settings built from it and the
//! embedded catalog.
//!
//! The file is TOML with `deny_unknown_fields`:
//!
//! ```toml
//! ask_outcome = "deny"   # or "ask"; default "deny"
//! decision_log = "/abs/path/decisions.jsonl"   # optional; off by default
//!
//! [sandbox]  # optional; turns the relaxed mode on (needs the harness sandbox)
//! strict_heads = ["git", "gh"]   # non-empty bare names, never relaxed
//!
//! [[row]]    # exactly the catalog row schema; `source` is required
//! [[rule]]   # exactly the catalog rule schema; outcome "block" or "ask"
//! [[hint]]   # key and text: added to the reason of an Unknown command
//! ```
//!
//! Rows and rules are merged with the embedded catalog through the same
//! checks as every catalog file, so a duplicate key against an embedded row
//! is a load error. A longer user key still shadows its parent for the
//! commands it matches. A user `[[row]]` widens Allow and the user owns
//! that; an Allow that only a user row gives says so in the hook reason. A
//! row for a head that runs other code or has option syntax the grammar
//! cannot express, and does not set `runs_code`, loads with a warning, which
//! `shguard check` prints; the hook gives an Allow that needs such a row its
//! own reason and class (`allow_user_code_row`). Under `ask_outcome = "ask"` an embedded Block holds
//! only for commands the catalog covers: an unknown option makes the command
//! uncovered, so it is an Ask. `SHGUARD_CONFIG` must be an absolute path.
//! `decision_log` must be absolute (the only thing the loader checks) and its
//! directory must exist (a missing one fails only when the hook writes the
//! log); each line holds the command text, so the file can hold secrets that
//! were typed on a command line. Keep the directory out of the agent's reach:
//! a symlink at the file itself is refused, one higher up is followed. A 0.9
//! config (`[[deny]]`, `[[ask]]`, ...) is a load error that says to migrate.
//! To distrust a row, add a `[[rule]]` instead. A
//! rule with a key and no `opts` or `targets` hits every command under that
//! key, so `[[rule]] key = ["rm"] outcome = "ask"` makes every `rm` an Ask.

use std::ffi::OsString;
use std::path::PathBuf;

use shguard_kernel::decision::Decision;
use shguard_kernel::relaxed::StrictHeads;

pub use crate::catalog::AskOutcome;
use crate::catalog::load::{NEVER_RELAXED_HEADS, load_files, load_files_split, parse_sources};
use crate::catalog::{
    Checked, Failed, LoadError, LoadWarning, Loaded, Origin, Source, parse_config,
};

/// What the hook runs with.
#[derive(Debug)]
pub struct Settings {
    /// What an Ask becomes.
    pub ask_outcome: AskOutcome,
    /// Where to append one JSON line per decision, if anywhere.
    pub decision_log: Option<PathBuf>,
    /// The merged catalog and rules.
    pub loaded: Loaded,
    /// The embedded rows and rules alone, kept only when the config adds a
    /// `[[row]]`: without one, `loaded` already is the embedded catalog as
    /// far as an Allow goes, so the hook needs no second catalog to tell a
    /// user-row Allow from an embedded one.
    pub embedded_only: Option<Loaded>,
    /// The merged catalog without the user rows that got a
    /// [`LoadWarning::CodeRunningHead`]; `None` when there are none.
    pub without_code_rows: Option<Loaded>,
    /// What the loader found that does not stop the load. `shguard check`
    /// prints them; the hook never does.
    pub warnings: Vec<LoadWarning>,
    /// The strict heads of the `[sandbox]` mode; `None` when the config has no
    /// `[sandbox]` table, so the mode is off.
    pub sandbox: Option<StrictHeads>,
}

/// Where the config file is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Location {
    /// No place to look: `HOME` is unset or empty and `SHGUARD_CONFIG` is
    /// not set. The defaults apply.
    Nowhere,
    /// `$HOME/.config/shguard/config.toml`. A missing file is fine.
    Default(PathBuf),
    /// `SHGUARD_CONFIG`. A missing file is a load error.
    Explicit(PathBuf),
    /// `SHGUARD_CONFIG` is not absolute: a load error, since the hook's
    /// working directory is not under the user's control.
    Relative(PathBuf),
}

/// Picks the config path from the two environment variables. An empty value
/// counts as unset.
#[must_use]
pub fn locate(shguard_config: Option<OsString>, home: Option<OsString>) -> Location {
    if let Some(p) = shguard_config.filter(|p| !p.is_empty()) {
        let path = PathBuf::from(p);
        return if path.is_absolute() {
            Location::Explicit(path)
        } else {
            Location::Relative(path)
        };
    }
    match home.filter(|h| !h.is_empty()) {
        Some(h) => Location::Default(
            PathBuf::from(h)
                .join(".config")
                .join("shguard")
                .join("config.toml"),
        ),
        None => Location::Nowhere,
    }
}

/// Builds the settings from the embedded catalog and the config file's name
/// and text, if there is one.
///
/// # Errors
///
/// A [`Failed`] with every [`LoadError`](crate::catalog::LoadError) found in the embedded files and the
/// config, and the warnings found beside them.
pub fn settings(embedded: &[Source<'_>], config: Option<(&str, &str)>) -> Result<Settings, Failed> {
    let mut errs = Vec::new();
    let mut files = parse_sources(embedded, &mut errs);
    let mut ask_outcome = AskOutcome::default();
    let mut decision_log = None;
    let mut adds_rows = false;
    let mut sandbox_heads = None;
    let mut config_name = "";
    if let Some((name, text)) = config {
        config_name = name;
        match parse_config(name, text) {
            Ok((head, f)) => {
                ask_outcome = head.ask_outcome;
                decision_log = head.decision_log;
                sandbox_heads = head.sandbox;
                adds_rows = f.has_rows();
                files.push((name.to_owned(), Origin::User, f));
            }
            Err(e) => errs.push(e),
        }
    }
    let (Checked { loaded, warnings }, without_code_rows) = load_files_split(files, errs)?;
    let embedded_only = if adds_rows {
        let mut none = Vec::new();
        let files = parse_sources(embedded, &mut none);
        match load_files(files, none) {
            Ok(embedded_checked) => Some(embedded_checked.loaded),
            Err(mut failed) => {
                failed.warnings.splice(0..0, warnings);
                return Err(failed);
            }
        }
    } else {
        None
    };
    let sandbox = match sandbox_heads {
        None => None,
        Some(configured) => match strict_heads(configured, &loaded) {
            Some(heads) => Some(heads),
            None => {
                return Err(Failed {
                    errors: vec![LoadError::BadSandboxHead {
                        file: config_name.to_owned(),
                        head: "(derived from the rules)".to_owned(),
                    }],
                    warnings,
                });
            }
        },
    };
    Ok(Settings {
        ask_outcome,
        decision_log,
        loaded,
        embedded_only,
        without_code_rows,
        warnings,
        sandbox,
    })
}

/// The canonical head of a command name: the bytes after the last `/`, ASCII
/// lowercased.
fn canonical_head(word: &[u8]) -> Vec<u8> {
    let base = word.rsplit(|b| *b == b'/').next().unwrap_or_default();
    base.to_ascii_lowercase()
}

/// The strict heads of the relaxed mode: the configured ones, the heads that
/// are never relaxed, and the first word of every Block rule key. `None` only
/// if the kernel rejects a head, which the canonical form rules out.
fn strict_heads(configured: Vec<Vec<u8>>, loaded: &Loaded) -> Option<StrictHeads> {
    let mut heads = configured;
    heads.extend(NEVER_RELAXED_HEADS.iter().map(|h| h.to_vec()));
    for rule in &loaded.rules {
        if rule.decision() == Decision::Block
            && let Some(first) = rule.key().first()
        {
            heads.push(canonical_head(first));
        }
    }
    heads.retain(|h| !h.is_empty());
    heads.sort();
    heads.dedup();
    StrictHeads::new(heads)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::LoadError;

    fn os(s: &str) -> Option<OsString> {
        Some(OsString::from(s))
    }

    #[test]
    fn locates() {
        assert_eq!(
            locate(os("/c.toml"), os("/h")),
            Location::Explicit(PathBuf::from("/c.toml"))
        );
        assert_eq!(
            locate(os("rel.toml"), os("/h")),
            Location::Relative(PathBuf::from("rel.toml"))
        );
        assert_eq!(
            locate(os(""), os("/h")),
            Location::Default(PathBuf::from("/h/.config/shguard/config.toml"))
        );
        assert_eq!(
            locate(None, os("/h")),
            Location::Default(PathBuf::from("/h/.config/shguard/config.toml"))
        );
        assert_eq!(locate(None, os("")), Location::Nowhere);
        assert_eq!(locate(None, None), Location::Nowhere);
    }

    #[test]
    fn config_fields() {
        let ok = settings(&[], Some(("c", "ask_outcome = \"ask\"\n")));
        assert!(matches!(ok, Ok(s) if s.ask_outcome == AskOutcome::Ask));
        let default = settings(&[], None);
        assert!(matches!(default, Ok(s) if s.ask_outcome == AskOutcome::Deny));
        assert!(settings(&[], Some(("c", "bogus = 1\n"))).is_err());
        assert!(settings(&[], Some(("c", "ask_outcome = \"allow\"\n"))).is_err());
    }

    fn first_error(text: &str) -> LoadError {
        match settings(&[], Some(("c", text))) {
            Ok(_) => panic!("`{text}` loads"),
            Err(mut e) => e.errors.remove(0),
        }
    }

    #[test]
    fn decision_log_must_be_absolute() {
        let ok = settings(&[], Some(("c", "decision_log = \"/var/log/d.jsonl\"\n")));
        assert!(matches!(ok, Ok(s) if s.decision_log == Some(PathBuf::from("/var/log/d.jsonl"))));
        assert!(matches!(
            first_error("decision_log = \"d.jsonl\"\n"),
            LoadError::DecisionLogNotAbsolute { .. }
        ));
    }

    #[test]
    fn a_09_config_is_reported_as_one() {
        for text in [
            "[[deny]]\nid = \"d\"\nreason = \"r\"\ncommand = \"x\"\n",
            "[[ask]]\nid = \"a\"\nreason = \"r\"\ncommand = \"gh\"\n",
            "[[allow]]\nid = \"a\"\nreason = \"r\"\ncommand = \"rm\"\n",
            "[[redirect]]\nid = \"r\"\n",
            "[[pipeline]]\nid = \"p\"\n",
            "escalation_floor = \"deny\"\n",
            "decision_log_path = \"/x\"\n",
            "ask_outcome = { default = \"ask\" }\n",
            "ask_outcome = \"ask\"\n[[deny]]\nid = \"d\"\nreason = \"r\"\ncommand = \"x\"\n",
        ] {
            assert!(
                matches!(first_error(text), LoadError::LegacyConfig { .. }),
                "{text}"
            );
        }
        // Not TOML, or an unknown key that 0.9 did not have either: a
        // plain TOML error.
        for text in ["this is = not toml [", "bogus = 1\n"] {
            assert!(
                matches!(first_error(text), LoadError::Toml { .. }),
                "{text}"
            );
        }
        // A 0.9 config of comments only (what 0.9's init wrote) loads.
        assert!(settings(&[], Some(("c", "# [[deny]]\n# id = \"x\"\n"))).is_ok());
    }
}
