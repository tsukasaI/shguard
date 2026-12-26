//! The user config: where it lives, and the settings built from it and the
//! embedded catalog.
//!
//! `decision_log` must be absolute (the only thing the loader checks) and its
//! directory must exist (a missing one fails only when the hook writes the
//! log). A symlink at the file itself is refused, one higher up is followed.

use std::ffi::OsString;
use std::path::PathBuf;

use shguard_kernel::decision::Decision;
use shguard_kernel::relaxed::StrictHeads;

pub use crate::catalog::AskOutcome;
use crate::catalog::heads::NEVER_RELAXED_HEADS;
use crate::catalog::load::load_files;
use crate::catalog::source::{ParsedSource, parse_sources};
use crate::catalog::{
    Checked, EMBEDDED, Failed, LoadError, LoadWarning, Loaded, LogPath, Origin, ParsedConfig,
    Source, parse_config,
};

#[derive(Debug)]
pub struct Settings {
    pub ask_outcome: AskOutcome,
    /// Where to append one JSON line per decision, if anywhere.
    pub decision_log: Option<LogPath>,
    pub loaded: Loaded,
    /// What the loader found that does not stop the load. `shguard check`
    /// prints them; the hook never does.
    pub warnings: Vec<LoadWarning>,
    /// The strict heads of the `[sandbox]` mode; `None` when the config has no
    /// `[sandbox]` table, so the mode is off.
    pub sandbox: Option<StrictHeads>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Location {
    /// No place to look: `HOME` is unset or empty and `SHGUARD_CONFIG` is
    /// not set. The defaults apply.
    Nowhere,
    /// `$HOME/.config/shguard/config.toml`. A missing file is fine.
    Default(PathBuf),
    /// `SHGUARD_CONFIG`, or the `shguard check --config` argument, which may be
    /// relative to the current directory. A missing file is a load error.
    Explicit(PathBuf),
    /// `SHGUARD_CONFIG` is not absolute: a load error, since the hook's
    /// working directory is not under the user's control.
    Relative(PathBuf),
}

/// An empty value counts as unset.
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

/// Only a missing file at the default path means "no config".
pub fn load(location: Location) -> Result<Settings, Failed> {
    let (path, optional) = match location {
        Location::Nowhere => return settings(EMBEDDED, None),
        Location::Default(p) => (p, true),
        Location::Explicit(p) => (p, false),
        Location::Relative(p) => {
            return Err(Failed {
                errors: vec![LoadError::ConfigPathNotAbsolute {
                    file: p.to_string_lossy().into_owned(),
                }],
                warnings: Vec::new(),
            });
        }
    };
    let name = path.to_string_lossy().into_owned();
    match std::fs::read_to_string(&path) {
        Ok(text) => settings(
            EMBEDDED,
            Some(File {
                name: &name,
                text: &text,
            }),
        ),
        Err(e) if optional && e.kind() == std::io::ErrorKind::NotFound => settings(EMBEDDED, None),
        Err(error) => Err(Failed {
            errors: vec![LoadError::Read { file: name, error }],
            warnings: Vec::new(),
        }),
    }
}

#[derive(Debug, Clone, Copy)]
pub struct File<'a> {
    /// The name used in error messages; display only.
    pub name: &'a str,
    pub text: &'a str,
}

pub fn settings(embedded: &[Source<'_>], config: Option<File<'_>>) -> Result<Settings, Failed> {
    let mut errs = Vec::new();
    let mut files = parse_sources(embedded, &mut errs);
    let mut ask_outcome = AskOutcome::default();
    let mut decision_log = None;
    let mut sandbox_heads = None;
    let mut config_name = "";
    if let Some(File { name, text }) = config {
        config_name = name;
        match parse_config(name, text) {
            Ok(ParsedConfig { head, file }) => {
                ask_outcome = head.ask_outcome;
                decision_log = head.decision_log;
                sandbox_heads = head.sandbox;
                files.push(ParsedSource {
                    name: name.to_owned(),
                    origin: Origin::User,
                    file,
                });
            }
            Err(e) => errs.push(e),
        }
    }
    let Checked { loaded, warnings } = load_files(files, errs)?;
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
        warnings,
        sandbox,
    })
}

fn canonical_head(word: &[u8]) -> Vec<u8> {
    let base = word.rsplit(|b| *b == b'/').next().unwrap_or_default();
    base.to_ascii_lowercase()
}

/// The strict heads of the relaxed mode: the configured ones, the heads that
/// are never relaxed, and the first word of every Block rule key. `None` only
/// if the kernel rejects a head, which the canonical form rules out.
fn strict_heads(configured: Vec<Vec<u8>>, loaded: &Loaded) -> Option<StrictHeads> {
    let mut heads = configured;
    heads.extend(
        NEVER_RELAXED_HEADS
            .iter()
            .flat_map(|group| group.iter())
            .map(|h| h.to_vec()),
    );
    for rule in loaded.rules() {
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
        let ok = settings(
            &[],
            Some(File {
                name: "c",
                text: "ask_outcome = \"ask\"\n",
            }),
        );
        assert!(matches!(ok, Ok(s) if s.ask_outcome == AskOutcome::Ask));
        let default = settings(&[], None);
        assert!(matches!(default, Ok(s) if s.ask_outcome == AskOutcome::Deny));
        assert!(
            settings(
                &[],
                Some(File {
                    name: "c",
                    text: "bogus = 1\n"
                })
            )
            .is_err()
        );
        assert!(
            settings(
                &[],
                Some(File {
                    name: "c",
                    text: "ask_outcome = \"allow\"\n"
                })
            )
            .is_err()
        );
    }

    fn first_error(text: &str) -> LoadError {
        match settings(&[], Some(File { name: "c", text })) {
            Ok(_) => panic!("`{text}` loads"),
            Err(mut e) => e.errors.remove(0),
        }
    }

    #[test]
    fn decision_log_must_be_absolute() {
        let ok = settings(
            &[],
            Some(File {
                name: "c",
                text: "decision_log = \"/var/log/d.jsonl\"\n",
            }),
        );
        assert!(
            matches!(ok, Ok(s) if s.decision_log == LogPath::absolute(PathBuf::from("/var/log/d.jsonl")))
        );
        assert!(matches!(
            first_error("decision_log = \"d.jsonl\"\n"),
            LoadError::DecisionLogNotAbsolute { .. }
        ));
    }

    #[test]
    fn a_log_path_is_absolute() {
        assert_eq!(LogPath::absolute(PathBuf::from("d.jsonl")), None);
        let path = PathBuf::from("/var/log/d.jsonl");
        let log = LogPath::absolute(path.clone());
        assert_eq!(log.as_ref().map(LogPath::as_path), Some(path.as_path()));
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
        for text in ["this is = not toml [", "bogus = 1\n"] {
            assert!(
                matches!(first_error(text), LoadError::Toml { .. }),
                "{text}"
            );
        }
        assert!(
            settings(
                &[],
                Some(File {
                    name: "c",
                    text: "# [[deny]]\n# id = \"x\"\n"
                })
            )
            .is_ok()
        );
    }
}
