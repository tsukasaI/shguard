use std::path::Path;
use std::path::PathBuf;

use super::LoadError;
use super::dto::{AskOutcomeDto, ConfigDto, FileDto, SandboxDto};
use super::source::ParsedFile;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum AskOutcome {
    /// Refuse the command an Ask is about. The default, since an autonomous
    /// session cannot answer.
    #[default]
    Deny,
    /// Let Claude Code ask the user.
    Ask,
}

impl From<AskOutcomeDto> for AskOutcome {
    fn from(dto: AskOutcomeDto) -> Self {
        match dto {
            AskOutcomeDto::Deny => Self::Deny,
            AskOutcomeDto::Ask => Self::Ask,
        }
    }
}

/// The path of the decision log; always absolute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogPath(PathBuf);

impl LogPath {
    /// `None` when `path` is relative.
    #[must_use]
    pub fn absolute(path: PathBuf) -> Option<LogPath> {
        path.is_absolute().then_some(LogPath(path))
    }

    #[must_use]
    pub fn as_path(&self) -> &Path {
        &self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ConfigHead {
    pub(crate) ask_outcome: AskOutcome,
    pub(crate) decision_log: Option<LogPath>,
    /// The `[sandbox] strict_heads`, ASCII lowercased, when the config has a
    /// `[sandbox]` table: the relaxed mode is on.
    pub(crate) sandbox: Option<Vec<Vec<u8>>>,
}

const LEGACY_KEYS: &[&str] = &[
    "deny",
    "ask",
    "allow",
    "redirect",
    "pipeline",
    "escalation_floor",
    "decision_log_path",
];

#[derive(Debug)]
pub(crate) struct ParsedConfig {
    pub(crate) head: ConfigHead,
    pub(crate) file: ParsedFile,
}

pub(crate) fn parse_config(name: &str, text: &str) -> Result<ParsedConfig, LoadError> {
    let c = match toml::from_str::<ConfigDto>(text) {
        Ok(c) => c,
        Err(source) if is_legacy(text) => {
            drop(source);
            return Err(LoadError::LegacyConfig {
                file: name.to_owned(),
            });
        }
        Err(error) => {
            return Err(LoadError::Toml {
                file: name.to_owned(),
                error,
            });
        }
    };
    let decision_log = c
        .decision_log
        .map(|raw| {
            LogPath::absolute(PathBuf::from(raw)).ok_or_else(|| LoadError::DecisionLogNotAbsolute {
                file: name.to_owned(),
            })
        })
        .transpose()?;
    let sandbox = c.sandbox.map(|s| sandbox_heads(name, s)).transpose()?;
    Ok(ParsedConfig {
        head: ConfigHead {
            ask_outcome: AskOutcome::from(c.ask_outcome),
            decision_log,
            sandbox,
        },
        file: ParsedFile(FileDto {
            row: c.row,
            rule: c.rule,
            hint: c.hint,
        }),
    })
}

/// An empty list is an error, not "off": a table that is present turns the
/// mode on, and only an absent table turns it off.
fn sandbox_heads(name: &str, dto: SandboxDto) -> Result<Vec<Vec<u8>>, LoadError> {
    if dto.strict_heads.is_empty() {
        return Err(LoadError::EmptySandboxHeads {
            file: name.to_owned(),
        });
    }
    let mut heads = Vec::new();
    for head in dto.strict_heads {
        let lower = head.to_ascii_lowercase().into_bytes();
        let plain = |b: &u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(b);
        if lower.is_empty() || lower.starts_with(b"-") || !lower.iter().all(plain) {
            return Err(LoadError::BadSandboxHead {
                file: name.to_owned(),
                head: head.escape_default().to_string(),
            });
        }
        heads.push(lower);
    }
    Ok(heads)
}

/// The text is TOML whose top level has a 0.9-only key, or an
/// `ask_outcome` table (0.9 also took a table there).
fn is_legacy(text: &str) -> bool {
    let Ok(table) = toml::from_str::<toml::Table>(text) else {
        return false;
    };
    LEGACY_KEYS.iter().any(|k| table.contains_key(*k))
        || table.get("ask_outcome").is_some_and(toml::Value::is_table)
}
