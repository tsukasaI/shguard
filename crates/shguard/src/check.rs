use std::io::Write;
use std::path::PathBuf;

use crate::catalog::{self, Origin, Source};
use crate::config::{self, Location};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Warnings {
    Report,
    Deny,
}

impl Warnings {
    fn fails(self, printed: usize) -> bool {
        self == Warnings::Deny && printed > 0
    }
}

fn note_embedded_only(location: &Location, err: &mut impl Write) {
    match location {
        Location::Default(p)
            if std::fs::metadata(p).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) =>
        {
            drop(writeln!(
                err,
                "shguard check: no config at {}; checked the embedded catalog only",
                p.display()
            ));
        }
        Location::Nowhere => {
            drop(writeln!(
                err,
                "shguard check: no config location; checked the embedded catalog only"
            ));
        }
        Location::Default(_) | Location::Explicit(_) | Location::Relative(_) => {}
    }
}

/// `decision_log` is checked only for being absolute: a path the hook cannot
/// write passes and fails only when the hook writes it.
///
/// Returns `false` if the config does not load, or if `warnings` is
/// [`Warnings::Deny`] and a warning was written to `err`.
#[must_use]
pub fn config(location: Location, warnings: Warnings, err: &mut impl Write) -> bool {
    note_embedded_only(&location, err);
    match config::load(location) {
        Ok(s) => {
            for w in &s.warnings {
                drop(writeln!(err, "warning: {w}"));
            }
            if let Some(strict) = &s.sandbox {
                let heads: Vec<String> = strict
                    .heads()
                    .iter()
                    .map(|h| h.escape_ascii().to_string())
                    .collect();
                drop(writeln!(
                    err,
                    "sandbox mode on; strict heads in effect: {}",
                    heads.join(" ")
                ));
            }
            !warnings.fails(s.warnings.len())
        }
        Err(failed) => {
            for e in failed.errors {
                drop(writeln!(err, "{e}"));
            }
            for w in &failed.warnings {
                drop(writeln!(err, "warning: {w}"));
            }
            false
        }
    }
}

/// If a file cannot be read the catalog is not loaded, since the missing rows
/// would only produce follow-on errors.
///
/// Returns `false` if a file cannot be read or the catalog does not load, or if
/// `warnings` is [`Warnings::Deny`] and a warning was written to `err`.
#[must_use]
pub fn files(paths: &[PathBuf], warnings: Warnings, err: &mut impl Write) -> bool {
    let mut texts = Vec::new();
    let mut failed = false;
    for path in paths {
        let name = path.to_string_lossy().into_owned();
        match std::fs::read_to_string(path) {
            Ok(text) => texts.push((name, text)),
            Err(e) => {
                drop(writeln!(err, "{name:?}: {e}"));
                failed = true;
            }
        }
    }
    if !failed {
        let sources: Vec<Source<'_>> = texts
            .iter()
            .map(|(name, text)| Source {
                name,
                origin: Origin::User,
                text,
            })
            .collect();
        match catalog::load(&sources) {
            Ok(checked) => {
                for w in &checked.warnings {
                    drop(writeln!(err, "warning: {w}"));
                }
                failed = warnings.fails(checked.warnings.len());
            }
            Err(load_failed) => {
                for e in load_failed.errors {
                    drop(writeln!(err, "{e}"));
                }
                for w in &load_failed.warnings {
                    drop(writeln!(err, "warning: {w}"));
                }
                failed = true;
            }
        }
    }
    !failed
}
