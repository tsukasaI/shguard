use std::fmt;

use thiserror::Error;

use super::guidance::TextProblem;

pub const CONFIG_PATH_NOT_ABSOLUTE: &str = "SHGUARD_CONFIG must be an absolute path";

/// A finding that does not stop a catalog from loading. `shguard check`
/// prints them; the hook never does. `file` and `row` are as in
/// [`LoadError`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoadWarning {
    /// A user file's row has a head that runs other code or has option syntax
    /// the grammar cannot express, and the row does not set `runs_code`. An
    /// embedded row gets [`LoadError::CodeRunningHead`] instead.
    CodeRunningHead { file: String, row: String },
}

// not `thiserror::Error`: a warning is not a failure, and an `Error` impl would
// let it flow through `?` or `Box<dyn Error>` as one (#1272)
impl fmt::Display for LoadWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CodeRunningHead { file, row } => write!(
                f,
                "{file:?}: row \"{row}\": head runs other code or has option syntax the grammar cannot express, and the row does not set `runs_code`, so shguard can Allow commands under it; set `runs_code = true` to keep them an Ask"
            ),
        }
    }
}

/// A load that found at least one error, with the warnings found beside them.
#[derive(Debug)]
pub struct Failed {
    /// Every error found; never empty.
    pub errors: Vec<LoadError>,
    /// The warnings found, in file order; a file that fails to parse adds none.
    pub warnings: Vec<LoadWarning>,
}

impl Failed {
    /// Only a TOML parse error is redacted, to its file name; any other first error is quoted in full.
    #[must_use]
    pub fn redacted_summary(&self) -> String {
        let more = match self.errors.len() {
            0 | 1 => String::new(),
            n => format!(" (+{} more)", n - 1),
        };
        match self.errors.first() {
            // The TOML error would echo config lines into the model's context.
            Some(LoadError::Toml { file, .. }) => {
                format!(
                    "shguard cannot load its config or catalog: {file:?}: invalid TOML or schema{more}"
                )
            }
            Some(first) => format!("shguard cannot load its config or catalog: {first}{more}"),
            None => "shguard cannot load its config or catalog".to_owned(),
        }
    }
}

/// A problem found while loading catalog files. Every variant names the file
/// and where in it. Unless a variant's field says otherwise, `file` is the
/// name passed to the loader, `row` is the row key with its segments joined
/// with spaces and escaped with `str::escape_default`, and `rule` is the
/// rule's `id`. `rule`, `name` and `pat` are unescaped text from the file.
#[derive(Debug, Error)]
pub enum LoadError {
    /// The file is not valid TOML, or does not match the schema (unknown
    /// field, bad enum string, missing required field).
    #[error("{file:?}: {error}")]
    Toml {
        file: String,
        // not `source`: thiserror would also return it from `Error::source()`,
        // and a chain-walking reporter would print it twice
        /// The parser's error; its `Display` gives the line and column when toml knows the span.
        error: toml::de::Error,
    },
    #[error("{file:?}: row \"{row}\": missing or empty `source`")]
    MissingSource { file: String, row: String },
    #[error("{file:?}: row \"{row}\": empty key or key segment")]
    BadRowKey { file: String, row: String },
    #[error("{file:?}: row \"{row}\": bad option name {name:?}")]
    BadOptName {
        file: String,
        row: String,
        name: String,
    },
    #[error("{file:?}: row \"{row}\": option with neither `short` nor `long`")]
    OptWithoutName { file: String, row: String },
    /// Two rows (possibly in different files) have the same key.
    #[error("{file:?}: row \"{row}\": duplicate key, first defined in {first_file:?}")]
    DuplicateRow {
        /// Name of the file holding the later, duplicate row.
        file: String,
        row: String,
        first_file: String,
    },
    #[error("{file:?}: row \"{row}\": duplicate option name {name:?}")]
    DuplicateOpt {
        file: String,
        row: String,
        /// The option name that occurs twice, spelled as on argv (`-x` or `--name`).
        name: String,
    },
    /// A row with a longer key has no row for the key minus its last
    /// segment.
    #[error("{file:?}: row \"{row}\": no parent row")]
    OrphanRow { file: String, row: String },
    #[error("{file:?}: row \"{row}\": sets both `changes_cwd` and `cwd_sensitive`")]
    ConflictingCwd { file: String, row: String },
    #[error("{file:?}: row \"{row}\": the parent row is `cwd_sensitive`, so this row must be too")]
    CwdSensitiveParent {
        /// Name of the file holding the child row.
        file: String,
        /// Key of the child row that lacks `cwd_sensitive`.
        row: String,
    },
    /// A row head holds a `/` (`/bin/bash`, `/opt/homebrew/bin/fd`). The
    /// kernel matches heads byte for byte, so a path head would skip the
    /// head checks that a bare name gets.
    #[error("{file:?}: row \"{row}\": head is a path; name the command without `/`")]
    PathHead { file: String, row: String },
    /// A row head holds a non-ASCII byte (`baſh`). The head checks compare in
    /// ASCII case only, and a filesystem that folds Unicode could reach an
    /// interpreter through a non-ASCII spelling, so the loader fails closed.
    #[error(
        "{file:?}: row \"{row}\": head \"{head}\" has a non-ASCII byte; name the command in ASCII"
    )]
    NonAsciiHead {
        file: String,
        row: String,
        /// The head with every non-ASCII character escaped (`ba\u{17f}h`), so
        /// the head prints in ASCII.
        head: String,
    },
    /// A row in an embedded file has a head that runs other code or has option
    /// syntax the grammar cannot express, and does not set `runs_code`. A user
    /// file gets a [`LoadWarning::CodeRunningHead`] for the same row instead.
    #[error(
        "{file:?}: row \"{row}\": head runs other code or has option syntax the grammar cannot express, so an embedded row must set `runs_code = true`"
    )]
    CodeRunningHead { file: String, row: String },
    /// A row key segment after the head holds a non-ASCII byte
    /// (`["git", "Clippſ"]`). The duplicate-row check folds ASCII case only, so
    /// a non-ASCII spelling would not collide with `clippy`, and a
    /// Unicode-folding filesystem could still reach the same external
    /// subcommand; the loader fails closed. One error is reported per
    /// offending segment.
    #[error(
        "{file:?}: row \"{row}\": key segment \"{segment}\" has a non-ASCII byte; spell the key in ASCII"
    )]
    NonAsciiSegment {
        file: String,
        row: String,
        /// The segment with every non-ASCII character escaped (`Clipp\u{17f}`),
        /// so it prints in ASCII.
        segment: String,
    },
    /// A row for a head that runs code through known options (`fd -x`)
    /// lists one of them, or an abbreviation of one, without a
    /// `takes = "code"` value (#1111).
    #[error(
        "{file:?}: row \"{row}\": option {opt:?} runs code, so leave it out or give it `value = {{ takes = \"code\" }}`"
    )]
    CodeOptionNotCode {
        file: String,
        row: String,
        /// The known code-running option the listed one spells in full or
        /// abbreviates, such as `-x`.
        opt: String,
    },
    /// A parent option spells a `runs_code` child's last key segment but
    /// does not take a `Code` value (#1070).
    #[error("{file:?}: row \"{row}\": option {opt:?} is the child key but its value is not `code`")]
    ParentOptNotCode {
        /// Name of the file holding the parent row.
        file: String,
        /// Key of the parent row.
        row: String,
        /// The child's last key segment, which the parent's option spells.
        opt: String,
    },
    /// A row or rule key segment starts with `-` or `+`, and the key is not
    /// that of a `runs_code` row.
    #[error("{file:?}: {item}: key segment starts with `-` or `+`")]
    OptionLikeKey {
        file: String,
        /// Already labelled for display, as `row "<key>"` or `rule "<id>"`.
        item: String,
    },
    /// The config is in the shguard 0.9 format (`[[deny]]`, `[[ask]]`,
    /// `[[allow]]`, `decision_log_path`, ...), which this version cannot
    /// read. The text names no config content.
    #[error(
        "{file:?}: this is a shguard 0.9 config, which this version cannot read; \
         move it aside, run `shguard init`, and re-add your rules as [[rule]] entries (see the README)"
    )]
    LegacyConfig { file: String },
    #[error("{file:?}: `decision_log` must be an absolute path")]
    DecisionLogNotAbsolute { file: String },
    #[error("{file:?}: {}", CONFIG_PATH_NOT_ABSOLUTE)]
    ConfigPathNotAbsolute {
        /// The value of `SHGUARD_CONFIG`; the file was not opened.
        file: String,
    },
    #[error("{file:?}: `[sandbox] strict_heads` must name at least one head")]
    EmptySandboxHeads { file: String },
    /// A `[sandbox] strict_heads` entry is empty, starts with `-`, or has a
    /// byte outside `a-z`, `0-9`, `.`, `_` and `-` (after lowercasing).
    #[error(
        "{file:?}: `[sandbox] strict_heads` entry {head:?} must be a bare command name of the bytes a-z, 0-9, `.`, `_` and `-`"
    )]
    BadSandboxHead {
        file: String,
        /// The entry, escaped for display.
        head: String,
    },
    #[error("{file:?}: {error}")]
    Read {
        /// Path of the file that could not be read.
        file: String,
        // not `source`: same reason as `Toml`'s `error` field (#1135)
        error: std::io::Error,
    },
    /// A rule `id` is empty or only whitespace.
    #[error("{file:?}: a rule has an empty `id`")]
    EmptyRuleId { file: String },
    /// A rule `id` has a character outside `A-Z a-z 0-9 . _ -`. The id goes
    /// into the hook reason the agent reads.
    #[error("{file:?}: rule {rule:?}: an id may only use `A-Z a-z 0-9 . _ -`")]
    BadRuleId { file: String, rule: String },
    /// A rule key segment, the head included, holds a non-ASCII byte
    /// (`["git", "Pushħ"]`). A rule key is matched byte for byte against the
    /// command's words, so such a rule would silently never fire on
    /// `git push`; the loader fails closed. One error is reported per
    /// offending segment.
    #[error(
        "{file:?}: rule \"{rule}\": key segment \"{segment}\" has a non-ASCII byte; spell the key in ASCII"
    )]
    NonAsciiRuleSegment {
        file: String,
        /// `id` of the rule, escaped with `str::escape_default` like `segment`.
        rule: String,
        /// The segment with every non-ASCII character escaped (`Push\u{127}`),
        /// so it prints in ASCII.
        segment: String,
    },
    #[error("{file:?}: rule {rule:?}: duplicate id")]
    DuplicateRuleId {
        /// Name of the file holding the later rule with this id.
        file: String,
        rule: String,
    },
    #[error("{file:?}: rule {rule:?}: empty key or key segment")]
    BadRuleKey { file: String, rule: String },
    /// No row key is a prefix of the rule key or extends it.
    #[error("{file:?}: rule {rule:?}: no row can match its key")]
    DeadRule { file: String, rule: String },
    /// A rule option is not spelled `-x` or `--name`.
    #[error("{file:?}: rule {rule:?}: malformed option {name:?}")]
    BadRuleOpt {
        file: String,
        rule: String,
        name: String,
    },
    #[error("{file:?}: rule {rule:?}: option {name:?} is in no matching row's grammar")]
    UnknownRuleOpt {
        file: String,
        rule: String,
        name: String,
    },
    #[error("{file:?}: rule {rule:?}: empty option alias set")]
    EmptyAlts { file: String, rule: String },
    #[error("{file:?}: rule {rule:?}: empty target")]
    EmptyTarget { file: String, rule: String },
    #[error("{file:?}: rule {rule:?}: target contains `$`")]
    TargetHasDollar { file: String, rule: String },
    /// A target starts with `~` followed by something other than `/`
    /// (`~user`), which no command word can match.
    #[error(
        "{file:?}: rule {rule:?}: target {pat:?}: `~` must be followed by `/` or nothing; set `literal_tilde = true` to match the quoted word"
    )]
    TildeUserTarget {
        file: String,
        rule: String,
        pat: String,
    },
    #[error(
        "{file:?}: rule {rule:?}: target {pat:?}: `literal_tilde` needs a pattern that starts with `~`"
    )]
    LiteralTildeWithoutTilde {
        file: String,
        rule: String,
        pat: String,
    },
    #[error(
        "{file:?}: rule {rule:?}: component target {pat:?} starts with `~` or `/`; name the segments only (`.ssh`), or use `prefix`/`under`"
    )]
    AnchoredComponentTarget {
        file: String,
        rule: String,
        pat: String,
    },
    #[error(
        "{file:?}: rule {rule:?}: component target {pat:?} has a `..` segment; words keep `..` unresolved, so no credential name is ever `..`; name the segments only (`.ssh`)"
    )]
    DotDotTarget {
        file: String,
        rule: String,
        pat: String,
    },
    #[error(
        "{file:?}: rule {rule:?}: target `.` must be `exact`; relative words are compared in normal form (`./x` is `x`), so name the paths instead (`.git` as `under`)"
    )]
    DotTarget { file: String, rule: String },
    #[error(
        "{file:?}: rule {rule:?}: prefix target {pat:?} ends in `/`; use `under` without the `/`"
    )]
    PrefixEndsInSlash {
        file: String,
        rule: String,
        pat: String,
    },
    /// A target's bytes after a leading `~` are not in the normal form
    /// `normalize_path` gives (`./x`, `a//b`, `x/`).
    #[error("{file:?}: rule {rule:?}: target {pat:?} is not in normal form; write {normal:?}")]
    TargetNotNormal {
        file: String,
        rule: String,
        pat: String,
        /// The whole target in normal form, which the message tells the user
        /// to write instead.
        normal: String,
    },
    /// A rule `reason` or a hint `text` is empty, longer than 300 bytes
    /// (`TEXT_CAP`), or holds a control, line separator, invisible or format
    /// character.
    #[error("{file:?}: {item}: {why}")]
    BadText {
        file: String,
        /// Already labelled for display, as `rule "<id>"` or `hint "<key>"`.
        item: String,
        /// Which of the limits above the text broke.
        why: TextProblem,
    },
    #[error(
        "{file:?}: hint {hint:?}: empty key segment, one that starts with `-` or `+`, or one with whitespace or an invisible character"
    )]
    BadHintKey {
        file: String,
        /// Key of the hint, segments joined with spaces.
        hint: String,
    },
    #[error("{file:?}: hint {hint:?}: duplicate key")]
    DuplicateHint {
        /// Name of the file holding the later hint with this key.
        file: String,
        /// Key shared by both hints, segments joined with spaces.
        hint: String,
    },
    /// More rules than a rule id can number.
    #[error("{file:?}: rule {rule:?}: too many rules")]
    TooManyRules {
        file: String,
        /// `id` of a rule past the limit; each one gets its own error.
        rule: String,
    },
}
