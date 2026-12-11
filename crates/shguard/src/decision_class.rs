//! The stable class name of a decision, written to the decision log as
//! `class` and counted by `shguard report`.
//!
//! The names are a contract: a name is never reused for another case. A class
//! comes from the type of the reason, never from reason text. It says which
//! path produced the answer; it does not say a command is safe.

use shguard_kernel::verdict::UnknownKind;
use shguard_syntax::UnsupportedKind;

/// Why a decision came out as it did, as a stable class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecisionClass {
    /// An Allow where embedded rows cover every command.
    Allow,
    /// An Allow where a user `[[row]]` covers a command, and no row that loads
    /// with a warning does.
    AllowUserRow,
    /// An Allow where a user `[[row]]` that does not set `runs_code` for a
    /// head that runs other code or has option syntax the grammar cannot
    /// express (a row that loads with a warning) covers a command.
    AllowUserCodeRow,
    /// An Allow that the `[sandbox]` mode gives to a command no catalog row
    /// covers.
    AllowRelaxed,
    /// A rule hit (an Ask or a Block).
    RuleHit,
    /// A command no row covers, or a covered one that fails the
    /// path or cwd check, by the kernel's kind.
    Unknown(UnknownKind),
    /// A command outside the parsed subset, by the parser's kind.
    ParseRefusal(UnsupportedKind),
    EmptyCommand,
    MalformedInput,
    LoadError,
}

// The generated `match` has no `_` arm, so a variant missing from a table
// fails to compile.
macro_rules! named_kinds {
    ($list:ident, $name:ident, $ty:ident, { $($variant:ident => $text:literal),* $(,)? }) => {
        const $list: &[$ty] = &[$($ty::$variant),*];

        fn $name(kind: $ty) -> &'static str {
            match kind {
                $($ty::$variant => $text,)*
            }
        }
    };
}

macro_rules! fixed_classes {
    ($list:ident, { $($variant:ident => $text:literal),* $(,)? }) => {
        const $list: &[DecisionClass] = &[$(DecisionClass::$variant),*];

        impl DecisionClass {
            /// The class name as it appears in the log.
            #[must_use]
            pub fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $text,)*
                    Self::Unknown(kind) => unknown(kind),
                    Self::ParseRefusal(kind) => parse_refusal(kind),
                }
            }
        }
    };
}

named_kinds!(UNKNOWN_KINDS, unknown, UnknownKind, {
    NoRow => "unknown:no_row",
    OpaqueCommandName => "unknown:opaque_command_name",
    UnknownOption => "unknown:unknown_option",
    OpaqueOption => "unknown:opaque_option",
    MissingValue => "unknown:missing_value",
    FlagGivenValue => "unknown:flag_given_value",
    DashDashNotAllowed => "unknown:dash_dash_not_allowed",
    ExtraOperand => "unknown:extra_operand",
    OptionAfterOperand => "unknown:option_after_operand",
    PlusWord => "unknown:plus_word",
    CodeRole => "unknown:code_role",
    RunsCode => "unknown:runs_code",
    UnknownSubcommand => "unknown:unknown_subcommand",
    PathOpaque => "unknown:path_opaque",
    PathDotDot => "unknown:path_dot_dot",
    PathNonAscii => "unknown:path_non_ascii",
    PathAfterCd => "unknown:path_after_cd",
    SensitiveAfterCd => "unknown:sensitive_after_cd",
});

named_kinds!(UNSUPPORTED_KINDS, parse_refusal, UnsupportedKind, {
    InputTooLarge => "parse_refusal:input_too_large",
    ControlByte => "parse_refusal:control_byte",
    UnterminatedSingleQuote => "parse_refusal:unterminated_single_quote",
    UnterminatedDoubleQuote => "parse_refusal:unterminated_double_quote",
    BackgroundAmpersand => "parse_refusal:background_ampersand",
    PipeAmpersand => "parse_refusal:pipe_ampersand",
    DoubleSemicolon => "parse_refusal:double_semicolon",
    SemicolonAmpersand => "parse_refusal:semicolon_ampersand",
    Parenthesis => "parse_refusal:parenthesis",
    InputRedirect => "parse_refusal:input_redirect",
    AppendRedirect => "parse_refusal:append_redirect",
    ClobberRedirect => "parse_refusal:clobber_redirect",
    AmpersandRedirect => "parse_refusal:ampersand_redirect",
    ProcessSubstitution => "parse_refusal:process_substitution",
    Brace => "parse_refusal:brace",
    Glob => "parse_refusal:glob",
    Comment => "parse_refusal:comment",
    ExtendedGlob => "parse_refusal:extended_glob",
    LeadingEquals => "parse_refusal:leading_equals",
    UnquotedDollar => "parse_refusal:unquoted_dollar",
    Backquote => "parse_refusal:backquote",
    DollarParen => "parse_refusal:dollar_paren",
    BracedParameter => "parse_refusal:braced_parameter",
    SpecialParameter => "parse_refusal:special_parameter",
    NameBeforeNonAscii => "parse_refusal:name_before_non_ascii",
    BackslashAfterNonAscii => "parse_refusal:backslash_after_non_ascii",
    PipeAfterNonAscii => "parse_refusal:pipe_after_non_ascii",
    BareDollar => "parse_refusal:bare_dollar",
    LineContinuation => "parse_refusal:line_continuation",
    BackslashAtEnd => "parse_refusal:backslash_at_end",
    TildeForm => "parse_refusal:tilde_form",
    TildeAssignment => "parse_refusal:tilde_assignment",
    MultiDigitFd => "parse_refusal:multi_digit_fd",
    DupOperand => "parse_refusal:dup_operand",
    RedirectDescriptor => "parse_refusal:redirect_descriptor",
    RedirectTarget => "parse_refusal:redirect_target",
    LeadingSeparator => "parse_refusal:leading_separator",
    MissingCommand => "parse_refusal:missing_command",
    RedirectOnly => "parse_refusal:redirect_only",
    Assignment => "parse_refusal:assignment",
    ReservedWord => "parse_refusal:reserved_word",
    TooManyWords => "parse_refusal:too_many_words",
});

fixed_classes!(FIXED, {
    Allow => "allow",
    AllowUserRow => "allow_user_row",
    AllowUserCodeRow => "allow_user_code_row",
    AllowRelaxed => "allow_relaxed",
    RuleHit => "rule_hit",
    EmptyCommand => "empty_command",
    MalformedInput => "malformed_input",
    LoadError => "load_error",
});

impl DecisionClass {
    pub fn all() -> impl Iterator<Item = DecisionClass> {
        FIXED
            .iter()
            .copied()
            .chain(UNKNOWN_KINDS.iter().copied().map(Self::Unknown))
            .chain(UNSUPPORTED_KINDS.iter().copied().map(Self::ParseRefusal))
    }

    /// Whether `name` is the name of a class of this version. A name from a
    /// newer version, or one that is not a class name at all, is not known.
    #[must_use]
    pub fn is_known(name: &str) -> bool {
        Self::all().any(|class| class.as_str() == name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn every_class() -> Vec<DecisionClass> {
        DecisionClass::all().collect()
    }

    #[test]
    fn no_class_is_listed_twice() {
        let mut seen = Vec::new();
        for class in &every_class() {
            assert!(!seen.contains(class), "{class:?} is listed twice");
            seen.push(*class);
        }
    }

    #[test]
    fn a_name_outside_the_class_list_is_not_known() {
        for name in [
            "",
            "ALLOW",
            "allow ",
            "unknown:",
            "unknown:from_the_future",
            "parse_refusal:",
            "export TOKEN=abc123",
        ] {
            assert!(!DecisionClass::is_known(name), "{name:?}");
        }
    }

    #[test]
    fn every_class_name_is_distinct() {
        let mut seen = std::collections::HashSet::new();
        for class in &every_class() {
            assert!(
                seen.insert(class.as_str()),
                "the name of {class:?} is used twice"
            );
        }
    }

    #[test]
    fn a_kind_name_never_equals_another_class_name() {
        for class in every_class() {
            let name = class.as_str();
            match class {
                DecisionClass::Unknown(_) => assert!(name.starts_with("unknown:"), "{name}"),
                DecisionClass::ParseRefusal(_) => {
                    assert!(name.starts_with("parse_refusal:"), "{name}");
                }
                DecisionClass::Allow
                | DecisionClass::AllowUserRow
                | DecisionClass::AllowUserCodeRow
                | DecisionClass::AllowRelaxed
                | DecisionClass::RuleHit
                | DecisionClass::EmptyCommand
                | DecisionClass::MalformedInput
                | DecisionClass::LoadError => {
                    assert!(!name.contains(':'), "{name}");
                }
            }
        }
    }
}
