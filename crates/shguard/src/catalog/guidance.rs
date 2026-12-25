use shguard_kernel::catalog::key_ok;
use thiserror::Error;

use super::LoadError;
use super::dto::HintDto;
use super::spelling::{option_like, seg_bytes};

/// Text added to the reason when a command under `key` is Unknown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hint {
    /// The command words the hint applies to (`["find"]`, `["git", "log"]`).
    pub key: Vec<Vec<u8>>,
    pub text: GuidanceText,
}

/// A rule `reason` or a hint `text` that passed [`text_problem`]: not empty,
/// at most [`TEXT_CAP`] bytes, no line break, invisible or format character.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuidanceText(String);

impl GuidanceText {
    pub fn new(text: String) -> Result<Self, TextProblem> {
        match text_problem(&text) {
            Some(why) => Err(why),
            None => Ok(Self(text)),
        }
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum TextProblem {
    /// A text of only whitespace counts as empty.
    #[error("empty text")]
    Empty,
    #[error("text longer than {} bytes", TEXT_CAP)]
    TooLong,
    #[error("text with a control, line separator, invisible or format character")]
    ForbiddenCharacter,
}

/// The most bytes a rule `reason` or a hint `text` may have.
pub const TEXT_CAP: usize = 300;

/// Why `text` cannot be a reason or hint text, if it cannot. The text goes
/// into the hook answer that the agent reads, so a line break or an
/// invisible or format character (which can make the text read differently
/// from its bytes or carry hidden text) is refused.
fn text_problem(text: &str) -> Option<TextProblem> {
    if text.trim().is_empty() {
        Some(TextProblem::Empty)
    } else if text.len() > TEXT_CAP {
        Some(TextProblem::TooLong)
    } else if text.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '\u{00AD}'
                    | '\u{034F}'
                    | '\u{0600}'..='\u{0605}'
                    | '\u{061C}'
                    | '\u{06DD}'
                    | '\u{070F}'
                    | '\u{08E2}'
                    | '\u{115F}'..='\u{1160}'
                    | '\u{17B4}'..='\u{17B5}'
                    | '\u{180B}'..='\u{180F}'
                    | '\u{200B}'..='\u{200F}'
                    | '\u{2028}'..='\u{202E}'
                    | '\u{2060}'..='\u{206F}'
                    | '\u{3164}'
                    | '\u{FE00}'..='\u{FE0F}'
                    | '\u{FEFF}'
                    | '\u{FFA0}'
                    | '\u{FFF0}'..='\u{FFFB}'
                    | '\u{110BD}'
                    | '\u{110CD}'
                    | '\u{13430}'..='\u{1343F}'
                    | '\u{1BCA0}'..='\u{1BCA3}'
                    | '\u{1D173}'..='\u{1D17A}'
                    | '\u{E0000}'..='\u{E0FFF}'
            )
    }) {
        Some(TextProblem::ForbiddenCharacter)
    } else {
        None
    }
}

pub(super) fn guidance(
    file: &str,
    item: impl FnOnce() -> String,
    text: String,
    errs: &mut Vec<LoadError>,
) -> Option<GuidanceText> {
    match GuidanceText::new(text) {
        Ok(t) => Some(t),
        Err(why) => {
            errs.push(LoadError::BadText {
                file: file.to_owned(),
                item: item(),
                why,
            });
            None
        }
    }
}

/// A hint key needs no row: a hint is most useful for a command that has
/// none (`find`).
pub(super) fn build_hint(
    file: &str,
    dto: HintDto,
    before: &[&Hint],
    errs: &mut Vec<LoadError>,
) -> Option<Hint> {
    let label = dto.key.join(" ");
    let key = seg_bytes(&dto.key);
    let mut ok = true;
    if !key_ok(&key)
        || option_like(&dto.key)
        || dto
            .key
            .iter()
            .any(|s| text_problem(s).is_some() || s.chars().any(char::is_whitespace))
    {
        errs.push(LoadError::BadHintKey {
            file: file.to_owned(),
            hint: label.clone(),
        });
        ok = false;
    } else if before.iter().any(|h| h.key == key) {
        errs.push(LoadError::DuplicateHint {
            file: file.to_owned(),
            hint: label.clone(),
        });
        ok = false;
    }
    let text = guidance(file, || format!("hint {label:?}"), dto.text, errs);
    text.filter(|_| ok).map(|text| Hint { key, text })
}
