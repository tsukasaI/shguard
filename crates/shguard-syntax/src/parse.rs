//! Assumption P1 (bash reads every accepted string as the same AST) is
//! enforced here as well: when bash would reject the input as a syntax error
//! or could read a word as something other than a command name, the parser
//! reports [`Unsupported`].

#[cfg(test)]
mod tests;

use crate::lex::{
    self, LexPart, LexRedir, LexWord, Lexeme, Op, Quoting, Token, Unsupported, UnsupportedKind,
};
use shguard_kernel::ast::{
    AndOr, Connector, Link, Opaque, Part, Pipeline, Redir, Script, Simple, Word,
};

const MAX_WORDS: usize = 4096;

/// Words that bash treats as reserved when they start a command. `[[`, `{`
/// and `}` never reach the parser (the lexer rejects them); they stay so the
/// list equals bash's `word_token_alist`.
///
/// A `matches!`, so the check has no loop.
fn is_reserved(bytes: &[u8]) -> bool {
    matches!(
        bytes,
        b"if"
            | b"then"
            | b"else"
            | b"elif"
            | b"fi"
            | b"case"
            | b"esac"
            | b"for"
            | b"select"
            | b"while"
            | b"until"
            | b"do"
            | b"done"
            | b"in"
            | b"function"
            | b"time"
            | b"coproc"
            | b"!"
            | b"[["
            | b"]]"
            | b"{"
            | b"}"
    )
}

/// # Errors
///
/// Returns [`Unsupported`] with the byte offset of the offending token (the
/// input length when the input ends too early).
pub fn parse(input: &[u8]) -> Result<Script, Unsupported> {
    let lexemes = lex::lex(input)?;
    Parser {
        lexemes: lexemes.into_iter().peekable(),
        eof: input.len(),
        words: 0,
    }
    .script()
}

#[derive(Clone, Copy)]
enum AfterPipeline {
    AndIf,
    OrIf,
    Semi,
    Newline,
}

#[derive(Clone, Copy)]
enum Sep {
    Semi,
    Newline,
}

struct Parsed<Node, End> {
    node: Node,
    ended_by: Option<End>,
}

#[derive(Clone, Copy)]
struct OpAt {
    op: Op,
    offset: usize,
}

struct Parser {
    lexemes: std::iter::Peekable<std::vec::IntoIter<Lexeme>>,
    eof: usize,
    words: usize,
}

impl Parser {
    fn skip_newlines(&mut self) {
        while self
            .lexemes
            .next_if(|lexeme| lexeme.token == Token::Op(Op::Newline))
            .is_some()
        {}
    }

    fn script(&mut self) -> Result<Script, Unsupported> {
        let mut items = Vec::new();
        self.skip_newlines();
        while self.lexemes.peek().is_some() {
            let Parsed {
                node: item,
                ended_by: sep,
            } = self.and_or()?;
            items.push(item);
            match sep {
                None => break,
                Some(Sep::Semi | Sep::Newline) => self.skip_newlines(),
            }
        }
        Ok(Script::new(items))
    }

    fn and_or(&mut self) -> Result<Parsed<AndOr, Sep>, Unsupported> {
        let Parsed {
            node: first,
            ended_by: mut after,
        } = self.pipeline()?;
        let mut rest = Vec::new();
        let sep = loop {
            let connector = match after {
                Some(AfterPipeline::AndIf) => Connector::And,
                Some(AfterPipeline::OrIf) => Connector::Or,
                Some(AfterPipeline::Semi) => break Some(Sep::Semi),
                Some(AfterPipeline::Newline) => break Some(Sep::Newline),
                None => break None,
            };
            self.skip_newlines();
            let Parsed {
                node: pipeline,
                ended_by: next,
            } = self.pipeline()?;
            rest.push(Link::new(connector, pipeline));
            after = next;
        };
        Ok(Parsed {
            node: AndOr::new(first, rest),
            ended_by: sep,
        })
    }

    fn pipeline(&mut self) -> Result<Parsed<Pipeline, AfterPipeline>, Unsupported> {
        let Parsed {
            node: first,
            ended_by: mut end,
        } = self.simple()?;
        let mut rest = Vec::new();
        let after = loop {
            match end {
                Some(Op::Pipe) => {
                    self.skip_newlines();
                    let Parsed {
                        node: simple,
                        ended_by: next,
                    } = self.simple()?;
                    rest.push(simple);
                    end = next;
                }
                Some(Op::AndIf) => break Some(AfterPipeline::AndIf),
                Some(Op::OrIf) => break Some(AfterPipeline::OrIf),
                Some(Op::Semi) => break Some(AfterPipeline::Semi),
                Some(Op::Newline) => break Some(AfterPipeline::Newline),
                None => break None,
            }
        };
        Ok(Parsed {
            node: Pipeline::with_first(first, rest),
            ended_by: after,
        })
    }

    fn simple(&mut self) -> Result<Parsed<Simple, Op>, Unsupported> {
        let eof = self.eof;
        let start = self.lexemes.peek().map_or(eof, |lexeme| lexeme.offset);
        let mut first: Option<Word> = None;
        let mut rest = Vec::new();
        let mut redirs = Vec::new();
        let mut end: Option<OpAt> = None;
        for Lexeme { offset, token, .. } in self.lexemes.by_ref() {
            match token {
                Token::Word(lex_word) => {
                    if self.words >= MAX_WORDS {
                        return Err(lex::fail(UnsupportedKind::TooManyWords, offset));
                    }
                    self.words += 1;
                    if first.is_none() {
                        check_command_name(&lex_word, offset)?;
                        first = Some(convert_word(lex_word));
                    } else {
                        rest.push(convert_word(lex_word));
                    }
                }
                Token::Redir(redir) => redirs.push(convert_redir(redir)),
                Token::Op(op) => {
                    end = Some(OpAt { op, offset });
                    break;
                }
            }
        }
        match first {
            Some(first) => Ok(Parsed {
                node: Simple::with_first(first, rest, redirs),
                ended_by: end.map(|at| at.op),
            }),
            None if redirs.is_empty() => Err(missing_command(end, eof)),
            None => Err(lex::fail(UnsupportedKind::RedirectOnly, start)),
        }
    }
}

/// A `Newline` cannot reach this function, because every caller skips
/// newlines first.
fn missing_command(end: Option<OpAt>, eof: usize) -> Unsupported {
    match end {
        Some(OpAt {
            op: Op::Semi,
            offset,
        }) => lex::fail(UnsupportedKind::LeadingSeparator, offset),
        Some(OpAt {
            op: Op::Newline | Op::Pipe | Op::AndIf | Op::OrIf,
            offset,
        }) => lex::fail(UnsupportedKind::MissingCommand, offset),
        None => lex::fail(UnsupportedKind::MissingCommand, eof),
    }
}

/// Checking the first word of every simple command covers the position where
/// bash recognises a reserved word; the only mismatch is rejecting
/// `>/dev/null if x`, which is the safe side.
fn check_command_name(word: &LexWord, offset: usize) -> Result<(), Unsupported> {
    match word.first() {
        LexPart::Lit {
            bytes,
            quoting: Quoting::Unquoted,
        } => {
            if lex::starts_with_assignment(bytes) {
                Err(lex::fail(UnsupportedKind::Assignment, offset))
            } else if word.rest().is_empty() && is_reserved(bytes) {
                Err(lex::fail(UnsupportedKind::ReservedWord, offset))
            } else {
                Ok(())
            }
        }
        LexPart::Lit {
            quoting: Quoting::Quoted,
            ..
        }
        | LexPart::Var(_)
        | LexPart::Tilde => Ok(()),
    }
}

fn convert_part(part: LexPart) -> Part {
    match part {
        LexPart::Lit { bytes, .. } => Part::Lit(bytes),
        LexPart::Var(name) => Part::Opaque(Opaque::Var(name)),
        LexPart::Tilde => Part::Opaque(Opaque::Tilde),
    }
}

fn convert_word(word: LexWord) -> Word {
    let (first, rest) = word.into_parts();
    Word::with_first(
        convert_part(first),
        rest.into_iter().map(convert_part).collect(),
    )
}

fn convert_redir(redir: LexRedir) -> Redir {
    match redir {
        LexRedir::ErrToOut => Redir::ErrToOut,
        LexRedir::OutToErr => Redir::OutToErr,
        LexRedir::OutDevNull => Redir::OutDevNull,
        LexRedir::ErrDevNull => Redir::ErrDevNull,
    }
}
