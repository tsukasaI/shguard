use std::collections::HashSet;

use shguard_kernel::ast::{Opaque, Part};
use shguard_kernel::bytes::normalize_path;
use shguard_kernel::catalog::{Grammar, Row, RunsCode, key_ok};
use shguard_kernel::rule::{OptAlts, Outcome, Pat, PatKind, Rule, RuleId, Scope};

use super::LoadError;
use super::dto::{OutcomeDto, PatKindDto, RuleDto, ScopeDto, TargetDto};
use super::guidance::{GuidanceText, guidance};
use super::row::Entry;
use super::spelling::{option_like, overlaps, seg_bytes, spelling};

pub(super) struct BuiltRules {
    pub(super) rules: Vec<Rule>,
    pub(super) rule_ids: Vec<String>,
    pub(super) rule_reasons: Vec<Option<GuidanceText>>,
}

pub(super) struct FileRule {
    pub(super) file: String,
    pub(super) dto: RuleDto,
}

pub(super) fn build_rules(
    rule_dtos: Vec<FileRule>,
    entries: &[Entry],
    errs: &mut Vec<LoadError>,
) -> BuiltRules {
    let mut rules = Vec::new();
    let mut rule_ids = Vec::new();
    let mut rule_reasons = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for (
        index,
        FileRule {
            file: file_name,
            dto,
        },
    ) in rule_dtos.into_iter().enumerate()
    {
        let file = file_name.as_str();
        if dto.id.trim().is_empty() {
            errs.push(LoadError::EmptyRuleId {
                file: file.to_owned(),
            });
        } else if !dto
            .id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            errs.push(LoadError::BadRuleId {
                file: file.to_owned(),
                rule: dto.id.clone(),
            });
        } else if !seen.insert(dto.id.clone()) {
            errs.push(LoadError::DuplicateRuleId {
                file: file.to_owned(),
                rule: dto.id.clone(),
            });
        }
        let id = match u32::try_from(index) {
            Ok(n) => RuleId(n),
            Err(_) => {
                errs.push(LoadError::TooManyRules {
                    file: file.to_owned(),
                    rule: dto.id.clone(),
                });
                continue;
            }
        };
        let name = dto.id.clone();
        let reason = dto
            .reason
            .clone()
            .and_then(|t| guidance(file, || format!("rule {name:?}"), t, errs));
        if let Some(rule) = build_rule(file, id, dto, entries, errs) {
            rules.push(rule);
        }
        rule_ids.push(name);
        rule_reasons.push(reason);
    }
    BuiltRules {
        rules,
        rule_ids,
        rule_reasons,
    }
}

fn target_parts(s: &str, literal_tilde: bool) -> Vec<Part> {
    if literal_tilde {
        return vec![Part::Lit(s.as_bytes().to_vec())];
    }
    if let Some(rest) = s.strip_prefix('~') {
        let mut parts = vec![Part::Opaque(Opaque::Tilde)];
        if !rest.is_empty() {
            parts.push(Part::Lit(rest.as_bytes().to_vec()));
        }
        parts
    } else if s.is_empty() {
        Vec::new()
    } else {
        vec![Part::Lit(s.as_bytes().to_vec())]
    }
}

fn build_target(file: &str, rule: &str, t: &TargetDto, errs: &mut Vec<LoadError>) -> Option<Pat> {
    if t.pat.contains('$') {
        errs.push(LoadError::TargetHasDollar {
            file: file.to_owned(),
            rule: rule.to_owned(),
        });
        return None;
    }
    if t.literal_tilde && !t.pat.starts_with('~') {
        errs.push(LoadError::LiteralTildeWithoutTilde {
            file: file.to_owned(),
            rule: rule.to_owned(),
            pat: t.pat.clone(),
        });
        return None;
    }
    // The lexer accepts an unquoted `~` only before `/` or at the end of a
    // word, so a `~user` target could never match; a literal one matches the
    // quoted spelling and has no such limit.
    if !t.literal_tilde
        && t.pat
            .strip_prefix('~')
            .is_some_and(|rest| !rest.is_empty() && !rest.starts_with('/'))
    {
        errs.push(LoadError::TildeUserTarget {
            file: file.to_owned(),
            rule: rule.to_owned(),
            pat: t.pat.clone(),
        });
        return None;
    }
    let kind = match t.kind {
        PatKindDto::Exact => PatKind::Exact,
        PatKindDto::Prefix => PatKind::Prefix,
        PatKindDto::Under => PatKind::Under,
        PatKindDto::Component => PatKind::Component,
        PatKindDto::ComponentPrefix => PatKind::ComponentPrefix,
        PatKindDto::Contains => PatKind::Contains,
    };
    // `contains` reads the key, which drops a `~` lead, so `~/x` would match
    // any word containing `/x`. A `/` lead is a plain byte of the key and
    // stays allowed. A `literal_tilde` target is refused too, although its key
    // keeps the `~`, so that one rule covers every `~` lead.
    if matches!(kind, PatKind::Contains) && t.pat.starts_with('~') {
        errs.push(LoadError::AnchoredComponentTarget {
            file: file.to_owned(),
            rule: rule.to_owned(),
            pat: t.pat.clone(),
        });
        return None;
    }
    // A component pattern is matched against the segments of the word's
    // key, which has no `~` and whose segments never start with `/`, so a
    // `~` or `/` lead could only ever match at the key's start, which is
    // what `prefix` and `under` already say.
    if matches!(kind, PatKind::Component | PatKind::ComponentPrefix)
        && t.pat.starts_with(['~', '/'])
    {
        errs.push(LoadError::AnchoredComponentTarget {
            file: file.to_owned(),
            rule: rule.to_owned(),
            pat: t.pat.clone(),
        });
        return None;
    }
    // Words keep `..` unresolved (`a/../.ssh` is not `.ssh`), so a component
    // that is `..` would match a traversal, not a name. `exact`, `prefix`
    // and `under` compare whole normalized forms on both sides and stay
    // coherent with `..`, so only the component kinds and `contains` refuse it.
    if matches!(
        kind,
        PatKind::Component | PatKind::ComponentPrefix | PatKind::Contains
    ) && t.pat.split('/').any(|seg| seg == "..")
    {
        errs.push(LoadError::DotDotTarget {
            file: file.to_owned(),
            rule: rule.to_owned(),
            pat: t.pat.clone(),
        });
        return None;
    }
    let (head, body) = match t.pat.strip_prefix('~') {
        Some(rest) if !t.literal_tilde => ("~", rest),
        Some(_) | None => ("", t.pat.as_str()),
    };
    let normal = normalize_path(body.as_bytes());
    let full = format!("{head}{}", String::from_utf8_lossy(&normal));
    // A `prefix` that ends in `/` is a component match spelled as a byte
    // prefix, and the kernel's normalized key drops that `/` (`.git/` would
    // cover `.github`); `under` says it without the `/`. A target whose
    // normal form ends in `/` (`~/.` is `~/`) gets this error directly, not
    // a "write `~/`" that this check would then reject.
    if matches!(kind, PatKind::Prefix)
        && full != "/"
        && (t.pat.ends_with('/') || full.ends_with('/'))
    {
        errs.push(LoadError::PrefixEndsInSlash {
            file: file.to_owned(),
            rule: rule.to_owned(),
            pat: t.pat.clone(),
        });
        return None;
    }
    // The kernel compares normalized words with normalized targets, so a
    // target out of normal form (`./x`, `a//b`, `x/`) means at best the same
    // as its normal form; require that form. This check has no proof.
    if normal != body.as_bytes() {
        errs.push(LoadError::TargetNotNormal {
            file: file.to_owned(),
            rule: rule.to_owned(),
            pat: t.pat.clone(),
            normal: full,
        });
        return None;
    }
    // Words are compared in normal form, where `./x` is `x`, so `.` as a
    // `prefix` or `under` target reads as "anything relative" but covers only
    // `.` (under) or dot names such as `.git` (prefix). As a component it
    // would cover only the word `.` (component), every dot name
    // (component_prefix) or every word with a `.` in it (contains).
    if t.pat == "." && !matches!(kind, PatKind::Exact) {
        errs.push(LoadError::DotTarget {
            file: file.to_owned(),
            rule: rule.to_owned(),
        });
        return None;
    }
    let pat = Pat::new(target_parts(&t.pat, t.literal_tilde), kind);
    if pat.is_none() {
        errs.push(LoadError::EmptyTarget {
            file: file.to_owned(),
            rule: rule.to_owned(),
        });
    }
    pat
}

fn is_prefix(a: &[Vec<u8>], b: &[Vec<u8>]) -> bool {
    b.starts_with(a)
}

fn build_rule(
    file: &str,
    id: RuleId,
    dto: RuleDto,
    entries: &[Entry],
    errs: &mut Vec<LoadError>,
) -> Option<Rule> {
    let before = errs.len();
    let key = seg_bytes(&dto.key);
    let key_valid = key_ok(&key);
    if !key_valid {
        errs.push(LoadError::BadRuleKey {
            file: file.to_owned(),
            rule: dto.id.clone(),
        });
    }
    for seg in dto.key.iter().filter(|s| !s.is_ascii()) {
        errs.push(LoadError::NonAsciiRuleSegment {
            file: file.to_owned(),
            rule: dto.id.escape_default().to_string(),
            segment: seg.escape_default().to_string(),
        });
    }
    let names_code_row = entries.iter().any(|e| {
        e.key == key
            && e.row
                .as_ref()
                .is_some_and(|r| r.runs_code() == RunsCode::Yes)
    });
    if option_like(&dto.key) && !names_code_row {
        errs.push(LoadError::OptionLikeKey {
            file: file.to_owned(),
            item: format!("rule {:?}", dto.id),
        });
    }
    let related: Vec<&Entry> = entries
        .iter()
        .filter(|e| !e.key.is_empty() && (is_prefix(&e.key, &key) || is_prefix(&key, &e.key)))
        .collect();
    if key_valid && related.is_empty() {
        errs.push(LoadError::DeadRule {
            file: file.to_owned(),
            rule: dto.id.clone(),
        });
    }
    let grammars: Vec<&Grammar> = related
        .iter()
        .filter_map(|e| e.row.as_ref().map(Row::grammar))
        .collect();
    let mut opts = Vec::new();
    for alias_set in &dto.opts {
        let mut names = Vec::new();
        let mut set_ok = true;
        for spelt in alias_set {
            let Some(name) = spelling(spelt.as_bytes()) else {
                set_ok = false;
                errs.push(LoadError::BadRuleOpt {
                    file: file.to_owned(),
                    rule: dto.id.clone(),
                    name: spelt.clone(),
                });
                continue;
            };
            if !grammars.is_empty()
                && !grammars
                    .iter()
                    .any(|g| g.opts().iter().any(|o| overlaps(o.name(), &name)))
            {
                errs.push(LoadError::UnknownRuleOpt {
                    file: file.to_owned(),
                    rule: dto.id.clone(),
                    name: spelt.clone(),
                });
            }
            names.push(name);
        }
        if set_ok {
            match OptAlts::new(names) {
                Some(a) => opts.push(a),
                None => errs.push(LoadError::EmptyAlts {
                    file: file.to_owned(),
                    rule: dto.id.clone(),
                }),
            }
        }
    }
    let targets: Vec<Pat> = dto
        .targets
        .iter()
        .filter_map(|t| build_target(file, &dto.id, t, errs))
        .collect();
    if errs.len() != before {
        return None;
    }
    Rule::new(
        id,
        match dto.scope {
            ScopeDto::Simple => Scope::Simple,
            ScopeDto::PipeInto => Scope::PipeInto,
        },
        key,
        opts,
        targets,
        match dto.outcome {
            OutcomeDto::Ask => Outcome::Ask,
            OutcomeDto::Block => Outcome::Block,
        },
    )
}
