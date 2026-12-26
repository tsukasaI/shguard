use std::collections::HashMap;

use shguard_kernel::catalog::{
    Cwd, DashDash, Grammar, LongName, Opt, OptName, OptValue, Order, PlusWords, Role, Row,
    RunsCode, ShortName, key_ok,
};

use super::dto::{DashDashDto, OptDto, OrderDto, PlusWordsDto, RoleDto, RowDto, ValueDto};
use super::heads::{code_option_hit, code_options, is_inexpressible};
use super::source::Origin;
use super::spelling::{Names, names_of, option_like, overlaps, seg_bytes, spelling};
use super::{LoadError, LoadWarning};

/// Where a catalog row comes from. The variants are ordered by precedence: when
/// one Allow rests on rows of several origins, the largest names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RowOrigin {
    Embedded,
    User,
    /// A user row that got [`LoadWarning::CodeRunningHead`].
    WarnedUser,
}

/// `row` is `None` when the row itself failed to build; its key still
/// counts when it is well formed, so one bad row does not cascade into
/// orphan and dead-rule errors.
pub(super) struct Entry {
    file: String,
    label: String,
    pub(super) key: Vec<Vec<u8>>,
    pub(super) row: Option<Row>,
    pub(super) origin: RowOrigin,
}

fn role(r: RoleDto) -> Role {
    match r {
        RoleDto::Inert => Role::Inert,
        RoleDto::Path => Role::Path,
        RoleDto::Code => Role::Code,
    }
}

fn value(v: ValueDto) -> OptValue {
    match v {
        ValueDto::Flag => OptValue::Flag,
        ValueDto::Takes(r) => OptValue::Takes(role(r)),
        ValueDto::Optional(r) => OptValue::Optional(role(r)),
    }
}

fn opt_name(file: &str, row: &str, dto: &OptDto, errs: &mut Vec<LoadError>) -> Option<OptName> {
    let bad = |name: &str| LoadError::BadOptName {
        file: file.to_owned(),
        row: row.to_owned(),
        name: name.to_owned(),
    };
    let short = match dto.short.as_deref().map(str::as_bytes) {
        None => None,
        Some(&[b]) => {
            let s = ShortName::new(b);
            if s.is_none() {
                errs.push(bad(dto.short.as_deref().unwrap_or_default()));
            }
            s
        }
        Some(_) => {
            errs.push(bad(dto.short.as_deref().unwrap_or_default()));
            None
        }
    };
    let long = dto.long.as_deref().and_then(|l| {
        let n = LongName::new(l.as_bytes().to_vec());
        if n.is_none() {
            errs.push(bad(l));
        }
        n
    });
    match (&dto.short, &dto.long, short, long) {
        (None, None, _, _) => {
            errs.push(LoadError::OptWithoutName {
                file: file.to_owned(),
                row: row.to_owned(),
            });
            None
        }
        (_, _, Some(s), Some(l)) => Some(OptName::Both(s, l)),
        (_, None, Some(s), None) => Some(OptName::Short(s)),
        (None, _, None, Some(l)) => Some(OptName::Long(l)),
        // A name was given but rejected; the error is already recorded.
        (_, _, _, _) => None,
    }
}

fn is_option_child(key: &[String]) -> bool {
    match key.split_last() {
        Some((last, init)) => !option_like(init) && spelling(last.as_bytes()).is_some(),
        None => false,
    }
}

pub(super) fn build_row(
    file: &str,
    origin: Origin,
    dto: RowDto,
    errs: &mut Vec<LoadError>,
    warnings: &mut Vec<LoadWarning>,
) -> Entry {
    // escaped once here; messages print it as "{row}", not {row:?}
    let label = dto.key.join(" ").escape_default().to_string();
    let key = seg_bytes(&dto.key);
    let before = errs.len();
    let mut row_origin = match origin {
        Origin::Embedded => RowOrigin::Embedded,
        Origin::User => RowOrigin::User,
    };
    let key_valid = key_ok(&key);
    if !key_valid {
        errs.push(LoadError::BadRowKey {
            file: file.to_owned(),
            row: label.clone(),
        });
    }
    if option_like(&dto.key) && !(dto.runs_code && is_option_child(&dto.key)) {
        errs.push(LoadError::OptionLikeKey {
            file: file.to_owned(),
            item: format!("row \"{label}\""),
        });
    }
    if dto.source.as_deref().is_none_or(|s| s.trim().is_empty()) {
        errs.push(LoadError::MissingSource {
            file: file.to_owned(),
            row: label.clone(),
        });
    }
    if key_valid && !dto.runs_code && key.first().is_some_and(|h| is_inexpressible(h)) {
        match origin {
            Origin::Embedded => errs.push(LoadError::CodeRunningHead {
                file: file.to_owned(),
                row: label.clone(),
            }),
            Origin::User => {
                row_origin = RowOrigin::WarnedUser;
                warnings.push(LoadWarning::CodeRunningHead {
                    file: file.to_owned(),
                    row: label.clone(),
                });
            }
        }
    }
    if key.first().is_some_and(|h| h.contains(&b'/')) {
        errs.push(LoadError::PathHead {
            file: file.to_owned(),
            row: label.clone(),
        });
    }
    if let Some(h) = dto.key.first().filter(|h| !h.is_ascii()) {
        errs.push(LoadError::NonAsciiHead {
            file: file.to_owned(),
            row: label.clone(),
            head: h.escape_default().to_string(),
        });
    }
    for seg in dto.key.iter().skip(1).filter(|s| !s.is_ascii()) {
        errs.push(LoadError::NonAsciiSegment {
            file: file.to_owned(),
            row: label.clone(),
            segment: seg.escape_default().to_string(),
        });
    }
    if dto.changes_cwd && dto.cwd_sensitive {
        errs.push(LoadError::ConflictingCwd {
            file: file.to_owned(),
            row: label.clone(),
        });
    }
    let code_opts = if key_valid && !dto.runs_code {
        key.first().and_then(|h| code_options(h))
    } else {
        None
    };
    let mut opts = Vec::new();
    let mut shorts: Vec<u8> = Vec::new();
    let mut longs: Vec<Vec<u8>> = Vec::new();
    for o in &dto.opt {
        let Some(name) = opt_name(file, &label, o, errs) else {
            continue;
        };
        if let Some(c) = code_opts
            && !matches!(o.value, ValueDto::Takes(RoleDto::Code))
            && let Some(hit) = code_option_hit(c, &name)
        {
            errs.push(LoadError::CodeOptionNotCode {
                file: file.to_owned(),
                row: label.clone(),
                opt: hit.to_owned(),
            });
        }
        let Names { short: s, long: l } = names_of(&name);
        if let Some(s) = s {
            if shorts.contains(&s.byte()) {
                errs.push(LoadError::DuplicateOpt {
                    file: file.to_owned(),
                    row: label.clone(),
                    name: format!("-{}", char::from(s.byte())),
                });
            }
            shorts.push(s.byte());
        }
        if let Some(l) = l {
            if longs.iter().any(|x| x.as_slice() == l.bytes()) {
                errs.push(LoadError::DuplicateOpt {
                    file: file.to_owned(),
                    row: label.clone(),
                    name: format!("--{}", String::from_utf8_lossy(l.bytes())),
                });
            }
            longs.push(l.bytes().to_vec());
        }
        opts.push(Opt::new(name, value(o.value)));
    }
    let row = if errs.len() == before {
        let grammar = Grammar::new(
            opts,
            dto.positionals.iter().copied().map(role).collect(),
            dto.rest.map(role),
            match dto.order {
                OrderDto::Permute => Order::Permute,
                OrderDto::Strict => Order::Strict,
            },
            match dto.dashdash {
                DashDashDto::Ends => DashDash::Ends,
                DashDashDto::Literal => DashDash::Literal,
            },
            match dto.plus_words {
                PlusWordsDto::Reject => PlusWords::Reject,
                PlusWordsDto::Operand => PlusWords::Operand,
            },
        );
        Row::new(
            key.clone(),
            grammar,
            if dto.runs_code {
                RunsCode::Yes
            } else {
                RunsCode::No
            },
            if dto.changes_cwd {
                Cwd::Changes
            } else if dto.cwd_sensitive {
                Cwd::Sensitive
            } else {
                Cwd::Keeps
            },
        )
    } else {
        None
    };
    Entry {
        file: file.to_owned(),
        label,
        // An ill-formed key matches nothing, so it is kept out of the
        // key-based checks.
        key: if key_valid { key } else { Vec::new() },
        row,
        origin: row_origin,
    }
}

pub(super) fn check_rows(entries: &[Entry], errs: &mut Vec<LoadError>) {
    // Segments compare ASCII case-insensitively, so `FD` cannot shadow `fd`
    // (#1168), except option spellings (`-`/`+` prefix): `-x` and `-X` are
    // different options (#1205).
    let mut first: HashMap<Vec<Vec<u8>>, &str> = HashMap::new();
    for e in entries.iter().filter(|e| !e.key.is_empty()) {
        let folded: Vec<Vec<u8>> = e
            .key
            .iter()
            .map(|w| {
                if w.starts_with(b"-") || w.starts_with(b"+") {
                    w.clone()
                } else {
                    w.to_ascii_lowercase()
                }
            })
            .collect();
        if let Some(&first_file) = first.get(&folded) {
            errs.push(LoadError::DuplicateRow {
                file: e.file.clone(),
                row: e.label.clone(),
                first_file: first_file.to_owned(),
            });
        } else {
            first.insert(folded, e.file.as_str());
            check_code_child(e, entries, errs);
            check_cwd_child(e, entries, errs);
        }
        if let Some((_, parent)) = e.key.split_last()
            && !parent.is_empty()
            && !has_key(entries, parent)
        {
            errs.push(LoadError::OrphanRow {
                file: e.file.clone(),
                row: e.label.clone(),
            });
        }
    }
}

fn has_key(entries: &[Entry], key: &[Vec<u8>]) -> bool {
    entries.iter().any(|e| e.key == key)
}

fn check_code_child(child: &Entry, entries: &[Entry], errs: &mut Vec<LoadError>) {
    let Some(row) = &child.row else { return };
    if row.runs_code() == RunsCode::No {
        return;
    }
    let Some((last, parent_key)) = child.key.split_last() else {
        return;
    };
    if parent_key.is_empty() {
        return;
    }
    let Some(want) = spelling(last) else { return };
    for parent in entries.iter().filter(|e| e.key == parent_key) {
        let Some(prow) = &parent.row else { continue };
        for opt in prow.grammar().opts() {
            if overlaps(opt.name(), &want) && !matches!(opt.value(), OptValue::Takes(Role::Code)) {
                errs.push(LoadError::ParentOptNotCode {
                    file: parent.file.clone(),
                    row: parent.label.clone(),
                    opt: String::from_utf8_lossy(last).into_owned(),
                });
            }
        }
    }
}

/// The kernel reads `cwd_sensitive` from the selected row only, and the
/// longest key wins, so a child of a `cwd_sensitive` row (`git status` under
/// `git`) must say it again; otherwise `cd /x && git status` would not be
/// asked.
fn check_cwd_child(child: &Entry, entries: &[Entry], errs: &mut Vec<LoadError>) {
    let Some(row) = &child.row else { return };
    if row.cwd() == Cwd::Sensitive {
        return;
    }
    let Some((_, parent_key)) = child.key.split_last() else {
        return;
    };
    if parent_key.is_empty() {
        return;
    }
    let parent_sensitive = entries
        .iter()
        .any(|p| p.key == parent_key && p.row.as_ref().is_some_and(|r| r.cwd() == Cwd::Sensitive));
    if parent_sensitive {
        errs.push(LoadError::CwdSensitiveParent {
            file: child.file.clone(),
            row: child.label.clone(),
        });
    }
}
