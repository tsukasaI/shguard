use shguard_kernel::catalog::Catalog;
use shguard_kernel::rule::{Rule, RuleId};

use super::dto::RuleDto;
use super::guidance::{GuidanceText, Hint, build_hint};
use super::row::{RowOrigin, build_row, check_rows};
use super::rule::{BuiltRules, build_rules};
use super::source::{Origin, ParsedFile, Source, parse_sources};
use super::{Failed, LoadError, LoadWarning};

#[derive(Debug)]
pub struct Loaded {
    catalog: Catalog,
    row_origins: Vec<RowOrigin>,
    rules: Vec<Rule>,
    rule_ids: Vec<String>,
    rule_reasons: Vec<Option<GuidanceText>>,
    hints: Vec<Hint>,
}

impl Loaded {
    #[must_use]
    pub fn catalog(&self) -> &Catalog {
        &self.catalog
    }

    /// In load order.
    #[must_use]
    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    /// `row` is the row number that `classify_simple` returns.
    #[must_use]
    pub fn row_origin(&self, row: usize) -> Option<RowOrigin> {
        self.row_origins.get(row).copied()
    }

    /// The TOML id of the rule.
    #[must_use]
    pub fn rule_id(&self, id: RuleId) -> Option<&str> {
        let index = usize::try_from(id.0).ok()?;
        self.rule_ids.get(index).map(String::as_str)
    }

    /// `None` both for a rule without a `reason` and for an unknown id.
    #[must_use]
    pub fn rule_reason(&self, id: RuleId) -> Option<&str> {
        let index = usize::try_from(id.0).ok()?;
        let reason = self.rule_reasons.get(index)?.as_ref()?;
        Some(reason.as_str())
    }

    #[must_use]
    pub fn hints(&self) -> &[Hint] {
        &self.hints
    }
}

#[derive(Debug)]
pub struct Checked {
    pub loaded: Loaded,
    /// What the loader found that does not stop the load, in file order.
    pub warnings: Vec<LoadWarning>,
}

/// A TOML or schema error stops that file only; the rows and rules of the
/// other files are still merged and checked, and every error is returned.
pub fn load(sources: &[Source<'_>]) -> Result<Checked, Failed> {
    let mut errs = Vec::new();
    let files = parse_sources(sources, &mut errs);
    load_files(files, errs)
}

pub(crate) fn load_files(
    files: Vec<(String, Origin, ParsedFile)>,
    mut errs: Vec<LoadError>,
) -> Result<Checked, Failed> {
    let mut warnings = Vec::new();
    let mut entries = Vec::new();
    let mut rule_dtos: Vec<(String, RuleDto)> = Vec::new();
    let mut hints: Vec<(Hint, Origin)> = Vec::new();
    for (name, origin, ParsedFile(file)) in files {
        for row in file.row {
            entries.push(build_row(&name, origin, row, &mut errs, &mut warnings));
        }
        rule_dtos.extend(file.rule.into_iter().map(|r| (name.clone(), r)));
        // A user hint replaces an embedded hint with the same key; two
        // hints of one origin with the same key stay an error.
        for h in file.hint {
            let pool: Vec<&Hint> = hints
                .iter()
                .filter(|(_, o)| origin == Origin::Embedded || *o == Origin::User)
                .map(|(h, _)| h)
                .collect();
            if let Some(hint) = build_hint(&name, h, &pool, &mut errs) {
                hints.retain(|(x, _)| x.key != hint.key);
                hints.push((hint, origin));
            }
        }
    }
    check_rows(&entries, &mut errs);
    let BuiltRules {
        rules,
        rule_ids,
        rule_reasons,
    } = build_rules(rule_dtos, &entries, &mut errs);
    if !errs.is_empty() {
        return Err(Failed {
            errors: errs,
            warnings,
        });
    }
    let hints: Vec<Hint> = hints.into_iter().map(|(h, _)| h).collect();
    let mut rows = Vec::new();
    let mut row_origins = Vec::new();
    for e in entries {
        let Some(row) = e.row else { continue };
        rows.push(row);
        row_origins.push(e.origin);
    }
    Ok(Checked {
        loaded: Loaded {
            catalog: Catalog::new(rows),
            row_origins,
            rules,
            rule_ids,
            rule_reasons,
            hints,
        },
        warnings,
    })
}
