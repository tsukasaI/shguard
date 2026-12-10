use shguard_kernel::catalog::{LongName, OptName, ShortName};

/// Such a segment would be selected ahead of a shorter row and swallow the
/// option (`["rm", "-rf"]` over `["rm"]`). Only a `runs_code` row may have
/// one, and only as its last segment spelling a single option
/// (`["python", "-c"]`, #1070): it can never cover a command, so it cannot
/// widen Allow.
pub(super) fn option_like(key: &[String]) -> bool {
    key.iter().any(|s| s.starts_with(['-', '+']))
}

pub(super) fn is_option_child(key: &[String]) -> bool {
    match key.split_last() {
        Some((last, init)) => !option_like(init) && spelling(last.as_bytes()).is_some(),
        None => false,
    }
}

pub(super) fn seg_bytes(key: &[String]) -> Vec<Vec<u8>> {
    key.iter().map(|s| s.as_bytes().to_vec()).collect()
}

pub(super) fn names_of(n: &OptName) -> (Option<ShortName>, Option<&LongName>) {
    match n {
        OptName::Short(s) => (Some(*s), None),
        OptName::Long(l) => (None, Some(l)),
        OptName::Both(s, l) => (Some(*s), Some(l)),
    }
}

pub(super) fn overlaps(have: &OptName, want: &OptName) -> bool {
    let (hs, hl) = names_of(have);
    let (ws, wl) = names_of(want);
    let short = matches!((hs, ws), (Some(a), Some(b)) if a.byte() == b.byte());
    let long = matches!((hl, wl), (Some(a), Some(b)) if a.bytes() == b.bytes());
    short || long
}

pub(super) fn spelling(s: &[u8]) -> Option<OptName> {
    if let Some(rest) = s.strip_prefix(b"--") {
        LongName::new(rest.to_vec()).map(OptName::Long)
    } else if let &[b'-', b] = s {
        ShortName::new(b).map(OptName::Short)
    } else {
        None
    }
}
