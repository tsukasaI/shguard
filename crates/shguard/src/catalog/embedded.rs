use super::{Origin, Source};

/// The embedded default catalog.
pub const EMBEDDED: &[Source<'static>] = &[
    Source {
        origin: Origin::Embedded,
        name: "embedded:core.toml",
        text: include_str!("../../../../catalog/core.toml"),
    },
    Source {
        origin: Origin::Embedded,
        name: "embedded:git.toml",
        text: include_str!("../../../../catalog/git.toml"),
    },
    Source {
        origin: Origin::Embedded,
        name: "embedded:gh.toml",
        text: include_str!("../../../../catalog/gh.toml"),
    },
    Source {
        origin: Origin::Embedded,
        name: "embedded:cargo.toml",
        text: include_str!("../../../../catalog/cargo.toml"),
    },
];

#[cfg(test)]
mod tests {
    use super::EMBEDDED;
    use crate::catalog::load;

    #[test]
    fn embedded_catalog_loads() {
        assert!(load(EMBEDDED).is_ok());
    }
}
