use super::LoadError;
use super::dto::FileDto;

/// Where a catalog file comes from. The file name says nothing about the
/// origin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    Embedded,
    /// The user's config or a file given to `shguard check`.
    User,
}

#[derive(Debug, Clone, Copy)]
pub struct Source<'a> {
    /// The name used in error messages; display only.
    pub name: &'a str,
    pub origin: Origin,
    pub text: &'a str,
}

#[derive(Debug)]
pub(crate) struct ParsedSource {
    pub(crate) name: String,
    pub(crate) origin: Origin,
    pub(crate) file: ParsedFile,
}

pub(crate) fn parse_sources(
    sources: &[Source<'_>],
    errs: &mut Vec<LoadError>,
) -> Vec<ParsedSource> {
    let mut files = Vec::new();
    for src in sources {
        match parse_file(src.name, src.text) {
            Ok(file) => files.push(ParsedSource {
                name: src.name.to_owned(),
                origin: src.origin,
                file,
            }),
            Err(e) => errs.push(e),
        }
    }
    files
}

/// A catalog file that parsed and matches the schema, but is not yet checked
/// against the other files.
#[derive(Debug)]
pub(crate) struct ParsedFile(pub(super) FileDto);

fn parse_file(name: &str, text: &str) -> Result<ParsedFile, LoadError> {
    toml::from_str::<FileDto>(text)
        .map(ParsedFile)
        .map_err(|error| LoadError::Toml {
            file: name.to_owned(),
            error,
        })
}
