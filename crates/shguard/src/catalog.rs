//! The catalog loader: TOML text in, the kernel's [`Catalog`] and rules out.
//!
//! [`Catalog`]: shguard_kernel::catalog::Catalog

mod dto;
mod embedded;
mod error;
pub(crate) mod load;

pub use dto::AskOutcome;
pub use embedded::EMBEDDED;
pub use error::{Failed, LoadError, LoadWarning};
pub use load::{
    Checked, ConfigHead, GuidanceText, Hint, Loaded, Origin, ParsedFile, RowOrigin, Source,
    TEXT_CAP, load, parse_config,
};
