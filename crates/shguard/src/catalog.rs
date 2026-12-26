//! The catalog loader: TOML text in, the kernel's [`Catalog`] and rules out.
//!
//! [`Catalog`]: shguard_kernel::catalog::Catalog

mod dto;
mod embedded;
mod error;
mod guidance;
pub(crate) mod heads;
pub(crate) mod load;
mod row;
mod rule;
pub(crate) mod source;
mod spelling;
mod user_config;

pub use embedded::EMBEDDED;
pub use error::{CONFIG_PATH_NOT_ABSOLUTE, Failed, LoadError, LoadWarning};
pub use guidance::{GuidanceText, Hint, TEXT_CAP, TextProblem};
pub use load::{Checked, Loaded, load};
pub use row::RowOrigin;
pub use source::{Origin, ParsedFile, Source};
pub use user_config::{AskOutcome, ConfigHead, ParsedConfig, parse_config};
