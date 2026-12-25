//! The Claude Code hook: reads the hook input, loads the configuration and
//! catalog, and renders the kernel's verdict as the hook output.

pub mod catalog;
pub mod check;
pub mod config;
pub mod decision_class;
pub mod decision_log;
pub mod hook;
pub mod init;
pub mod report;
pub mod respond;
pub mod start_dir;
