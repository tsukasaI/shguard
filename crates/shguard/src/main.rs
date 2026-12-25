//! The `shguard` binary and its composition root. Nothing below this file
//! touches the environment.

use std::ffi::OsString;
use std::io::{IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use shguard::catalog::{EMBEDDED, Failed, LoadError, Origin, Source, load};
use shguard::config::{Location, Settings, locate, settings};
use shguard::decision_class::DecisionClass;
use shguard::hook::{Response, panic_output, render, to_bytes};
use shguard::respond::{INPUT_CAP, answer};
use shguard::{decision_log, init, report, start_dir};

const USAGE: &str = "\
usage: shguard                          run as a Claude Code PreToolUse hook (JSON on stdin)
       shguard check [--deny-warnings] <catalog.toml>...
                                        check catalog files (--deny-warnings: exit 1 on any warning)
       shguard check [--deny-warnings] --config [<path>]
                                        check a config as the hook loads it (default: the hook's path)
       shguard init                     write a config and print the settings.json hook entry
       shguard report [--show-commands] <log>
                                        count a decision log by class (no command text unless asked);
                                        write a log path that starts with `-` as `./-name`
       shguard --help | --version
";

/// Exit status when the hook cannot write its answer, or when it is called
/// wrongly. Claude Code treats 2 as blocking.
const EXIT_BLOCK: u8 = 2;

const RELATIVE_PATH_MESSAGE: &str = "SHGUARD_CONFIG must be an absolute path";

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let location = locate(std::env::var_os("SHGUARD_CONFIG"), std::env::var_os("HOME"));
    let project = std::env::var_os("CLAUDE_PROJECT_DIR").map(PathBuf::from);
    match args.split_first() {
        None => hook(location, project.as_deref()),
        Some((cmd, rest)) if cmd == "check" => {
            let (warnings, rest) = match rest.split_first() {
                Some((flag, tail)) if flag == "--deny-warnings" => (Warnings::Deny, tail),
                _ => (Warnings::Report, rest),
            };
            check_command(rest, warnings, location)
        }
        Some((cmd, [])) if cmd == "init" => init_config(location),
        Some((cmd, rest)) if cmd == "report" => match rest {
            [path] if !is_option(path) => report_log(Path::new(path), report::CommandText::Hide),
            [flag, path] if flag == "--show-commands" && !is_option(path) => {
                report_log(Path::new(path), report::CommandText::Show)
            }
            _ => usage_error(),
        },
        Some((flag, [])) if flag == "--help" || flag == "-h" => {
            drop(std::io::stdout().lock().write_all(USAGE.as_bytes()));
            ExitCode::SUCCESS
        }
        Some((flag, [])) if flag == "--version" || flag == "-V" => {
            drop(writeln!(
                std::io::stdout().lock(),
                "shguard {}",
                env!("CARGO_PKG_VERSION")
            ));
            ExitCode::SUCCESS
        }
        Some(_) => usage_error(),
    }
}

fn is_option(arg: &OsString) -> bool {
    arg.to_string_lossy().starts_with('-')
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Warnings {
    Report,
    Deny,
}

impl Warnings {
    fn fails(self, printed: usize) -> bool {
        self == Warnings::Deny && printed > 0
    }
}

fn check_command(rest: &[OsString], warnings: Warnings, location: Location) -> ExitCode {
    match rest {
        [flag] if flag == "--config" => {
            let mut err = std::io::stderr().lock();
            note_embedded_only(&location, &mut err);
            check_config(location, warnings, &mut err)
        }
        [flag, path] if flag == "--config" => check_config(
            Location::Explicit(PathBuf::from(path)),
            warnings,
            &mut std::io::stderr().lock(),
        ),
        [] => usage_error(),
        [first, ..] if is_option(first) => usage_error(),
        files => {
            let paths: Vec<PathBuf> = files.iter().map(PathBuf::from).collect();
            check(&paths, warnings, &mut std::io::stderr().lock())
        }
    }
}

fn report_log(path: &Path, text: report::CommandText) -> ExitCode {
    let counted = std::fs::File::open(path)
        .map(std::io::BufReader::new)
        .and_then(|log| report::tally(log, text));
    let tally = match counted {
        Ok(t) => t,
        Err(e) => {
            drop(writeln!(
                std::io::stderr().lock(),
                "shguard report: cannot read {}: {e}",
                path.display()
            ));
            return ExitCode::FAILURE;
        }
    };
    let mut out = std::io::stdout().lock();
    match tally
        .write_to(report::DEFAULT_LIMIT, &mut out)
        .and_then(|()| out.flush())
    {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            drop(writeln!(
                std::io::stderr().lock(),
                "shguard report: cannot write the report: {e}"
            ));
            ExitCode::FAILURE
        }
    }
}

fn usage_error() -> ExitCode {
    drop(std::io::stderr().lock().write_all(USAGE.as_bytes()));
    ExitCode::from(EXIT_BLOCK)
}

fn hook(location: Location, project: Option<&Path>) -> ExitCode {
    if std::io::stdin().is_terminal() {
        return usage_error();
    }
    // A panic exits 101, which Claude Code treats as a non-blocking error and
    // runs the tool. Answer with a deny instead; the hook never returns.
    std::panic::set_hook(Box::new(|_| {
        let mut out = std::io::stdout().lock();
        let written = out
            .write_all(&panic_output())
            .and_then(|()| out.flush())
            .is_ok();
        std::process::exit(if written { 0 } else { i32::from(EXIT_BLOCK) });
    }));
    let mut input = Vec::new();
    let cap = u64::try_from(INPUT_CAP + 1).unwrap_or(u64::MAX);
    if std::io::stdin()
        .lock()
        .take(cap)
        .read_to_end(&mut input)
        .is_err()
    {
        // Whatever was read is cut off mid-stream; answer as for bad input.
        input.clear();
    }
    let loaded = load_settings(location);
    let answered = answer(
        &input,
        loaded.as_ref().map_err(|f| f.errors.as_slice()),
        |cwd| start_dir::resolve(cwd, project),
    );
    let mut out = std::io::stdout().lock();
    match out
        .write_all(&to_bytes(&render(answered.response())))
        .and_then(|()| out.flush())
    {
        Ok(()) => {
            // The answer is out; the log can no longer change it, and a log
            // failure is only reported.
            if let Ok(Settings {
                decision_log: Some(path),
                ..
            }) = &loaded
                && let Some(decided) = &answered.decision
                && let Err(e) = log_answer(
                    path,
                    answered.command.as_deref(),
                    &decided.response,
                    decided.class,
                )
            {
                drop(writeln!(
                    std::io::stderr().lock(),
                    "shguard: cannot write the decision log {}: {e}",
                    path.display()
                ));
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            drop(writeln!(
                std::io::stderr().lock(),
                "shguard: cannot write the hook answer: {e}"
            ));
            ExitCode::from(EXIT_BLOCK)
        }
    }
}

const LOG_WAIT: Duration = Duration::from_millis(500);

fn log_answer(
    path: &Path,
    command: Option<&str>,
    response: &Response,
    class: DecisionClass,
) -> std::io::Result<()> {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let Some(line) = decision_log::line(&decision_log::entry(secs, command, response, class))
    else {
        return Ok(());
    };
    let owned = path.to_path_buf();
    decision_log::log_bounded(LOG_WAIT, move || decision_log::append(&owned, &line))
}

fn init_config(location: Location) -> ExitCode {
    let mut err = std::io::stderr().lock();
    let path = match location {
        Location::Default(p) | Location::Explicit(p) => p,
        Location::Relative(p) => {
            drop(writeln!(
                err,
                "shguard init: {RELATIVE_PATH_MESSAGE}: {}",
                p.display()
            ));
            return ExitCode::FAILURE;
        }
        Location::Nowhere => {
            drop(writeln!(
                err,
                "shguard init: set HOME or SHGUARD_CONFIG to say where the config goes"
            ));
            return ExitCode::FAILURE;
        }
    };
    if std::fs::symlink_metadata(&path).is_ok() {
        drop(writeln!(
            err,
            "shguard init: {} exists; move it aside first (a shguard 0.9 config cannot be read by this version)",
            path.display()
        ));
        return ExitCode::FAILURE;
    }
    let written = path
        .parent()
        .map_or(Ok(()), std::fs::create_dir_all)
        .and_then(|()| {
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
        })
        .and_then(|mut f| f.write_all(init::CONFIG_TEXT.as_bytes()));
    if let Err(e) = written {
        drop(writeln!(
            err,
            "shguard init: cannot write {}: {e}",
            path.display()
        ));
        return ExitCode::FAILURE;
    }
    let exe = std::env::current_exe()
        .ok()
        .and_then(|p| p.to_str().map(str::to_owned))
        .unwrap_or_else(|| "shguard".to_owned());
    let snippet = serde_json::to_string_pretty(&init::settings_snippet(&exe)).unwrap_or_default();
    drop(writeln!(
        std::io::stdout().lock(),
        "shguard init: wrote {}\n\n\
         Add this hook to ~/.claude/settings.json (merge it into an existing \"hooks\" key).\n\
         \"onFailure\": \"block\" makes a crash or timeout refuse the call; it needs Claude Code 2.1.295 or later.\n\n\
         {snippet}",
        path.display()
    ));
    ExitCode::SUCCESS
}

fn load_settings(location: Location) -> Result<Settings, Failed> {
    let (path, optional) = match location {
        Location::Nowhere => return settings(EMBEDDED, None),
        Location::Default(p) => (p, true),
        Location::Explicit(p) => (p, false),
        Location::Relative(p) => {
            return Err(Failed {
                errors: vec![LoadError::Read {
                    file: p.to_string_lossy().into_owned(),
                    error: std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        RELATIVE_PATH_MESSAGE,
                    ),
                }],
                warnings: Vec::new(),
            });
        }
    };
    let name = path.to_string_lossy().into_owned();
    match std::fs::read_to_string(&path) {
        Ok(text) => settings(EMBEDDED, Some((&name, &text))),
        Err(e) if optional && e.kind() == std::io::ErrorKind::NotFound => {
            let Some(blocked) = blocked_at(&path) else {
                return settings(EMBEDDED, None);
            };
            let error = std::io::Error::new(
                e.kind(),
                format!("{blocked:?} is a dangling symlink or cannot be resolved"),
            );
            Err(Failed {
                errors: vec![LoadError::Read { file: name, error }],
                warnings: Vec::new(),
            })
        }
        Err(error) => Err(Failed {
            errors: vec![LoadError::Read { file: name, error }],
            warnings: Vec::new(),
        }),
    }
}

// Not the read's `NotFound` alone: a dangling symlink, at the file or at a
// directory above it, gives the same error, and the user's rules would be
// dropped without a word.
fn blocked_at(path: &Path) -> Option<&Path> {
    for p in path.ancestors() {
        match std::fs::symlink_metadata(p) {
            Ok(_) if p != path && std::fs::metadata(p).is_ok() => return None,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Ok(_) | Err(_) => return Some(p),
        }
    }
    None
}

fn note_embedded_only(location: &Location, err: &mut impl Write) {
    match location {
        Location::Default(p) if blocked_at(p).is_none() => {
            drop(writeln!(
                err,
                "shguard check: no config at {}; checked the embedded catalog only",
                p.display()
            ));
        }
        Location::Nowhere => {
            drop(writeln!(
                err,
                "shguard check: no config location; checked the embedded catalog only"
            ));
        }
        Location::Default(_) | Location::Explicit(_) | Location::Relative(_) => {}
    }
}

/// `decision_log` is checked only for being absolute: a path the hook cannot
/// write passes and fails only when the hook writes it.
fn check_config(location: Location, warnings: Warnings, err: &mut impl Write) -> ExitCode {
    match load_settings(location) {
        Ok(s) => {
            for w in &s.warnings {
                drop(writeln!(err, "warning: {w}"));
            }
            if let Some(strict) = &s.sandbox {
                let heads: Vec<String> = strict
                    .heads()
                    .iter()
                    .map(|h| h.escape_ascii().to_string())
                    .collect();
                drop(writeln!(
                    err,
                    "sandbox mode on; strict heads in effect: {}",
                    heads.join(" ")
                ));
            }
            if warnings.fails(s.warnings.len()) {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            }
        }
        Err(failed) => {
            for e in failed.errors {
                drop(writeln!(err, "{e}"));
            }
            for w in &failed.warnings {
                drop(writeln!(err, "warning: {w}"));
            }
            ExitCode::FAILURE
        }
    }
}

/// If a file cannot be read the catalog is not loaded, since the missing rows
/// would only produce follow-on errors.
fn check(files: &[PathBuf], warnings: Warnings, err: &mut impl Write) -> ExitCode {
    let mut texts = Vec::new();
    let mut failed = false;
    for path in files {
        let name = path.to_string_lossy().into_owned();
        match std::fs::read_to_string(path) {
            Ok(text) => texts.push((name, text)),
            Err(e) => {
                drop(writeln!(err, "{name:?}: {e}"));
                failed = true;
            }
        }
    }
    if !failed {
        let sources: Vec<Source<'_>> = texts
            .iter()
            .map(|(name, text)| Source {
                name,
                origin: Origin::User,
                text,
            })
            .collect();
        match load(&sources) {
            Ok(checked) => {
                for w in &checked.warnings {
                    drop(writeln!(err, "warning: {w}"));
                }
                failed = warnings.fails(checked.warnings.len());
            }
            Err(load_failed) => {
                for e in load_failed.errors {
                    drop(writeln!(err, "{e}"));
                }
                for w in &load_failed.warnings {
                    drop(writeln!(err, "warning: {w}"));
                }
                failed = true;
            }
        }
    }
    if failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}
