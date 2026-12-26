//! The `shguard` binary and its composition root. Nothing below this file
//! touches the environment.

use std::ffi::OsString;
use std::io::{IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use shguard::check::Warnings;
use shguard::config::{Location, Settings, locate};
use shguard::hook::{INPUT_CAP, panic_output, parse_request, render, to_bytes};
use shguard::respond::answer;
use shguard::{check, config, decision_log, init, report, start_dir};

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
        Some((cmd, [])) if cmd == "init" => {
            let exe = std::env::current_exe()
                .ok()
                .and_then(|p| p.to_str().map(str::to_owned))
                .unwrap_or_else(|| "shguard".to_owned());
            exit_code(init::write_config(
                location,
                &exe,
                &mut std::io::stdout().lock(),
                &mut std::io::stderr().lock(),
            ))
        }
        Some((cmd, rest)) if cmd == "report" => {
            let (text, path) = match rest {
                [path] if !is_option(path) => (report::CommandText::Hide, path),
                [flag, path] if flag == "--show-commands" && !is_option(path) => {
                    (report::CommandText::Show, path)
                }
                _ => return usage_error(),
            };
            exit_code(report::write(
                Path::new(path),
                text,
                &mut std::io::stdout().lock(),
                &mut std::io::stderr().lock(),
            ))
        }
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

fn check_command(rest: &[OsString], warnings: Warnings, location: Location) -> ExitCode {
    match rest {
        [flag] if flag == "--config" => exit_code(check::config(
            location,
            warnings,
            &mut std::io::stderr().lock(),
        )),
        [flag, path] if flag == "--config" => exit_code(check::config(
            Location::Explicit(PathBuf::from(path)),
            warnings,
            &mut std::io::stderr().lock(),
        )),
        [] => usage_error(),
        [first, ..] if is_option(first) => usage_error(),
        files => {
            let paths: Vec<PathBuf> = files.iter().map(PathBuf::from).collect();
            exit_code(check::files(
                &paths,
                warnings,
                &mut std::io::stderr().lock(),
            ))
        }
    }
}

fn exit_code(succeeded: bool) -> ExitCode {
    if succeeded {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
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
    let loaded = config::load(location);
    let answered = answer(parse_request(&input), loaded.as_ref(), |cwd| {
        start_dir::resolve(cwd, project)
    });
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
                && let Err(e) = decision_log::record(
                    path,
                    SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map_or(0, |d| d.as_secs()),
                    answered.command.as_deref(),
                    &decided.response,
                    decided.class,
                )
            {
                drop(writeln!(
                    std::io::stderr().lock(),
                    "shguard: cannot write the decision log {}: {e}",
                    path.as_path().display()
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
