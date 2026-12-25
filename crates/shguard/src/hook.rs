//! The hook wire format: parsing the `PreToolUse` input we read and rendering
//! the output we write. No command is judged here.

use serde_json::{Value, json};

use crate::respond::{Request, Response, SandboxChoice, WireDecision};

/// The most stdin the hook reads. More is malformed.
pub const INPUT_CAP: usize = 1024 * 1024;

/// Reads the hook input. Only `tool_name` and, for Bash, `tool_input.command`,
/// `tool_input.dangerouslyDisableSandbox` and the top-level `cwd` matter; every
/// other field is ignored. An absent `cwd` is `None`; a `cwd` that is not a
/// string is malformed, but only for a Bash call.
#[must_use]
pub fn parse_request(stdin: &[u8]) -> Request {
    if stdin.len() > INPUT_CAP {
        return Request::Malformed("hook input is larger than 1 MiB");
    }
    let Ok(value) = serde_json::from_slice::<Value>(stdin) else {
        return Request::Malformed("hook input is not valid UTF-8 JSON");
    };
    let Some(tool) = value.get("tool_name").and_then(Value::as_str) else {
        return Request::Malformed("hook input has no string `tool_name`");
    };
    if tool != "Bash" {
        return Request::NotBash;
    }
    let input = value.get("tool_input");
    let Some(command) = input.and_then(|i| i.get("command")).and_then(Value::as_str) else {
        return Request::Malformed("Bash call has no string `tool_input.command`");
    };
    let choice = match input.and_then(|i| i.get("dangerouslyDisableSandbox")) {
        None | Some(Value::Bool(false)) => SandboxChoice::Default,
        Some(Value::Bool(true)) => SandboxChoice::OptedOut,
        Some(_) => {
            return Request::Malformed(
                "Bash call has a `tool_input.dangerouslyDisableSandbox` that is not a boolean",
            );
        }
    };
    let cwd = match value.get("cwd") {
        None => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => return Request::Malformed("Bash call has a `cwd` that is not a string"),
    };
    Request::Command {
        command: command.to_owned(),
        sandbox: choice,
        cwd,
    }
}

/// The JSON object written to stdout. `None` is no decision: Claude Code
/// carries on as if no hook were installed.
#[must_use]
pub fn render(response: Option<&Response>) -> Value {
    let Some(response) = response else {
        return json!({ "hookSpecificOutput": { "hookEventName": "PreToolUse" } });
    };
    let WireDecision { word, reason } = response.decision();
    json!({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": word,
            "permissionDecisionReason": reason,
        }
    })
}

/// The bytes of a rendered response, newline-terminated. Serializing a
/// [`Value`] cannot fail; if it somehow did, the fixed deny is written.
#[must_use]
pub fn to_bytes(value: &Value) -> Vec<u8> {
    let mut bytes = serde_json::to_vec(value).unwrap_or_else(|_| FALLBACK_DENY.as_bytes().to_vec());
    bytes.push(b'\n');
    bytes
}

const FALLBACK_DENY: &str = r#"{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"shguard: internal error"}}"#;

/// The output of the panic hook: a fixed deny, so a crash blocks the call
/// instead of failing open.
#[must_use]
pub fn panic_output() -> Vec<u8> {
    let mut bytes = FALLBACK_DENY.as_bytes().to_vec();
    bytes.push(b'\n');
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decision(r: Option<&Response>) -> Option<String> {
        render(r)["hookSpecificOutput"]["permissionDecision"]
            .as_str()
            .map(str::to_owned)
    }

    #[test]
    fn parses_requests() {
        let bash = br#"{"tool_name":"Bash","tool_input":{"command":"ls"},"cwd":"/"}"#;
        assert_eq!(
            parse_request(bash),
            Request::Command {
                command: "ls".to_owned(),
                sandbox: SandboxChoice::Default,
                cwd: Some("/".to_owned()),
            }
        );
        let opt = |v: &str| {
            parse_request(
                format!(
                    r#"{{"tool_name":"Bash","tool_input":{{"command":"ls","dangerouslyDisableSandbox":{v}}}}}"#
                )
                .as_bytes(),
            )
        };
        assert_eq!(
            opt("true"),
            Request::Command {
                command: "ls".to_owned(),
                sandbox: SandboxChoice::OptedOut,
                cwd: None,
            }
        );
        assert_eq!(
            opt("false"),
            Request::Command {
                command: "ls".to_owned(),
                sandbox: SandboxChoice::Default,
                cwd: None,
            }
        );
        for bad in ["null", "1", "\"true\"", "[]"] {
            assert!(matches!(opt(bad), Request::Malformed(_)), "{bad}");
        }
        assert_eq!(
            parse_request(br#"{"tool_name":"Read","tool_input":{}}"#),
            Request::NotBash
        );
        assert_eq!(
            parse_request(br#"{"tool_name":"Read","tool_input":{},"cwd":null}"#),
            Request::NotBash
        );
        let with_cwd = |v: &str| {
            parse_request(
                format!(r#"{{"tool_name":"Bash","tool_input":{{"command":"ls"}},"cwd":{v}}}"#)
                    .as_bytes(),
            )
        };
        for bad in ["null", "1", "true", "[]", "{}"] {
            assert!(matches!(with_cwd(bad), Request::Malformed(_)), "{bad}");
        }
        assert_eq!(
            with_cwd("\"\""),
            Request::Command {
                command: "ls".to_owned(),
                sandbox: SandboxChoice::Default,
                cwd: Some(String::new()),
            }
        );
        for bad in [
            &b""[..],
            b"not json",
            b"[]",
            b"{}",
            br#"{"tool_name":1}"#,
            br#"{"tool_name":"Bash"}"#,
            br#"{"tool_name":"Bash","tool_input":{"command":3}}"#,
            b"{\"tool_name\":\"\xff\"}",
        ] {
            assert!(
                matches!(parse_request(bad), Request::Malformed(_)),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn renders_decisions() {
        assert_eq!(decision(None), None);
        assert_eq!(
            decision(Some(&Response::Allow(String::new()))).as_deref(),
            Some("allow")
        );
        assert_eq!(
            decision(Some(&Response::Ask(String::new()))).as_deref(),
            Some("ask")
        );
        assert_eq!(
            decision(Some(&Response::Deny(String::new()))).as_deref(),
            Some("deny")
        );
        let none = render(None);
        assert_eq!(none["hookSpecificOutput"]["hookEventName"], "PreToolUse");
    }

    #[test]
    fn panic_output_is_a_deny() {
        let Ok(v) = serde_json::from_slice::<Value>(&panic_output()) else {
            panic!("panic output is not JSON");
        };
        assert_eq!(v["hookSpecificOutput"]["permissionDecision"], "deny");
        assert_eq!(v["hookSpecificOutput"]["hookEventName"], "PreToolUse");
        assert_eq!(panic_output().last(), Some(&b'\n'));
    }
}
