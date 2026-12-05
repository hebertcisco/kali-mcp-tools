use async_trait::async_trait;
use kali_mcp_core::{CommandSpec, ExternalCommandTool, Tool, ToolContext, ToolError, ToolOutput};
use serde_json::{json, Value};
pub struct CommixTool;
#[async_trait]
impl Tool for CommixTool {
    fn name(&self) -> &'static str {
        "commix_check"
    }
    fn description(&self) -> &'static str {
        "Run a low-risk OS command injection check on an authorized HTTP URL or saved request file (level is fixed to 1; no enumeration, file access, or shell flags)."
    }
    fn input_schema(&self) -> Value {
        let mut properties = json!({"url":{"type":"string","description":"Authorized http(s) target URL, e.g. https://app.example.test/exec?ip=127.0.0.1"},"request_file":{"type":"string","description":"Path to a saved raw HTTP request file (.txt) captured from an authorized assessment, e.g. request.txt"},"data":{"type":"string","description":"POST data string sent with --data (requires url), e.g. ip=127.0.0.1&Submit=Submit"},"parameter":{"type":"string","description":"Testable parameter(s) passed with -p, e.g. ip or referer"},"cookie":{"type":"string","description":"HTTP Cookie header value sent with --cookie"},"flush_session":{"type":"boolean","description":"Flush session files for the target with --flush-session"}});
        properties.as_object_mut().unwrap().extend(
            crate::http_headers::schema_properties()
                .as_object()
                .unwrap()
                .clone(),
        );
        json!({"type":"object","properties":properties,"additionalProperties":false})
    }
    async fn execute(&self, args: Value, ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        self.run_external(args, ctx).await
    }
}
#[async_trait]
impl ExternalCommandTool for CommixTool {
    fn build_command(&self, args: &Value) -> Result<CommandSpec, ToolError> {
        let url = args.get("url").and_then(Value::as_str);
        let request_file = args.get("request_file").and_then(Value::as_str);
        match (url, request_file) {
            (Some(_), Some(_)) => {
                return Err(ToolError::Validation(
                    "url and request_file are mutually exclusive".into(),
                ));
            }
            (None, None) => {
                return Err(ToolError::Validation(
                    "one of url or request_file is required".into(),
                ));
            }
            _ => {}
        }
        if let Some(url) = url {
            if !valid_url(url) {
                return Err(ToolError::Validation(
                    "url must be a single http(s) URL without shell syntax".into(),
                ));
            }
        }
        if let Some(file) = request_file {
            if !valid_request_file(file) {
                return Err(ToolError::Validation(
                    "request_file must be a single .txt file path without flags, traversal, or shell syntax"
                        .into(),
                ));
            }
        }
        if let Some(data) = args.get("data") {
            let data = data
                .as_str()
                .ok_or_else(|| ToolError::Validation("data must be a string".into()))?;
            if !valid_data(data) {
                return Err(ToolError::Validation(
                    "data must be 1-2048 chars without control characters".into(),
                ));
            }
            if request_file.is_some() {
                return Err(ToolError::Validation(
                    "data requires url and cannot be used with request_file".into(),
                ));
            }
        }
        if let Some(parameter) = args.get("parameter") {
            let parameter = parameter
                .as_str()
                .ok_or_else(|| ToolError::Validation("parameter must be a string".into()))?;
            if !valid_parameter(parameter) {
                return Err(ToolError::Validation(
                    "parameter must be comma-separated names like ip or user-agent,referer".into(),
                ));
            }
        }
        if let Some(cookie) = args.get("cookie") {
            let cookie = cookie
                .as_str()
                .ok_or_else(|| ToolError::Validation("cookie must be a string".into()))?;
            if !valid_cookie(cookie) {
                return Err(ToolError::Validation(
                    "cookie must be 1-2048 chars without control characters".into(),
                ));
            }
        }
        let flush_session = match args.get("flush_session") {
            None => false,
            Some(Value::Bool(b)) => *b,
            Some(_) => {
                return Err(ToolError::Validation(
                    "flush_session must be a boolean".into(),
                ));
            }
        };
        // --batch answers prompts automatically; --smart runs thorough
        // tests only on positive heuristics; level stays fixed at 1.
        // --disable-coloring keeps output machine-readable. Enumeration
        // (--all, --current-user, --hostname, ...), file access
        // (--file-read, --file-write, --file-upload), --os-cmd shells,
        // tamper scripts, proxies, and Tor are intentionally omitted to
        // keep this a low-risk check.
        let mut argv = vec![
            "--batch".into(),
            "--smart".into(),
            "--level=1".into(),
            "--disable-coloring".into(),
        ];
        if flush_session {
            argv.push("--flush-session".into());
        }
        if let Some(url) = url {
            argv.extend(["--url".into(), url.into()]);
        } else if let Some(file) = request_file {
            argv.extend(["-r".into(), file.into()]);
        }
        if let Some(data) = args.get("data").and_then(Value::as_str) {
            argv.extend(["--data".into(), data.into()]);
        }
        if let Some(parameter) = args.get("parameter").and_then(Value::as_str) {
            argv.extend(["-p".into(), parameter.into()]);
        }
        if let Some(cookie) = args.get("cookie").and_then(Value::as_str) {
            argv.extend(["--cookie".into(), cookie.into()]);
        }
        crate::http_headers::append_sqlmap(args, &mut argv)?;
        Ok(CommandSpec {
            program: "commix".into(),
            args: argv,
            env: vec![],
        })
    }
}
fn valid_url(url: &str) -> bool {
    (url.starts_with("http://") || url.starts_with("https://"))
        && url.len() <= 2048
        && !url.chars().any(char::is_whitespace)
        && !url.contains(';')
        && !url.starts_with('-')
}
fn valid_request_file(s: &str) -> bool {
    if s.is_empty() || s.len() > 1024 || s.starts_with('-') || s.starts_with('/') {
        return false;
    }
    if !s.to_ascii_lowercase().ends_with(".txt") {
        return false;
    }
    if s.contains("..") {
        return false;
    }
    !s.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                ';' | '|'
                    | '&'
                    | '`'
                    | '$'
                    | '('
                    | ')'
                    | '<'
                    | '>'
                    | '"'
                    | '\''
                    | '\\'
                    | '\n'
                    | '\r'
                    | '\t'
            )
    })
}
fn valid_data(s: &str) -> bool {
    !s.is_empty() && s.len() <= 2048 && !s.chars().any(|c| c.is_control())
}
fn valid_parameter(s: &str) -> bool {
    if s.is_empty() || s.len() > 256 || s.starts_with('-') {
        return false;
    }
    if s.starts_with(',') || s.ends_with(',') || s.contains(",,") {
        return false;
    }
    if s.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b',' || b == b'_' || b == b'-')
}
fn valid_cookie(s: &str) -> bool {
    !s.is_empty() && s.len() <= 2048 && !s.chars().any(|c| c.is_control())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fixes_low_risk_options_and_rejects_invalid_url() {
        let tool = CommixTool;
        let spec = tool
            .build_command(&json!({"url":"https://example.test/exec?ip=127.0.0.1"}))
            .unwrap();
        assert_eq!(spec.program, "commix");
        assert_eq!(
            spec.args,
            [
                "--batch",
                "--smart",
                "--level=1",
                "--disable-coloring",
                "--url",
                "https://example.test/exec?ip=127.0.0.1"
            ]
        );
        assert!(tool.build_command(&json!({"url":"--help"})).is_err());
        assert!(tool
            .build_command(&json!({"url":"https://example.test;id"}))
            .is_err());
    }
    #[test]
    fn builds_post_data_check_with_parameter_cookie_and_flush() {
        let tool = CommixTool;
        let spec = tool
            .build_command(&json!({
                "url": "https://app.example.test/exec",
                "data": "ip=127.0.0.1&Submit=Submit",
                "parameter": "ip",
                "cookie": "session=abc123",
                "flush_session": true
            }))
            .unwrap();
        assert_eq!(
            spec.args,
            [
                "--batch",
                "--smart",
                "--level=1",
                "--disable-coloring",
                "--flush-session",
                "--url",
                "https://app.example.test/exec",
                "--data",
                "ip=127.0.0.1&Submit=Submit",
                "-p",
                "ip",
                "--cookie",
                "session=abc123"
            ]
        );
    }
    #[test]
    fn builds_request_file_check() {
        let tool = CommixTool;
        let spec = tool
            .build_command(&json!({"request_file": "request.txt", "parameter": "ip"}))
            .unwrap();
        assert_eq!(
            spec.args,
            [
                "--batch",
                "--smart",
                "--level=1",
                "--disable-coloring",
                "-r",
                "request.txt",
                "-p",
                "ip"
            ]
        );
    }
    #[test]
    fn requires_exactly_one_target_and_compatible_options() {
        let tool = CommixTool;
        assert!(tool.build_command(&json!({})).is_err());
        assert!(tool
            .build_command(
                &json!({"url": "https://example.test/exec?ip=1", "request_file": "request.txt"})
            )
            .is_err());
        assert!(tool
            .build_command(&json!({"request_file": "request.txt", "data": "ip=127.0.0.1"}))
            .is_err());
    }
    #[test]
    fn rejects_bad_files_params_cookies_and_flag_types() {
        let tool = CommixTool;
        for request_file in [
            "",
            "--help",
            "-r",
            "/tmp/request.txt",
            "captures/../request.txt",
            "request.txt;id",
            "request.bin",
        ] {
            assert!(
                tool.build_command(&json!({"request_file": request_file}))
                    .is_err(),
                "request_file should be rejected: {request_file}"
            );
        }
        for parameter in ["", "--help", "id id", "id,,name", ",id", "id,", "id;DROP"] {
            assert!(
                tool.build_command(
                    &json!({"url": "https://example.test/exec?ip=1", "parameter": parameter})
                )
                .is_err(),
                "parameter should be rejected: {parameter}"
            );
        }
        assert!(tool
            .build_command(
                &json!({"url": "https://example.test/exec?ip=1", "cookie": "session=abc\nInjected: yes"})
            )
            .is_err());
        assert!(tool
            .build_command(
                &json!({"url": "https://example.test/exec?ip=1", "data": "ip=1\r\nInjected: yes"})
            )
            .is_err());
        for bad in [json!("yes"), json!(1)] {
            assert!(
                tool.build_command(
                    &json!({"url": "https://example.test/exec?ip=1", "flush_session": bad})
                )
                .is_err(),
                "flush_session should be rejected: {bad}"
            );
        }
    }
    #[test]
    fn schema_has_no_required_properties() {
        let schema = CommixTool.input_schema();
        assert!(schema.get("required").is_none());
        assert_eq!(schema["additionalProperties"], json!(false));
    }
}
